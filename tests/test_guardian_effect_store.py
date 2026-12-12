"""Use the exact-owner Core route with real SQLite and an inert TEST target."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import threading

import pytest

from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.evidence import EvidenceRef
from lab.archaioa.faults import FaultKind, FaultTrace, classify_fault
from lab.archaioa.outcome import Applied
from lab.archaioa.taint import DependencyGraph, DependencyNode, NodeKind
from runtime.core_admission import AdmissionError, Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown, ErrorCode, MemoryPatchError
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory, LocalCoreTransaction, RecordKind, TransactionContext, TransactionRunner,
)
from runtime.mission.completion import TaskCompletionBinding
from runtime.mission.governor import CoreDualGovernor, ReservationRequest
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.job_contracts import JobEnvelope
from runtime.mission.liability import CoreLiabilityLedger, Reconciliation
from runtime.mission.tools import CoreToolRoute, SessionGrant, TargetSnapshot
from runtime.mission.warrant import CoreWarrantLedger
from runtime.providers.nvidia import OUTPUT_SCHEMA
from test_guardian_protected_store import MODEL, POLICY, SCOPE, deployment, new_core, records


class Fixture:
    def __init__(self, path):
        self.path = path
        self.now = 100
        self.attempts = []
        self.verifications = []
        self.result = None
        self.on_probe = None
        self.target_guard = threading.RLock()
        self.snapshot = TargetSnapshot("sha256:" + "d" * 64, "fixture-revision", DecisionDependencyRoot())
        self.open(fresh=True)

    def open(self, *, fresh):
        self.core = new_core(store=deployment(self.path.parent, fresh=fresh))
        self.factory = LocalCoreRecordFactory.for_deployment(self.core, self.p(Capability.MANAGE))
        self.runner = TransactionRunner(self.core, self.factory)
        self.gov = CoreDualGovernor(self.core, self.runner, POLICY, clock=lambda: self.now)
        self.ledger = CoreWarrantLedger(self.core, self.runner, SCOPE,
                                      clock=lambda: datetime.fromtimestamp(self.now, timezone.utc))
        journal = CoreIntentJournal(self.ledger, self.gov)
        self.liability = CoreLiabilityLedger(self.core, self.runner, SCOPE)
        self.route = CoreToolRoute(journal, self.liability, workspace="guardian-fixture", policy_revision=3,
                                   probe=self.probe, executor=self.execute,
                                   target_guard=lambda: self.target_guard, verifier=self.verify,
                                   clock=lambda: self.now)

    def setup(self):
        assert self.gov.start_epoch(self.p(Capability.MANAGE)) == 1
        self.operation = self.route.operation(
            {"action": "write_file", "path": "src/fixture.py", "content": "answer = 42\n"}, self.snapshot,
        )
        self.trace = FaultTrace(FaultKind.LOST_ACK, "protected-tool-task", "protected-effect",
                                "sha256:" + canonical_sha256(self.operation))
        self.identity = classify_fault(self.trace).liability_id
        self.graph = DependencyGraph(self.trace.task_id, (
            DependencyNode("effect", NodeKind.OPERATION, liability_ids=(self.identity,)),
            DependencyNode("completion", NodeKind.COMPLETION_CANDIDATE, ("effect",)),
        ))
        self.completion = TaskCompletionBinding.for_graph(SCOPE, self.graph, "completion")
        self.liability.initialize(self.p(), self.graph)
        envelope = JobEnvelope(SCOPE, self.trace.task_id, "fixture-advisory",
                               canonical_sha256("fixture-request"), MODEL, OUTPUT_SCHEMA,
                               32, 20, 200, 1, 0)
        self.gov.submit_job(self.p(Capability.MANAGE), envelope, completion=self.completion)
        self.claim = self.gov.claim_job(self.p(), self.trace.task_id, "fixture-worker", 1, lease_seconds=20)
        self.gov.begin_job(self.p(), self.claim)
        self.grant = SessionGrant(
            self.p().actor_session_id, SCOPE, "guardian-fixture", policy_revision=3,
            capabilities=("PROJECT_WRITE",), completion_digest=self.completion.digest,
            issued_at=self.now, expires_at=self.now + 90, epoch=1, money_nano=80,
            risk_units=8, deadline_seconds=10, output_bytes=1024,
        )
        self.route.create_session(self.p(Capability.OWNER_APPROVAL), self.grant)
        self.warrant = self.authorize(self.p(Capability.OWNER_APPROVAL))
        self.reservation = ReservationRequest(self.warrant.money_reservation_id, self.trace.task_id,
                                              "synthetic", MODEL, canonical_sha256(self.operation), 50, 5)

    def p(self, capability=Capability.COMMIT):
        return self.core.local_operator(capability)

    def authorize(self, principal):
        return self.route.authorize_exact(
            principal, self.grant.session_id, self.operation, self.completion, self.graph, self.trace,
            nonce="protected-fixture-nonce", model_id=MODEL, money_nano=50, risk_units=5,
        )

    def execute(self, operation, warrant, limits):
        # This target lives only in memory. An ACK alone deliberately proves
        # nothing about SQLite settlement or a real system side effect.
        self.attempts.append(warrant.operation_hash)
        self.result = (operation, warrant.operation_hash)

    def probe(self):
        if self.on_probe is not None:
            self.on_probe()
        return self.snapshot

    def verify(self, operation, warrant):
        self.verifications.append(warrant.operation_hash)
        if self.result != (operation, warrant.operation_hash):
            return None
        receipt = EvidenceRef("fixture-receipt", "receipt", "sha256:" + "a" * 64, "v1")
        proof = EvidenceRef("fixture-readback", "independent-readback", "sha256:" + "b" * 64, "v1")
        return Reconciliation(warrant.operation_hash, Applied(receipt.evidence_id), receipt, proof)

    def start(self):
        return self.route.dispatch(self.p(), session_id=self.grant.session_id, warrant=self.warrant,
                                   operation=self.operation, reservation=self.reservation,
                                   completion=self.completion)

    def settle(self):
        return self.route.reconcile(self.p(), self.warrant, 1)

    def outcome(self):
        return self.route.inspect(self.p(Capability.READ), self.warrant)["outcome"]["contract_type"]

    def close(self):
        self.runner.close()
        self.core.close()

    def fingerprint(self):
        return sha256(self.path.read_bytes()).hexdigest(), records(self.path)

    def assert_unknown(self):
        journal = self.route.journal
        assert self.outcome() == "Unknown"
        assert self.ledger.inspect(self.p(Capability.READ), self.warrant)["grants_replay"] is False
        box = self.runner.run(TransactionContext(self.p(Capability.READ), Capability.READ),
                              lambda tx: tx.get(RecordKind.OUTBOX, journal._key(self.warrant)))
        assert box.payload["state"] == "HELD"
        state = self.gov.inspect(self.p(Capability.READ))
        assert state["reservations"][self.reservation.request_id]["state"] == "UNKNOWN"
        assert self.liability.inspect(self.p(Capability.READ), self.trace.task_id)[0].status.value == "OPEN"


@contextmanager
def ready(tmp_path):
    fixture = Fixture(tmp_path / "core-records.sqlite3")
    try:
        fixture.setup()
        yield fixture
    finally:
        fixture.close()


def test_protected_start_retention_and_one_verified_settlement(tmp_path):
    with ready(tmp_path) as f:
        assert f.start()["outcome"]["contract_type"] == "Unknown"
        f.assert_unknown()
        held = f.fingerprint()
        assert f.attempts == [f.warrant.operation_hash]
        f.close()
        f.open(fresh=False)
        f.assert_unknown()
        assert f.start()["outcome"]["contract_type"] == "Unknown"
        assert f.fingerprint() == held and len(f.attempts) == 1
        assert f.settle()["outcome"]["contract_type"] == "Applied"
        state = f.gov.inspect(f.p(Capability.READ))
        assert state["reservations"][f.reservation.request_id]["state"] == "COMMITTED"
        assert state["reservations"][f.reservation.request_id]["money_nano"] == 50
        assert f.liability.inspect(f.p(Capability.READ), f.trace.task_id)[0].status.value == "CLOSED"
        settled = f.fingerprint()
        assert f.settle()["outcome"]["contract_type"] == "Applied"
        assert f.fingerprint() == settled and len(f.verifications) == 1
        f.close()
        f.open(fresh=False)
        assert f.outcome() == "Applied" and f.fingerprint() == settled
        print("TEST-only protected START and settlement hashes", held[0], settled[0])


@pytest.mark.parametrize("phase", ["start", "settle"])
def test_every_protected_companion_sql_failure_rolls_back(tmp_path, monkeypatch, phase):
    with ready(tmp_path) as f:
        if phase == "settle":
            f.start()
        operation = f.start if phase == "start" else f.settle
        companion_count = 7 if phase == "start" else 6
        before = f.fingerprint()
        insert, replace = LocalCoreTransaction.insert, LocalCoreTransaction.replace
        for boundary in range(1, companion_count + 1):
            writes = []

            def after_sql(adapter, record):
                writes.append(record.kind)
                if len(writes) == boundary:
                    raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)

            def insert_then_fail(adapter, record):
                insert(adapter, record)
                after_sql(adapter, record)

            def replace_then_fail(adapter, record, **kwargs):
                replace(adapter, record, **kwargs)
                after_sql(adapter, record)

            with monkeypatch.context() as fault:
                fault.setattr(LocalCoreTransaction, "insert", insert_then_fail)
                fault.setattr(LocalCoreTransaction, "replace", replace_then_fail)
                with pytest.raises(MemoryPatchError):
                    operation()
            assert len(writes) == boundary
            assert f.fingerprint() == before and not f.factory.db.in_transaction
            assert f.factory._guardian_attempt is None
        assert len(f.attempts) == (0 if phase == "start" else 1)


def test_owner_stop_and_ambiguous_evidence_preserve_original_history(tmp_path):
    with ready(tmp_path) as f:
        before = f.fingerprint()
        with pytest.raises(AdmissionError):
            f.authorize(f.p())
        assert f.fingerprint() == before
        f.gov.set_kill(f.p(Capability.MANAGE), True)
        blocked = f.fingerprint()
        with pytest.raises(MemoryPatchError):
            f.start()
        assert not f.attempts and f.fingerprint() == blocked
        f.gov.set_kill(f.p(Capability.MANAGE), False)
        f.start()
        f.result = None
        held = f.fingerprint()
        with pytest.raises(MemoryPatchError):
            f.settle()
        assert f.fingerprint() == held
        f.assert_unknown()


def test_stale_epoch_cannot_create_start(tmp_path):
    with ready(tmp_path) as f:
        assert f.gov.start_epoch(f.p(Capability.MANAGE)) == 2
        before = f.fingerprint()
        with pytest.raises(MemoryPatchError, match="STALE_EPOCH"):
            f.start()
        assert not f.attempts and f.fingerprint() == before


def test_prior_governor_write_preserves_charge_in_ordinary_readback(tmp_path):
    with ready(tmp_path) as f:
        f.start()
        f.gov.set_kill(f.p(Capability.MANAGE), True)
        assert f.settle()["outcome"]["contract_type"] == "Applied"
        state = f.gov.inspect(f.p(Capability.READ))
        assert state["kill"] is True
        assert state["reservations"][f.reservation.request_id]["money_nano"] == 50
        assert state["circuits"]["synthetic"]["failures"] == 1
        assert len(f.attempts) == 1


def test_unqualified_target_settlement_port_cannot_bind(tmp_path):
    with ready(tmp_path) as f:
        before = f.fingerprint()
        with pytest.raises(MemoryPatchError, match="GUARDIAN_EXACT_TEST_ROUTE_REQUIRED"):
            CoreToolRoute(f.route.journal, f.liability, workspace="guardian-fixture", policy_revision=3,
                          probe=f.probe, executor=f.execute, target_guard=lambda: f.target_guard,
                          verifier=f.verify, target_settlement=object())
        assert f.fingerprint() == before and not f.attempts


def test_lost_start_ack_reopens_held_without_any_attempt(tmp_path, monkeypatch):
    with ready(tmp_path) as f:
        store = f.factory._guardian_store
        original = store.transaction

        def lose_after_start(action, **kwargs):
            adapter = kwargs.get("adapter")
            changes = store.db.total_changes - adapter._guardian.first_changes if adapter else 0
            original(action, **kwargs)
            if action == "COMMIT" and changes:
                raise CommitOutcomeUnknown()

        with monkeypatch.context() as fault:
            fault.setattr(store, "transaction", lose_after_start)
            with pytest.raises(CommitOutcomeUnknown):
                f.start()
        f.assert_unknown()
        held = f.fingerprint()
        f.close()
        f.open(fresh=False)
        assert f.start()["outcome"]["contract_type"] == "Unknown"
        assert not f.attempts and f.fingerprint() == held


def test_stop_after_start_is_observed_at_final_release(tmp_path):
    with ready(tmp_path) as f, ThreadPoolExecutor(max_workers=1) as controller:
        probes = []

        def stop_after_start():
            probes.append(1)
            if len(probes) == 2:
                # The second probe is only reached after the positive START ACK.
                controller.submit(f.gov.set_kill, f.p(Capability.MANAGE), True).result(timeout=8)

        f.on_probe = stop_after_start
        with pytest.raises(MemoryPatchError, match="KILL_SWITCH"):
            f.start()
        assert len(probes) == 2 and f.attempts == []
        f.assert_unknown()


def test_expired_job_lease_does_not_consume_original_warrant(tmp_path):
    with ready(tmp_path) as f:
        before = f.fingerprint()
        f.now = f.claim.lease_until
        with pytest.raises(MemoryPatchError, match="REQUIRED_TASK_INACTIVE"):
            f.start()
        assert not f.attempts and f.fingerprint() == before


def test_missing_liability_write_cannot_return_start_success(tmp_path, monkeypatch):
    with ready(tmp_path) as f:
        before = f.fingerprint()
        replace = LocalCoreTransaction.replace

        def omit_liability(adapter, record, **kwargs):
            if record.record_id != f.liability._key(f.trace.task_id):
                replace(adapter, record, **kwargs)

        with monkeypatch.context() as fault:
            fault.setattr(LocalCoreTransaction, "replace", omit_liability)
            with pytest.raises(MemoryPatchError):
                f.start()
        assert not f.attempts and f.fingerprint() == before


def test_lost_settlement_ack_never_reverifies_or_charges_twice(tmp_path, monkeypatch):
    with ready(tmp_path) as f:
        f.start()
        store = f.factory._guardian_store
        original = store.transaction

        def lose_after_settlement(action, **kwargs):
            adapter = kwargs.get("adapter")
            changes = store.db.total_changes - adapter._guardian.first_changes if adapter else 0
            original(action, **kwargs)
            if action == "COMMIT" and changes:
                raise CommitOutcomeUnknown()

        with monkeypatch.context() as fault:
            fault.setattr(store, "transaction", lose_after_settlement)
            with pytest.raises(CommitOutcomeUnknown):
                f.settle()
        after = f.fingerprint()
        f.close()
        f.open(fresh=False)
        assert f.settle()["outcome"]["contract_type"] == "Applied"
        assert len(f.attempts) == len(f.verifications) == 1
        assert f.fingerprint() == after
