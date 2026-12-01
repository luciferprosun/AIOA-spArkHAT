"""Fixture-only GitHub collaboration on the existing owner Core."""

import json
import re
import threading
import time
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import timedelta
from types import SimpleNamespace

from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.evidence import EvidenceRef
from lab.archaioa.outcome import Applied
from lab.archaioa.warrant import EffectWarrant
from runtime.core_admission import Capability
from runtime.mcp_bridge.github_collaboration import (
    CollaborationAck,
    CollaborationPlan,
    GitHubCollaboration,
)
from runtime.mcp_bridge.github_remote import (
    GitHubAppCredentialSource,
    GitHubRequestBudget,
    InstallationCredential,
)
from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
)
from runtime.memory_patch.errors import CommitOutcomeUnknown
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, RecordKind
from runtime.meta_hackathon.github_write import reviewed_remote_warrant
from runtime.mission import mission_capabilities
from runtime.mission.coding_cpl import FIXTURE_MODEL
from runtime.mission.git_publish import (
    COLLABORATION_OPERATION_CLASS,
    COLLABORATION_OPERATION_SCHEMA,
    _save_github_record,
)
from runtime.mission.git_recipe import canonical, sha256
from runtime.mission.governor import ReservationRequest
from runtime.mission.intent import INTENT_KINDS, REMOTE_ZERO_KIND, CoreIntentJournal
from runtime.mission.liability import CoreLiabilityLedger, Reconciliation
from runtime.mission.warrant import WarrantError, approval_digest, require
from runtime.mobile_gateway.wire import Identity, verify
from runtime.mobile_gateway.wire import canonical as wire_canonical
from runtime.providers.exact import CancellationToken

FIXTURE_MODE = "OFFLINE_FIXTURE"
APPROVAL_SCHEMA = "aioa.github-collaboration-approval.v1"
ATTEMPT_SCHEMA = "aioa.github-collaboration-attempt.v1"
ACK_SCHEMA = "aioa.github-collaboration-observed-ack.v1"
RECEIPT_SCHEMA = "aioa.github-collaboration-receipt.v1"
READBACK_SCHEMA = "aioa.github-collaboration-readback.v1"


def _operation(plan, session_id, epoch):
    target = {
        "repository": plan.repository,
        "repository_id": plan.repository_id,
        "kind": plan.kind,
        "number": plan.number,
        "target_id": plan.target_id,
        "review_comment_id": plan.review_comment_id,
    }
    target_digest = canonical_sha256(target)
    return {
        "operation_class": COLLABORATION_OPERATION_CLASS,
        "target_fingerprint": "sha256:" + target_digest,
        "expected_target_revision": "github-" + target_digest,
        "payload": {
            "schema": COLLABORATION_OPERATION_SCHEMA,
            "repository_id": plan.repository_id,
            "principal_session_id": session_id,
            "policy_epoch": epoch,
            "mode": FIXTURE_MODE,
            "plan": plan.payload(),
            "plan_digest": plan.digest,
            "request_digest": plan.request_digest,
        },
    }


def validate_collaboration_operation(operation, session_id, epoch):
    """Validate the complete POST binding when the existing journal admits START."""
    try:
        plan = CollaborationPlan.from_payload(operation["payload"]["plan"])
        require(operation == _operation(plan, session_id, epoch), "GITHUB_COLLABORATION_BINDING")
        return plan
    except (KeyError, TypeError, ValueError) as error:
        raise WarrantError("GITHUB_COLLABORATION_BINDING") from error


def _dependencies(plan):
    return DecisionDependencyRoot((
        EvidenceRef("github-collaboration-plan", "task", "sha256:" + plan.digest, "v1"),
        EvidenceRef("github-collaboration-request", "context", "sha256:" + plan.request_digest, "v1"),
    ))


@dataclass(frozen=True, slots=True)
class _Approval:
    plan: CollaborationPlan
    warrant: EffectWarrant
    operation: dict
    adapter_binding: dict | None

    def binding(self):
        return {
            "operation_id": self.plan.operation_id,
            "warrant_digest": self.warrant.digest(),
            "operation_hash": self.warrant.operation_hash,
            "plan_digest": self.plan.digest,
            "request_digest": self.plan.request_digest,
        }


class CoreGitHubCollaboration:
    """Explicit host registration of the collaboration route on one Core journal."""

    def __init__(self, journal, liability, credential_source, *, identity, installation_id,
                 readback_transport, mode=FIXTURE_MODE):
        require(type(journal) is CoreIntentJournal and type(liability) is CoreLiabilityLedger
                and liability.core is journal.ledger.core and liability.runner is journal.ledger.runner
                and liability.scope == journal.ledger.scope and type(identity) is Identity
                and type(credential_source) is GitHubAppCredentialSource and mode == FIXTURE_MODE
                and credential_source.mode == FIXTURE_MODE and callable(credential_source._transport)
                and callable(readback_transport) and readback_transport != credential_source._transport
                and type(installation_id) is int and 0 < installation_id < 2**53,
                "GITHUB_COLLABORATION_FIXTURE_REQUIRED")
        self.journal, self.liability, self.identity = journal, liability, identity
        self.ledger, self.governor = journal.ledger, journal.governor
        self.core, self.runner, self.scope = self.ledger.core, self.ledger.runner, self.ledger.scope
        self.source, self.installation_id = credential_source, installation_id
        self._write_transport, self._read_transport = credential_source._transport, readback_transport
        self._write_lock = threading.RLock()
        self._active_lock = threading.Lock()
        self._active = {}
        self._controller = None

    def bind_controller(self, tasks):
        """Tie an optional coding controller's close fence to this same Core."""
        from runtime.mission.coding_tasks import CoreCodingTasks

        with self._write_lock:
            require(type(tasks) is CoreCodingTasks and tasks.journal is self.journal
                    and tasks.capsules.identity is self.identity and tasks.native_access is None
                    and not tasks.closed and self._controller is None, "GITHUB_COLLABORATION_CONTROLLER_BINDING")
            self._controller = tasks

    @contextmanager
    def _serialized(self):
        gate = getattr(self.runner, "execution_gate", None)
        factory = self.runner._factory
        controller = self._controller
        controller_lock = controller._active_lock if controller is not None else nullcontext()
        storage_lock = factory.lock if type(factory) is LocalCoreRecordFactory else nullcontext()
        with (gate.hold() if gate is not None else nullcontext()), controller_lock, self._write_lock, storage_lock:
            require(controller is self._controller, "GITHUB_COLLABORATION_CONTROLLER_BINDING")
            yield

    def _plan(self, plan):
        require(type(plan) is CollaborationPlan and plan.installation_id == self.installation_id
                and CollaborationPlan.from_payload(plan.payload()) == plan,
                "GITHUB_COLLABORATION_PLAN_REQUIRED")

    def _require_fixture(self):
        require(self.source.mode == FIXTURE_MODE and self.source._transport is self._write_transport,
                "GITHUB_COLLABORATION_FIXTURE_REQUIRED")
        controller = self._controller
        if controller is not None:
            require(not controller.closed and controller.journal is self.journal
                    and controller.capsules.identity is self.identity, "GITHUB_COLLABORATION_CONTROLLER_CLOSED")

    @staticmethod
    def _key(kind, identity):
        length = 64 if kind == "attempt" else 32
        require(type(identity) is str and re.fullmatch(r"[a-f0-9]+", identity) and len(identity) == length,
                "GITHUB_COLLABORATION_OPERATION_ID")
        return f"github-collaboration-{kind}-{identity}"

    def _signed(self, schema, state, **payload):
        proof = {"schema": schema, "state": state, **payload}
        return {"schema": schema, "state": state, "proof": proof, "signature": self.identity.sign(proof)}

    def _load(self, tx, kind, identity, schema):
        row = tx.get(RecordKind.OPERATION, self._key(kind, identity))
        if row is None:
            return None
        try:
            packet = json.loads(canonical_json_bytes(row.payload))
            proof = packet["proof"]
            require(row.revision == 1 and row.scope == self.scope
                    and packet["schema"] == proof["schema"] == schema and packet["state"] == proof["state"],
                    "GITHUB_COLLABORATION_EVIDENCE_BINDING")
            verify(self.identity.spki, packet["signature"], proof)
            return proof
        except (KeyError, TypeError, ValueError) as error:
            raise WarrantError("GITHUB_COLLABORATION_EVIDENCE_BINDING") from error

    def _save(self, tx, kind, key_identity, plan, packet):
        key = self._key(kind, key_identity)
        require(tx.get(RecordKind.OPERATION, key) is None, "GITHUB_COLLABORATION_DUPLICATE")
        _save_github_record(tx, key, packet, scope=self.scope, plan_digest=plan.digest, clock=self.ledger.clock)

    def _restore(self, tx, operation_id):
        proof = self._load(tx, "approval", operation_id, APPROVAL_SCHEMA)
        require(proof is not None, "GITHUB_COLLABORATION_APPROVAL_REQUIRED")
        try:
            warrant = EffectWarrant.from_dict(proof["warrant"])
            operation = proof["operation"]
            plan = validate_collaboration_operation(operation, operation["payload"]["principal_session_id"],
                                                    warrant.lease_epoch)
            self._plan(plan)
            require(proof["state"] == "APPROVED" and operation_id == plan.operation_id
                    and proof["reviewed_digest"] == plan.digest and warrant.approval_digest == approval_digest(warrant)
                    and warrant.operation_hash == "sha256:" + canonical_sha256(operation)
                    and warrant.decision_dependency_root == _dependencies(plan), "GITHUB_COLLABORATION_BINDING")
            return _Approval(plan, warrant, operation, proof.get("adapter_binding"))
        except (KeyError, TypeError, ValueError) as error:
            raise WarrantError("GITHUB_COLLABORATION_BINDING") from error

    def _intent(self, tx, approved):
        row, intent = self.journal._load(tx, approved.warrant)
        require(intent is None or (intent["schema"] == REMOTE_ZERO_KIND and intent["operation"] == approved.operation),
                "GITHUB_COLLABORATION_BINDING")
        return row, intent

    def _require_clear(self, tx, *, current=None):
        state = self.governor._load(tx)
        require(state["epoch"] > 0 and not state["kill"], "GITHUB_GOVERNOR_FENCED")
        intent_id = reservation_id = None
        if current is not None:
            row, intent = self._intent(tx, current)
            require(intent is not None and intent["resolution"] is None, "GITHUB_COLLABORATION_INTENT_REQUIRED")
            intent_id, reservation_id = row.record_id, current.warrant.risk_reservation_id
        rows = tx.scan(RecordKind.OPERATION, limit=1024)
        require(len(rows) < 1024, "INTENT_HISTORY_QUOTA")
        require(not any(key != reservation_id and item["state"] == "UNKNOWN"
                        for key, item in state["reservations"].items())
                and not any(row.record_id != intent_id and row.payload.get("schema") in INTENT_KINDS
                            and row.payload.get("resolution") is None for row in rows), "UNRESOLVED_INTENT")
        self.liability.require_clear_in_transaction(tx, rows)
        return state

    def _validate_write(self, tx, approved, *, consumed=False, cancel=None):
        target = self._mission_target(tx, approved.plan, cancel)
        mission_capabilities.require_current_adapter_binding(
            mission_capabilities.GITHUB_COLLABORATION_ADAPTER, approved.adapter_binding, scope="TEST",
        )
        self.ledger.require_active_in_transaction(tx, approved.warrant, consumed=consumed)
        state = self._require_clear(tx, current=approved if consumed else None)
        self.governor._epoch(state, approved.warrant.lease_epoch)
        if not consumed:
            require(tx.get(RecordKind.OPERATION, self._key("attempt", approved.plan.request_digest)) is None,
                    "GITHUB_COLLABORATION_DUPLICATE")
        return target

    def _mission_target(self, tx, plan, cancel):
        from runtime.mission.coding_mission import reserved_report

        if not reserved_report(tx, plan.operation_id):
            return None
        controller = self._controller
        mission = None if controller is None else controller._coding_mission
        require(mission is not None and mission.collaboration.service is self, "CODING_MISSION_REPORT_RESERVED")
        return mission.require_report_dispatch(tx, plan, cancel)

    def prepare(self, reader, plan):
        self.core.require(reader, Capability.READ, scope=self.scope)
        self._plan(plan)
        binding = mission_capabilities.checked_adapter_binding(
            mission_capabilities.GITHUB_COLLABORATION_ADAPTER, scope="TEST",
        )
        plan_digest = plan.digest
        return {"plan": plan.payload(), "operation_id": plan.operation_id, "plan_digest": plan_digest,
                "adapter_binding": binding,
                "adapter_review_digest": mission_capabilities.adapter_review_digest(plan_digest, binding),
                "request_digest": plan.request_digest, "body_sha256": plan.body_sha256,
                "mode": FIXTURE_MODE, "scope": "TEST", "authority": "NONE", "remote_write_allowed": False}

    def approve(self, owner, plan, *, reviewed_digest, mission_id=None):
        self.core.require(owner, Capability.OWNER_APPROVAL, scope=self.scope)
        self._require_fixture()
        self._plan(plan)
        adapter = mission_capabilities.GITHUB_COLLABORATION_ADAPTER
        adapter_binding = mission_capabilities.checked_adapter_binding(adapter, scope="TEST")
        plan_digest = plan.digest
        expected_review = (plan_digest if mission_id is not None else
                           mission_capabilities.adapter_review_digest(plan_digest, adapter_binding))
        require(type(reviewed_digest) is str and reviewed_digest == expected_review,
                "GITHUB_COLLABORATION_EXACT_REVIEW_REQUIRED")
        state = self.journal._run(owner, Capability.OWNER_APPROVAL, self._require_clear)
        now = self.ledger.clock()
        expiry = min(owner.expires_at, now + timedelta(seconds=300))
        operation = _operation(plan, owner.actor_session_id, state["epoch"])
        binding = SimpleNamespace(journal=self.journal, plan=plan, dependency_root=_dependencies(plan))
        warrant = reviewed_remote_warrant(self.ledger, binding, operation, now=now, expiry=expiry)
        packet = self._signed(APPROVAL_SCHEMA, "APPROVED", reviewed_digest=plan_digest,
                              operation=operation, warrant=warrant.to_dict(), adapter_binding=adapter_binding)

        def save(tx):
            from runtime.mission.coding_mission import reserved_report

            require(reserved_report(tx, plan.operation_id) == (mission_id is not None),
                    "CODING_MISSION_REPORT_RESERVED")
            mission_capabilities.require_current_adapter_binding(adapter, adapter_binding, scope="TEST")
            if mission_id is not None:
                mission = None if self._controller is None else self._controller._coding_mission
                require(mission is not None and mission.collaboration.service is self, "CODING_MISSION_REPORT_RESERVED")
                mission.claim_report_approval(tx, mission_id, plan, reviewed_digest)
            current = self._require_clear(tx)
            self.governor._epoch(current, warrant.lease_epoch)
            require(tx.get(RecordKind.OPERATION, self._key("attempt", plan.request_digest)) is None,
                    "GITHUB_COLLABORATION_DUPLICATE")
            self.ledger.approve_in_transaction(tx, warrant)
            self._save(tx, "approval", plan.operation_id, plan, packet)

        with self._serialized():
            self.journal._run(owner, Capability.OWNER_APPROVAL, save)
        return warrant.digest()

    def stop(self, owner, operation_id):
        self.core.require(owner, Capability.OWNER_APPROVAL, scope=self.scope)
        self._key("approval", operation_id)
        with self._active_lock:
            cancel = self._active.get(operation_id)
            if cancel is not None:
                cancel.cancel()
        with self._serialized():
            approved = self.journal._run(owner, Capability.OWNER_APPROVAL, lambda tx: self._restore(tx, operation_id))
            self.ledger.revoke(owner, approved.warrant)
        return {"status": "STOPPED", "automatic_retry": False}

    @staticmethod
    def _budget(deadline):
        used = 0

        def consume(_method, _path):
            nonlocal used
            require(used < 20, "GITHUB_SESSION_REQUEST_LIMIT")
            used += 1

        return GitHubRequestBudget(remaining=lambda: deadline - time.monotonic(), consume=consume)

    def _reader(self, plan, budget, *, mission_target=None):
        def get(method, path, payload, bearer, cancel, timeout):
            require(method == "GET" and payload is None and bearer is None, "GITHUB_GET_ONLY_REQUIRED")
            status, raw = self._read_transport(method, path, payload, bearer, cancel, timeout)
            if mission_target is not None and path == f"/repos/{plan.repository}/pulls/{plan.number}" and status == 200:
                self._controller._coding_mission.require_report_head(mission_target, raw)
            return status, raw

        return GitHubCollaboration(plan, transport=get, request_budget=budget)

    def _credential(self, plan, release, cancel, budget):
        self._require_fixture()

        def transport(method, path, payload, bearer, token, timeout):
            deadline = time.monotonic() + timeout
            expected = {"repository_ids": [plan.repository_id], "permissions": plan.permissions}
            require(token is cancel and (
                (method, path, payload) == ("POST", f"/app/installations/{self.installation_id}/access_tokens", expected)
                or (method, path, payload) == ("GET", "/installation/repositories?per_page=100&page=1", None)),
                "GITHUB_CREDENTIAL_SCOPE_DENIED")
            with self._serialized():
                release()
                cancel.check(deadline)
                return self._write_transport(method, path, payload, bearer, cancel, deadline - time.monotonic())

        return self.source.mint(cancel=cancel, check=release, request_budget=budget,
                                collaboration_plan=plan, fixture_transport=transport)

    @staticmethod
    def _require_scope(plan, evidence):
        fields = {"schema", "mode", "repository_id", "repository", "installation_id", "permissions", "expires_at",
                  "scope_readback_sha256", "credential_disclosed"}
        require(type(evidence) is dict and set(evidence) == fields and evidence["schema"] == "aioa.github-scoped-credential.v1"
                and evidence.get("mode") == FIXTURE_MODE and evidence.get("repository") == plan.repository
                and type(evidence.get("repository_id")) is int and evidence["repository_id"] == plan.repository_id
                and type(evidence.get("installation_id")) is int and evidence["installation_id"] == plan.installation_id
                and evidence.get("permissions") == plan.permissions and evidence.get("credential_disclosed") is False
                and type(evidence.get("expires_at")) is int and evidence["expires_at"] > 0
                and type(evidence.get("scope_readback_sha256")) is str
                and re.fullmatch("[a-f0-9]{64}", evidence["scope_readback_sha256"]), "GITHUB_CREDENTIAL_SCOPE_DENIED")

    def _attempt(self, tx, approved):
        proof = self._load(tx, "attempt", approved.plan.request_digest, ATTEMPT_SCHEMA)
        if proof is not None:
            require(proof["state"] == "ATTEMPTED_UNKNOWN"
                    and all(proof.get(key) == value for key, value in approved.binding().items()),
                    "GITHUB_COLLABORATION_ATTEMPT_BINDING")
            self._require_scope(approved.plan, proof.get("credential_scope"))
        return proof

    @staticmethod
    def _require_ack(plan, ack):
        require(type(ack) is CollaborationAck and ack.plan_digest == plan.digest
                and (plan.number is None or ack.number == plan.number), "GITHUB_COLLABORATION_ACK_BINDING")

    def _ack(self, tx, approved, attempt):
        proof = self._load(tx, "ack", approved.plan.operation_id, ACK_SCHEMA)
        if proof is None:
            return None
        require(attempt is not None and proof["state"] == "ACK_OBSERVED"
                and proof.get("attempt_digest") == canonical_sha256(attempt)
                and all(proof.get(key) == value for key, value in approved.binding().items()),
                "GITHUB_COLLABORATION_ACK_BINDING")
        try:
            ack = CollaborationAck.from_payload(proof["ack"])
            self._require_ack(approved.plan, ack)
            return ack
        except (KeyError, TypeError, ValueError) as error:
            raise WarrantError("GITHUB_COLLABORATION_ACK_BINDING") from error

    def dispatch(self, commit, operation_id, *, cancel):
        require(type(cancel) is CancellationToken and not cancel.cancelled, "GITHUB_STOPPED")

        def read(tx):
            approved = self._restore(tx, operation_id)
            _, intent = self._intent(tx, approved)
            if intent is None:
                self._require_fixture()
                self._validate_write(tx, approved, cancel=cancel)
            elif intent["resolution"] is not None:
                self._retained_result(tx, approved, intent)
            return approved, intent

        approved, existing = self.journal._run(commit, Capability.COMMIT, read)
        if existing is not None:
            return self.journal._public(existing)
        with self._active_lock:
            require(operation_id not in self._active, "GITHUB_COLLABORATION_ACTIVE")
            self._active[operation_id] = cancel
        try:
            return self._dispatch(commit, approved, cancel)
        finally:
            with self._active_lock:
                del self._active[operation_id]

    def _dispatch(self, commit, approved, cancel):
        plan, warrant = approved.plan, approved.warrant
        deadline = time.monotonic() + 45
        budget = self._budget(deadline)
        target = self.journal._run(commit, Capability.COMMIT, lambda tx: self._mission_target(tx, plan, cancel))
        reader = self._reader(plan, budget, mission_target=target)

        def check(consumed):
            self._require_fixture()
            cancel.check(deadline)
            self.journal._run(commit, Capability.COMMIT,
                              lambda tx: self._validate_write(tx, approved, consumed=consumed, cancel=cancel))

        reader.preflight(check=lambda: check(False), cancel=cancel, deadline=deadline)
        reservation = ReservationRequest(warrant.risk_reservation_id, warrant.task_id, "github", FIXTURE_MODEL,
                                         canonical_sha256(approved.operation), 0, 1)

        def start(tx):
            _, existing = self._intent(tx, approved)
            if existing is None:
                self._require_fixture()
                self._validate_write(tx, approved, cancel=cancel)
            return self.journal._start_in_transaction(tx, warrant, approved.operation, reservation,
                                                      local_zero=False, remote_zero=True)

        with self._serialized():
            cancel.check(deadline)
            marker = self.journal._run(commit, Capability.COMMIT, start)
        outcome = {key: value for key, value in marker.items() if key != "remote_step_now"}
        if not marker["remote_step_now"]:
            return outcome
        try:
            self._attempt_write(commit, approved, cancel, budget, reader, deadline, lambda: check(True))
        except Exception:  # noqa: BLE001 - Every unknown transport outcome keeps the intent held.
            # Preserve the already held reservation regardless of which ACK was lost.
            return outcome
        return self._reconcile(commit, approved, cancel, reader, deadline)

    def _attempt_write(self, commit, approved, cancel, budget, reader, deadline, release):
        plan = approved.plan
        credential = self._credential(plan, release, cancel, budget)
        require(type(credential) is InstallationCredential, "GITHUB_CREDENTIAL_SCOPE_DENIED")
        evidence = credential.evidence()
        self._require_scope(plan, evidence)
        packet = self._signed(ATTEMPT_SCHEMA, "ATTEMPTED_UNKNOWN", **approved.binding(), credential_scope=evidence)
        attempted = sent = False

        def begin_attempt(request_digest):
            nonlocal attempted
            require(not attempted and request_digest == plan.request_digest, "GITHUB_COLLABORATION_ATTEMPT_BINDING")

            def save(tx):
                self._validate_write(tx, approved, consumed=True, cancel=cancel)
                self._save(tx, "attempt", plan.request_digest, plan, packet)

            with self._serialized():
                cancel.check(deadline)
                self.journal._run(commit, Capability.COMMIT, save)
                attempted = True
            return True

        def send(method, path, payload, bearer, token, timeout):
            nonlocal sent
            limit = min(deadline, time.monotonic() + timeout)
            actual = sha256(canonical({"method": method, "path": path, "payload": payload}))
            with self._serialized():
                self._require_fixture()
                require(attempted and not sent and token is cancel and method == "POST"
                        and actual == plan.request_digest and bearer == credential.bearer,
                        "GITHUB_COLLABORATION_ATTEMPT_BINDING")

                def last_check(tx):
                    self._validate_write(tx, approved, consumed=True, cancel=cancel)
                    require(self._attempt(tx, approved) == packet["proof"], "GITHUB_COLLABORATION_ATTEMPT_REQUIRED")

                self.journal._run(commit, Capability.COMMIT, last_check)
                self.core.require(commit, Capability.COMMIT, scope=self.scope)
                require(self.source.clock() < credential.expires_at, "GITHUB_CREDENTIAL_EXPIRED")
                cancel.check(limit)
                sent = True
                return self._write_transport(method, path, payload, bearer, cancel, limit - time.monotonic())

        writer = GitHubCollaboration(plan, transport=send, credential=credential,
                                    request_budget=budget, clock=self.source.clock)
        ack = writer.dispatch(check=release, cancel=cancel, deadline=deadline, begin_attempt=begin_attempt, reader=reader)
        self._require_ack(plan, ack)
        require(sent, "GITHUB_COLLABORATION_ATTEMPT_REQUIRED")
        observed = self._signed(ACK_SCHEMA, "ACK_OBSERVED", **approved.binding(), ack=ack.payload(),
                                attempt_digest=canonical_sha256(packet["proof"]))

        def retain(tx):
            _, intent = self._intent(tx, approved)
            require(intent is not None and intent["resolution"] is None
                    and self._attempt(tx, approved) == packet["proof"], "GITHUB_COLLABORATION_ATTEMPT_REQUIRED")
            self._save(tx, "ack", plan.operation_id, plan, observed)

        self.journal._run(commit, Capability.COMMIT, retain)

    @staticmethod
    def _verify_observation(plan, ack, proof):
        expected = {
            "schema": READBACK_SCHEMA, "mode": FIXTURE_MODE, "repository_id": plan.repository_id,
            "repository": plan.repository, "kind": plan.kind, "report_kind": plan.report_kind,
            "target_id": plan.target_id, "review_comment_id": plan.review_comment_id,
            "mutation_id": ack.mutation_id, "number": ack.number, "plan_digest": plan.digest,
            "request_digest": plan.request_digest, "body_sha256": plan.body_sha256,
            "remote_effect_verified": True, "live_verified": False,
        }
        require(type(proof) is dict and set(proof) == set(expected) | {"observation_sha256"}
                and all(type(proof[key]) is type(value) and proof[key] == value for key, value in expected.items())
                and type(proof["observation_sha256"]) is str and re.fullmatch("[a-f0-9]{64}", proof["observation_sha256"]),
                "GITHUB_COLLABORATION_READBACK_BINDING")

    @staticmethod
    def _receipt(approved, attempt, ack, observation, observed_at):
        return {
            "schema": RECEIPT_SCHEMA, "state": "OFFLINE_PROTOCOL_VERIFIED", **approved.binding(),
            "scope": "TEST", "mode": FIXTURE_MODE, "live_verified": False, "automatic_retry": False,
            "credential_scope": attempt["credential_scope"], "attempt_digest": canonical_sha256(attempt),
            "ack_digest": canonical_sha256(ack.payload()), "readback_sha256": canonical_sha256(observation),
            "observed_at": observed_at,
        }

    @staticmethod
    def _resolution(approved, packet):
        receipt = EvidenceRef("github-collab-receipt-" + approved.plan.operation_id, "receipt",
                              "sha256:" + canonical_sha256(packet), "v1")
        readback = EvidenceRef("github-collab-get-" + approved.plan.operation_id, "independent-readback",
                               "sha256:" + canonical_sha256(packet["observation"]), "v1")
        return Reconciliation(approved.warrant.operation_hash, Applied(receipt.evidence_id), receipt, readback)

    def _reconcile(self, commit, approved, cancel, reader, deadline):
        def snapshot(tx):
            _, intent = self._intent(tx, approved)
            require(intent is not None, "GITHUB_COLLABORATION_INTENT_REQUIRED")
            if intent["resolution"] is not None:
                self._retained_result(tx, approved, intent)
                return intent, None, None, None
            attempt = self._attempt(tx, approved)
            return intent, attempt, self._ack(tx, approved, attempt), self.governor._load(tx)["epoch"]

        intent, attempt, ack, epoch = self.journal._run(commit, Capability.COMMIT, snapshot)
        if ack is None or cancel.cancelled:
            return self.journal._public(intent)

        def check():
            self.core.require(commit, Capability.COMMIT, scope=self.scope)
            cancel.check(deadline)

        try:
            observation = reader.readback(ack, check=check, cancel=cancel, deadline=deadline)
            self._verify_observation(approved.plan, ack, observation)
            check()
        except Exception:  # noqa: BLE001 - Failed readback cannot resolve the original intent.
            return self.journal._public(intent)

        receipt = self._receipt(approved, attempt, ack, observation, int(self.ledger.clock().timestamp()))
        packet = {"receipt": receipt, "observation": observation, "signature": self.identity.sign(receipt),
                  "receipt_sha256": sha256(wire_canonical(receipt))}
        record = self._signed(RECEIPT_SCHEMA, receipt["state"], result=packet)
        resolution = self._resolution(approved, packet)

        def settle(tx):
            _, latest = self._intent(tx, approved)
            if latest["resolution"] is not None:
                self._retained_result(tx, approved, latest)
                return self.journal._public(latest)
            current = self._attempt(tx, approved)
            require(current == attempt and self._ack(tx, approved, current) == ack,
                    "GITHUB_COLLABORATION_ACK_BINDING")
            check()
            self._save(tx, "receipt", approved.plan.operation_id, approved.plan, record)
            return self.journal.apply_resolution_in_transaction(tx, approved.warrant, epoch, resolution)

        try:
            return self.journal._run(commit, Capability.COMMIT, settle)
        except CommitOutcomeUnknown:
            return self.journal._public(intent)

    def reconcile(self, commit, operation_id, *, cancel):
        require(type(cancel) is CancellationToken, "GITHUB_READBACK_TOKEN_REQUIRED")
        approved = self.journal._run(commit, Capability.COMMIT, lambda tx: self._restore(tx, operation_id))
        deadline = time.monotonic() + 45
        return self._reconcile(commit, approved, cancel, self._reader(approved.plan, self._budget(deadline)), deadline)

    def inspect(self, reader, operation_id):
        def read(tx):
            approved = self._restore(tx, operation_id)
            _, intent = self._intent(tx, approved)
            if intent is not None and intent["resolution"] is not None:
                self._retained_result(tx, approved, intent)
            _, _, active = self.ledger._load(tx, approved.warrant)
            witness = tx.get(RecordKind.APPROVAL, self.ledger._key(approved.warrant))
            require(active == approved.warrant and witness is not None
                    and witness.payload.get("warrant_digest") == approved.warrant.digest()
                    and type(witness.payload.get("revoked")) is bool, "GITHUB_COLLABORATION_APPROVAL_REQUIRED")
            stopped = witness.payload["revoked"]
            status = ("STOPPED" if stopped else "APPROVED") if intent is None else intent["outcome"]["contract_type"].upper()
            return {"operation_id": operation_id, "status": status, "stop_requested": stopped,
                    "automatic_retry": False, "authority": "NONE",
                    **(self.journal._public(intent) if intent is not None else {})}

        return self.journal._run(reader, Capability.READ, read)

    def _retained_result(self, tx, approved, intent):
        saved = self._load(tx, "receipt", approved.plan.operation_id, RECEIPT_SCHEMA)
        if saved is None:
            require(intent is None or intent["resolution"] is None, "GITHUB_COLLABORATION_RECEIPT_REQUIRED")
            return None
        attempt = self._attempt(tx, approved)
        ack = self._ack(tx, approved, attempt)
        try:
            packet = saved["result"]
            receipt, observation = packet["receipt"], packet["observation"]
            stamp = receipt["observed_at"]
            require(intent is not None and ack is not None and type(stamp) is int and stamp > 0
                    and saved["state"] == receipt["state"]
                    and receipt == self._receipt(approved, attempt, ack, observation, stamp)
                    and packet["receipt_sha256"] == sha256(wire_canonical(receipt)),
                    "GITHUB_COLLABORATION_RECEIPT_BINDING")
            self._verify_observation(approved.plan, ack, observation)
            verify(self.identity.spki, packet["signature"], receipt)
            require(intent["resolution"] == self._resolution(approved, packet).to_dict(),
                    "GITHUB_COLLABORATION_RECEIPT_BINDING")
            return packet
        except (KeyError, TypeError, ValueError) as error:
            raise WarrantError("GITHUB_COLLABORATION_RECEIPT_BINDING") from error

    def result(self, reader, operation_id):
        def read(tx):
            approved = self._restore(tx, operation_id)
            _, intent = self._intent(tx, approved)
            return self._retained_result(tx, approved, intent)

        return self.journal._run(reader, Capability.READ, read)
