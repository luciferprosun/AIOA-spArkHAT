"""One disposable managed Native graph with synthetic OS, TLS and phone evidence."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import threading
import time
from types import SimpleNamespace

import pytest

from lab.archaioa.authority import AuthorityScope, Money, RiskLevel
from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
from runtime.core_admission import AdmissionError, Capability
from runtime.memory_patch.errors import CommitOutcomeUnknown, MemoryPatchError
from runtime.memory_patch.persistence.ports import LocalCoreTransaction, RecordKind, StoredRecord, TransactionContext
from runtime.meta_hackathon import native_lineage
from runtime.meta_hackathon.native_authority import NativeAccessUse
from runtime.meta_hackathon.native_lineage import OPERATION, SyntheticReadLineage
from runtime.mission.warrant import approval_digest
from runtime.mobile_gateway.owner_delegation import ApprovalBinding, ApprovalKeyChallenge
from runtime.mobile_gateway.service import SCHEMA as MOBILE_SCHEMA
from runtime.mobile_gateway.synthetic_attestation import (
    AttestationScope, PreKeyChallenge, SyntheticAttestationPolicy, SyntheticIssuerStatus,
)
from runtime.mobile_gateway.wire import MobileError, canonical, digest
from runtime.red_hat.native_stop_gate import NativeStopCasGate, bind_transaction_runner

from nz13_native_foundation_support import apply, approve, fixture_tls, initialize, review
from test_mobile_synthetic_attestation import certificate, identity
from test_native_openrouter_composition import build_protected_native_host


def synthetic_inputs(host, capture, serial, *, scope_changes=None, nonce=None):
    f = host.foundation
    now = int(time.time())
    transport, approval, issuer, status_signer = (identity() for _ in range(4))
    state = f.governor.inspect(host.core.local_operator(Capability.READ))
    scope = AttestationScope(host.identity.audience, host.mobile.owner_scope_digest, transport.audience,
        f'{serial:032x}', 1, *host.source, host.instance_id, capture.native_revision,
        capture.admission_generation, capture.composition_digest, capture.fence_sequence, state['epoch'],
        1, now + 60, now + 60, now + 90)
    scope = replace(scope, **(scope_changes or {}))
    challenge = PreKeyChallenge(scope, f'{serial + 100:032x}', nonce or f'{serial:064x}', now, now + 50)
    binding = ApprovalBinding(scope.owner_scope_digest, scope.host_id, scope.device_id,
        approval.spki, transport.spki, scope.source_sha, scope.capsule_digest, scope.core_instance,
        scope.admission_generation, scope.epoch)
    proof = ApprovalKeyChallenge(binding, scope.enrollment_generation, scope.session_id,
                                 challenge.attestation_nonce(), challenge.issued_at, challenge.expires_at)
    statement = dict(schema='aioa.mobile.synthetic-attestation.v1', challenge=challenge.attestation_nonce(),
        package='example.fixture.mobile', signer_digest='7' * 64, key_profile='GENERATED_P256_SIGN_SHA256',
        auth_profile='HARDWARE_PER_OPERATION_STRONG_BIOMETRIC', boot_profile='LOCKED_VERIFIED_FIXTURE')
    root = certificate(issuer, issuer, ca=True, now=now)
    leaf = certificate(approval, issuer, statement=canonical(statement), now=now)
    status = SyntheticIssuerStatus(digest(root), digest(leaf), 'de', now, now + 49, False)
    policy = SyntheticAttestationPolicy(root, status_signer.spki, digest(canonical(status.payload())),
                                        statement['package'], statement['signer_digest'])
    evidence = SyntheticReadLineage(challenge, binding, 'd' * 64, host.origin, host.identity.sign(challenge.payload()),
        '', approval.sign(proof.payload()), leaf, policy, status, status_signer.sign(status.payload()))
    evidence = replace(evidence, transport_signature=transport.sign(evidence.transport_statement()))
    issued_at = datetime.fromtimestamp(now - 1, UTC)
    expires_at = issued_at + timedelta(seconds=49)
    target = 'sha256:' + scope.device_id
    task = 'synthetic-lineage'
    authority = AuthorityScope((OPERATION,), target, RiskLevel.LOW, Money(Decimal(0), 'USD'),
                                issued_at, expires_at, scope.owner_scope_digest, task)
    warrant = EffectWarrant(warrant_id=f'fixture-{serial}', task_id=task, owner_scope=scope.owner_scope_digest,
        operation_class=OPERATION, operation_hash='sha256:' + evidence.request_digest(), target_fingerprint=target,
        expected_target_revision=str(scope.session_revision), revision_policy=RevisionPolicy.REQUIRE,
        decision_dependency_root=DecisionDependencyRoot(()), lease_epoch=scope.epoch, authority_scope=authority,
        approval_digest='sha256:' + '0' * 64, money_reservation_id='NONE', risk_reservation_id='NONE',
        nonce=f'qualification-{serial}', issued_at=issued_at, expires_at=expires_at)
    return evidence, replace(warrant, approval_digest=approval_digest(warrant))


@pytest.fixture
def native(tmp_path, monkeypatch):
    host, _ = build_protected_native_host(tmp_path, monkeypatch)
    try:
        fixture_tls(host)
        assert initialize(host)['status'] == 'INITIALIZED'
        request_id = 'e' * 32
        target = host.operator_request(host.uid, {'op': 'sandbox_target_review', 'request_id': request_id})
        assert host.operator_request(host.uid, {'op': 'sandbox_target_approve', 'request_id': request_id,
            'review_digest': target['review_digest']})['status'] == 'ADOPTED'
        capacity = review(host)
        approve(host, capacity)
        assert apply(host, capacity)['status'] == 'APPLIED'
        yield host
    finally:
        assert host.close() == {'status': 'CLOSED', 'closed': True}


def test_managed_synthetic_lineage_exact_atomic_readback(native, monkeypatch):
    f = native.foundation
    line = f.lineage_qualification
    reader = native.core.local_operator(Capability.READ)
    manager = native.core.local_operator(Capability.MANAGE)

    def commit_capture():
        return f.access.capture(Capability.COMMIT, use=NativeAccessUse.CONTROL)

    def owner_capture():
        return f.access.capture(Capability.OWNER_APPROVAL, use=NativeAccessUse.CONTROL)

    def approve_fixture(warrant):
        with owner_capture() as owner:
            f.ledger.approve(owner.principal, warrant)

    with owner_capture() as owner, commit_capture() as capture:
        evidence, warrant = synthetic_inputs(native, capture, 1)
        with pytest.raises(MemoryPatchError):
            line.record(owner, capture, evidence, warrant)  # Managed graph alone supplies no execution gate.

    contending = threading.Event()
    gate = NativeStopCasGate(str(native.root), timeout=5, contention_observer=contending.set)
    bind_transaction_runner(f.runner, gate)
    try:
        with owner_capture() as owner, commit_capture() as capture:
            with pytest.raises(MemoryPatchError):
                line.record(owner, capture, evidence, warrant)  # No durable owner witness.
            approve_fixture(warrant)
            with pytest.raises(AdmissionError):
                line.record(capture, capture, evidence, warrant)
            with pytest.raises(MobileError):
                line.record(owner, capture, replace(evidence, status=None), warrant)
            with pytest.raises(MobileError):
                line.record(owner, capture, replace(evidence, transport_signature=''), warrant)

            scope = evidence.challenge.scope
            for serial, (name, value) in enumerate((
                ('source_sha', '1' * 40), ('capsule_digest', 'b' * 64), ('core_instance', 'a' * 64),
                ('admission_revision', scope.admission_revision + 1),
                ('admission_generation', scope.admission_generation + 1),
                ('composition_digest', 'a' * 64), ('fence_revision', scope.fence_revision + 1),
                ('epoch', scope.epoch + 1), ('owner_scope_digest', 'b' * 64),
                ('session_revision', 2), ('enrollment_generation', 2),
            ), start=10):
                stale, stale_warrant = synthetic_inputs(native, capture, serial, scope_changes={name: value})
                with pytest.raises(MemoryPatchError):
                    line.record(owner, capture, stale, stale_warrant)

            for kind, schema in ((RecordKind.OPERATION, MOBILE_SCHEMA),
                                 (RecordKind.OPERATION, native_lineage.SCHEMAS['device']),
                                 (RecordKind.RECEIPT, native_lineage.SCHEMAS['receipt'])):
                with pytest.raises(MemoryPatchError):
                    f.runner.run(TransactionContext(capture.principal, Capability.COMMIT), lambda tx: tx.insert(
                        StoredRecord(kind, 'synthetic-forgery', f.ledger.scope, 1, {'schema': schema})))

            with monkeypatch.context() as injected:
                injected.setattr(native_lineage, 'time', SimpleNamespace(time=lambda: time.time() + 5,
                                                                        monotonic=time.monotonic))
                with pytest.raises(MemoryPatchError):
                    line.record(owner, capture, evidence, warrant)
                injected.setattr(native_lineage, 'time', SimpleNamespace(
                    time=lambda: evidence.challenge.expires_at, monotonic=time.monotonic))
                with pytest.raises(MobileError):
                    line.record(owner, capture, evidence, warrant)

            def fence_wins(action, candidate, candidate_warrant):
                held = threading.Event()
                errors = []
                contending.clear()

                def commit_fence():
                    try:
                        with gate.hold():
                            held.set()
                            assert contending.wait(5)
                            action()
                    except BaseException as error:
                        errors.append(error)
                        held.set()

                worker = threading.Thread(target=commit_fence)
                worker.start()
                try:
                    assert held.wait(5)
                    with pytest.raises(MemoryPatchError):
                        line.record(owner, capture, candidate, candidate_warrant)
                finally:
                    worker.join(10)
                assert not worker.is_alive() and not errors

            fence_wins(lambda: f.governor.set_kill(manager, True), evidence, warrant)
            f.governor.set_kill(manager, False)

            revoked_evidence, revoked = synthetic_inputs(native, capture, 2)
            approve_fixture(revoked)
            def revoke_first():
                with f.access.capture(Capability.OWNER_APPROVAL, use=NativeAccessUse.CONTROL) as owner:
                    f.ledger.revoke(owner.principal, revoked)

            fence_wins(revoke_first, revoked_evidence, revoked)

            with pytest.raises(MemoryPatchError):
                f.ledger.consume(capture.principal, warrant)

            def readback():
                return line.readback(reader, evidence.challenge.request_id, evidence.request_digest())

            assert readback() is None
            before = f.lifecycle.fence_sequence
            validate = f.runner._factory._guardian_binding.validate_history
            reached_prepare = []
            with monkeypatch.context() as injected:
                def before_prepare(tx):
                    validate(tx)
                    reached_prepare.append(True)
                    f.lifecycle.fence_sequence += 1

                injected.setattr(f.runner._factory._guardian_binding, 'validate_history', before_prepare)
                with pytest.raises(MemoryPatchError):
                    line.record(owner, capture, evidence, warrant)
            f.lifecycle.fence_sequence = before
            assert reached_prepare == [True]
            assert readback() is None
            assert f.ledger.inspect(reader, warrant) is None

            commit = LocalCoreTransaction.commit
            with monkeypatch.context() as injected:
                def lose_ack(tx):
                    commit(tx)
                    raise CommitOutcomeUnknown()

                injected.setattr(LocalCoreTransaction, 'commit', lose_ack)
                with pytest.raises(CommitOutcomeUnknown):
                    line.record(owner, capture, evidence, warrant)

            saved = readback()
            assert saved['result'] == 'QUALIFICATION_RECEIPT'
            assert saved['authority'] == 'NONE' and saved['automatic_retry'] is False
            assert len(saved['keys']) == 4
            assert line.readback(reader, evidence.challenge.request_id, '0' * 64) is None
            assert line.readback(reader, '0' * 32, evidence.request_digest()) is None
            assert f.ledger.inspect(reader, warrant)['effect_verified'] is False
            with pytest.raises(MemoryPatchError):
                line.record(owner, capture, evidence, warrant)

            duplicate, fresh_warrant = synthetic_inputs(native, capture, 3, nonce=evidence.challenge.nonce)
            approve_fixture(fresh_warrant)
            with pytest.raises(MemoryPatchError):
                line.record(owner, capture, duplicate, fresh_warrant)
            assert f.ledger.inspect(reader, fresh_warrant) is None

            f.ledger.revoke(owner.principal, warrant)
            f.governor.set_kill(manager, True)
            assert readback() == saved

            get = LocalCoreTransaction.get
            _, session_key, _, grant_key = saved['keys']
            _, _, proof_key = native_lineage._audit_terms(
                f.runner.run(TransactionContext(reader, Capability.READ),
                             lambda tx: tx.get(RecordKind.OPERATION, grant_key)))
            for withheld in (session_key, grant_key, proof_key):
                with monkeypatch.context() as injected:
                    def missing(tx, kind, key):
                        if key == withheld:
                            return None
                        return get(tx, kind, key)

                    injected.setattr(LocalCoreTransaction, 'get', missing)
                    with pytest.raises(MemoryPatchError):
                        readback()
            with monkeypatch.context() as injected:
                injected.setattr(native_lineage, 'time', SimpleNamespace(
                    time=lambda: evidence.challenge.expires_at + 1, monotonic=time.monotonic))
                assert readback() == saved
    finally:
        # Host teardown uses the existing gate through runner.close().
        assert native.close() == {'status': 'CLOSED', 'closed': True}
        gate.close()
