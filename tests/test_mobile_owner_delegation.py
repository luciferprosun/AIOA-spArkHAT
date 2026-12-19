"""Offline mobile review fixtures against the local and Guardian Core ports."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from threading import Barrier, Event
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from runtime.core_admission import AdmissionError, Capability
from runtime.mcp_bridge.github_collaboration import CollaborationPlan
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown, ErrorCode, MemoryPatchError
from runtime.memory_patch.persistence.idempotency import OperationBinding, execute_once, reconcile
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory, LocalCoreTransaction, RecordKind, StoredRecord, TransactionContext,
    TransactionRunner,
)
from runtime.mobile_gateway.owner_delegation import (
    ApprovalBinding, ApprovalKeyChallenge, Delegation, EnrollmentStatus, ExactReview,
    LocalAdmissionFacts, ProtectedFixtureReview, ReviewWindow, OperationClass,
    verify_enrollment_proof, verify_fixture_review, verify_protected_collaboration_fixture,
)
from runtime.mobile_gateway.wire import Identity, MobileError, canonical, digest
from runtime.meta_hackathon.github_write import reviewed_remote_warrant
from runtime.mission.github_collaboration import _dependencies, _operation
from runtime.mission.git_publish import ARTIFACT_FIXTURE_REPOSITORY, ARTIFACT_FIXTURE_REPOSITORY_ID
from runtime.mission.intent import CoreIntentJournal
from test_guardian_protected_store import LocalStore, SCOPE, new_core, records


@pytest.fixture
def case():
    device, transport = [Identity(ec.generate_private_key(ec.SECP256R1())) for _ in range(2)]
    binding = ApprovalBinding(
        owner_scope_digest=canonical_sha256(SCOPE), host_id='2' * 64, device_id=transport.audience,
        approval_spki=device.spki, transport_spki=transport.spki, source_sha='4' * 40,
        capsule_digest='5' * 64, core_instance='6' * 64, admission_generation=1, epoch=2,
    )
    operation = OperationClass.GITHUB_COLLABORATION
    grant = Delegation('a' * 32, binding, (operation,), '7' * 64, 40, 4, 100, 150)
    review = ExactReview(
        grant_id=grant.grant_id, binding=binding, session_id='b' * 32, warrant_digest='8' * 64,
        operation_class=operation, target_digest='7' * 64, operation_digest='9' * 64,
        money_nano=30, risk_units=3, nonce='c' * 32, issued_at=105, expires_at=145,
    )
    local = LocalAdmissionFacts(binding, 100, 200, 105, 110)
    window = ReviewWindow(review.session_id, review.warrant_digest, 153, 140)
    return grant, review, local, window, device


def signed(case):
    return case[-1].sign(case[1].payload())


def test_canonical_review_matches_android_vector(case):
    _, review, local, _, _ = case
    approval, transport, host = [
        Identity(ec.derive_private_key(n, ec.SECP256R1())) for n in (1, 2, 3)
    ]
    binding = replace(local.binding, approval_spki=approval.spki, transport_spki=transport.spki,
                      device_id=transport.audience, host_id=host.audience)
    payload = replace(review, binding=binding).payload()
    assert digest(canonical(payload)) == '407c0e5bcbfa26978d0224164ad2cce9981bdaa71bb410016ea2053763bb5a41'
    v2 = ProtectedFixtureReview(replace(review, binding=binding), 2, 'd' * 64)
    assert digest(canonical(v2.payload())) == 'bb0a3ae8508bd8cdecc28a2a4479be0840a9c924a63403a4ce7fa24a07f44e38'
    # A transport-domain signature over otherwise identical fields cannot authorize the review.
    signature = approval.sign({**payload, 'schema': 'aioa.mobile.request-proof.v1'})
    with pytest.raises(MobileError):
        verify_fixture_review(replace(case[0], binding=binding), replace(review, binding=binding),
                              replace(local, binding=binding), case[3], signature)


def test_valid_review_at_exact_bounded_minimum(case):
    grant, review, local, window, _ = case
    assert verify_fixture_review(grant, review, local, window, signed(case)) == 140


@pytest.mark.parametrize('field,value', [
    ('owner_scope_digest', 'e' * 64), ('host_id', 'e' * 64), ('device_id', 'e' * 64),
    ('source_sha', 'e' * 40), ('capsule_digest', 'e' * 64), ('core_instance', 'e' * 64),
    ('epoch', 3), ('admission_generation', 2),
])
def test_current_admission_binding_mismatch(case, field, value):
    grant, review, local, window, _ = case
    with pytest.raises(MobileError):
        verify_fixture_review(grant, review, replace(local, binding=replace(local.binding, **{field: value})),
                              window, signed(case))


def test_wrong_key_and_transport_key_separation(case):
    grant, review, local, window, _ = case
    wrong = Identity(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(MobileError):
        verify_fixture_review(grant, review, local, window, wrong.sign(review.payload()))
    with pytest.raises(MobileError):
        replace(local.binding, approval_spki=local.binding.transport_spki)
    with pytest.raises(MobileError):
        verify_fixture_review(grant, review, replace(local, binding=replace(local.binding, approval_spki=wrong.spki)),
                              window, signed(case))


@pytest.mark.parametrize('field,value', [
    ('target_digest', 'e' * 64), ('operation_digest', 'e' * 64), ('warrant_digest', 'e' * 64),
    ('money_nano', 31), ('risk_units', 2), ('session_id', 'e' * 32), ('nonce', 'e' * 32),
])
def test_signature_binds_independently_reviewed_values(case, field, value):
    grant, review, local, window, _ = case
    with pytest.raises(MobileError):
        verify_fixture_review(grant, replace(review, **{field: value}), local, window, signed(case))


def test_wrong_operation_and_valid_signatures_outside_bounds(case):
    grant, review, local, window, device = case
    with pytest.raises(MobileError):
        replace(review, operation_class='arbitrary.exec')
    for change in ({'target_digest': 'e' * 64}, {'money_nano': 41}, {'risk_units': 5}):
        other = replace(review, **change)
        with pytest.raises(MobileError):
            verify_fixture_review(grant, other, local, window, device.sign(other.payload()))


def test_each_deadline_clock_rollback_and_missing_authority(case):
    grant, review, local, window, device = case
    for g, r, a, w in (
        (grant, review, None, window),
        (grant, review, replace(local, clock_floor=111), window),
        (grant, review, replace(local, now=104), window),
        (grant, review, replace(local, expires_at=110), window),
        (grant, review, replace(local, expires_at=149), window),
        (grant, review, replace(local, expires_at=local.admitted_at + 12 * 3600), window),
        (replace(grant, expires_at=110), review, local, window),
        (grant, replace(review, expires_at=110), local, window),
        (grant, review, local, replace(window, session_expires_at=110)),
        (grant, review, local, replace(window, warrant_expires_at=110)),
        (replace(grant, issued_at=99), review, local, window),
        (replace(grant, revoked=True), review, local, window),
        (grant, review, replace(local, stopped=True), window),
    ):
        with pytest.raises(MobileError):
            verify_fixture_review(g, r, a, w, device.sign(r.payload()))
    # A later host-auth deadline cannot extend this grant or another admission generation.
    later = replace(local, expires_at=400, now=150)
    with pytest.raises(MobileError):
        verify_fixture_review(grant, review, later, replace(window, warrant_expires_at=500), signed(case))


def _nonce_binding(review):
    # Unique across grants and epochs for this owner scope. Binding is independent of signature encoding.
    return OperationBinding.bind('moc-fixture-nonce-' + review.nonce, 'moc-fixture-review', review.payload())


def _grant_row(grant, revision):
    return StoredRecord(RecordKind.APPROVAL, 'moc-fixture-grant-' + grant.grant_id,
                        SCOPE, revision, {
                            'grant_digest': canonical_sha256(replace(grant, revoked=False)),
                            'revoked': grant.revoked,
                        })


def _consume_fixture(tx, case):
    grant, review, local, window, _ = case
    row = tx.get(RecordKind.APPROVAL, _grant_row(grant, 1).record_id)
    if row is None or row.payload['grant_digest'] != canonical_sha256(replace(grant, revoked=False)):
        raise MemoryPatchError(ErrorCode.ADMISSION_DENIED)
    eligible_until = verify_fixture_review(replace(grant, revoked=row.payload['revoked']),
                                           review, local, window, signed(case))
    binding = _nonce_binding(review)

    def consume():
        receipt = {'state': 'FIXTURE_CONSUMED', 'effect_authority': False, 'eligible_until': eligible_until}
        tx.insert(StoredRecord(RecordKind.RECEIPT, binding.idempotency_key, SCOPE, 1, receipt))
        return receipt

    result = execute_once(tx, binding, consume)
    if result.replayed:
        raise MemoryPatchError(ErrorCode.IDEMPOTENCY_CONFLICT)
    return result.outcome


@pytest.fixture
def store(tmp_path):
    tmp_path.chmod(0o700)
    core = new_core()
    runner = TransactionRunner(core, LocalCoreRecordFactory(tmp_path / 'fixture.sqlite3', core))
    try:
        yield core, runner
    finally:
        runner.close()
        core.close()


def _run(store, purpose, callback):
    core, runner = store
    return runner.run(TransactionContext(core.local_operator(purpose), purpose), callback)


def test_durable_concurrent_consume_and_no_replay(store, case):
    _run(store, Capability.OWNER_APPROVAL, lambda tx: tx.insert(_grant_row(case[0], 1)))
    start = Barrier(2)

    def compete():
        start.wait(timeout=5)
        try:
            return _run(store, Capability.COMMIT, lambda tx: _consume_fixture(tx, case))['state']
        except MemoryPatchError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        contenders = [pool.submit(compete) for _ in range(2)]
        results = [contender.result(timeout=10) for contender in contenders]
    assert set(results) == {'FIXTURE_CONSUMED', ErrorCode.IDEMPOTENCY_CONFLICT}
    with pytest.raises(MemoryPatchError) as denied:
        _run(store, Capability.COMMIT, lambda tx: _consume_fixture(tx, case))
    assert denied.value.code is ErrorCode.IDEMPOTENCY_CONFLICT
    assert len(_run(store, Capability.READ, lambda tx: tx.scan(RecordKind.RECEIPT))) == 1


def test_revoked_or_absent_fixture_grant_cannot_be_consumed(store, case):
    with pytest.raises(MemoryPatchError):
        _run(store, Capability.COMMIT, lambda tx: _consume_fixture(tx, case))
    row = _grant_row(case[0], 1)
    _run(store, Capability.OWNER_APPROVAL, lambda tx: tx.insert(row))
    revoked = _grant_row(replace(case[0], revoked=True), 2)
    _run(store, Capability.OWNER_APPROVAL, lambda tx: tx.replace(revoked, expected_revision=1))
    with pytest.raises(MemoryPatchError):
        _run(store, Capability.COMMIT, lambda tx: _consume_fixture(tx, case))
    assert not _run(store, Capability.READ, lambda tx: tx.scan(RecordKind.RECEIPT))


def test_unknown_commit_ack_uses_readback_only(store, case, monkeypatch):
    _run(store, Capability.OWNER_APPROVAL, lambda tx: tx.insert(_grant_row(case[0], 1)))
    binding = _nonce_binding(case[1])
    with pytest.raises(MemoryPatchError) as absent:
        _run(store, Capability.READ, lambda tx: reconcile(tx, binding))
    assert absent.value.code is ErrorCode.RECOVERY_REQUIRED

    commit = LocalCoreTransaction.commit

    def lose_ack(tx):
        commit(tx)
        raise CommitOutcomeUnknown()

    with monkeypatch.context() as patch:
        patch.setattr(LocalCoreTransaction, 'commit', lose_ack)
        with pytest.raises(CommitOutcomeUnknown):
            _run(store, Capability.COMMIT, lambda tx: _consume_fixture(tx, case))

    observed = _run(store, Capability.READ, lambda tx: reconcile(tx, binding))
    receipt = _run(store, Capability.READ, lambda tx: tx.get(RecordKind.RECEIPT, binding.idempotency_key))
    assert observed.outcome == receipt.payload
    assert observed.outcome['effect_authority'] is False
    with pytest.raises(MemoryPatchError) as replay:
        _run(store, Capability.COMMIT, lambda tx: _consume_fixture(tx, case))
    assert replay.value.code is ErrorCode.IDEMPOTENCY_CONFLICT


@pytest.mark.parametrize('kind', [RecordKind.APPROVAL, RecordKind.OPERATION, RecordKind.RECEIPT])
def test_guardian_refuses_mobile_records_without_native_producer(tmp_path, case, kind):
    tmp_path.chmod(0o700)
    store = LocalStore(tmp_path / 'core-records.sqlite3')
    try:
        before = records(store.path)
        row = replace(_grant_row(case[0], 1), kind=kind)
        with pytest.raises(MemoryPatchError) as denied:
            store.runner.run(store.context(Capability.OWNER_APPROVAL), lambda tx: tx.insert(row))
        assert denied.value.code is ErrorCode.ADMISSION_DENIED
        assert records(store.path) == before
    finally:
        store.close()


def test_possession_proof_stays_held_without_key_provenance(case):
    grant, review, local, _, device = case
    expected = ApprovalKeyChallenge(grant.binding, 2, review.session_id, 'a' * 64, 105, 120)
    signature = device.sign(expected.payload())
    assert verify_enrollment_proof(expected, signature, now=local.now) is (
        EnrollmentStatus.HELD_KEY_PROVENANCE_UNAVAILABLE
    )
    with pytest.raises(MobileError):
        verify_enrollment_proof(expected, signature, now=120)
    with pytest.raises(MobileError):
        verify_enrollment_proof(expected, signed(case), now=local.now)
    for fields in ({'enrollment_generation': 3}, {'session_id': 'f' * 32}, {'nonce': 'c' * 64},
                   {'binding': replace(grant.binding, host_id='f' * 64)}):
        with pytest.raises(MobileError):
            verify_enrollment_proof(replace(expected, **fields), signature, now=local.now)


@pytest.fixture
def protected_review(tmp_path, case):
    tmp_path.chmod(0o700)
    store = LocalStore(tmp_path / 'core-records.sqlite3')
    try:
        principal = store.principal(Capability.OWNER_APPROVAL)
        store.now = 110
        assert store.epoch() == 1
        journal = CoreIntentJournal(store.ledger, store.gov)
        plan = CollaborationPlan(ARTIFACT_FIXTURE_REPOSITORY_ID, ARTIFACT_FIXTURE_REPOSITORY,
                                 1, 'create_issue', 'Fixture body', title='Fixture issue')
        route = SimpleNamespace(plan=plan, journal=journal, dependency_root=_dependencies(plan))
        operation = _operation(plan, principal.actor_session_id, 1)
        now = datetime.fromtimestamp(store.now, timezone.utc)
        warrant = reviewed_remote_warrant(store.ledger, route, operation, now=now,
                                          expiry=now + timedelta(seconds=28))
        store.warrant = warrant  # The fixture ledger clock reads the warrant's issued_at.
        store.ledger.approve(principal, warrant)

        grant, review, admission, window, device = case
        binding = replace(grant.binding, core_instance=principal.actor_session_id, epoch=1)
        target = operation['target_fingerprint'].removeprefix('sha256:')
        grant = replace(grant, binding=binding, target_digest=target, max_money_nano=0)
        warrant_digest = warrant.digest().removeprefix('sha256:')
        review = replace(review, binding=binding, target_digest=target, warrant_digest=warrant_digest,
                         operation_digest=canonical_sha256(operation), money_nano=0, risk_units=1)
        expected = ProtectedFixtureReview(review, 2, canonical_sha256(grant))
        admission = replace(admission, binding=binding, enrollment_generation=2)
        window = replace(window, warrant_digest=warrant_digest)
        yield store, device, {
            'journal': journal, 'principal': principal, 'plan': plan, 'warrant': warrant, 'grant': grant,
            'expected': expected, 'local': admission, 'window': window, 'signature': device.sign(expected.payload()),
        }
    finally:
        store.close()


def test_guardian_verifies_exact_fixture_review_without_writes(protected_review):
    store, _, inputs = protected_review
    before = records(store.path)
    result = verify_protected_collaboration_fixture(**inputs)
    assert (result.observed_at, result.expires_at) == (110, 138)
    assert result.review_digest == canonical_sha256(inputs['expected'].payload())
    assert records(store.path) == before


def test_trusted_action_review_is_exact_protected_fixture_evidence_only(protected_review):
    from runtime.mission.github_qualification import TrustedActionReview, require_owner_actuator_authority

    store, device, inputs = protected_review
    expected = inputs['expected']
    terms = TrustedActionReview('github', inputs['plan'].operation_id, expected)
    before = records(store.path)
    signed = {**inputs, 'action_review': terms, 'signature': device.sign(terms.payload())}
    result = verify_protected_collaboration_fixture(**signed)
    assert result.review_digest == canonical_sha256(terms.payload())
    with pytest.raises(MobileError):
        verify_protected_collaboration_fixture(**{**signed, 'action_review': replace(terms, operation_id='f' * 32)})
    with pytest.raises(MemoryPatchError):
        verify_protected_collaboration_fixture(**{**signed, 'signature': inputs['signature']})
    with pytest.raises(ValueError, match='VERSIONED_MODIFY_ACTUATOR_QUALIFICATION'):
        require_owner_actuator_authority()
    assert records(store.path) == before


def test_guardian_v2_rejects_v1_signature_even_for_exact_nested_review(protected_review):
    store, device, inputs = protected_review
    before = records(store.path)
    signature = device.sign(inputs['expected'].review.payload())
    with pytest.raises(MemoryPatchError):
        verify_protected_collaboration_fixture(**{**inputs, 'signature': signature})
    assert records(store.path) == before


def test_guardian_fixture_requires_current_core_owner_principal(protected_review):
    store, _, inputs = protected_review
    other = new_core()
    try:
        for invalid in (None, store.principal(Capability.COMMIT), other.local_operator(Capability.OWNER_APPROVAL)):
            with pytest.raises(AdmissionError):
                verify_protected_collaboration_fixture(**{**inputs, 'principal': invalid})
    finally:
        other.close()


@pytest.mark.parametrize('field,value', [
    ('core_instance', 'f' * 64), ('source_sha', 'a' * 40), ('capsule_digest', 'b' * 64),
    ('epoch', 2), ('admission_generation', 2), ('host_id', 'c' * 64),
])
def test_guardian_fixture_denies_stale_admission_snapshot(protected_review, field, value):
    _, _, inputs = protected_review
    local = inputs['local']
    inputs['local'] = replace(local, binding=replace(local.binding, **{field: value}))
    with pytest.raises(MemoryPatchError):
        verify_protected_collaboration_fixture(**inputs)


@pytest.mark.parametrize('fields', [
    {'operation_digest': '1' * 64}, {'target_digest': '1' * 64}, {'money_nano': 1},
    {'risk_units': 2}, {'session_id': '1' * 32}, {'warrant_digest': '1' * 64},
])
def test_guardian_fixture_denies_validly_signed_mismatched_review(protected_review, fields):
    _, device, inputs = protected_review
    expected = inputs['expected']
    inputs['expected'] = replace(expected, review=replace(expected.review, **fields))
    inputs['signature'] = device.sign(inputs['expected'].payload())
    with pytest.raises((MobileError, MemoryPatchError)):
        verify_protected_collaboration_fixture(**inputs)


@pytest.mark.parametrize('fence', ['clock', 'host', 'review', 'grant', 'generation', 'kill', 'revoke', 'epoch'])
def test_guardian_fixture_observes_current_fences(protected_review, fence):
    store, _, inputs = protected_review
    if fence == 'clock':
        store.now = 109
    if fence == 'host':
        inputs['local'] = replace(inputs['local'], expires_at=110)
    if fence == 'review':
        store.now = inputs['expected'].review.expires_at
    if fence == 'grant':
        inputs['grant'] = replace(inputs['grant'], max_risk_units=inputs['grant'].max_risk_units + 1)
    if fence == 'generation':
        inputs['local'] = replace(inputs['local'], enrollment_generation=3)
    if fence == 'kill':
        store.gov.set_kill(store.principal(Capability.MANAGE), True)
    if fence == 'revoke':
        store.ledger.revoke(inputs['principal'], inputs['warrant'])
    if fence == 'epoch':
        assert store.epoch() == 2
    before = records(store.path)
    with pytest.raises((MobileError, MemoryPatchError)):
        verify_protected_collaboration_fixture(**inputs)
    assert records(store.path) == before


@pytest.mark.parametrize('fence', ['kill', 'revoke'])
def test_guardian_verification_serializes_behind_fence_commit(protected_review, monkeypatch, fence):
    store, _, inputs = protected_review
    ready, reading, release = Event(), Event(), Event()
    commit = LocalCoreTransaction.commit
    begin = store.factory._begin_guardian

    def pause_write(tx):
        if tx._guardian.writes:
            ready.set()
            assert release.wait(5)
        return commit(tx)

    def observe_begin(runner, context, callback, attempt):
        if callback.__qualname__.endswith('verify_protected_collaboration_fixture.<locals>.observe'):
            reading.set()
        return begin(runner, context, callback, attempt)

    monkeypatch.setattr(LocalCoreTransaction, 'commit', pause_write)
    monkeypatch.setattr(store.factory, '_begin_guardian', observe_begin)
    with ThreadPoolExecutor(max_workers=2) as pool:
        if fence == 'kill':
            mutation = pool.submit(store.gov.set_kill, store.principal(Capability.MANAGE), True)
        else:
            mutation = pool.submit(store.ledger.revoke, inputs['principal'], inputs['warrant'])
        try:
            assert ready.wait(5)
            check = pool.submit(verify_protected_collaboration_fixture, **inputs)
            assert reading.wait(5)
            assert not check.done()
        finally:
            release.set()
        mutation.result(timeout=5)
        with pytest.raises(MemoryPatchError):
            check.result(timeout=5)
    assert store.runner.run(store.context(Capability.READ), lambda tx: tx.scan(RecordKind.RECEIPT)) == ()
