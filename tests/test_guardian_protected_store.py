"""A02-P-I exercises the actual local Core port on fresh SQLite files."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import os
import sqlite3

import pytest

from lab_archaioa import test_warrant as warrant_fixture
from runtime.core_admission import (
    AdmissionError, Capability, CoreAdmission, DeploymentStoreBinding, DeploymentStoreMode,
    LocalOwnerAssignment, OwnerScope,
)
from runtime.memory_patch.audit import domain_chain
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown, ErrorCode, MemoryPatchError, RetryableSerializationError
from runtime.memory_patch.persistence._guardian_store import MAX_STORE_BYTES
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory, LocalCoreTransaction, RecordKind, StoredRecord, TransactionContext, TransactionRunner,
)
from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits, ReservationRequest
from runtime.mission.job_contracts import JobEnvelope, MODEL
from runtime.mission.warrant import CoreWarrantLedger, approval_digest
from runtime.providers.nvidia import OUTPUT_SCHEMA, ProviderResponse

SCOPE = OwnerScope('a02p-tenant', 'a02p-owner', 'a02p-space', 'a02p-slot')
DEPLOYMENT = 'a02p-test'
GENERATION = '8d384997d02c42db974a633731d83f23'
POLICY = GovernorPolicy(SCOPE, DEPLOYMENT, Limits(100, 100), Limits(100, 100), Limits(100, 100))


def new_core(scope=SCOPE, *, store=None):
    return CoreAdmission(LocalOwnerAssignment(scope, frozenset(Capability), frozenset({'guardian-hat'}),
                         frozenset({MODEL}), operator_approved=True, deployment_store=store),
                         clock=lambda: datetime(2030, 1, 1, tzinfo=timezone.utc))


def deployment(directory, *, fresh=False):
    stat = directory.stat()
    return DeploymentStoreBinding(SCOPE, DEPLOYMENT, GENERATION, str(directory),
                                  (stat.st_dev, stat.st_ino),
                                  DeploymentStoreMode.NEW_ONLY if fresh else DeploymentStoreMode.EXISTING_ONLY)


def records(path):
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    try:
        return db.execute('SELECT * FROM core_records_v1 ORDER BY 1,2,3').fetchall()
    finally:
        db.close()


class LocalStore:
    def __init__(self, path, *, fresh=True):
        self.path = path
        self.now = 100
        template = warrant_fixture.WarrantTests().fixture()
        owner = canonical_sha256(SCOPE)
        owned = replace(template, owner_scope=owner, authority_scope=replace(template.authority_scope, owner_scope=owner))
        self.warrant = replace(owned, approval_digest=approval_digest(owned))
        self.open(fresh=fresh)

    def open(self, *, fresh):
        self.core = new_core(store=deployment(self.path.parent, fresh=fresh))
        self.factory = LocalCoreRecordFactory.for_deployment(self.core, self.principal(Capability.MANAGE))
        self.runner = TransactionRunner(self.core, self.factory, sleep=lambda _: None)
        self.gov = CoreDualGovernor(self.core, self.runner, POLICY, clock=lambda: self.now)
        self.ledger = CoreWarrantLedger(self.core, self.runner, SCOPE, clock=lambda: self.warrant.issued_at)
        self.factory.bind_guardian(self.runner, self.gov, self.ledger)

    def close(self):
        self.runner.close()
        self.core.close()

    def principal(self, cap):
        return self.core.local_operator(cap)

    def context(self, cap=Capability.COMMIT):
        return TransactionContext(self.principal(cap), cap)

    def epoch(self):
        return self.gov.start_epoch(self.principal(Capability.MANAGE))

    def inspect(self):
        return self.gov.inspect(self.principal(Capability.READ))

    def request(self, name):
        return ReservationRequest(name, name, 'sandbox-exec', MODEL, canonical_sha256(name), 0, 1)


@pytest.fixture
def local(tmp_path):
    tmp_path.chmod(0o700)
    store = LocalStore(tmp_path / 'core-records.sqlite3')
    try:
        yield store
    finally:
        store.close()


def test_scope_and_exact_producer_binding(local):
    identity = local.factory._guardian_store.file
    assert local.epoch() == 1
    baseline = records(local.path)
    fake = CoreDualGovernor(local.core, local.runner, POLICY, clock=lambda: local.now)
    with pytest.raises(MemoryPatchError):
        fake.start_epoch(local.principal(Capability.MANAGE))
    wrong_runner = TransactionRunner(local.core, local.factory, owns_factory=False)
    with pytest.raises(MemoryPatchError):
        wrong_runner.run(local.context(Capability.READ), domain_chain)
    wrong_runner.close()
    with pytest.raises(MemoryPatchError):
        local.factory.begin(local.context(), attempt=1)
    with pytest.raises(AdmissionError):
        local.gov.set_kill(local.principal(Capability.COMMIT), True)
    other = new_core(OwnerScope('foreign', 'foreign', 'foreign', 'foreign'))
    try:
        with pytest.raises(AdmissionError):
            local.runner.run(TransactionContext(other.local_operator(Capability.READ), Capability.READ), domain_chain)
    finally:
        other.close()
    assert records(local.path) == baseline and local.factory._guardian_store.file == identity
    assert os.stat(local.path).st_mode & 0o777 == 0o610


@pytest.mark.parametrize('kind', [RecordKind.OPERATION, RecordKind.AUDIT, RecordKind.OUTBOX, RecordKind.APPROVAL])
def test_scoped_generic_insert_cannot_seed_protected_inputs(local, kind):
    local.epoch()
    before = records(local.path)
    context = local.context(Capability.OWNER_APPROVAL if kind is RecordKind.APPROVAL else Capability.COMMIT)
    forged = StoredRecord(kind, 'synthetic-alias', SCOPE, 1, {'operation_kind': 'aioa-dual-governor-v1'})
    with pytest.raises(MemoryPatchError) as denied:
        local.runner.run(context, lambda tx: tx.insert(forged))
    assert denied.value.code is ErrorCode.ADMISSION_DENIED
    assert records(local.path) == before


def test_generic_original_helpers_and_outbox_cas_cannot_grant_producer(local):
    local.epoch()
    baseline = records(local.path)

    def fake_transition(tx):
        prior = local.gov._load(tx)
        local.gov._write(tx, prior, {**prior, 'kill': True}, local.now)

    def overwrite(tx):
        row = tx.scan(RecordKind.OUTBOX)[0]
        tx.replace(StoredRecord(row.kind, row.record_id, row.scope, 2,
                                {**row.payload, 'state': 'PUBLISHED'}), expected_revision=1)

    def through_adapter(tx):
        row = StoredRecord(RecordKind.OPERATION, 'adapter-alias', SCOPE, 1, {'state': 'TEST'})
        tx._adapter.insert(row)

    def early_commit(tx):
        tx._adapter.factory._guardian_store.transaction('COMMIT', adapter=tx._adapter)

    for action in (fake_transition, overwrite, through_adapter, early_commit):
        with pytest.raises(MemoryPatchError):
            local.runner.run(local.context(), action)
    with pytest.raises(MemoryPatchError):
        local.runner.run(local.context(Capability.OWNER_APPROVAL),
                         lambda tx: local.ledger.approve_in_transaction(tx, local.warrant))
    with pytest.raises(sqlite3.DatabaseError):
        local.factory.db.execute('DELETE FROM core_records_v1')
    assert records(local.path) == baseline and local.inspect()['kill'] is False


def test_missing_audit_companion_rolls_back_sqlite_bundle(local, monkeypatch):
    insert = LocalCoreTransaction.insert

    def omit_outbox(adapter, record):
        if record.kind is not RecordKind.OUTBOX:
            insert(adapter, record)
    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'insert', omit_outbox)
        with pytest.raises(MemoryPatchError) as denied:
            local.epoch()
        assert denied.value.code is ErrorCode.INTEGRITY_FAILED
    assert records(local.path) == []
    assert local.epoch() == 1
    assert len(records(local.path)) == 3


def test_sql_failure_rolls_back_and_original_view_is_invalidated(local, monkeypatch):
    insert = LocalCoreTransaction.insert
    views = []

    def fail_after_first_write(adapter, record):
        insert(adapter, record)
        views.append(adapter._guardian.view)
        raise sqlite3.OperationalError('injected after SQLite wrote the first record')

    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'insert', fail_after_first_write)
        with pytest.raises(MemoryPatchError):
            local.epoch()
    assert len(views) == 1 and records(local.path) == []
    with pytest.raises(MemoryPatchError):
        views[0].scan(RecordKind.AUDIT)
    assert local.epoch() == 1
    assert len(records(local.path)) == 3


def test_serialization_retry_rebuilds_attempt_and_co_commits_once(local, monkeypatch):
    insert = LocalCoreTransaction.insert
    attempts = []

    def retry_after_first_insert(adapter, record):
        origin = adapter._guardian
        if record.kind is RecordKind.AUDIT:
            attempts.append((origin.attempt, origin.view, records(local.path)))
        insert(adapter, record)
        if origin.attempt == 1:
            raise RetryableSerializationError()

    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'insert', retry_after_first_insert)
        assert local.epoch() == 1
    assert len(attempts) == 2 and [number for number, _, _ in attempts] == [1, 2]
    assert attempts[0][1] is not attempts[1][1] and [rows for _, _, rows in attempts] == [[], []]
    assert len(records(local.path)) == 3
    for _, view, _ in attempts:
        with pytest.raises(MemoryPatchError):
            view.scan(RecordKind.OUTBOX)


def test_lost_committed_ack_does_not_repeat_dispatch(local, monkeypatch):
    epoch = local.epoch()
    request = local.request('test-reservation')
    principal = local.principal(Capability.COMMIT)
    local.gov.reserve(principal, request, epoch)
    store = local.factory._guardian_store
    transaction = store.transaction
    calls = []

    def lost(action, **kwargs):
        transaction(action, **kwargs)
        if action == 'COMMIT':
            calls.append(action)
            raise CommitOutcomeUnknown()

    with monkeypatch.context() as fault:
        fault.setattr(store, 'transaction', lost)
        with pytest.raises(CommitOutcomeUnknown):
            local.gov.dispatch_commit(principal, request.request_id, epoch)
    assert calls == ['COMMIT']
    local.close()
    local.open(fresh=False)
    assert local.inspect()['reservations'][request.request_id]['state'] == 'DISPATCHED'
    assert local.gov.dispatch_commit(local.principal(Capability.COMMIT), request.request_id, epoch)['dispatch_now'] is False
    assert len(records(local.path)) == 9


def test_governor_threshold_stop_unknown_and_cooldown(local):
    epoch = local.epoch()
    principal = local.principal(Capability.COMMIT)
    assert POLICY.failure_threshold == 3 and POLICY.cooldown_seconds == 30
    for index in range(3):
        request = local.request(f'test-failure-{index}')
        local.gov.reserve(principal, request, epoch)
        assert local.gov.dispatch_commit(principal, request.request_id, epoch)['dispatch_now']
        local.gov.mark_unknown(principal, request.request_id, epoch, canonical_sha256(index))
    assert local.inspect()['circuits']['sandbox-exec']['state'] == 'OPEN'
    assert local.inspect()['circuits']['sandbox-exec']['failures'] == 3
    local.now = 129
    with pytest.raises(MemoryPatchError):
        local.gov.reserve(principal, local.request('too-early'), epoch)
    local.now = 130
    local.gov.set_kill(local.principal(Capability.MANAGE), True)
    with pytest.raises(MemoryPatchError):
        local.gov.reserve(principal, local.request('stopped'), epoch)
    assert local.inspect()['kill'] is True
    local.gov.set_kill(local.principal(Capability.MANAGE), False)
    for index in range(2):
        request = local.request(f'test-probe-{index}')
        local.gov.reserve(principal, request, epoch)
        assert local.gov.dispatch_commit(principal, request.request_id, epoch)['dispatch_now']
        local.gov.settle(principal, request.request_id, epoch, canonical_sha256(request))
    state = local.inspect()
    assert state['circuits']['sandbox-exec']['state'] == 'CLOSED'
    assert sum(entry['state'] == 'UNKNOWN' for entry in state['reservations'].values()) == 3


def test_normal_job_and_audit_chain_survive_clean_reopen(local):
    epoch = local.epoch()
    principal = local.principal(Capability.COMMIT)
    read = local.principal(Capability.READ)
    envelope = JobEnvelope(SCOPE, 'local-job', 'local-request', canonical_sha256('fixture-request'), MODEL,
                           OUTPUT_SCHEMA, 32, 20, 200, 1, 2)
    assert local.gov.submit_job(local.principal(Capability.MANAGE), envelope)['state'] == 'QUEUED'
    claim = local.gov.claim_job(principal, envelope.task_id, 'fixture-worker', epoch, lease_seconds=20)
    assert local.gov.begin_job(principal, claim)['fixture_step_now'] is True
    assert local.gov.begin_job(principal, claim)['fixture_step_now'] is False
    assert local.gov.inspect_job(read, envelope.task_id)['state'] == 'STARTED'
    response = ProviderResponse(envelope.request_id, 'local-fixture-receipt', MODEL, 101, 'stop', 100,
                                {'summary': 'local test only', 'needs_attention': False}, {'total_tokens': 2})
    assert local.gov.finish_job(principal, claim, response)['state'] == 'DONE'
    old = records(local.path)
    local.close()
    local.open(fresh=False)
    assert local.gov.inspect_job(local.principal(Capability.READ), envelope.task_id)['state'] == 'DONE'
    assert len(local.runner.run(local.context(Capability.READ), domain_chain)) == 9
    assert records(local.path) == old


def test_warrant_owner_approval_delegation_and_no_replay(local):
    w = local.warrant
    commit = local.principal(Capability.COMMIT)
    with pytest.raises(AdmissionError):
        local.ledger.approve(commit, w)
    with pytest.raises(MemoryPatchError, match='HUMAN_APPROVAL_REQUIRED'):
        local.ledger.consume(commit, w)
    assert records(local.path) == []
    local.ledger.approve(local.principal(Capability.OWNER_APPROVAL), w)
    child_expiry = w.expires_at - timedelta(minutes=1)
    child = replace(w, warrant_id='guardian-child', expires_at=child_expiry,
                    authority_scope=replace(w.authority_scope, expires_at=child_expiry))
    local.ledger.delegate(commit, w, child)
    with pytest.raises(MemoryPatchError, match='STALE_WARRANT_BINDING'):
        local.ledger.consume(commit, w)
    receipt = local.ledger.consume(commit, child)
    assert receipt['grants_replay'] is False and receipt['effect_verified'] is False
    local.close()
    local.open(fresh=False)
    assert local.ledger.inspect(local.principal(Capability.READ), child) == receipt
    with pytest.raises(MemoryPatchError, match='WARRANT_ALREADY_CONSUMED'):
        local.ledger.consume(local.principal(Capability.COMMIT), child)
    local.ledger.revoke(local.principal(Capability.OWNER_APPROVAL), w)
    assert len(records(local.path)) == 2


@pytest.mark.parametrize('fault', ('version', 'unexpected-table', 'generation', 'mode', 'journal', 'quota'))
def test_unsafe_reopen_preserves_original_bytes(local, fault):
    local.epoch()
    local.close()
    identity = deployment(local.path.parent)
    if fault == 'generation':
        identity = replace(identity, generation='e'*32)
    elif fault == 'mode':
        local.path.chmod(0o600)
    elif fault == 'journal':
        journal = local.path.with_name(local.path.name + '-journal')
        journal.write_bytes(b'unknown-journal-original-evidence')
        journal.chmod(0o600)
    elif fault == 'quota':
        with local.path.open('r+b') as handle:
            handle.truncate(MAX_STORE_BYTES + 1)
    else:
        with sqlite3.connect(local.path) as db:
            db.execute('PRAGMA user_version=9' if fault == 'version' else 'CREATE TABLE unexpected (x)')
    before = sha256(local.path.read_bytes()).digest()
    core = new_core(store=identity)
    try:
        with pytest.raises(MemoryPatchError):
            LocalCoreRecordFactory.for_deployment(core, core.local_operator(Capability.MANAGE))
    finally:
        core.close()
    assert sha256(local.path.read_bytes()).digest() == before
    if fault == 'journal':
        assert journal.read_bytes() == b'unknown-journal-original-evidence'


def test_missing_symlink_hardlink_and_competing_connection_are_held(local):
    other = new_core(store=deployment(local.path.parent))
    missing = local.path.with_name('missing.sqlite3')
    link = local.path.with_name('link.sqlite3')
    hard = local.path.with_name('hardlink.sqlite3')
    try:
        with pytest.raises(MemoryPatchError):
            LocalCoreRecordFactory(missing, other)
        assert not missing.exists()
        with pytest.raises(MemoryPatchError):
            LocalCoreRecordFactory.for_deployment(other, other.local_operator(Capability.MANAGE))
        link.symlink_to(local.path)
        with pytest.raises(MemoryPatchError):
            LocalCoreRecordFactory(link, other)
        assert link.is_symlink()
        os.link(local.path, hard)
        with pytest.raises(MemoryPatchError):
            local.inspect()
        hard.unlink()
        assert local.epoch() == 1
    finally:
        other.close()


def test_guardian_metadata_does_not_authorize_store_creation(tmp_path):
    tmp_path.chmod(0o700)
    path = tmp_path / 'core-records.sqlite3'
    core = new_core(store=deployment(tmp_path, fresh=True))
    try:
        for principal in (None, core.local_operator(Capability.READ), core.critic_candidate()):
            with pytest.raises(AdmissionError):
                LocalCoreRecordFactory.for_deployment(core, principal)
            assert not path.exists()
    finally:
        core.close()


def test_failed_begin_ack_has_no_eligible_slot_or_partial_records(local, monkeypatch):
    store = local.factory._guardian_store
    transaction = store.transaction
    calls = []

    def lose_begin(action, **kwargs):
        transaction(action, **kwargs)
        calls.append(action)
        if action == 'BEGIN':
            raise CommitOutcomeUnknown()

    with monkeypatch.context() as fault:
        fault.setattr(store, 'transaction', lose_begin)
        with pytest.raises(CommitOutcomeUnknown):
            local.epoch()
    assert calls == ['BEGIN', 'ROLLBACK']
    assert records(local.path) == [] and local.factory._guardian_attempt is None
    assert local.epoch() == 1


def test_open_approved_path_does_not_adopt_copied_inode(local):
    local.epoch()
    local.close()
    left = local.path.with_name('original-inode.sqlite3')
    local.path.rename(left)
    local.path.write_bytes(left.read_bytes())
    local.path.chmod(0o610)
    core = new_core(store=deployment(local.path.parent))
    try:
        with pytest.raises(MemoryPatchError):
            LocalCoreRecordFactory.for_deployment(core, core.local_operator(Capability.MANAGE))
        assert left.read_bytes() == local.path.read_bytes()
    finally:
        core.close()


def test_precommit_warrant_witness_failure_rolls_back_root(local, monkeypatch):
    insert = LocalCoreTransaction.insert

    def omit_witness(adapter, record):
        if record.kind is not RecordKind.APPROVAL:
            insert(adapter, record)

    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'insert', omit_witness)
        with pytest.raises(MemoryPatchError):
            local.ledger.approve(local.principal(Capability.OWNER_APPROVAL), local.warrant)
    assert records(local.path) == []
    local.ledger.approve(local.principal(Capability.OWNER_APPROVAL), local.warrant)
    assert {row[1] for row in records(local.path)} == {'approval', 'operation'}
