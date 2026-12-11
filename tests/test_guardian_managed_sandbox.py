"""Protected policy-v2 TEST. The fixture never launches Git, bwrap or a worker."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3
import sys

import pytest

from lab.archaioa.authority import AuthorityScope, Money, RiskLevel
from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.faults import FaultKind, FaultTrace, classify_fault
from lab.archaioa.taint import DependencyGraph, DependencyNode, NodeKind
from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown, MemoryPatchError, RetryableSerializationError
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, LocalCoreTransaction, RecordKind
from runtime.mission import _guardian_sandbox
from runtime.mission.completion import TaskCompletionBinding
from runtime.mission.git_publish import GitSourceSnapshot, GitTreeSnapshot
from runtime.mission.git_objects import git_object
from runtime.mission.governor import ReservationRequest
from runtime.mission.job_contracts import JobEnvelope, OFFLINE_HOST_MODEL
from runtime.mission.project_recipe import PythonFunctionCase, PythonRepositoryRecipe
from runtime.mission.repair import TEST_STAGES
from runtime.mission.repair_validation import PreparedValidationStep, _collect_sandbox_receipt, _settle_sandbox_receipt
from runtime.mission.repair_validation import compose_managed_sandbox_test
from runtime.mission.sandbox_bindings import MaterializationBindingInput, TrustedSandboxBindingPolicy
from runtime.mission.sandbox_contracts import PYTHON_ARGV, SandboxOperation
from runtime.mission import sandbox_linux
from runtime.mission.tools import SessionGrant
from runtime.mission.warrant import approval_digest
from runtime.mission.worker import CandidateFile, CandidatePatch, Task, WorkerSession
from test_guardian_protected_store import POLICY, SCOPE, deployment, records


class ManagedFixture:
    def __init__(self, path, monkeypatch):
        self.path = path
        self.store_path = path / 'db'
        self.store_path.mkdir(mode=0o700)
        self.db = self.store_path / 'core-records.sqlite3'
        self.now = 100
        self.attempts = []
        self.readbacks = []
        self.before_release = lambda: None
        self.after_release = lambda: None
        self.clean = True
        self.repo = path / 'source-TEST'
        self.repo.mkdir(mode=0o700)
        self.base = path / 'export'
        files = (('src/textutil.py', b'def slug(text):\n    return text\n'),)
        tree = GitTreeSnapshot.from_regular_blobs({name: git_object('blob', data) for name, data in files})
        self.source = GitSourceSnapshot('test-repository', 'guardian-workspace', 'c' * 40, tree.sha, files)
        source = self.source.export(self.base)
        case = PythonFunctionCase('case', 'textutil', 'slug', b'["One TWO"]', b'"one-two"')
        recipe = PythonRepositoryRecipe(self.source.repository_id, self.source.source_base_sha,
            ('src/textutil.py',), ('src',), tuple((stage, (case,)) for stage in TEST_STAGES), PYTHON_ARGV)
        task = Task('test-coding', 'test-run', self.source.workspace_id, self.source.repository_id,
                    self.source.source_base_sha, 'Normalize text', 180)
        session = WorkerSession('test-session-worker', task.task_id, task.run_id, task.digest, 'inert-test-worker')
        candidate = CandidatePatch((CandidateFile('src/textutil.py',
            'def slug(text):\n    return "-".join(text.lower().split())\n'),))
        self.binding_input = MaterializationBindingInput(task, session, candidate)
        _, _, self.spec = recipe.materialization_spec(self.base, source=source, task=task,
            worker_session_id=session.session_id, candidate=candidate)
        runtime = path / 'python3.12'
        shutil.copyfile('/usr/bin/python3.12', runtime)
        runtime.chmod(0o500)
        manifest = {'/usr/bin/python3.12': {'snapshot': str(runtime),
            'bytes': runtime.stat().st_size, 'sha256': sha256(runtime.read_bytes()).hexdigest()}}
        self.seed = sandbox_linux.prepare_linux_sandbox(path / 'seed', manifest, workspace=self.source.workspace_id,
            recipes={'0': self.spec}, input_profile=recipe.sandbox_input_profile)
        self.binding_policy = TrustedSandboxBindingPolicy(path, self.source.workspace_id, self.seed.profile_digest,
            recipe, self.source, self.repo, self.base)

        def test_source(snapshot, repository):
            # Substitute the bwrap-hosted Git observation only. The original
            # byte-for-byte export verification still runs at every use.
            assert snapshot is self.source and repository is self.repo
            return snapshot.digest

        def test_worker(broker, request, final_release, _config_path, run, _inputs, *, config, binding, cancel):
            assert broker is self.route.executor and config is self.seed and binding is self.capture_handle
            self.before_release()
            with self.factory.lock:
                final_release()
                self.attempts.append(request.digest)
            self.after_release()
            for name, artifact in self.spec['expected'].items():
                file = run / ('artifact-' + name)
                file.write_bytes(artifact)
                file.chmod(0o600)
            value = {'status': 'READBACK_VERIFIED', 'project_code_started': True, 'request': request.to_dict(),
                'dispatch_digest': request.digest, 'warrant_digest': request.warrant_digest,
                'operation_digest': request.operation_digest, 'profile_digest': config.profile_digest,
                'job_config_binding_digest': binding.digest, 'config_digest': self.capture.config_digest,
                'cgroup_populated_zero_directly_observed': True, 'unit_terminal_observed': True,
                'cgroup_absent_after_cleanup': self.clean,
                'observations': {'worker_populated_zero_before_readback': True,
                    'worker_populated_zero_after_readback': True, 'pinned_readback': _inputs['expected']}}
            file = run / 'receipt.json'
            file.write_text(json.dumps(value), encoding='utf-8')
            file.chmod(0o600)
            return value

        private_bytes = sandbox_linux._private_bytes
        def counted_read(path, *args, **kwargs):
            if Path(path).name == 'receipt.json' and sys._getframe(1).f_code is sandbox_linux.LinuxSandboxBroker.verify.__code__:
                self.readbacks.append(Path(path).parent.name)
            return private_bytes(path, *args, **kwargs)

        monkeypatch.setattr(GitSourceSnapshot, 'verify', test_source)
        monkeypatch.setattr(sandbox_linux, '_private_bytes', counted_read)
        # The actual broker dispatch/verify and protected producers run unchanged.
        # Pin the sole inert kernel-boundary replacement inside this TEST process.
        monkeypatch.setattr(sandbox_linux.LinuxSandboxBroker, '_run', test_worker)
        monkeypatch.setitem(_guardian_sandbox._BROKER_ORIGINALS, '_run', (test_worker, test_worker.__code__))
        self.open(fresh=True)

    def open(self, *, fresh):
        self.core = CoreAdmission(LocalOwnerAssignment(SCOPE, frozenset(Capability),
            frozenset({self.source.workspace_id}), frozenset({OFFLINE_HOST_MODEL}), operator_approved=True,
            deployment_store=deployment(self.store_path, fresh=fresh)))
        self.route = compose_managed_sandbox_test(self.core, self.p(Capability.MANAGE), POLICY, self.seed,
                                                  self.binding_policy, clock=lambda: self.now)
        self.gov, self.ledger = self.route.journal.governor, self.route.journal.ledger
        self.factory = self.route.runner._factory

    def close(self):
        self.route.executor.close()
        self.route.runner.close()
        self.core.close()

    def p(self, capability=Capability.COMMIT):
        return self.core.local_operator(capability)

    def adopt(self):
        self.epoch = self.gov.start_epoch(self.p(Capability.MANAGE))
        request = self.route.prepare_sandbox_target(self.p())
        operation = request.operation()
        owner = canonical_sha256(SCOPE)
        now = self.ledger.clock()
        end = now + timedelta(seconds=55)
        authority = AuthorityScope((operation['operation_class'],), operation['target_fingerprint'],
            RiskLevel.LOW, Money(Decimal(0), 'USD'), now, end, owner, 'test-adoption')
        warrant = EffectWarrant(warrant_id='test-adopt', task_id='test-adoption', owner_scope=owner,
            operation_class=operation['operation_class'], operation_hash='sha256:' + canonical_sha256(operation),
            target_fingerprint=operation['target_fingerprint'], expected_target_revision=operation['expected_target_revision'],
            revision_policy=RevisionPolicy.REQUIRE,
            decision_dependency_root=DecisionDependencyRoot((request.binding.evidence(), request.evidence())),
            lease_epoch=self.epoch, authority_scope=authority, approval_digest='sha256:' + '0' * 64,
            money_reservation_id='NONE', risk_reservation_id='NONE', nonce='test-adopt', issued_at=now, expires_at=end)
        warrant = replace(warrant, approval_digest=approval_digest(warrant))
        self.ledger.approve(self.p(Capability.OWNER_APPROVAL), warrant)
        self.route.adopt_sandbox_target(self.p(), warrant)
        self.capture = self.route.executor.capture_config(self.seed, binding_input=self.binding_input,
                                                           recipe_stages=(('0', 'MATERIALIZE'),))

    def job(self, task='guardian-job'):
        route = self.route
        snapshot = route.sandbox_target_snapshot(self.p(Capability.READ))
        operation = route.operation({'action': 'run_recipe', 'recipe_id': '0', 'task_id': task, 'step_id': 'effect'},
                                    snapshot, sandbox_config=self.capture)
        trace = FaultTrace(FaultKind.LOST_ACK, task, task, 'sha256:' + canonical_sha256(operation))
        self.trace = trace
        graph = DependencyGraph(task, (DependencyNode('effect', NodeKind.OPERATION,
            liability_ids=(classify_fault(trace).liability_id,)),
            DependencyNode('completion', NodeKind.COMPLETION_CANDIDATE, ('effect',))))
        completion = TaskCompletionBinding.for_graph(SCOPE, graph, 'completion')
        envelope = JobEnvelope.for_offline_host(SCOPE, task, request_id=task,
            request_digest=canonical_sha256(task), deadline_at=160)
        self.capture_handle = route.bind_sandbox_job(self.p(Capability.MANAGE), self.capture,
            envelope=envelope, completion=completion, operations=(SandboxOperation.parse(operation),))
        route.liability.initialize(self.p(), graph)
        self.gov.submit_job(self.p(Capability.MANAGE), envelope, completion=completion,
                            sandbox_binding_digest=self.capture_handle.digest)
        self.claim = self.gov.claim_job(self.p(), task, 'inert-test-worker', self.epoch, lease_seconds=60)
        assert self.gov.begin_job(self.p(), self.claim)['local_step_now']
        grant = SessionGrant(task, SCOPE, route.workspace, 2, ('SANDBOX_EXEC',), completion.digest,
                             self.now - 1, 150, self.epoch, 5, 5, 20, 16384)
        route.create_session(self.p(Capability.OWNER_APPROVAL), grant)
        self.warrant = route.authorize_exact(self.p(Capability.OWNER_APPROVAL), task, operation, completion, graph,
            trace, nonce=task, model_id=OFFLINE_HOST_MODEL, money_nano=1, risk_units=5)
        self.arguments = {'session_id': task, 'warrant': self.warrant, 'operation': operation, 'completion': completion,
            'reservation': ReservationRequest(self.warrant.money_reservation_id, task, 'sandbox-exec',
                                             OFFLINE_HOST_MODEL, canonical_sha256(operation), 1, 5)}

    def start(self):
        return self.route.dispatch(self.p(), **self.arguments)

    def settle(self):
        return self.route.reconcile(self.p(), self.warrant, self.epoch)

    def state(self):
        return self.gov.inspect(self.p(Capability.READ))

    def assert_unknown(self):
        assert self.route.inspect(self.p(Capability.READ), self.warrant)['outcome']['contract_type'] == 'Unknown'
        box = self.route._run(self.p(Capability.READ), Capability.READ,
            lambda tx: tx.get(RecordKind.OUTBOX, self.route.journal._key(self.warrant)))
        assert box.payload['state'] == 'HELD'
        assert self.gov.inspect_job(self.p(Capability.READ), self.warrant.task_id)['state'] == 'STARTED'
        retained = self.state()
        assert retained['reservations'][self.warrant.money_reservation_id]['state'] == 'UNKNOWN'
        assert retained['circuits']['sandbox-exec']['failures'] >= 1
        assert self.route.liability.inspect(self.p(Capability.READ), self.warrant.task_id)[0].status.value == 'OPEN'
        return retained


@pytest.fixture
def managed(tmp_path, monkeypatch):
    fixture = ManagedFixture(tmp_path, monkeypatch)
    try:
        fixture.adopt()
        fixture.job()
        yield fixture
    finally:
        fixture.close()


def test_exact_start_head_and_atomic_target_job_settlement(managed):
    f = managed
    assert f.factory.path == f.db and f.factory._guardian_store is not None
    assert f.route.target_settlement.runner is f.route.runner
    assert f.route.executor.binding_policy is f.binding_policy
    with pytest.raises(MemoryPatchError):
        LocalCoreRecordFactory(f.store_path / 'alternate.sqlite3', f.core)
    step = PreparedValidationStep('MATERIALIZE', f.route, f.p(), f.arguments)
    raw, receipt, _ = _collect_sandbox_receipt(f.route.journal, step, None)
    charged = f.assert_unknown()
    assert charged['circuits']['sandbox-exec']['failures'] == 1
    _settle_sandbox_receipt(f.route.journal, step, raw, receipt)
    final = f.state()
    assert final['circuits']['sandbox-exec']['failures'] == 0
    assert final['reservations'][f.warrant.money_reservation_id]['state'] == 'COMMITTED'
    assert (final['reservations'][f.warrant.money_reservation_id]['money_nano'],
            final['reservations'][f.warrant.money_reservation_id]['risk_units']) == (1, 5)
    done = f.gov.inspect_job(f.p(Capability.READ), f.warrant.task_id)
    assert done['state'] == 'DONE' and done['version'] == 4
    assert f.route.liability.inspect(f.p(Capability.READ), f.warrant.task_id)[0].status.value == 'CLOSED'
    assert len(f.attempts) == len(f.readbacks) == 1
    settled = records(f.db)
    assert f.settle()['outcome']['contract_type'] == 'Applied'
    f.close()
    f.open(fresh=False)
    assert f.settle()['outcome']['contract_type'] == 'Applied'
    assert records(f.db) == settled and len(f.attempts) == len(f.readbacks) == 1
    with sqlite3.connect(f.db.as_uri() + '?mode=ro', uri=True) as db:
        schema = db.execute('SELECT name, sql FROM sqlite_master ORDER BY name').fetchall()
        identities = db.execute('SELECT manifest FROM guardian_identity').fetchall()
    summaries = [dict(kind=kind, id=key, revision=revision, digest=digest,
                      schema=json.loads(raw)['payload'].get('schema'),
                      operation_kind=json.loads(raw)['payload'].get('operation_kind'))
                 for _, kind, key, revision, raw, digest, _ in settled]
    print('TEST', json.dumps({'schema': schema, 'identities': identities, 'rows': summaries,
        'store_inode': f.db.stat().st_ino, 'mode': oct(f.db.stat().st_mode & 0o777),
        'marker_inode': (f.store_path / '.guardian-provisioned').stat().st_ino,
        'target': f.route.target_settlement.binding.digest(), 'claim': done['claim'],
        'worker_code_sha256': f.seed.profile()['worker_sha256'], 'capture': f.capture.config_digest,
        'attempts': len(f.attempts), 'independent_readbacks': len(f.readbacks), 'corrections': 1,
        'restart_from': charged['version'], 'settlement_version': final['version'],
    }, sort_keys=True))


def _intervene(f, identity='concurrent-reservation'):
    request = ReservationRequest(identity, identity, 'unrelated-test-provider', OFFLINE_HOST_MODEL,
                                 canonical_sha256(identity), 1, 1)
    f.gov.reserve(f.p(), request, f.epoch)
    return f.state()


def test_ordinary_intervening_write_and_next_exact_correction(managed):
    f = managed
    f.start()
    intervened = _intervene(f)
    assert f.settle()['outcome']['contract_type'] == 'Applied'
    first = f.state()
    assert first['circuits']['sandbox-exec']['failures'] == 1
    assert first['reservations']['concurrent-reservation'] == intervened['reservations']['concurrent-reservation']
    assert first['circuits']['unrelated-test-provider'] == intervened['circuits']['unrelated-test-provider']
    f.job('second-guardian-job')
    f.start()
    assert f.assert_unknown()['circuits']['sandbox-exec']['failures'] == 2
    assert f.settle()['outcome']['contract_type'] == 'Applied'
    second = f.state()
    assert second['circuits']['sandbox-exec']['failures'] == 1
    assert second['circuits']['unrelated-test-provider'] == first['circuits']['unrelated-test-provider']
    assert len(f.attempts) == len(f.readbacks) == 2
    print('TEST', json.dumps({'ordinary_decrements': 0, 'exact_decrements': 1,
        'first_charge_retained': first['circuits']['sandbox-exec']['failures'],
        'previous_charge_preserved_after_exact': second['circuits']['sandbox-exec']['failures'],
        'intervening_version': intervened['version'], 'attempts': len(f.attempts), 'readbacks': len(f.readbacks)}))


@contextmanager
def _fault_write(monkeypatch, action, point, mode):
    seen = []
    def intercept(method, adapter, record, kwargs):
        origin = adapter._guardian
        if origin is not None and origin.writable and origin.request.action == action and origin.stage is None:
            seen.append((record.kind.value, record.record_id))
            if len(seen) == point:
                if mode == 'after':
                    method(adapter, record, **kwargs)
                    raise RuntimeError('TEST_WRITE_FAULT')
                return None
        return method(adapter, record, **kwargs)

    insert, update = LocalCoreTransaction.insert, LocalCoreTransaction.replace
    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'insert', lambda a, r: intercept(insert, a, r, {}))
        fault.setattr(LocalCoreTransaction, 'replace', lambda a, r, **kw: intercept(update, a, r, kw))
        yield seen


@pytest.mark.parametrize('mode', ['after', 'omitted'])
def test_each_start_companion_rolls_back(managed, monkeypatch, mode):
    f = managed
    before = records(f.db), sha256(f.db.read_bytes()).hexdigest()
    for position in range(1, 9):
        with _fault_write(monkeypatch, '_dispatch', position, mode) as seen:
            with pytest.raises(MemoryPatchError):
                f.start()
        assert len(seen) >= position
        print('TEST START', mode, position, *seen[position - 1])
        assert (records(f.db), sha256(f.db.read_bytes()).hexdigest()) == before
        assert f.factory._guardian_attempt is None and not f.attempts


@pytest.mark.parametrize('mode', ['after', 'omitted'])
def test_each_settlement_companion_rolls_back(managed, monkeypatch, mode):
    f = managed
    f.start()
    before = records(f.db), sha256(f.db.read_bytes()).hexdigest()
    for position in range(1, 12):
        with _fault_write(monkeypatch, '_reconcile', position, mode) as seen:
            with pytest.raises(MemoryPatchError):
                f.settle()
        assert len(seen) >= position
        print('TEST SETTLEMENT', mode, position, *seen[position - 1])
        assert (records(f.db), sha256(f.db.read_bytes()).hexdigest()) == before
        assert f.factory._guardian_attempt is None and len(f.attempts) == 1
    f.assert_unknown()


@pytest.mark.parametrize('phase', ['start', 'release', 'ack', 'settlement'])
def test_lost_commit_ack_never_grants_new_authority(managed, monkeypatch, phase):
    f = managed
    if phase == 'settlement':
        f.start()
    seen = []
    commit = LocalCoreTransaction.commit
    def lose(adapter):
        origin = adapter._guardian
        lose_here = origin is not None and origin.writable and (
            origin.request.action == ('_reconcile' if phase == 'settlement' else '_dispatch')
            and origin.stage == (phase if phase in ('release', 'ack') else None))
        commit(adapter)
        if lose_here:
            seen.append(phase)
            raise CommitOutcomeUnknown()
    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'commit', lose)
        with pytest.raises(CommitOutcomeUnknown):
            f.settle() if phase == 'settlement' else f.start()
    assert seen == [phase]
    frozen = records(f.db)
    outcome = 'Applied' if phase == 'settlement' else 'Unknown'
    counts = (1, 1) if phase == 'settlement' else (1, 0) if phase == 'ack' else (0, 0)
    f.close()
    f.open(fresh=False)
    assert f.start()['outcome']['contract_type'] == outcome
    if phase == 'settlement':
        assert f.settle()['outcome']['contract_type'] == outcome
    else:
        f.assert_unknown()
        with pytest.raises((ValueError, MemoryPatchError)):
            f.settle()
    assert records(f.db) == frozen and (len(f.attempts), len(f.readbacks)) == counts
    print('TEST lost ACK', phase, 'restarted', outcome, 'attempts/readbacks', counts)


def test_start_serialization_retry_retains_unknown_without_release(managed, monkeypatch):
    f = managed
    original = LocalCoreTransaction.insert
    fail = []
    def retry(adapter, record):
        original(adapter, record)
        origin = adapter._guardian
        if origin is not None and origin.writable and origin.request.action == '_dispatch' and origin.attempt == 1:
            fail.append(origin.attempt)
            raise RetryableSerializationError()
    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'insert', retry)
        assert f.start()['outcome']['contract_type'] == 'Unknown'
    assert fail == [1]
    f.assert_unknown()
    assert f.start()['outcome']['contract_type'] == 'Unknown'
    assert not f.attempts and not f.readbacks


@pytest.mark.parametrize('boundary', ['stop', 'session', 'epoch', 'target', 'capture'])
def test_final_release_rechecks_exact_authority(managed, boundary):
    from concurrent.futures import ThreadPoolExecutor

    f = managed
    def external(call, *args):
        with ThreadPoolExecutor(max_workers=1) as executor:
            return executor.submit(call, *args).result(timeout=5)

    def change():
        if boundary == 'stop':
            external(f.gov.set_kill, f.p(Capability.MANAGE), True)
        elif boundary == 'session':
            f.now = 150
        elif boundary == 'epoch':
            external(f.gov.start_epoch, f.p(Capability.MANAGE))
        elif boundary == 'target':
            (f.base / 'src/textutil.py').write_bytes(b'def slug(text):\n    return "changed"\n')
        elif boundary == 'capture':
            broker = f.route.executor
            task = f.warrant.task_id
            handle, capture = broker._bindings[task]
            broker._bindings[task] = (handle, replace(capture))

    f.before_release = change
    result = f.start()
    assert result['outcome']['contract_type'] == 'Unknown'
    f.assert_unknown()
    assert not f.attempts and not f.readbacks
    print('TEST final release gate', boundary, 'retained UNKNOWN/HELD/OPEN, 0 attempts')


@pytest.mark.parametrize('boundary', ['dirty', 'foreign', 'missing', 'collected', 'stop'])
def test_receipt_denial_keeps_charge(managed, boundary):
    f = managed
    f.clean = boundary != 'dirty'
    f.start()
    if boundary in ('foreign', 'missing'):
        file = f.seed.root / ('run-' + f.attempts[0]) / 'receipt.json'
        if boundary == 'foreign':
            value = json.loads(file.read_bytes())
            value['warrant_digest'] = 'sha256:' + 'd' * 64
            file.write_text(json.dumps(value), encoding='utf-8')
        else:
            file.rename(file.with_suffix('.retained'))
    if boundary == 'stop':
        f.gov.set_kill(f.p(Capability.MANAGE), True)
    before = records(f.db)
    with pytest.raises((MemoryPatchError, ValueError)):
        if boundary == 'collected':
            f.route.reconcile(f.p(), f.warrant, f.epoch, collected_receipt_digest='sha256:' + 'd' * 64)
        else:
            f.settle()
    assert records(f.db) == before
    f.assert_unknown()
    assert len(f.attempts) == 1


def test_profile_worker_and_unregistered_writer_denied(managed, monkeypatch):
    from runtime.memory_patch.persistence.ports import StoredRecord

    f = managed
    before = records(f.db)
    with pytest.raises(MemoryPatchError):
        f.route._run(f.p(), Capability.COMMIT,
            lambda tx: tx.insert(StoredRecord(RecordKind.OPERATION, 'unbound', SCOPE, 1, {'schema': 'other'})))
    with pytest.raises((MemoryPatchError, ValueError)):
        f.route.create_session(f.p(Capability.OWNER_APPROVAL), SessionGrant('wrong-profile', SCOPE, f.route.workspace,
            3, ('PROJECT_WRITE',), 'a' * 64, 99, 150, f.epoch, 5, 5, 20, 16384))
    with monkeypatch.context() as fault:
        fault.setattr(f.route.executor, '_run', lambda *args, **kwargs: None)
        with pytest.raises((MemoryPatchError, ValueError)):
            f.start()
    assert records(f.db) == before and not f.attempts
