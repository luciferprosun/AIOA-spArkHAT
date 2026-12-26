"""Owner-reviewed effects for an explicitly selected private Coding workspace."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import fcntl
import hmac
import json
import os
import secrets
import stat

from lab.archaioa.authority import AuthorityScope, Money, RiskLevel
from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
from providers.exact import ExactCallError
from runtime.core_admission import AdmissionError, Capability
from runtime.memory_patch.persistence._guardian_native import native_producer
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, RecordKind, StoredRecord, TransactionRunner
from runtime.mission.modular_coding import BLOCKERS, draft_candidate, project_path, source_view
from runtime.mission.modular_github import file_diff
from runtime.mission.project_worker import identity, read_file, write_file
from runtime.mission.warrant import CoreWarrantLedger, approval_digest


def require(condition, code):
    if not condition:
        raise ExactCallError(code)


def _private_directory(info):
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700


class PrivateCodingWorkspace:
    """One local writer using the project worker's confined file primitives.

    Each revision is a fresh, complete tree. The Core head is promoted only
    after actual disk readback. A lost acknowledgement leaves the head fenced.
    """

    def __init__(self, path, state_root):
        require(path.is_absolute() and path.parent == state_root.parent and path != state_root
                and path.resolve() == path and _private_directory(path.parent.stat()),
                'CODING_PRIVATE_DESTINATION_REQUIRED')
        self.path = path
        self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(self.fd)
            require(_private_directory(info), 'CODING_PRIVATE_DESTINATION_REQUIRED')
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.identity = identity(info)
            self.fingerprint = 'sha256:' + canonical_sha256([path.name, *self.identity])
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        info = self.path.lstat()
        require(self.path.resolve(strict=True) == self.path and _private_directory(info)
                and identity(info) == self.identity, 'CODING_DESTINATION_CHANGED')

    def read(self, revision, manifest):
        self.check()
        if revision is None:
            require(not os.listdir(self.fd), 'CODING_DESTINATION_NOT_EMPTY')
            return {}
        fd = os.open(revision, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd)
        try:
            info = os.fstat(fd)
            require(_private_directory(info) and set(os.listdir(fd)) == {row['path'] for row in manifest},
                    'CODING_DISK_PREIMAGE_CHANGED')
            files = {path: read_file(fd, path)[0].decode('utf-8')
                     for path in (project_path(row['path']) for row in manifest)}
            require(source_view(files) == manifest and identity(
                os.stat(revision, dir_fd=self.fd, follow_symlinks=False)) == identity(info),
                'CODING_DISK_PREIMAGE_CHANGED')
            self.check()
            return files
        finally:
            os.close(fd)

    def write(self, revision, files, manifest):
        self.check()
        os.mkdir(revision, 0o700, dir_fd=self.fd)
        fd = os.open(revision, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd)
        try:
            require(_private_directory(os.fstat(fd)), 'CODING_DESTINATION_CHANGED')
            for path, text in files.items():
                write_file(fd, project_path(path), text.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self.fd)
        return self.read(revision, manifest)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class CodingEffects:
    def __init__(self, core, scope, state, *, disk=None, enrolled=None, guard, check_enrollment=None, ledger=None, managed_host=None):
        self.core, self.scope = core, scope
        self.disk, self.enrolled, self.guard = disk, enrolled, guard
        self.check_enrollment = check_enrollment
        self.managed_host = managed_host
        self.formal_cpl = None
        self._owns_runner = ledger is None
        if ledger is None:
            runner = TransactionRunner(core, LocalCoreRecordFactory(state / 'coding-effects.sqlite3', core))
            ledger = CoreWarrantLedger(core, runner, scope)
        require(type(ledger) is CoreWarrantLedger and ledger.core is core and ledger.scope == scope,
                'CODING_SAME_CORE_REQUIRED')
        self.ledger, self.runner = ledger, ledger.runner
        self.head_id = 'modular-private-coding-head'
        self.active = None

    def _transaction(self, purpose, callback):
        if self.managed_host is not None:
            return self.managed_host.coding_tasks._run(None, purpose, callback)
        return self.ledger._run(self.core.local_operator(purpose), purpose, callback)

    def _head(self, tx):
        row = tx.get(RecordKind.OPERATION, self.head_id)
        if row is None:
            return None, {'revision': None, 'files': [], 'receipt': None, 'pending': None}
        require(row.payload['target'] == self.disk.fingerprint, 'CODING_DESTINATION_CHANGED')
        return row, json.loads(canonical_json_bytes(row.payload))

    def _read_disk(self):
        _, head = self._transaction(Capability.READ, self._head)
        require(head['pending'] is None, 'CODING_DISK_OUTCOME_UNKNOWN')
        files = self.disk.read(head['revision'], head['files'])
        return head, files

    def readback(self, destination):
        require(self.disk is not None and destination == self.disk.fingerprint, 'CODING_DESTINATION_DENIED')
        head, files = self._read_disk()
        return {'receipt': head['receipt'], 'files': [
            {**row, 'text': files[row['path']]} for row in source_view(files)
        ]}

    def targets(self):
        return [{'id': self.disk.fingerprint, 'label': self.disk.path.name}] if self.disk else []

    def blockers(self):
        if self.enrolled is None and self.managed_host is None:
            return BLOCKERS
        try:
            self.check_enrollment()
        except ExactCallError as error:
            return [error.code]
        except AdmissionError:
            return ['CODING_CORE_ADMISSION_EXPIRED']
        return []

    def python_inventory(self):
        self.guard()
        self.check_enrollment()
        require(self.enrolled.profile.wheel_lock is None, 'CODING_DEPENDENCIES_DENIED')
        inventory = self.enrolled.execute('list_files', {}, check=self.guard)
        entry_points = sorted({f'{case.module}.{case.function}'
                               for _, cases in self.enrolled.profile.stages for case in cases})
        return {**inventory, 'entry_points': entry_points}

    def read_python_source(self, path):
        self.guard()
        self.check_enrollment()
        return self.enrolled.execute('read_file', {'path': path}, check=self.guard)

    def prepare(self, session, operation, candidate, files, destination):
        self.guard()
        require(self.active is None, 'CODING_EFFECT_BUSY')
        require(files and draft_candidate(files).digest == candidate, 'CODING_PREIMAGE_CHANGED')
        manifest = source_view(files)
        if operation == 'save':
            for path in files:
                project_path(path)
            require(self.disk is not None and destination == self.disk.fingerprint, 'CODING_DESTINATION_DENIED')
            head, previous = self._read_disk()
            require(set(previous) <= set(files), 'CODING_DISK_FILE_SET_CHANGED')
            require(previous != files, 'CODING_DISK_ALREADY_CURRENT')
            target = destination
            before = {'revision': head['revision'], 'files': head['files']}
        else:
            require(self.check_enrollment is not None, 'EXISTING_CORE_CODING_BINDING_REQUIRED')
            self.check_enrollment()
            require(self.enrolled is not None, 'EXISTING_CORE_CODING_BINDING_REQUIRED')
            workspace = self.enrolled
            before = workspace.review_candidate(operation, files, check=self.guard)
            target = 'sha256:' + workspace.workspace_sha256

        now = self.ledger.clock()
        nonce = secrets.token_hex(24)
        owner = canonical_sha256(self.scope)
        task = f'coding-{nonce}' if operation == 'save' else self.enrolled.task.task_id
        effect_class = 'WORKSPACE_WRITE' if operation == 'save' else 'SANDBOX_EXEC'
        expiry = now + timedelta(minutes=3)
        effect = {'schema': 'aioa.modular-coding-action.v1', 'operation': operation, 'destination': target,
                  'candidate_sha256': candidate, 'preimage': before, 'files': manifest,
                  'session_sha256': session, 'action_id': nonce}
        if operation != 'save' and self.managed_host is not None:
            expiry = min(expiry, datetime.fromtimestamp(self.enrolled.enrollment.expires_at, UTC))
            require(now < expiry, 'CODING_APPROVAL_EXPIRED')
            if operation == 'run_tests':
                require(self.formal_cpl is not None, 'FORMAL_CPL_BINDING_REQUIRED')
                effect['formal_cpl'] = self.formal_cpl.quote()
        if operation == 'save':
            effect['diff'] = ''.join(file_diff(path, previous.get(path), text)
                                     for path, text in sorted(files.items()) if previous.get(path) != text)
        warrant = EffectWarrant(
            warrant_id='coding-' + nonce, task_id=task, owner_scope=owner, operation_class=effect_class,
            operation_hash='sha256:' + canonical_sha256(effect), target_fingerprint=target,
            expected_target_revision=canonical_sha256(before), revision_policy=RevisionPolicy.REQUIRE,
            decision_dependency_root=DecisionDependencyRoot(), lease_epoch=0,
            authority_scope=AuthorityScope((effect_class,), target, RiskLevel.LOW, Money(Decimal(0), 'USD'),
                                           now, expiry, owner, task),
            approval_digest='sha256:' + '0' * 64, money_reservation_id='NONE', risk_reservation_id='NONE',
            nonce=nonce, issued_at=now, expires_at=expiry,
        )
        return effect, replace(warrant, approval_digest=approval_digest(warrant))

    @native_producer
    def approve(self, prepared, reviewed, owner, files):
        self.guard()
        effect, warrant = prepared
        require(type(reviewed) is str and hmac.compare_digest(warrant.approval_digest, reviewed),
                'CODING_APPROVAL_MISMATCH')
        require(self.active is None, 'CODING_EFFECT_BUSY')
        if effect['operation'] == 'save':
            head, _ = self._read_disk()
            require({'revision': head['revision'], 'files': head['files']} == effect['preimage'],
                    'CODING_DISK_PREIMAGE_CHANGED')
        else:
            self.check_enrollment()
            require(self.enrolled.review_candidate(effect['operation'], files, check=self.guard)
                    == effect['preimage'], 'CODING_PREIMAGE_CHANGED')
        cpl_binding = None
        if 'formal_cpl' in effect:
            from runtime.mission.openrouter_cpl import OpenRouterCodingCPL

            require(type(self.formal_cpl) is OpenRouterCodingCPL and self.managed_host is not None
                    and self.formal_cpl.host is self.managed_host, 'FORMAL_CPL_BINDING_REQUIRED')
            tasks = self.enrolled.tasks
            governor = tasks.journal.governor
            epoch = tasks._run(None, Capability.READ, lambda tx: governor._load(tx)['epoch'])
            cpl_binding = self.formal_cpl.binding(effect, warrant, epoch)

            def approve_exact(tx):
                require(governor._load(tx)['epoch'] == epoch, 'CPL_CODING_GOVERNOR_FENCED')
                self.ledger.approve_in_transaction(tx, warrant)
                self.ledger.approve_in_transaction(tx, cpl_binding[0])

            tasks._run(owner, Capability.OWNER_APPROVAL, approve_exact)
        else:
            self.ledger.approve(owner, warrant)
        self.active = warrant.digest()
        return cpl_binding

    def _store_head(self, tx, row, payload):
        record = StoredRecord(RecordKind.OPERATION, self.head_id, self.scope, row.revision + 1 if row else 1,
                              {**payload, 'target': self.disk.fingerprint})
        if row:
            tx.replace(record, expected_revision=row.revision)
        else:
            tx.insert(record)

    @native_producer
    def dispatch(self, prepared, files, check, before_consume):
        effect, warrant = prepared
        require(self.active == warrant.digest()
                and 'sha256:' + canonical_sha256(effect) == warrant.operation_hash
                and source_view(files) == effect['files']
                and draft_candidate(files).digest == effect['candidate_sha256'], 'CODING_EFFECT_BINDING_CHANGED')
        check()
        saving = effect['operation'] == 'save'
        if saving:
            head, _ = self._read_disk()
            require({'revision': head['revision'], 'files': head['files']} == effect['preimage'],
                    'CODING_DISK_PREIMAGE_CHANGED')

        def consume(tx):
            self.ledger.require_active_in_transaction(tx, warrant)
            self.ledger.consume_in_transaction(tx, warrant)
            if saving:
                row, head = self._head(tx)
                require(head['pending'] is None
                        and {'revision': head['revision'], 'files': head['files']} == effect['preimage'],
                        'CODING_DISK_PREIMAGE_CHANGED')
                self._store_head(tx, row, {**head, 'pending': warrant.digest()})

        check()
        before_consume()
        self._transaction(Capability.COMMIT, consume)
        if not saving:
            def check_runner():
                check()
                self.check_enrollment()

            if self.managed_host is not None:
                return self.enrolled.execute_approved_candidate(effect, warrant, files, check=check_runner)
            return self.enrolled.execute_candidate(effect['operation'], files, effect['preimage'], check=check_runner)

        # The calling controller serializes STOP against this short disk operation.
        revision = 'revision-' + warrant.nonce
        observed = self.disk.write(revision, files, effect['files'])
        receipt = {'operation_sha256': warrant.operation_hash, 'warrant_sha256': warrant.digest(),
                   'candidate_sha256': effect['candidate_sha256'], 'revision': revision,
                   'destination': self.disk.path.name, 'files': source_view(observed)}
        receipt['sha256'] = canonical_sha256(receipt)

        def finish(tx):
            row, head = self._head(tx)
            require(head['pending'] == warrant.digest(), 'CODING_DISK_OUTCOME_UNKNOWN')
            self._store_head(tx, row, {'pending': None, 'revision': revision,
                                      'files': receipt['files'], 'receipt': receipt})

        self._transaction(Capability.COMMIT, finish)
        return {'status': 'PASS', 'receipt': receipt}

    def close(self):
        if self._owns_runner:
            self.runner.close()
        if self.disk is not None:
            self.disk.close()
        if self.formal_cpl is not None:
            self.formal_cpl.close()
        if self.enrolled is not None:
            self.enrolled.close()
