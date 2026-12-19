"""Bind original Core producers to one live protected SQLite attempt."""

from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
import inspect
import json
import sys
from types import CodeType, FunctionType, MappingProxyType, MethodType

from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.errors import ErrorCode, MemoryPatchError
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory, LocalCoreTransaction, RecordKind, TransactionRunner,
    TransactionView, transaction_active,
)

_GOVERNOR = 'runtime.mission.governor'
_JOBS = 'runtime.mission.jobs'
_WARRANT = 'runtime.mission.warrant'
_TOOLS = 'runtime.mission.tools'
_LIABILITY = 'runtime.mission.liability'
_DIRECT_CHANGES = MappingProxyType({
    '_consume_direct_chat': 'consume',
    '_retain_direct_generation': 'retain',
})
_OPERATIONS = MappingProxyType({
    (_GOVERNOR, 'CoreDualGovernor.' + method): ('governor', purpose, 'apply', container)
    for method, purpose, container in (
        ('start_epoch', Capability.MANAGE, '_change_under_execution_gate'),
        ('set_kill', Capability.MANAGE, '_change_under_execution_gate'),
        ('reserve', Capability.COMMIT, '_change_under_execution_gate'),
        ('dispatch_commit', Capability.COMMIT, '_change_under_execution_gate'),
        ('release_not_dispatched', Capability.COMMIT, '_change_under_execution_gate'),
        ('mark_unknown', Capability.COMMIT, '_change_under_execution_gate'),
        ('settle', Capability.COMMIT, '_change_under_execution_gate'),
        ('apply_money_policy', Capability.MANAGE, None),
        ('_consume_direct_chat', Capability.OWNER_APPROVAL, '_change_under_execution_gate'),
        ('_retain_direct_generation', Capability.COMMIT, '_change_under_execution_gate'),
    )
} | {
    (_JOBS, 'change_job'): ('job', None, 'apply', None),
    (_WARRANT, 'CoreWarrantLedger.approve'): ('warrant', Capability.OWNER_APPROVAL, '<lambda>', None),
    (_WARRANT, 'CoreWarrantLedger.revoke'): ('warrant', Capability.OWNER_APPROVAL, 'mutation', '_revoke_under_execution_gate'),
    (_WARRANT, 'CoreWarrantLedger.delegate'): ('warrant', Capability.COMMIT, 'mutation', None),
    (_WARRANT, 'CoreWarrantLedger.consume'): ('warrant', Capability.COMMIT, '<lambda>', None),
    (_TOOLS, 'CoreToolRoute.create_session'): ('route', Capability.OWNER_APPROVAL, 'change', None),
    (_TOOLS, 'CoreToolRoute._revoke_session'): ('route', Capability.MANAGE, 'change', None),
    (_TOOLS, 'CoreToolRoute._authorize'): ('route', Capability.OWNER_APPROVAL, 'change', None),
    (_TOOLS, 'CoreToolRoute._dispatch'): ('route', Capability.COMMIT, 'start', None),
    (_TOOLS, 'CoreToolRoute._reconcile'): ('route', Capability.COMMIT, 'change', None),
    (_TOOLS, 'CoreToolRoute.bind_sandbox_job'): ('route', Capability.MANAGE, 'save', None),
    (_TOOLS, 'CoreToolRoute.prepare_sandbox_target'): ('route', Capability.COMMIT, 'prepare', None),
    (_TOOLS, 'CoreToolRoute.adopt_sandbox_target'): ('route', Capability.COMMIT, 'adopt', None),
    (_LIABILITY, 'CoreLiabilityLedger.initialize'): ('liability', Capability.COMMIT, 'mutation', None),
    (_LIABILITY, 'CoreLiabilityLedger.escalate'): ('liability', Capability.COMMIT, 'mutation', None),
})
_AUXILIARY_READS = {
    '_dispatch': frozenset({'<lambda>', 'readback', 'prepare'}),
    '_reconcile': frozenset({'<lambda>', 'read'}),
}
_MANAGED_ENTRIES = frozenset({'bind_sandbox_job', 'prepare_sandbox_target', 'adopt_sandbox_target'})
_JOB_PURPOSES = MappingProxyType({
    'inspect': Capability.READ, 'submit': Capability.MANAGE, 'takeover': Capability.MANAGE,
    'claim': Capability.COMMIT, 'renew': Capability.COMMIT, 'begin': Capability.COMMIT,
    'finish': Capability.COMMIT, 'finish_offline_host': Capability.COMMIT,
})
_REGISTERED = {}


def _deny(code=ErrorCode.ADMISSION_DENIED):
    raise MemoryPatchError(code)


def _member(identity):
    value = sys.modules.get(identity[0])
    for piece in identity[1].split('.'):
        value = getattr(value, piece, None)
    return value


def _nested_code(parent, name):
    callbacks = [item for item in parent.__code__.co_consts if type(item) is CodeType and item.co_name == name]
    if len(callbacks) != 1:
        _deny(ErrorCode.INTEGRITY_FAILED)
    return callbacks[0]


def _captures(callback):
    return dict(zip(callback.__code__.co_freevars, (cell.cell_contents for cell in callback.__closure__ or ())))


def _producer_context():
    original_request = ContextVar('guardian_original_producer', default=None)

    def guardian_producer(original):
        """Enroll only fixed internal entry points, never a caller's mutation."""
        identity = original.__module__, original.__qualname__
        if identity not in _OPERATIONS or identity in _REGISTERED or original.__globals__ is not sys.modules[identity[0]].__dict__:
            _deny(ErrorCode.INTEGRITY_FAILED)
        signature = inspect.signature(original)

        @wraps(original)
        def enter(*args, **kwargs):
            owner = args[0] if args else kwargs.get(next(iter(signature.parameters)))
            runner = getattr(owner, 'runner', None)
            factory = getattr(runner, '_factory', None)
            if type(factory) is not LocalCoreRecordFactory or factory._guardian_store is None:
                return original(*args, **kwargs)
            binding = factory._guardian_binding
            if (binding is None or identity not in binding.routes
                    or transaction_active() or original_request.get() is not None):
                _deny()
            original_code, entry, callback, family, purpose, reads = binding.routes[identity]
            if (entry is not enter or _member(identity) is not enter or original.__code__ is not original_code
                    or owner is not binding.producer(family)):
                _deny()
            binding.check(runner)
            fields = signature.bind(*args, **kwargs).arguments
            principal = fields['principal']
            action = identity[1].rsplit('.', 1)[-1]
            warrant = None
            if family == 'job':
                action = fields['action']
                if type(action) is not str or action not in _JOB_PURPOSES:
                    _deny()
                purpose = _JOB_PURPOSES[action]
            elif family == 'warrant':
                warrant = fields.get('warrant', fields.get('parent', fields.get('current')))
            elif family == 'route':
                if action == '_authorize' and fields['exact'] is not True:
                    _deny()
            elif fields.get('native_capture') is not None:
                if binding.native is None or action != 'start_epoch':
                    _deny()
                callback = _nested_code(type(owner)._start_epoch_under_execution_gate, 'initialize')
            elif fields.get('authority_check') is not None:
                _deny()
            request = _Request(binding, callback, principal, purpose, family, action, warrant,
                               MappingProxyType(fields), reads)
            # Invoke the original entry point immediately without exporting a
            # token, accepting an alternate callback, or consulting the call stack.
            token = original_request.set(request)
            try:
                return original(*args, **kwargs)
            finally:
                original_request.reset(token)

        _REGISTERED[identity] = (original, original.__code__, enter)
        return enter

    def current():
        return original_request.get()

    return guardian_producer, current


guardian_producer, _current_original = _producer_context()


@dataclass(frozen=True, slots=True)
class _Request:
    binding: object
    callback: CodeType
    principal: object
    purpose: Capability
    family: str
    action: str
    warrant: object
    fields: MappingProxyType
    auxiliary_reads: frozenset


class GuardianBinding:
    def __init__(self, factory, runner, governor, ledger, *, route):
        from runtime.mission.governor import CoreDualGovernor, GovernorPolicy
        from runtime.mission.warrant import CoreWarrantLedger
        # Load the fixed job producer alongside the two existing Core services.
        from runtime.mission import jobs

        if (type(governor) is not CoreDualGovernor or type(ledger) is not CoreWarrantLedger
                or type(governor.policy) is not GovernorPolicy or type(runner) is not TransactionRunner):
            _deny()
        self.factory, self.connection, self.runner = factory, factory.db, runner
        self.governor, self.ledger = governor, ledger
        self.store, self.policy = factory._guardian_store, governor.policy
        self.governor_clock, self.ledger_clock = governor.clock, ledger.clock
        self.jobs = jobs
        self.route = route
        self.native = None if route is None else route.native_access
        if self.native is not None and not route._guardian_managed:
            _deny()
        if self.native is not None:
            from runtime.memory_patch.persistence._guardian_native import NativeProducers
            self.native_producers = NativeProducers(self.native)
        self.managed = False
        self.managed_objects = None
        self.liability = None
        self.route_functions = self.workspace = self.variant = self.journal = self.wrappers = None
        if route is not None:
            from runtime.mission.liability import CoreLiabilityLedger
            from runtime.mission.tools import SANDBOX, SYNTHETIC, CoreToolRoute

            if (type(route) is not CoreToolRoute or type(route.liability) is not CoreLiabilityLedger
                    or not (
                        route._guardian_managed and route.bound_variant is SANDBOX and route.policy_revision == 2
                        or route.bound_variant is SYNTHETIC and route.policy_revision == 3
                        and route.target_settlement is None and not route.sandbox_jobs)):
                _deny()
            self.managed = route._guardian_managed
            if self.managed:
                from runtime.mission._guardian_sandbox import graph_objects, require_target_graph
                require_target_graph(route)
                self.managed_objects = graph_objects(route)
            self.liability, self.journal = route.liability, route.journal
            self.workspace, self.variant = route.workspace, route.bound_variant
            self.route_functions = self._route_functions()
            self.wrappers = {
                'route': _nested_code(CoreToolRoute._legacy_run, 'checked'),
                'liability': _nested_code(CoreLiabilityLedger._run, 'guarded'),
                'native_route': _nested_code(CoreToolRoute._run, 'pure'),
            }
        self.checked_history = False
        self.check(runner)
        if (self.policy.failure_threshold, self.policy.cooldown_seconds,
                self.policy.recovery_successes, self.policy.max_clock_step_seconds) != (3, 30, 2, 120):
            _deny()
        routes = {}
        direct_changes = {}
        for identity, (family, purpose, nested, container) in _OPERATIONS.items():
            if family in ('route', 'liability') and route is None:
                continue
            original, code, wrapper = _REGISTERED[identity]
            if original.__name__ in _DIRECT_CHANGES:
                if route is not None:
                    continue
                direct_changes[original.__name__] = _nested_code(original, _DIRECT_CHANGES[original.__name__])
            if original.__name__ in _MANAGED_ENTRIES and not self.managed:
                continue
            parent = getattr(type(self.producer(family)), container) if container else original
            if original.__code__ is not code or _member(identity) is not wrapper:
                _deny(ErrorCode.INTEGRITY_FAILED)
            reads = _AUXILIARY_READS.get(original.__name__, ()) if family == 'route' else ()
            aux = frozenset(item for item in code.co_consts if type(item) is CodeType and item.co_name in reads)
            if self.managed and original.__name__ in ('_authorize', '_dispatch', '_reconcile'):
                aux |= {_nested_code(CoreToolRoute._probe_target, 'read_target')}
            if self.managed and original.__name__ == '_dispatch':
                self.release_check = _nested_code(original, 'release_check')
                # The outer release closure is never a database mutation.
                callbacks = {item.co_name: item for item in self.release_check.co_consts if type(item) is CodeType}
                aux |= {callbacks['check']}
                self.dispatch_writes = {callbacks['release']: 'release',
                                        _nested_code(original, 'record_sandbox_ack'): 'ack'}
            if self.managed and original.__name__ == '_reconcile':
                aux |= {_nested_code(original, 'read_managed')}
                nested = 'settle_managed'
            routes[identity] = (code, wrapper, _nested_code(parent, nested), family, purpose, aux)
        self.routes = MappingProxyType(routes)
        self.direct_changes = MappingProxyType(direct_changes)

    def producer(self, family):
        return {'warrant': self.ledger, 'route': self.route, 'liability': self.liability}.get(family, self.governor)

    def _route_functions(self):
        route = self.route
        return route.probe, route.executor, route.verifier, route.target_guard, route.clock

    def check(self, runner):
        factory, gov, ledger = self.factory, self.governor, self.ledger
        if (runner is not self.runner or runner._factory is not factory or runner._admission is not factory.core
                or factory._guardian_store is not self.store or factory.db is not self.connection
                or self.store.db is not self.connection or gov.runner is not runner or ledger.runner is not runner
                or gov.core is not factory.core or ledger.core is not factory.core or gov.policy is not self.policy
                or gov.clock is not self.governor_clock or ledger.clock is not self.ledger_clock
                or gov.policy.scope != self.store.identity.scope or ledger.scope != self.store.identity.scope
                or gov.policy.deployment_id != self.store.identity.deployment):
            _deny(ErrorCode.INTEGRITY_FAILED)
        route, liability, journal = self.route, self.liability, self.journal
        if route is not None and (
                route.journal is not journal or route.liability is not liability or route.core is not factory.core
                or route.runner is not runner or route.scope != self.store.identity.scope
                or liability.core is not factory.core or liability.runner is not runner or liability.scope != route.scope
                or journal.ledger is not ledger or journal.governor is not gov
                or route._guardian_managed is not self.managed or route.native_access is not self.native
                or not self.managed and (route.policy_revision != 3 or route.target_settlement is not None or route.sandbox_jobs)
                or route.workspace != self.workspace or route.bound_variant is not self.variant
                or any(current is not pinned for current, pinned in zip(self._route_functions(), self.route_functions))):
            _deny(ErrorCode.INTEGRITY_FAILED)
        if self.managed:
            from runtime.mission._guardian_sandbox import graph_objects
            if (route.policy_revision != 2 or not route.sandbox_jobs
                    or any(current is not pinned for current, pinned in
                           zip(graph_objects(route), self.managed_objects, strict=True))):
                _deny(ErrorCode.INTEGRITY_FAILED)

    def require_managed_dispatch(self, route, request, release):
        self.check(self.runner)
        current = _current_original()
        if (not self.managed or current is None or current.binding is not self or current.action != '_dispatch'
                or route is not self.route or transaction_active() or type(release) is not FunctionType
                or release.__code__ is not self.release_check):
            _deny()
        cells = _captures(release)
        if (cells.get('self') is not route or cells.get('prepared') is not request
                or cells.get('warrant') is not current.fields['warrant'] or cells.get('release_checks') != 0):
            _deny()

    def begin(self, runner, context, callback, attempt):
        self.check(runner)
        if (not transaction_active() or context.scope != self.store.identity.scope
                or type(attempt) is not int or attempt < 1):
            _deny()
        request = _current_original()
        writable = request is not None
        stage = None
        native_plan = None
        if self.native is not None and type(callback) is MethodType and (
                callback.__self__ is self.native and callback.__func__ is type(self.native).native_row):
            return GuardianAttempt(self, request, context, attempt, False, None)
        if request is None and self.native is not None:
            native_plan = self.native_producers.plan(context, callback)
            writable = native_plan is not None
        if request is not None:
            if (request.binding is not self or context.purpose is not request.purpose or type(callback) is not FunctionType):
                _deny()
            if request.family in ('route', 'liability'):
                if callback.__code__ is not self.wrappers[request.family]:
                    _deny()
                cells = _captures(callback)
                inner = cells.get('callback')
                owner = self.producer(request.family)
                principal = request.principal
                if (request.family == 'route' and self.native is not None and type(inner) is FunctionType
                        and inner.__code__ is self.wrappers['native_route']):
                    native_cells = _captures(inner)
                    if native_cells.get('access') is not self.native:
                        _deny()
                    capture = native_cells['capture']
                    self.native.require_capture(capture, request.purpose)
                    principal = capture.principal
                    inner = native_cells.get('callback')
                if (context.principal is not principal or cells.get('self', owner) is not owner or type(inner) is not FunctionType
                        or _captures(inner).get('self') is not owner):
                    _deny()
                writable = inner.__code__ is request.callback
                if self.managed and request.action == '_dispatch':
                    stage = self.dispatch_writes.get(inner.__code__)
                    writable = writable or stage is not None
                if not writable and inner.__code__ not in request.auxiliary_reads:
                    _deny()
            elif callback.__code__ is not request.callback or context.principal is not request.principal:
                _deny()
            if request.family == 'governor' and request.action in self.direct_changes:
                change = _captures(callback).get('change')
                if (type(change) is not FunctionType or change.__code__ is not self.direct_changes[request.action]
                        or _captures(change).get('self') is not self.governor
                        or _captures(change).get('admission') is not request.fields['admission']):
                    _deny()
        return GuardianAttempt(self, request, context, attempt, writable, stage, native_plan)

    def validate_history(self, view):
        from lab.archaioa.warrant import EffectWarrant
        from runtime.memory_patch.audit import domain_chain
        from runtime.mission import governor, warrant

        rows = view.scan(RecordKind.OPERATION, limit=1024)
        if len(rows) >= 1024:
            _deny(ErrorCode.QUOTA_EXCEEDED)
        governor_state = self.governor._load(view)
        if (self.managed and self.native is None and 'execution_capacity' in governor_state
                or self.route is not None and governor._DIRECT in governor_state):
            _deny(ErrorCode.INTEGRITY_FAILED)
        jobs = (view._history_read('JOB_ROWS', governor=self.governor) if self.managed
                else self.jobs._validated_job_rows(self.governor, view))
        heads = {}
        for row in sorted(jobs, key=lambda row: row['job']['version']):
            job = row['job']
            task = job['envelope']['task_id']
            prior = heads.get(task)
            if (job['version'] != (1 if prior is None else prior['version'] + 1)
                    or row['prior_digest'] != canonical_sha256(prior)):
                _deny(ErrorCode.INTEGRITY_FAILED)
            heads[task] = job
        ids = set()
        witnesses = set()
        effect_rows = []
        native_outboxes = set()
        receipts = view.scan(RecordKind.RECEIPT, limit=1024)
        if self.native is None and receipts:
            _deny(ErrorCode.INTEGRITY_FAILED)
        if self.native is not None:
            native_ops, native_audits, native_outboxes = self.native_producers.history(view, rows, receipts)
            ids.update(native_audits)
        else:
            native_ops = set()
        for row in rows:
            if row.record_id in native_ops:
                continue
            kind = row.payload.get('operation_kind')
            if kind in (governor.KIND, self.jobs.KIND):
                ids.add(self._audit_pair(view, row, kind))
            elif row.payload.get('schema') == warrant.KIND:
                root = EffectWarrant.from_dict(json.loads(canonical_json_bytes(row.payload['root'])))
                if row.record_id != self.ledger._key(root):
                    _deny(ErrorCode.INTEGRITY_FAILED)
                self.ledger._load(view, root)
                witness = view.get(RecordKind.APPROVAL, row.record_id)
                if (witness is None or witness.payload.get('schema') != 'aioa.warrant-owner-witness.v1'
                        or witness.payload.get('warrant_digest') != root.digest()
                        or set(witness.payload) != {'schema', 'warrant_digest', 'session_id', 'assignment_revision', 'revoked'}
                        or type(witness.payload['revoked']) is not bool
                        or witness.payload['revoked'] != (witness.revision > 1)):
                    _deny(ErrorCode.INTEGRITY_FAILED)
                witnesses.add(witness.record_id)
            else:
                effect_rows.append(row)
        effect_outboxes = self._validate_effect_history(view, effect_rows, ids) | native_outboxes
        if self.managed:
            from runtime.mission._guardian_sandbox import validate_history
            validate_history(view, self.route, rows, effect_rows, heads)
        approvals = view.scan(RecordKind.APPROVAL, limit=1024)
        outboxes = {row.record_id for row in view.scan(RecordKind.OUTBOX, limit=1024)}
        if (len(ids) != len(domain_chain(view)) or len(outboxes) != len(ids) + len(effect_outboxes)
                or not effect_outboxes <= outboxes
                or witnesses != {row.record_id for row in approvals}):
            _deny(ErrorCode.INTEGRITY_FAILED)
        count = self.connection.execute('SELECT count(*) FROM core_records_v1').fetchone()[0]
        if count != len(rows) + len(ids) + len(outboxes) + len(witnesses) + len(receipts):
            _deny(ErrorCode.INTEGRITY_FAILED)

    def _validate_effect_history(self, view, rows, ids):
        if not rows:
            return set()
        if self.route is None:
            _deny(ErrorCode.INTEGRITY_FAILED)
        from lab.archaioa.faults import classify_fault
        from lab.archaioa.warrant import EffectWarrant
        from runtime.mission import intent, liability, tools
        from runtime.mission import sandbox_bindings, target_projection

        route = self.route
        intents, joined_intents = set(), set()
        obligations, joined_obligations = set(), set()
        for row in rows:
            schema = row.payload.get('schema')
            if schema == (tools.MANAGED_SANDBOX_SESSION if self.managed else tools.EXACT_SESSION):
                session_id = row.payload['grant']['session_id']
                _, state, grant = route._session(view, session_id, active=False)
                if (row.record_id != route.session_key(session_id) or grant.policy_revision != route.policy_revision
                        or row.revision != (2 if state['revoked'] else 1)):
                    _deny(ErrorCode.INTEGRITY_FAILED)
            elif schema == (sandbox_bindings.BOUND_CONTEXT if self.managed else tools.EXACT_CONTEXT):
                warrant = EffectWarrant.from_dict(json.loads(canonical_json_bytes(row.payload['warrant'])))
                if row.record_id != route._context_key(warrant) or row.revision != 1:
                    _deny(ErrorCode.INTEGRITY_FAILED)
                _, _, _, trace = route._context(view, warrant)
                _, approval, active = self.ledger._load(view, warrant)
                retained, state = route.journal._load(view, warrant)
                if active != warrant or (retained is None) != (approval['consumption'] is None):
                    _deny(ErrorCode.INTEGRITY_FAILED)
                if retained is not None:
                    if (state['schema'] != intent.KIND or retained.record_id in joined_intents
                            or retained.revision != (1 if state['resolution'] is None else 2)):
                        _deny(ErrorCode.INTEGRITY_FAILED)
                    joined_intents.add(retained.record_id)
                    joined_obligations.add((trace.task_id, classify_fault(trace).liability_id))
                    if self.managed:
                        route.target_settlement.check_history_in_transaction(view, warrant, state)
            elif self.managed and schema == sandbox_bindings.BINDING_SCHEMA:
                key = sandbox_bindings.binding_key(route.scope, self.governor.policy.deployment_id,
                                                   route.workspace, row.payload['task_id'])
                if row.record_id != key:
                    _deny(ErrorCode.INTEGRITY_FAILED)
                sandbox_bindings.read_binding(view, route.scope, self.governor.policy.deployment_id,
                                              route.workspace, row.payload['task_id'])
                ids.add('sandbox-binding-audit-' + key)
            elif self.managed and schema in (target_projection.REGISTRATION, target_projection.REGISTERED_GENESIS,
                                           target_projection.REGISTERED_HEAD, target_projection.HISTORY):
                # The managed history validator joins these to one registered projection.
                continue
            elif schema == liability.KIND:
                task_id = row.payload['graph']['task_id']
                _, state = self.liability._load(view, task_id)
                if row.record_id != self.liability._key(task_id):
                    _deny(ErrorCode.INTEGRITY_FAILED)
                obligations.update((task_id, key) for key in state['entries'])
            elif schema == intent.KIND:
                intents.add(row.record_id)
            else:
                _deny(ErrorCode.INTEGRITY_FAILED)
        if intents != joined_intents or obligations != joined_obligations:
            _deny(ErrorCode.INTEGRITY_FAILED)
        return joined_intents

    @staticmethod
    def _audit_pair(view, row, kind):
        from runtime.memory_patch.audit import decode_audit
        from runtime.memory_patch.persistence.idempotency import OperationBinding
        from runtime.mission import governor

        current = kind == governor.KIND
        prefix = 'governor-' if current else 'job-'
        event_id, outbox_id = prefix + row.record_id, prefix + 'outbox-' + row.record_id
        binding = OperationBinding(row.record_id, kind, row.payload['payload_digest'])
        record = view.get(RecordKind.AUDIT, event_id)
        box = view.get(RecordKind.OUTBOX, outbox_id)
        if record is None or box is None or (row.revision, record.revision, box.revision) != (1, 1, 1):
            _deny(ErrorCode.INTEGRITY_FAILED)
        event = decode_audit(record)
        content = row.payload['outcome']['state' if current else 'job']
        expected = {'state': 'PENDING', 'event_id': event_id, 'event_digest': event.event_hash,
                    'operation_digest': canonical_sha256({'scope': view.context.scope.binding(), 'operation': binding}),
                    'proof_id': outbox_id, 'core_entry_hash': None}
        after = str(content['version']) if current else content['state']
        if (event.event_type != kind or event.resource_id != row.record_id or event.state_after != after
                or current and event.state_before != str(content['version'] - 1)
                or event.content_hashes != {'content': canonical_sha256(content), 'operation': binding.payload_digest}
                or box.payload != expected):
            _deny(ErrorCode.INTEGRITY_FAILED)
        return event_id


class GuardianAttempt:
    def __init__(self, binding, request, context, attempt, writable, stage, native_plan=None):
        self.binding, self.request, self.context, self.attempt = binding, request, context, attempt
        self.adapter = self.view = self.prepared = None
        self.first_changes = binding.connection.total_changes
        self.expected = {}
        self.writes = set()
        self.bundles = set()
        self.failed = False
        self.writable = writable
        self.requires_governor = False
        self.stage = stage
        self.native_plan = native_plan
        self.managed_bundle_keys = {}
        self._history_stamp = None
        self._history = {}
        self._rows = {}

    def attach(self, adapter, view):
        if (type(adapter) is not LocalCoreTransaction or self.adapter is not None or type(view) is not TransactionView
                or view._adapter is not adapter or view.context is not self.context):
            _deny(ErrorCode.TRANSACTION_FAILED)
        self.adapter, self.view = adapter, view
        if self.request is not None and self.request.family == 'warrant':
            key = self.binding.ledger._key(self.request.warrant)
            action = self.request.action
            if action != 'revoke':
                self.expected[RecordKind.OPERATION, key] = action != 'approve'
            if action in ('approve', 'revoke'):
                self.expected[RecordKind.APPROVAL, key] = action == 'revoke'
        if not self.binding.checked_history:
            self.binding.validate_history(view)
            self.binding.checked_history = True
        if self.native_plan is not None:
            self.expected.update(self.native_plan(view))
        if self.writable and self.request is not None and self.request.family in ('route', 'liability'):
            self._expect_effect_rows(view)

    def _expect_effect_rows(self, view):
        route, ledger, liability = self.binding.route, self.binding.ledger, self.binding.liability
        request = self.request
        fields, action = request.fields, request.action
        operation, approval, outbox = RecordKind.OPERATION, RecordKind.APPROVAL, RecordKind.OUTBOX
        target = route.target_settlement if self.binding.managed else None
        if self.stage is not None:
            self.expected[operation, target.head_key] = True
        elif action == 'prepare_sandbox_target':
            self.expected[operation, target.registration_key] = False
        elif action == 'adopt_sandbox_target':
            self.expected.update({(operation, target.registration_key): True,
                (operation, target.head_key): False, (operation, target.genesis_key): False,
                (operation, ledger._key(fields['warrant'])): True})
        elif action == 'bind_sandbox_job':
            from runtime.mission.sandbox_bindings import binding_key
            key = binding_key(route.scope, self.binding.governor.policy.deployment_id, route.workspace,
                              fields['envelope'].task_id)
            if view.get(operation, key) is None:
                self.expected.update({(operation, key): False, (RecordKind.AUDIT, 'sandbox-binding-audit-' + key): False,
                                      (outbox, 'sandbox-binding-proof-' + key): False})
        elif action == 'initialize':
            key = liability._key(fields['graph'].task_id)
            if view.get(operation, key) is None:
                self.expected[operation, key] = False
        elif action == 'escalate':
            _, state = liability._load(view, fields['task_id'])
            entry = state['entries'].get(fields['liability_id'])
            if entry is not None and entry['record']['status'] == 'OPEN':
                self.expected[operation, liability._key(fields['task_id'])] = True
        elif action == 'create_session':
            self.expected[operation, route.session_key(fields['grant'].session_id)] = False
        elif action == '_revoke_session':
            row, state, _ = route._session(view, fields['session_id'], active=False)
            if not state['revoked']:
                self.expected[operation, row.record_id] = True
        elif action == '_authorize':
            nonce = fields['nonce']
            key = ledger._nonce_key(nonce)
            self.expected.update({(operation, key): False, (approval, key): False,
                                  (operation, route._context_nonce_key(nonce)): False})
        elif action in ('_dispatch', '_reconcile'):
            warrant = fields['warrant']
            key = route.journal._key(warrant)
            retained = view.get(operation, key)
            if action == '_dispatch' and retained is None:
                self.expected.update({(operation, key): False, (outbox, key): False,
                                      (operation, ledger._key(warrant)): True,
                                      (operation, liability._key(warrant.task_id)): True})
                self.requires_governor = True
            elif action == '_reconcile' and retained is not None and retained.payload['resolution'] is None:
                self.expected.update({(operation, key): True, (outbox, key): True,
                                      (operation, liability._key(warrant.task_id)): True})
                self.requires_governor = True
            if target is not None and self.requires_governor:
                from runtime.mission import governor, jobs
                version = self.binding.governor._load(view)['version'] + 1
                self.managed_bundle_keys[governor.KIND] = self.binding.governor._key(version)
                self.expected[operation, target.head_key] = True
                if action == '_reconcile':
                    self.expected[operation, target.history_key(warrant)] = False
                    context, _, _, _ = route._context(view, warrant)
                    self.managed_bundle_keys[jobs.KIND] = jobs.key(self.binding.governor, warrant.task_id,
                                                                   context['job_version'] + 1)
        else:
            _deny()

    def check(self, adapter):
        binding, view = self.binding, self.view
        binding.check(binding.runner)
        if (type(adapter) is not LocalCoreTransaction or self.adapter is not adapter
                or adapter.factory is not binding.factory or binding.factory._guardian_attempt is not self
                or binding.factory._guardian_binding is not binding
                or adapter.context is not self.context or view is None or not view._active or view._adapter is not adapter
                or not binding.connection.in_transaction or _current_original() is not self.request):
            _deny(ErrorCode.TRANSACTION_FAILED)

    def expect_bundle(self, adapter, kind, key):
        from runtime.mission import governor

        self.check(adapter)
        family = None if self.request is None else self.request.family
        admitted_route = family == 'route' and self.requires_governor and (
            self.managed_bundle_keys.get(kind) == key if self.binding.managed else kind == governor.KIND)
        if (not self.writable or kind in self.bundles or not (admitted_route or (kind, family) in (
                (governor.KIND, 'governor'), (governor.KIND, 'job'), (self.binding.jobs.KIND, 'job'))
                or self.native_plan is not None and self.native_plan.governor_key == key and kind == governor.KIND)):
            self.failed = True
            _deny()
        prefix = 'governor-' if kind == governor.KIND else 'job-'
        self.expected.update({(RecordKind.OPERATION, key): False, (RecordKind.AUDIT, prefix + key): False,
                              (RecordKind.OUTBOX, prefix + 'outbox-' + key): False})
        self.bundles.add(kind)

    def _read_stamp(self):
        stamp = self.binding.connection.total_changes
        if self._history_stamp != stamp:
            self._history.clear()
            self._rows.clear()
            self._history_stamp = stamp
        return stamp

    def read_rows(self, adapter, kind, key, read):
        self.check(adapter)
        self._read_stamp()
        if key in self._rows:
            adapter._check(kind)
        else:
            self._rows[key] = read()
        return self._rows[key]

    def read_history(self, adapter, view, domain, governor, reader):
        self.check(adapter)
        if view is not self.view or governor is not None and governor is not self.binding.governor:
            _deny(ErrorCode.TRANSACTION_FAILED)
        stamp = self._read_stamp()
        if domain not in self._history:
            value = reader(view) if governor is None else reader(governor, view)
            self.check(adapter)
            if self.binding.connection.total_changes != stamp:
                _deny(ErrorCode.INTEGRITY_FAILED)
            self._history[domain] = value if governor is None else canonical_json_bytes(value)
        value = self._history[domain]
        return value if governor is None else json.loads(value)

    def write(self, adapter, record, *, replacing):
        self.check(adapter)
        key = record.kind, record.record_id
        if (not self.writable or self.prepared is not None or self.expected.get(key) is not replacing
                or key in self.writes or record.scope != self.context.scope or not replacing and record.revision != 1):
            self.failed = True
            _deny()
        self.writes.add(key)

    def prepare(self, adapter):
        from runtime.mission import governor

        self.check(adapter)
        if (self.failed or (self.expected.keys() != self.writes
                    and not (self.native_plan is not None and self.native_plan.readback and not self.writes))
                or self.requires_governor and self.bundles != (self.managed_bundle_keys.keys()
                    if self.binding.managed else {governor.KIND})
                or self.native_plan is not None and self.native_plan.governor_key is not None
                    and self.bundles != {governor.KIND}
                or self.binding.connection.total_changes != self.first_changes + len(self.writes)):
            _deny(ErrorCode.INTEGRITY_FAILED)
        if self.request is not None:
            if (self.request.family == 'job' and self.bundles and self.bundles != {governor.KIND, self.binding.jobs.KIND}
                    or (self.request.action == 'start_epoch' or self.request.action in self.binding.direct_changes)
                    and self.bundles != {governor.KIND}):
                _deny(ErrorCode.INTEGRITY_FAILED)
        if self.writes:
            self.binding.validate_history(self.view)
        self.binding.store.check_files()
        self.binding.store.check_schema()
        if self.native_plan is not None and self.native_plan.final_check is not None:
            self.native_plan.final_check(self.view)
        self.prepared = self.binding.connection.total_changes

    def invalidate(self):
        self.prepared = self.adapter = self.view = None
        self.expected.clear()
        self.writes.clear()
        self.bundles.clear()
        self.managed_bundle_keys.clear()
        self._history.clear()
        self._rows.clear()
