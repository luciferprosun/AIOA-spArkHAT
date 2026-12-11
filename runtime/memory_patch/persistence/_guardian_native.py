"""Closed Native producer contracts for the managed Guardian deployment."""

from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
from types import CodeType, FunctionType

from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence._guardian_writes import _captures, _deny
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind

OP = RecordKind.OPERATION
BOX = RecordKind.OUTBOX
AUDIT = RecordKind.AUDIT
APPROVAL = RecordKind.APPROVAL
RECEIPT = RecordKind.RECEIPT


_ORIGINS = ContextVar('guardian_native_producers', default=())
_ORIGINALS = {}


def native_producer(original):
    """Mark the dynamic extent of an original, statically enrolled entry point."""
    @wraps(original)
    def enter(*args, **kwargs):
        token = _ORIGINS.set((*_ORIGINS.get(), enter))
        try:
            return original(*args, **kwargs)
        finally:
            _ORIGINS.reset(token)

    _ORIGINALS[enter] = original
    return enter


def _plain(value):
    import json
    from runtime.memory_patch.contracts.serialization import canonical_json_bytes

    return json.loads(canonical_json_bytes(value))


def _code(function, *path):
    code = function.__code__
    for name in path:
        candidates = [child for child in code.co_consts if type(child) is CodeType and child.co_name == name]
        if len(candidates) != 1:
            _deny()
        code = candidates[0]
    return code


def _pair(key, event, proof, *, replace=False):
    return {(OP, key): replace, (AUDIT, event): False, (BOX, proof): False}


def _versioned(tx, key, family, *, replace=False):
    row = tx.get(OP, key) if replace else None
    if replace and row is None:
        _deny()
    revision = 1 if row is None else row.revision + 1
    identity = canonical_sha256([key, revision])
    tail = 'proof' if family == 'coding' else 'outbox'
    return _pair(key, family + '-audit-' + identity, family + '-' + tail + '-' + identity, replace=replace)


@dataclass
class _Plan:
    expect: object
    readback: bool = False
    governor_key: str | None = None
    final_check: object = None
    transport_prepare: object = None
    transport_payload: object = None

    def __call__(self, tx):
        if self.transport_prepare is not None:
            expected, self.transport_payload, self.final_check = self.transport_prepare(tx)
            return expected
        return self.expect(tx)


class NativeProducers:
    def __init__(self, access):
        from runtime.meta_hackathon import github_write, native_tools
        from runtime.meta_hackathon.mission_service import MissionService
        from runtime.meta_hackathon.native_authority import NativeCapacityOwnerController
        from runtime.meta_hackathon.native_lineage import NativeLineageQualification
        from runtime.meta_hackathon.runtime_adapter import NativeMobileComposition
        from runtime.mission.coding_tasks import CoreCodingTasks
        from runtime.mission.git_publish import CoreRemoteGitRoute
        from runtime.mission.governor import CoreDualGovernor
        from runtime.mission.modular_coding_effects import CodingEffects
        from runtime.mission.openrouter_cpl import OpenRouterCodingCPL
        from runtime.mission.openrouter_handoff import OpenRouterHandoff
        from runtime.mission.patch_capsule import CorePatchCapsules
        from runtime.mission.rapid_coding import RapidCodingWorkspace
        from runtime.mission.repair_validation import CoreRepositoryMaterializer, _store_validation_evidence

        from runtime.service_guard.service import CoreServiceGuard

        self.access = access
        self.owner = access.foundation.owner
        self.tasks_wrapper = _code(CoreCodingTasks._run, 'pure')
        self.settlement_wrapper = _code(MissionService._run, 'guarded')
        rules = (
            (NativeMobileComposition._record_initial_admission, ('record',), 'initial', Capability.COMMIT),
            (NativeMobileComposition._renew_foundation, ('record',), 'renew', Capability.COMMIT),
            (NativeCapacityOwnerController.dispatch, ('approve',), 'capacity_approve', Capability.OWNER_APPROVAL),
            (NativeLineageQualification.record, ('save',), 'lineage_qualification', Capability.COMMIT),
            (CoreDualGovernor.apply_execution_capacity, ('apply',), 'capacity_apply', Capability.COMMIT),
            (CoreCodingTasks._request, ('create',), 'task_create', Capability.MANAGE),
            (CoreCodingTasks._transition, ('change',), 'task_transition', Capability.COMMIT),
            (RapidCodingWorkspace._claim, ('reserve',), 'task_claim', Capability.COMMIT),
            (CoreRepositoryMaterializer.materialize, ('save',), 'materialize', Capability.COMMIT),
            (_store_validation_evidence, ('save',), 'validation', Capability.COMMIT),
            (CorePatchCapsules.prepare, ('save',), 'capsule', Capability.COMMIT),
            (CodingEffects.approve, ('approve_exact',), 'cpl_approve', Capability.OWNER_APPROVAL),
            (CodingEffects.dispatch, ('consume',), 'coding_consume', Capability.COMMIT),
            (OpenRouterCodingCPL.run, ('admit_stage', 'admit'), 'cpl_start', Capability.COMMIT),
            (OpenRouterCodingCPL.run, ('save',), 'cpl_settle', Capability.COMMIT),
            (native_tools._perform_read, ('reserve',), 'read_reserve', Capability.COMMIT),
            (native_tools._perform_read, ('complete',), 'read_complete', Capability.COMMIT),
            (native_tools._record_timeout, ('failed',), 'read_fail', Capability.COMMIT),
            (github_write._propose, ('reserve',), 'github_reserve', Capability.COMMIT),
            (github_write._save, ('mutation',), 'github_update', Capability.COMMIT),
            (github_write._consume_budget, ('reserve',), 'github_count', Capability.COMMIT),
            (OpenRouterHandoff.retain, ('save',), 'artifact', Capability.COMMIT),
            (CoreServiceGuard.dispatch_registered_remote_git, ('start',), 'remote_start', Capability.COMMIT),
            (CoreRemoteGitRoute.begin_step, ('start',), 'remote_step', Capability.COMMIT),
            (CoreRemoteGitRoute.record_credential_scope, ('save',), 'remote_scope', Capability.COMMIT),
            (CoreRemoteGitRoute._complete_remote, ('save',), 'remote_complete', Capability.COMMIT),
        )
        from runtime.mobile_gateway.protected_transport import _commit as commit_transport

        self.transport_entry = commit_transport
        self.transport_code = _code(_ORIGINALS[commit_transport], 'save')
        self.rules = {_code(_ORIGINALS[function], *path): (name, purpose, function, _ORIGINALS[function].__globals__)
                      for function, path, name, purpose in rules}

    def plan(self, context, callback):
        if type(callback) is not FunctionType:
            return None
        owner, f = self.owner, self.access.foundation
        tasks = getattr(owner, 'coding_tasks', None)
        wrapped = callback.__code__ is self.tasks_wrapper
        if wrapped:
            captures = _captures(callback)
            capture = captures['capture']
            self.access.require_capture(capture, context.purpose)
            if (captures['self'] is not tasks or capture.principal is not context.principal
                    or captures['owned'] is not None):
                _deny()
            callback = captures['callback']
        if callback.__code__ is self.settlement_wrapper:
            captures = _captures(callback)
            capture = captures['capture']
            self.access.require_capture(capture, context.purpose)
            if (captures['foundation'] is not f or capture.principal is not context.principal
                    or capture.work_handle is None or capture.work_handle.kind != 'GITHUB_SETTLEMENT'):
                _deny()
            callback = captures['callback']
        if type(callback) is FunctionType and callback.__code__ is self.transport_code:
            from runtime.mobile_gateway.protected_transport import producer_plan

            if (self.transport_entry not in _ORIGINS.get()
                    or callback.__globals__ is not _ORIGINALS[self.transport_entry].__globals__):
                _deny()
            return _Plan(None, transport_prepare=producer_plan(self.access, context, _captures(callback)))
        if type(callback) is not FunctionType or callback.__code__ not in self.rules:
            return None
        name, purpose, entry, namespace = self.rules[callback.__code__]
        if callback.__globals__ is not namespace or context.purpose is not purpose or entry not in _ORIGINS.get():
            _deny()
        cells = _captures(callback)
        enrollment = f.managed_python
        task = enrollment.task
        ledger, journal = f.ledger, f.intent_journal

        def mobile(key, *, replace=False, readback=False):
            return _Plan(lambda tx: _versioned(tx, key, 'mobile', replace=replace), readback)

        def ledger_rows(*warrants):
            return {(kind, ledger._key(w)): False for w in warrants for kind in (OP, APPROVAL)}

        if name == 'initial' and cells['self'] is owner:
            return mobile('mobile-operator-' + owner.instance_id)
        if name == 'renew' and cells['self'] is owner:
            return _Plan(lambda tx: _versioned(tx, 'mobile-operator-' + owner.instance_id, 'mobile', replace=True)
                         | _versioned(tx, cells['identity'], 'mobile'))
        if name == 'capacity_approve' and cells['self'] is f.controller:
            pending = cells['pending']
            host = cells['host']
            if f.controller._pending.get(host.fence.request_id) is not pending:
                _deny()
            return _Plan(lambda _tx: ledger_rows(pending.warrant))
        if name == 'lineage_qualification' and cells.get('f') is f:
            from runtime.meta_hackathon.native_authority import NativeAccessUse

            capture = cells['capture']
            owner_capture = cells['owner_capture']
            self.access.require_capture(capture, purpose)
            self.access.require_capture(owner_capture, Capability.OWNER_APPROVAL)
            if (capture.use is not NativeAccessUse.CONTROL or owner_capture.use is not NativeAccessUse.CONTROL
                    or capture.principal is not context.principal
                    or cells['self'] is not f.lineage_qualification):
                _deny()
            expected = {(OP, ledger._key(cells['warrant'])): True}
            for row, _operation, audit, proof in cells['bundles']:
                expected.update({(row.kind, row.record_id): False, (AUDIT, audit): False, (BOX, proof): False})
            return _Plan(lambda _tx: expected, final_check=cells['final_check'])
        if name == 'capacity_apply':
            host = cells['host_capture']
            if host.foundation is not f or cells['self'] is not f.governor:
                _deny()
            warrant = cells['warrant']
            plan = _Plan(lambda _tx: {(OP, ledger._key(warrant)): True})
            plan.governor_key = f.governor._key(cells['review'].to_dict()['expected_version'] + 1)
            return plan
        task_key = None if tasks is None else tasks._key(task.task_id)
        if name == 'task_create' and wrapped and cells['self'] is tasks and cells['task'] == task:
            return _Plan(lambda tx: _versioned(tx, task_key, 'coding'), readback=True)
        if (name == 'task_transition' and wrapped and cells['self'] is tasks and cells['task_id'] == task.task_id
                and cells['state'] == 'REVIEW_REQUIRED' and cells['expected'] == ('RUNNING',)):
            return _Plan(lambda tx: _versioned(tx, task_key, 'coding', replace=True))
        if name == 'task_claim' and wrapped:
            workspace = cells['self']
            if workspace.tasks is not tasks or workspace.enrollment is not enrollment or workspace.task != task:
                _deny()
            key, payload = workspace._start_marker()
            if key != cells['key'] or payload != cells['payload']:
                _deny()
            return _Plan(lambda tx: _versioned(tx, task_key, 'coding', replace=True)
                         | _pair(key, 'rapid-coding-audit-' + key, 'rapid-coding-proof-' + key), readback=True)
        if name in ('validation', 'materialize'):
            data, key = cells['data'], cells['key']
            if data.get('guardian_managed') is not True or data.get('qualified_worker') is not True:
                _deny()
            if name == 'validation':
                from runtime.mission.repair_validation import _CoreValidationSession

                if _CoreValidationSession.run not in _ORIGINS.get():
                    _deny()
                step = cells['step']
                warrant = step.arguments['warrant']
                if (step.route is not owner.sandbox_route or step.principal is not context.principal
                        or data.get('warrant_digest') != warrant.digest()):
                    _deny()
                if (cells['journal'] is not journal or data['schema'] != 'aioa.trusted-validation.v1'
                        or key != canonical_sha256([data['schema'], warrant.digest()])):
                    _deny()
                return _Plan(lambda _tx: _pair(key, 'validation-audit-' + key, 'validation-proof-' + key),
                             readback=True)
            run = owner._native_coding.runs.get(task.task_id)
            if (run is None or run.producer.materializer is not cells['self'] or data['task_digest'] != task.digest
                    or key != canonical_sha256(['aioa.materialization.v1', data['patchset_sha256']])):
                _deny()
            return _Plan(lambda _tx: _pair(key, 'materialize-audit-' + key, 'materialize-outbox-' + key))
        if name == 'capsule' and cells['self'] is tasks.capsules:
            from runtime.mission.patch_capsule import KIND
            from runtime.mission.rapid_coding import RapidCodingWorkspace

            if RapidCodingWorkspace._finalize not in _ORIGINS.get():
                _deny()

            capsule = cells['capsule']
            if capsule.task_id != task.task_id or capsule.task_digest != task.digest:
                _deny()
            key = canonical_sha256([KIND, capsule.digest])
            return _Plan(lambda _tx: _pair(key, 'capsule-audit-' + key, 'capsule-outbox-' + key), readback=True)
        if name in ('cpl_approve', 'coding_consume', 'cpl_start', 'cpl_settle'):
            return self._coding_plan(name, context, cells, wrapped)
        if name in ('read_reserve', 'read_complete', 'read_fail') and cells['host'] is owner:
            binding = cells['binding']
            key = cells['key']
            if key != 'native-tool-read-' + binding['request_id'] or binding['operation'] != 'github.code_context':
                _deny()
            return mobile(key, replace=name != 'read_reserve', readback=name != 'read_complete')
        if name == 'github_reserve' and cells['host'] is owner and cells['coding'] is True:
            key = 'native-github-' + cells['operation_id']
            source = 'native-github-source-' + cells['value']['chat_request_id']
            count = 'github-request-count-' + cells['operation_id']
            return _Plan(lambda tx: _versioned(tx, source, 'mobile') | _versioned(tx, key, 'mobile')
                         | {(OP, count): False}, readback=True)
        if name == 'github_update' and cells['host'] is owner:
            from runtime.meta_hackathon import github_write

            if (cells['data'].get('openrouter_proposal_input') is None
                    or not any(entry in _ORIGINS.get() for entry in (
                        github_write._propose, github_write._dispatch, github_write._worker, github_write._owner_reconcile))):
                _deny()
            return mobile('native-github-' + cells['operation_id'], replace=True)
        if name in ('remote_start', 'remote_step', 'remote_scope', 'remote_complete'):
            return self._remote_plan(name, cells)
        if name == 'artifact' and cells['self'] is owner.openrouter_handoff:
            key = cells['key']
            if key != 'openrouter-coding-artifact-' + cells['packet']['statement']['turn_id']:
                _deny()
            return _Plan(lambda _tx: {(OP, key): False})
        if name == 'github_count' and cells['host'] is owner:
            from runtime.meta_hackathon import github_write

            if not any(entry in _ORIGINS.get() for entry in (github_write._propose, github_write._worker)):
                _deny()
            key = cells['key']
            if key != 'github-request-count-' + cells['window']['operation_id']:
                _deny()
            return _Plan(lambda _tx: {(OP, key): True})
        _deny()

    def _remote_plan(self, name, cells):
        import threading
        from runtime.mission.git_publish import CoreRemoteGitRoute, RemoteGitPlan

        host, f = self.owner, self.access.foundation
        route = cells['route'] if name == 'remote_start' else cells['self']
        warrant = cells['warrant']
        # LIVE remains bound to the admitted create-only profile until a distinct
        # selected actuator has been qualified and installed in this host graph.
        if (type(route) is not CoreRemoteGitRoute or route.journal is not f.intent_journal
                or route.identity is not host.identity or route.mode != 'LIVE'
                or type(route.plan) is not RemoteGitPlan or not route.plan.aioa_repository
                or route.plan.openrouter_read_context_sha256 is None):
            _deny()
        operation_id = route.plan.operation_id
        worker_id = 'github-' + operation_id
        lifecycle = f.lifecycle
        current = getattr(lifecycle._boundary, 'settlement_handle', None)
        with lifecycle.lock:
            handle = lifecycle._handles.get(worker_id) if current is None else current.parent
            if (handle is None or handle.producer is not host or handle.task_id != worker_id
                    or handle.kind != 'GITHUB_PENDING'
                    or (current or handle).thread is not threading.current_thread()
                    or handle.context[0]['warrant'] != warrant
                    or (current is not None and (current.kind != 'GITHUB_SETTLEMENT' or name != 'remote_complete'))):
                _deny()
        journal, ledger = f.intent_journal, f.ledger
        key = journal._key(warrant)
        plan = _Plan(None, readback=True)

        def expect(tx):
            row = tx.get(OP, 'native-github-' + operation_id)
            if (row is None or row.payload['state'] not in ('GITHUB_RUNNING', 'GITHUB_RECONCILING')
                    or _plain(row.payload['plan']) != route.plan.payload()
                    or _plain(row.payload['warrant']) != warrant.to_dict()
                    or row.payload['review_digest'] != canonical_sha256(row.payload['operation'])):
                _deny()
            existing = tx.get(OP, key)
            if name == 'remote_start':
                if existing is not None:
                    return {}
                plan.governor_key = f.governor._key(f.governor._load(tx)['version'] + 1)
                return {(OP, key): False, (BOX, key): False, (OP, ledger._key(warrant)): True}
            if existing is None:
                _deny()
            if name == 'remote_step':
                step = cells['key']
                if not step.startswith('github-step-' + operation_id + '-'):
                    _deny()
                return _versioned(tx, step, 'github') if tx.get(OP, step) is None else {}
            if name == 'remote_scope':
                scope = 'github-auth-' + operation_id
                return _versioned(tx, scope, 'github', replace=tx.get(OP, scope) is not None)
            if existing.payload['resolution'] is not None:
                return {}
            result = 'github-result-' + operation_id
            writes = _versioned(tx, result, 'github', replace=tx.get(OP, result) is not None)
            if cells['terminal']:
                for step in route.plan.steps(route.base, route.tree):
                    writes.update(_versioned(tx, 'github-step-' + operation_id + '-' + step, 'github', replace=True))
                writes.update({(OP, key): True, (BOX, key): True})
                plan.governor_key = f.governor._key(f.governor._load(tx)['version'] + 1)
            return writes

        plan.expect = expect
        return plan

    def _coding_plan(self, name, context, cells, wrapped):
        from runtime.mission.openrouter_cpl import OpenRouterCodingCPL

        host, f = self.owner, self.access.foundation
        handoff = host.openrouter_handoff
        if handoff is None:
            _deny()
        effects = handoff.chat.coding_effects
        formal = effects.formal_cpl
        ledger, journal = f.ledger, f.intent_journal
        warrant = cells['warrant']
        if name == 'cpl_approve' and wrapped and cells['self'] is effects and cells['governor'] is f.governor:
            return _Plan(lambda _tx: {(kind, ledger._key(item)): False
                         for item in (warrant, cells['cpl_binding'][0]) for kind in (OP, APPROVAL)})
        if name == 'coding_consume' and cells['self'] is effects and not cells['saving']:
            if effects.active != warrant.digest():
                _deny()
            return _Plan(lambda _tx: {(OP, ledger._key(warrant)): True})
        if (name not in ('cpl_start', 'cpl_settle') or not wrapped or type(formal) is not OpenRouterCodingCPL
                or cells.get('journal') is not journal or formal.active_binding is None
                or formal.active_binding[0] != warrant or formal.active_binding[1] != cells['operation']):
            _deny()
        key = journal._key(warrant)
        if name == 'cpl_start' and cells['started']:
            return None
        settling = name == 'cpl_settle'
        writes = {(OP, key): settling, (BOX, key): settling}
        if settling:
            writes[RECEIPT, formal._key(warrant)] = False
        else:
            writes[OP, ledger._key(warrant)] = True
        plan = _Plan(lambda _tx: writes)

        def expect(tx):
            plan.governor_key = f.governor._key(f.governor._load(tx)['version'] + 1)
            return writes

        plan.expect = expect
        return plan

    def history(self, tx, rows, receipts):
        from lab.archaioa.warrant import EffectWarrant
        from runtime.meta_hackathon import github_write
        from runtime.meta_hackathon.native_lineage import OPERATION, SCHEMAS, _audit_terms, _read_join
        from runtime.mission import coding_tasks, intent, repair_validation, warrant as warrant_module
        from runtime.mission.openrouter_cpl import OpenRouterCodingCPL, _SCHEMA as CPL_SCHEMA
        from runtime.mission.rapid_coding import _START_SCHEMA
        from runtime.mobile_gateway.service import SCHEMA as MOBILE_SCHEMA
        from runtime.mobile_gateway.wire import verify

        owner, f = self.owner, self.access.foundation
        task = f.managed_python.task
        joined, audits, intent_boxes = set(), set(), set()
        index = {row.record_id: row for row in rows}
        warrants = {}
        consumed_qualification = set()
        for row in rows:
            if row.payload.get('schema') == warrant_module.KIND:
                root = EffectWarrant.from_dict(_plain(row.payload['root']))
                warrants[root.digest()] = root
                if root.operation_class == OPERATION and row.payload['consumption'] is not None:
                    consumed_qualification.add(row.record_id)
        receipt_index = {row.record_id: row for row in receipts}
        from runtime.mobile_gateway.protected_transport import TransportHistoryBinding, history as transport_history

        binding = TransportHistoryBinding(owner.instance_id, owner.source, f.spec.digest,
                                          owner.identity.audience, owner.origin, owner.identity.spki)
        transport_rows, observed_receipts = transport_history(binding, f.governor.policy, tx, rows, receipts, audits)
        lineage_ops = {row.record_id for row in rows if row.payload.get('schema') in
                       (SCHEMAS['device'], SCHEMAS['session'], SCHEMAS['enrollment'], SCHEMAS['grant'])}
        lineage_joined = set()
        lineage_warrants = set()
        for receipt in receipts:
            if receipt.payload.get('schema') != SCHEMAS['receipt']:
                continue
            lineage = _read_join(tx, receipt, f.ledger, owner)
            for item in (*lineage, receipt):
                binding, event, proof = _audit_terms(item)
                self._audit(tx, audits, item.record_id, event, proof, binding, item.payload_digest,
                            None, item.payload['schema'])
            lineage_joined.update(item.record_id for item in lineage)
            lineage_warrants.add(lineage[-1].payload['warrant_key'])
            observed_receipts.add(receipt.record_id)
        if lineage_joined != lineage_ops or lineage_warrants != consumed_qualification:
            _deny()
        for row in rows:
            data, key = row.payload, row.record_id
            schema = data.get('schema')
            if key in lineage_joined or key in transport_rows:
                pass
            elif schema == MOBILE_SCHEMA:
                state = data['state']
                if key == 'mobile-operator-' + owner.instance_id:
                    if state != 'MOBILE_OPERATOR_ADMISSION' or (data['source_sha'], data['capsule_digest']) != owner.source:
                        _deny()
                elif key.startswith('mobile-operator-renew-'):
                    if state != 'MOBILE_OPERATOR_RENEW_AUTHENTICATED' or row.revision != 1:
                        _deny()
                elif key.startswith('native-tool-read-'):
                    if (state not in ('TOOL_READ_PENDING', 'TOOL_READ_VERIFIED') or
                            data['binding']['operation'] != 'github.code_context'
                            or key != 'native-tool-read-' + data['binding']['request_id']):
                        _deny()
                    if state == 'TOOL_READ_VERIFIED':
                        result = _plain(data['result'])
                        verify(owner.identity.spki, result['signature'], result['receipt'])
                        if result['receipt']['data_sha256'] != canonical_sha256(result['data']):
                            _deny()
                elif key.startswith('native-github-'):
                    if state not in ('GITHUB_SOURCE_BINDING', 'GITHUB_PROPOSAL_READING',
                                     'GITHUB_PROPOSED', 'GITHUB_PROPOSAL_FAILED', 'GITHUB_APPROVAL_PENDING',
                                     'GITHUB_APPROVED', 'GITHUB_RUNNING', 'GITHUB_RECONCILING', 'GITHUB_UNKNOWN',
                                     'GITHUB_VERIFIED'):
                        _deny()
                    if 'plan' in data:
                        github_write._decode(_plain(data))
                        if data['review_digest'] != canonical_sha256(data['operation']):
                            _deny()
                else:
                    _deny()
                self._versioned_history(tx, row, 'mobile', audits)
            elif schema == 'aioa.github-session-request-count.v1':
                operation_id = data['operation_id']
                operation = index.get('native-github-' + operation_id)
                if operation is None or key != 'github-request-count-' + operation_id or row.revision != data['used'] + 1:
                    _deny()
                github_write._count_payload(row, _plain(operation.payload['request_window']))
            elif schema == coding_tasks.KIND:
                _, _, retained_task = coding_tasks.decode_coding_task_row(row, task.task_id, owner.identity.spki)
                if retained_task != task:
                    _deny()
                self._versioned_history(tx, row, 'coding', audits)
            elif schema in (_START_SCHEMA, 'aioa.materialization.v1', 'aioa.trusted-validation.v1'):
                if row.revision != 1:
                    _deny()
                if schema == _START_SCHEMA:
                    if key != canonical_sha256([schema, task.run_id]) or data['task_digest'] != task.digest:
                        _deny()
                    prefix, proof = 'rapid-coding', 'rapid-coding-proof-'
                    binding = OperationBinding.bind(prefix + '-' + key, 'RAPID_CODING_STARTED',
                                                    {'record_digest': row.payload_digest})
                    state = 'STARTED'
                else:
                    from runtime.mission.jobs import load_job

                    warrant = EffectWarrant.from_dict(_plain(data['warrant']))
                    _, retained = f.intent_journal._load(tx, warrant)
                    job = load_job(f.governor, tx, warrant.task_id)
                    if (job is None or job['state'] != 'DONE' or retained is None or retained['resolution'] is None
                            or data['guardian_managed'] is not True or data['qualified_worker'] is not True
                            or data['warrant_digest'] != warrant.digest()
                            or retained['resolution']['receipt']['digest'] != 'sha256:' + data['evidence_digest']):
                        _deny()
                    if schema == 'aioa.materialization.v1':
                        repair_validation.read_materialization_evidence(tx, data['patchset_sha256'])
                        if data['task_digest'] != task.digest:
                            _deny()
                        prefix, proof, state = 'materialize', 'materialize-outbox-', 'MATERIALIZED'
                        binding = OperationBinding.bind(prefix + '-' + key, 'CODING_MATERIALIZATION',
                                                        {'record_digest': row.payload_digest})
                    else:
                        repair_validation.read_validation_evidence(tx, row)
                        prefix, proof, state = 'validation', 'validation-proof-', data['status']
                        binding = repair_validation._validation_evidence_binding(row)
                self._audit(tx, audits, key, prefix + '-audit-' + key, proof + key, binding,
                            row.payload_digest, None, state)
            elif getattr(data.get('receipt'), 'get', lambda *_: None)('schema') == 'aioa.patch-review-receipt.v1':
                capsule = owner.coding_tasks.capsules._decode(row)
                if row.revision != 1 or capsule.task_digest != task.digest or capsule.task_id != task.task_id:
                    _deny()
                binding = OperationBinding.bind('capsule-' + key, 'PATCH_REVIEW_READY', {'capsule_digest': capsule.digest})
                self._audit(tx, audits, key, 'capsule-audit-' + key, 'capsule-outbox-' + key, binding,
                            row.payload_digest, None, 'REVIEW_REQUIRED')
            elif key.startswith('openrouter-coding-artifact-'):
                statement = data['statement']
                verify(owner.identity.spki, data['signature'], _plain(statement))
                warrant = EffectWarrant.from_dict(_plain(statement['formal_cpl']['decision']['warrant']))
                proof = receipt_index.get(OpenRouterCodingCPL._key(warrant))
                if (row.revision != 1 or key != 'openrouter-coding-artifact-' + statement['turn_id']
                        or statement['core_instance_id'] != owner.instance_id or proof is None
                        or proof.payload != statement['formal_cpl']
                        or statement['evidence']['managed_enrollment_sha256'] != f.managed_python.digest
                        or proof.payload['decision']['candidate']['evidence_sha256'] != canonical_sha256(statement['evidence'])
                        or proof.payload['decision']['candidate']['candidate_sha256'] != statement['evidence']['candidate_sha256']):
                    _deny()
            elif key.startswith(('github-step-', 'github-auth-', 'github-result-')):
                operation_id = key.split('-')[2]
                proposal = index.get('native-github-' + operation_id)
                if proposal is None or 'warrant' not in proposal.payload or proposal.payload['warrant'] is None:
                    _deny()
                plan, _ = github_write._decode(_plain(proposal.payload))
                self._versioned_history(tx, row, 'github', audits, plan_digest=plan.digest)
            elif schema in (intent.NATIVE_CPL_KIND, intent.REMOTE_ZERO_KIND):
                warrant = warrants.get(data['warrant_digest'])
                if warrant is None:
                    _deny()
                stored, state = f.intent_journal._load(tx, warrant)
                box = tx.get(BOX, key)
                resolution = state['resolution']
                revision = 1 if resolution is None else 2
                if (stored.record_id != key or row.revision != revision or box is None or box.revision != revision
                        or box.payload != {'state': 'HELD' if resolution is None else 'PENDING',
                                           'intent_digest': canonical_sha256(state)}):
                    _deny()
                if schema == intent.REMOTE_ZERO_KIND:
                    operation_id = data['operation']['payload']['plan']['operation_id']
                    proposal = index.get('native-github-' + operation_id)
                    if (proposal is None or _plain(proposal.payload.get('warrant')) != warrant.to_dict()
                            or proposal.payload.get('operation') != data['operation']):
                        _deny()
                    if resolution is not None:
                        saved = index.get('github-result-' + operation_id)
                        plan, _ = github_write._decode(_plain(proposal.payload))
                        if saved is None:
                            _deny()
                        packet = github_write._verify_native_result(owner, _plain(proposal.payload), plan, operation_id, saved)
                        if resolution['receipt']['digest'] != 'sha256:' + canonical_sha256(packet):
                            _deny()
                elif resolution is not None:
                    receipt_key = OpenRouterCodingCPL._key(warrant)
                    packet = receipt_index.get(receipt_key)
                    if packet is None or packet.revision != 1:
                        _deny()
                    decision = packet.payload['decision']
                    verify(owner.identity.spki, packet.payload['signature'], _plain(decision))
                    if (decision['schema'] != CPL_SCHEMA or decision['settlement'] != data['resolution']
                            or decision['candidate']['warrant_digest'] != warrant.digest()
                            or decision['candidate']['task_sha256'] != task.digest
                            or decision['candidate']['core_instance_id'] != owner.instance_id):
                        _deny()
                    observed_receipts.add(receipt_key)
                intent_boxes.add(key)
            else:
                continue
            joined.add(key)
        github_write.retained_in_transaction(tx)
        if observed_receipts != receipt_index.keys():
            _deny()
        return joined, audits, intent_boxes

    def _versioned_history(self, tx, row, family, audits, *, plan_digest=None):
        from runtime.memory_patch.audit import decode_audit

        owner = self.owner
        before = None
        for revision in range(1, row.revision + 1):
            identity = canonical_sha256([row.record_id, revision])
            event_id = family + '-audit-' + identity
            audit = tx.get(AUDIT, event_id)
            if audit is None:
                _deny()
            event = decode_audit(audit)
            content = event.content_hashes['content']
            fields = {'record_digest': content}
            if family == 'mobile':
                fields.update(source_sha=owner.source[0], capsule_digest=owner.source[1],
                              owner_scope_digest=owner.mobile.owner_scope_digest, audience=owner.identity.audience)
                current = row.payload['state']
            elif family == 'github':
                fields['plan_digest'] = plan_digest
                current = row.payload['state']
            else:
                from runtime.memory_patch.persistence.ports import StoredRecord

                data = _plain(row.payload)
                data['receipts'] = data['receipts'][:revision]
                current = data['receipts'][-1]['receipt']['state']
                if content != StoredRecord(OP, row.record_id, row.scope, revision, data).payload_digest:
                    _deny()
            after = current if family == 'coding' or revision == row.revision else event.state_after
            if revision == row.revision and content != row.payload_digest:
                _deny()
            operation, label, tail = {
                'mobile': ('mobile-op-', 'MOBILE_TRANSPORT_RECORD', '-outbox-'),
                'coding': ('coding-', 'CODING_INTAKE', '-proof-'),
                'github': ('github-op-', 'GITHUB_CORE_RECORD', '-outbox-'),
            }[family]
            binding = OperationBinding.bind(operation + identity, label, fields)
            proof = family + tail + identity
            self._audit(tx, audits, row.record_id, event_id, proof, binding, content, before, after)
            before = after

    @staticmethod
    def _audit(tx, audits, key, event_id, proof, binding, digest, before, after):
        from runtime.memory_patch.audit import decode_audit

        audit, box = tx.get(AUDIT, event_id), tx.get(BOX, proof)
        if audit is None or box is None or audit.revision != 1 or box.revision != 1 or event_id in audits:
            _deny()
        event = decode_audit(audit)
        if (event.event_type != binding.operation_kind or event.resource_id != key
                or event.resource_type != 'memory_patch_domain' or event.state_before != before
                or event.state_after != after or event.content_hashes != {'content': digest, 'operation': binding.payload_digest}
                or box.payload != {'state': 'PENDING', 'event_id': event_id, 'event_digest': event.event_hash,
                    'operation_digest': canonical_sha256({'scope': tx.context.scope.binding(), 'operation': binding}),
                    'proof_id': proof, 'core_entry_hash': None}):
            _deny()
        audits.add(event_id)
