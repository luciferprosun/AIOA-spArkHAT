"""Joins for the protected policy-v2 sandbox job on the existing Core history."""

from hashlib import sha256
import json
import os
from threading import RLock

from lab.archaioa.outcome import Applied
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.core_admission import CoreAdmission
from runtime.memory_patch.persistence.ports import RecordKind, TransactionRunner
from runtime.mission.governor import KIND as GOVERNOR_KIND, CoreDualGovernor, ReservationRequest
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.jobs import load_job
from runtime.mission.liability import CoreLiabilityLedger
from runtime.mission.sandbox_bindings import TrustedSandboxBindingPolicy, read_binding
from runtime.mission.sandbox_contracts import SANDBOX, SandboxOperation, SandboxRegistry
from runtime.mission.sandbox_linux import LinuxSandboxBroker, TrustedSandboxConfig
from runtime.mission.target_projection import CoreTargetProjection
from runtime.mission.target_settlement import TargetBinding, TargetObservation, VerifiedTargetSettlement
from runtime.mission.tools import CoreToolRoute
from runtime.mission.warrant import CoreWarrantLedger, require

START = 'aioa.guardian-sandbox-start.v1'
SETTLEMENT = 'aioa.guardian-sandbox-settlement.v1'
_LOCK_TYPE = type(RLock())


def _originals(cls, names):
    return {name: (getattr(cls, name), getattr(cls, name).__code__) for name in names}


_BROKER_ORIGINALS = _originals(LinuxSandboxBroker, (
    'bind_route', 'require_route_binding', 'guardian_target_guard', 'guardian_target_roots',
    '_source_check', '_validate_config', 'require_capture', 'revalidate_capture',
    'capture_config', 'publish_binding', 'binding_for_operation', 'dispatch', '_run', 'verify',
))
_TARGET_ORIGINALS = _originals(CoreTargetProjection, (
    '_context', '_details', '_checked_details', '_save_head', '_require_sandbox_ack',
    '_prepare_adoption_in_transaction', 'adopt_existing_in_transaction', 'load',
    'start_in_transaction', 'before_release_in_transaction', 'record_ack_in_transaction',
    'apply_resolution_in_transaction', 'check_history_in_transaction',
))
_ROUTE_ORIGINALS = _originals(CoreToolRoute, (
    'dispatch', 'reconcile', '_run', '_legacy_run', '_probe_target', '_check', '_context',
    '_sandbox_record', '_sandbox_request', '_sandbox_request_value', '_read_sandbox_receipt',
))
_CORE_ORIGINALS = _originals(CoreAdmission, ('require', 'require_deployment_store'))
_RUNNER_ORIGINALS = _originals(TransactionRunner, ('run',))
_JOURNAL_ORIGINALS = _originals(CoreIntentJournal, ('_load', '_save', '_start_in_transaction', 'apply_resolution_in_transaction'))
_LIABILITY_ORIGINALS = _originals(CoreLiabilityLedger, ('record_unknown_in_transaction', 'apply_resolution_in_transaction'))
_GOVERNOR_ORIGINALS = _originals(CoreDualGovernor, ('_load', '_write', '_reserve_state', '_dispatch_state', '_unknown_state', '_settle_state'))
_LEDGER_ORIGINALS = _originals(CoreWarrantLedger, ('approve_in_transaction', 'require_active_in_transaction', 'consume_in_transaction'))


def _require_originals(instance, originals):
    for name, (function, code) in originals.items():
        method = getattr(instance, name)
        require(getattr(method, '__self__', None) is instance and getattr(method, '__func__', None) is function
                and function.__code__ is code, 'SANDBOX_ORIGINAL_PRODUCER_REQUIRED')


def target_binding(store, broker):
    policy = broker.binding_policy
    require(type(policy) is TrustedSandboxBindingPolicy and type(broker.config) is TrustedSandboxConfig
            and type(broker.config.registry) is SandboxRegistry, 'GUARDIAN_MANAGED_BINDING_REQUIRED')
    locators = tuple(sha256(os.fsencode(path)).hexdigest()
                     for path in (policy.source_repository, policy.base_root, policy.trusted_root))
    fingerprint = canonical_sha256(('guardian-sandbox-target', store.scope.binding(), store.deployment,
        store.generation, policy.workspace, policy.source_snapshot.digest, policy.recipe.digest, locators, policy.profile_digest))
    return TargetBinding(store.scope, policy.workspace, policy.workspace, 'core-' + store.generation, fingerprint)


def require_target_graph(route):
    broker, target = route.executor, route.target_settlement
    access = route.native_access
    if access is not None:
        from runtime.meta_hackathon.native_authority import NativeAuthorityFoundation, NativeCoreAccess

        require(type(access) is NativeCoreAccess and type(access.foundation) is NativeAuthorityFoundation
                and access.foundation.access is access and access.foundation.owner.foundation is access.foundation
                and access.foundation.spec.openrouter_coding and access.foundation.intent_journal is route.journal
                and access.foundation.liability is route.liability and access.foundation.runner is route.runner
                and getattr(access.foundation.owner, 'sandbox_route', route) is route,
                'GUARDIAN_MANAGED_BINDING_REQUIRED')
    require(type(broker) is LinuxSandboxBroker and type(target) is CoreTargetProjection
            and route.bound_variant is SANDBOX and route.policy_revision == 2 and route.sandbox_jobs
            and target.journal is route.journal and target.liability is route.liability
            and target.binding is route._target_descriptor and target.core is route.core
            and target.runner is route.runner and target.workspace is route.workspace
            and type(broker._guardian_target_lock) is _LOCK_TYPE
            and broker.config.registry is route.sandbox_registry
            and route.core._sandbox_binding_owner is broker
            and target.binding == target_binding(route.runner._factory._guardian_store.identity, broker),
            'GUARDIAN_MANAGED_BINDING_REQUIRED')
    _require_originals(broker, _BROKER_ORIGINALS)
    _require_originals(target, _TARGET_ORIGINALS)
    for service, originals in ((route, _ROUTE_ORIGINALS), (route.core, _CORE_ORIGINALS),
            (route.runner, _RUNNER_ORIGINALS), (route.journal, _JOURNAL_ORIGINALS),
            (route.liability, _LIABILITY_ORIGINALS), (route.journal.governor, _GOVERNOR_ORIGINALS),
            (route.journal.ledger, _LEDGER_ORIGINALS)):
        _require_originals(service, originals)
    for callback, name in ((route.probe, 'guardian_target_roots'), (route.target_guard, 'guardian_target_guard'),
                           (route.verifier, 'verify')):
        require(getattr(callback, '__self__', None) is broker
                and getattr(callback, '__func__', None) is _BROKER_ORIGINALS[name][0],
                'GUARDIAN_MANAGED_CALLBACK_REQUIRED')


def graph_objects(route):
    broker, target = route.executor, route.target_settlement
    return (broker, broker.binding_policy, broker.config, broker.config.registry, broker._guardian_target_lock,
            target, target.binding, route.workspace, route.journal, route.liability, route.journal.governor,
            route.journal.ledger, route.core, route.runner)


def _plain(value):
    return json.loads(canonical_json_bytes(value))


def _governor_row(tx, governor, version):
    row = tx.get(RecordKind.OPERATION, governor._key(version))
    require(row is not None and row.payload['operation_kind'] == GOVERNOR_KIND, 'MANAGED_GOVERNOR_HISTORY_REQUIRED')
    return row


def _record_ref(row):
    return {'id': row.record_id, 'digest': row.payload_digest}


def _retained_binding(tx, route, task):
    return read_binding(tx, route.scope, route.journal.governor.policy.deployment_id, route.workspace, task)


def _request_facts(warrant, context, operation):
    # The request codec has no I/O. Use the retained operation on reopen,
    # where there is intentionally no live broker capture or release authority.
    from runtime.mission.completion import TaskCompletionBinding
    from runtime.mission.sandbox_contracts import SandboxDispatchRequest

    parsed = SandboxOperation.parse(operation)
    payload = operation['payload']
    return SandboxDispatchRequest(parsed.operation_bytes, warrant.operation_hash, payload['task_id'],
        payload['step_id'], context['session_id'], context['grant_digest'], warrant.lease_epoch,
        warrant.digest(), warrant.decision_dependency_root.root_digest,
        canonical_sha256(ReservationRequest(**context['reservation'])),
        TaskCompletionBinding.parse(context['completion']).digest, warrant.nonce)


def _start_identity(tx, route, warrant, context, operation):
    config = _retained_binding(tx, route, warrant.task_id)
    return {'schema': START, 'intent_key': route.journal._key(warrant), 'task_id': warrant.task_id,
            'warrant_digest': warrant.digest(), 'context_digest': canonical_sha256(context),
            'request_digest': _request_facts(warrant, context, operation).digest,
            'job_config_digest': context['job_config_binding_digest'],
            'job_version': context['job_version'], 'claim_digest': canonical_sha256(context['job_claim']),
            'worker_id': context['job_claim']['worker_id'],
            'worker_session_id': config['provenance']['worker_session_id'],
            'worker_digest': route.executor.config.profile()['worker_sha256'],
            'capture_digest': config['config_digest']}


def start_facts(tx, route, warrant, context, operation, before):
    target_row, target = route.target_settlement.load(tx)
    predecessor = _governor_row(tx, route.journal.governor, before['version'])
    require(target['schema'] == 'aioa-core-target-registered-head.v1', 'SANDBOX_TARGET_ADOPTION_REQUIRED')
    return {**_start_identity(tx, route, warrant, context, operation), 'predecessor': _record_ref(predecessor),
            'target': {'id': target_row.record_id, 'revision': target_row.revision,
                       'generation': target['generation'], 'state_root': target['state_root'],
                       'resources_root': target['resources_root'], 'receipts_root': target['receipts_root'],
                       'digest': target_row.payload_digest}}


def _exact_correction(current, successor, predecessor, start, *, exact):
    # An absent circuit is the original effective CLOSED circuit for this provider.
    prior = predecessor['circuits'].get(SANDBOX.provider_id, {'state': 'CLOSED', 'failures': 0})
    charged = start['circuits'][SANDBOX.provider_id]
    if not exact or prior['state'] != 'CLOSED' or charged['state'] != 'CLOSED':
        return False
    require(canonical_sha256(current) == canonical_sha256(start)
            and charged['failures'] == prior['failures'] + 1, 'SANDBOX_START_CHARGE_INTEGRITY')
    successor['circuits'][SANDBOX.provider_id]['failures'] = prior['failures']
    return True


def _settlement_identity(intent_key, start_row, observation, corrected):
    return {'schema': SETTLEMENT, 'intent_key': intent_key, 'start': _record_ref(start_row),
            'target_observation': canonical_sha256(observation),
            'receipt_digest': observation.receipt_digest, 'corrected': corrected}


def settlement_facts(tx, route, warrant, before, state, observation):
    governor = route.journal.governor
    key = route.journal._key(warrant)
    starts = [row for row in tx.scan(RecordKind.OPERATION, limit=1024, operation_kind=GOVERNOR_KIND)
              if row.payload['outcome'].get('managed_effect', {}).get('intent_key') == key
              and row.payload['outcome']['managed_effect']['schema'] == START]
    require(len(starts) == 1, 'MANAGED_GOVERNOR_START_REQUIRED')
    start_row = starts[0]
    start = _plain(start_row.payload['outcome']['state'])
    predecessor = _governor_row(tx, governor, start['version'] - 1)
    head = _governor_row(tx, governor, before['version'])
    require(start_row.payload['outcome']['managed_effect']['predecessor'] == _record_ref(predecessor),
            'MANAGED_GOVERNOR_START_REQUIRED')
    corrected = _exact_correction(before, state, predecessor.payload['outcome']['state'], start,
                                  exact=_record_ref(head) == _record_ref(start_row))
    return _settlement_identity(key, start_row, observation, corrected)


def verify_target_receipt(route, warrant, operation, request, head_row, head):
    from runtime.mission.liability import Reconciliation

    resolution = route.verifier(operation, warrant, request=request)
    raw, receipt, _ = route._read_sandbox_receipt(operation, warrant, request)
    receipt_digest = sha256(raw).hexdigest()
    require(type(resolution) is Reconciliation and type(resolution.outcome) is Applied
            and resolution.receipt.digest == 'sha256:' + receipt_digest
            and clean_receipt(receipt), 'MANAGED_SANDBOX_RECEIPT_REQUIRED')
    acknowledgment = head['in_flight']['ack']
    require(acknowledgment is not None and acknowledgment['ack_digest'] == receipt_digest
            and acknowledgment['ack_id'] == resolution.receipt.evidence_id, 'MANAGED_SANDBOX_ACK_REQUIRED')
    root, resources = route.probe()
    require((root, resources) == (head['state_root'], head['resources_root']), 'SANDBOX_TARGET_CHANGED')
    binding = route.target_settlement.binding
    observation = TargetObservation(binding.scope, binding.workspace, binding.target_id, binding.incarnation,
        head_row.revision, head['generation'], warrant.operation_hash, root, root, resources,
        receipt_root(head['receipts_root'], request.digest, resolution), binding.guard_fingerprint,
        resolution.receipt.evidence_id, receipt_digest, resolution.readback.digest.removeprefix('sha256:'))
    return VerifiedTargetSettlement(resolution, observation)


def clean_receipt(receipt):
    flags = ('project_code_started', 'cgroup_populated_zero_directly_observed',
             'cgroup_absent_after_cleanup', 'unit_terminal_observed')
    return receipt.get('status') == 'READBACK_VERIFIED' and all(receipt.get(flag) is True for flag in flags)


def receipt_root(prior, request_digest, resolution):
    return canonical_sha256(('guardian-sandbox-receipts', prior, request_digest,
                             resolution.receipt.digest, resolution.readback.digest))


def _target_preimages(tx, route, effect_rows):
    from runtime.memory_patch.persistence.ports import StoredRecord
    from runtime.mission import target_projection as target

    projection = route.target_settlement
    selected = [row for row in effect_rows if row.payload.get('schema') in (
        target.REGISTRATION, target.REGISTERED_GENESIS, target.REGISTERED_HEAD, target.HISTORY)]
    if not selected:
        return {}, {}
    registration, state, prepared = projection._registration(tx)
    source = route.executor.binding_policy.source_snapshot
    require((prepared.state_root, prepared.resources_root, prepared.receipts_root) == (
        source.export_tree_sha256, source.digest, canonical_sha256(('sandbox-target-receipts', projection.binding.digest()))),
        'SANDBOX_TARGET_BASELINE_INTEGRITY')
    if state['state'] == 'PREPARED':
        require(selected == [registration], 'SANDBOX_TARGET_REGISTRATION_INTEGRITY')
        return {}, {}
    head, current, history = projection._details(tx)
    genesis_row = tx.get(RecordKind.OPERATION, projection.genesis_key)
    require({row.record_id for row in selected} == {registration.record_id, head.record_id,
        genesis_row.record_id} | {projection.history_key(_warrant(value['warrant'])) for value in history.values()},
        'SANDBOX_TARGET_HISTORY_INTEGRITY')
    genesis = _plain(genesis_row.payload)
    pre = dict(genesis, schema=target.REGISTERED_HEAD, generation=0, in_flight=None,
               genesis_digest=canonical_sha256(genesis), history_digest=canonical_sha256(genesis))
    preimages = {}
    revision = 1
    for generation in range(current['generation'] + 1):
        row = StoredRecord(RecordKind.OPERATION, head.record_id, route.scope, revision, pre)
        preimages[generation] = {'id': row.record_id, 'revision': revision, 'generation': generation,
            'state_root': pre['state_root'], 'resources_root': pre['resources_root'],
            'receipts_root': pre['receipts_root'], 'digest': row.payload_digest}
        if generation < current['generation']:
            item = next(value for value in history.values() if value['generation'] == generation + 1)
            observed = item['observation']
            pre.update(generation=generation + 1, state_root=observed['after_root'],
                resources_root=observed['resources_root'], receipts_root=observed['receipts_root'],
                target_revision=projection._revision(generation + 1), history_digest=canonical_sha256(item))
            revision = item['head_revision_after']
    return preimages, history


def _warrant(value):
    from lab.archaioa.warrant import EffectWarrant
    return EffectWarrant.from_dict(_plain(value))


def _start_delta(tx, route, warrant, context, intent, before, state, moment):
    from runtime.mission.job_contracts import JobClaim, JobEnvelope

    governor = route.journal.governor
    reservation = ReservationRequest(**context['reservation'])
    job = load_job(governor, tx, warrant.task_id, version=context['job_version'])
    claim, envelope = JobClaim(**job['claim']), JobEnvelope.parse(job['envelope'])
    prior_job = before['reservations'].get(job['reservation_id'])
    require(envelope.offline_host and prior_job is not None and prior_job['state'] == 'DISPATCHED'
            and prior_job['epoch'] == claim.governor_epoch == warrant.lease_epoch
            and job['last_now'] <= moment < min(claim.lease_until, envelope.deadline_at)
            and int(warrant.issued_at.timestamp()) <= moment < int(warrant.expires_at.timestamp())
            and not before['kill'] and reservation.request_id not in before['reservations']
            and reservation.provider_id == SANDBOX.provider_id, 'SANDBOX_START_JOB_INTEGRITY')
    governor._reserve_state(state, reservation, warrant.lease_epoch, moment)
    marker, _ = governor._dispatch_state(state, reservation.request_id, warrant.lease_epoch, moment)
    require(marker['dispatch_now'], 'SANDBOX_START_CHARGE_INTEGRITY')
    governor._unknown_state(state, reservation.request_id, warrant.lease_epoch,
                            canonical_sha256(intent['liability_id']), moment)


def validate_history(tx, route, rows, effect_rows, jobs):
    from runtime.mission.intent import KIND as INTENT_KIND
    from runtime.mission.liability import Reconciliation
    from runtime.mission.sandbox_bindings import BOUND_CONTEXT

    preimages, target_history = _target_preimages(tx, route, effect_rows)
    intents = {row.record_id: _plain(row.payload) for row in effect_rows if row.payload.get('schema') == INTENT_KIND}
    contexts = {}
    for row in effect_rows:
        if row.payload.get('schema') == BOUND_CONTEXT:
            context = _plain(row.payload)
            warrant = _warrant(context['warrant'])
            key = route.journal._key(warrant)
            require(key not in contexts, 'SANDBOX_INTENT_ALIAS')
            contexts[key] = (warrant, context)
    governor = route.journal.governor
    events = sorted((row for row in rows if row.payload.get('operation_kind') == GOVERNOR_KIND),
                    key=lambda row: row.payload['outcome']['state']['version'])
    before = governor._initial()
    starts, settlements = {}, set()
    previous_row = None
    for row in events:
        outcome = row.payload['outcome']
        current = _plain(outcome['state'])
        if 'managed_effect' in outcome:
            facts = _plain(outcome['managed_effect'])
            key = facts['intent_key']
            require(key in intents and key in contexts and previous_row is not None, 'SANDBOX_EFFECT_HISTORY_INTEGRITY')
            warrant, context = contexts[key]
            intent = intents[key]
            moment = current['last_now']
            governor._clock(before, moment)
            expected = _plain(before)
            if facts['schema'] == START:
                registered = preimages.get(facts['target']['generation'])
                require(key not in starts and registered is not None and facts == {
                    **_start_identity(tx, route, warrant, context, intent['operation']),
                    'target': registered, 'predecessor': _record_ref(previous_row)}, 'SANDBOX_START_HISTORY_INTEGRITY')
                _start_delta(tx, route, warrant, context, intent, before, expected, moment)
                starts[key] = (row, current, before, registered)
            else:
                require(facts['schema'] == SETTLEMENT and key in starts and key not in settlements
                        and intent['resolution'] is not None and not before['kill'], 'SANDBOX_SETTLEMENT_HISTORY_INTEGRITY')
                start_row, started, predecessor, target = starts[key]
                resolution = Reconciliation.from_dict(intent['resolution'])
                history = target_history[warrant.digest()]
                observation = TargetObservation(**{**history['observation'], 'scope': route.scope})
                job = jobs[warrant.task_id]
                require(job['state'] == 'DONE' and job['version'] == context['job_version'] + 1
                        and job['claim'] == context['job_claim'] and job['last_now'] == moment
                        and moment < min(job['claim']['lease_until'], job['envelope']['deadline_at'],
                                         int(warrant.expires_at.timestamp()))
                        and type(resolution.outcome) is Applied
                        and observation.generation == target['generation']
                        and observation.before_root == observation.after_root == target['state_root']
                        and observation.resources_root == target['resources_root']
                        and observation.expected_head_revision == target['revision'] + 3
                        and observation.receipts_root == receipt_root(target['receipts_root'],
                            start_row.payload['outcome']['managed_effect']['request_digest'], resolution),
                        'SANDBOX_SETTLEMENT_TARGET_JOB_INTEGRITY')
                governor._settle_state(expected, warrant.money_reservation_id, warrant.lease_epoch,
                                       canonical_sha256(resolution))
                corrected = _exact_correction(before, expected, predecessor, started,
                                              exact=_record_ref(previous_row) == _record_ref(start_row))
                governor._settle_state(expected, job['reservation_id'], warrant.lease_epoch, job['result_digest'])
                require(facts == _settlement_identity(key, start_row, observation, corrected),
                        'SANDBOX_SETTLEMENT_HISTORY_INTEGRITY')
                settlements.add(key)
            expected.update(version=before['version'] + 1, last_now=moment)
            require(expected == current, 'SANDBOX_GOVERNOR_DELTA_INTEGRITY')
        before, previous_row = current, row
    require(set(starts) == set(intents) and settlements == {key for key, value in intents.items()
            if value['resolution'] is not None} and len(settlements) == len(target_history), 'SANDBOX_EFFECT_HISTORY_INTEGRITY')
