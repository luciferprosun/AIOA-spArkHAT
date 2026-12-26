"""Offline G4 journal on the native transaction port; no executor or live wiring.

START atomically consumes the warrant, reserves both budget dimensions and
persists the exact intent plus outbox. START is pessimistically UNKNOWN even
when the host crashes before sending. Redelivery never grants another step.
A host-owned independent verifier is required to publish a known outcome.
Serializable transactions and scoped revision CAS are adapter requirements;
there is no atomic database/target transaction or distributed exactly-once claim.
"""
import json
import re

from lab.archaioa.outcome import NotApplied, Unknown
from lab.archaioa.warrant import EffectWarrant

from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
)
from runtime.memory_patch.persistence.ports import (
    RecordKind,
    StoredRecord,
    TransactionContext,
)
from runtime.mission.governor import CoreDualGovernor, ReservationRequest
from runtime.mission.liability import Reconciliation
from runtime.mission.warrant import CoreWarrantLedger, require

KIND = 'aioa-effect-intent-v1'
LOCAL_ZERO_KIND = 'aioa-effect-intent-local-zero-v2'
REMOTE_ZERO_KIND = 'aioa-effect-intent-github-zero-v1'
WORKER_KIND = 'aioa-effect-intent-paid-worker-v1'
NATIVE_CPL_KIND = 'aioa-effect-intent-native-openrouter-cpl-v1'
INTENT_KINDS = (KIND, LOCAL_ZERO_KIND, REMOTE_ZERO_KIND, WORKER_KIND, NATIVE_CPL_KIND)


def _worker_no_post(tx, warrant, intent, resolution, signer):
    if not (intent['schema'] == WORKER_KIND and type(resolution.outcome) is NotApplied
            and resolution.receipt.evidence_id == 'coding-no-post'):
        return False
    from runtime.mobile_gateway.wire import verify

    ref = canonical_sha256(warrant.digest())
    row = tx.get(RecordKind.RECEIPT, 'worker-no-post-' + ref)
    require(signer is not None and row is not None and intent['operation']['payload']['scope'] == 'LIVE'
            and tx.get(RecordKind.RECEIPT, 'worker-' + ref) is None, 'WORKER_NO_POST_UNPROVEN')
    row.verify()
    proof = json.loads(canonical_json_bytes(row.payload['proof']))
    require(proof == {
        'schema': 'aioa.coding-model-no-post.v1',
        'warrant_digest': warrant.digest(),
        'operation_hash': warrant.operation_hash,
        'reservation_digest': intent['reservation'],
        'worker_session_id': intent['operation']['payload']['worker_session_id'],
    } and resolution.receipt.digest == 'sha256:' + canonical_sha256(proof),
        'WORKER_NO_POST_UNPROVEN')
    verify(signer, row.payload['signature'], proof)
    return True


class CoreIntentJournal:
    def __init__(self, ledger, governor, *, verifier=None, worker_no_post_signer=None):
        require(type(ledger) is CoreWarrantLedger and type(governor) is CoreDualGovernor
                and ledger.core is governor.core and ledger.runner is governor.runner
                and ledger.scope == governor.policy.scope
                and (verifier is None or callable(verifier)), 'INVALID_INTENT_BINDINGS')
        self.ledger, self.governor, self.verifier = ledger, governor, verifier
        self._worker_no_post_signer = worker_no_post_signer

    def _key(self, warrant):
        require(type(warrant) is EffectWarrant, 'INVALID_INTENT_WARRANT')
        return canonical_sha256((KIND, self.ledger.scope, warrant.task_id, warrant.operation_hash))

    def _run(self, principal, purpose, callback):
        self.ledger.core.require(principal, purpose, scope=self.ledger.scope)
        return self.ledger.runner.run(TransactionContext(principal, purpose), callback)

    def _load(self, tx, warrant):
        return self._verify_intent(tx, warrant)

    def _read_snapshot(self, tx, warrants):
        """Verify a bounded READ batch with a single complete history in this transaction."""
        require(self.governor.policy.deployment_id == 'question-read'
                and self.ledger.scope == tx.context.scope and 0 <= len(warrants) <= 3,
                'INVALID_INTENT_BINDINGS')
        self.ledger.core.require(tx.context.principal, tx.context.purpose, scope=self.ledger.scope)
        state = self.governor._load(tx)
        records = []
        for warrant in warrants:
            require(warrant.operation_class == 'READ', 'INVALID_INTENT_WARRANT')
            self.ledger.require_active_in_transaction(tx, warrant, consumed=True)
            _, item = self._verify_intent(tx, warrant, state)
            require(item is not None and item['schema'] == LOCAL_ZERO_KIND, 'INTENT_BINDING')
            records.append(item)
        return state, records

    def _verify_intent(self, tx, warrant, snapshot=None):
        row = tx.get(RecordKind.OPERATION, self._key(warrant))
        if row is None:
            return None, None
        state = json.loads(canonical_json_bytes(row.payload))
        require(set(state) == {'schema', 'warrant_digest', 'operation', 'reservation',
                               'epoch', 'outcome', 'liability_id', 'resolution'}
                and state['schema'] in INTENT_KINDS and state['warrant_digest'] == warrant.digest(),
                'INTENT_BINDING')
        require('sha256:' + canonical_sha256(state['operation']) == warrant.operation_hash
                and type(state['epoch']) is int and state['epoch'] == warrant.lease_epoch
                and state['liability_id'] == 'intent-' + row.record_id, 'INTENT_INTEGRITY')
        variant = state['outcome'].get('contract_type')
        if variant == 'Unknown':
            require(Unknown.from_dict(state['outcome']).liability_id == state['liability_id']
                    and state['resolution'] is None, 'INTENT_INTEGRITY')
            reservation_state = 'UNKNOWN'
        else:
            require(variant in ('Applied', 'NotApplied') and state['resolution'] is not None,
                    'INTENT_INTEGRITY')
            resolution = Reconciliation.from_dict(state['resolution'])
            require(resolution.operation_digest == warrant.operation_hash
                    and resolution.outcome.to_dict() == state['outcome'], 'INTENT_INTEGRITY')
            reservation_state = ('RELEASED' if _worker_no_post(tx, warrant, state, resolution, self._worker_no_post_signer)
                                 else 'COMMITTED')
        outbox = tx.get(RecordKind.OUTBOX, self._key(warrant))
        require(outbox is not None and set(outbox.payload) == {'state', 'intent_digest'}
                and outbox.payload['state'] in ('HELD', 'PENDING', 'DELIVERED')
                and outbox.payload['intent_digest'] == canonical_sha256(state)
                and (outbox.payload['state'] == 'HELD') == (variant == 'Unknown'),
                'INTENT_OUTBOX_INTEGRITY')
        _, approval, active = self.ledger._load(tx, warrant)
        require(active == warrant and approval['consumption'] == self.ledger._receipt(warrant),
                'INTENT_WARRANT_INTEGRITY')
        if snapshot is None:
            snapshot = self.governor._load(tx)
        reservation = snapshot['reservations'].get(
            warrant.risk_reservation_id if state['schema'] in (LOCAL_ZERO_KIND,REMOTE_ZERO_KIND) else warrant.money_reservation_id)
        require(reservation is not None and reservation['binding_digest'] == state['reservation']
                and reservation['request_digest'] == canonical_sha256(state['operation'])
                and reservation['task_id'] == warrant.task_id
                and reservation['epoch'] == state['epoch']
                and reservation['state'] == reservation_state
                and reservation['evidence_digest'] == canonical_sha256(
                    state['liability_id'] if variant == 'Unknown' else resolution),
                'INTENT_RESERVATION_INTEGRITY')
        return row, state

    def _save(self, tx, warrant, state, row=None):
        key = self._key(warrant)
        record = StoredRecord(RecordKind.OPERATION, key, self.ledger.scope,
                              row.revision + 1 if row else 1, state)
        outbox = tx.get(RecordKind.OUTBOX, key)
        box = StoredRecord(RecordKind.OUTBOX, key, self.ledger.scope,
                           outbox.revision + 1 if outbox else 1,
                           {'state': 'HELD' if state['resolution'] is None else 'PENDING',
                            'intent_digest': canonical_sha256(state)})
        if row is None:
            tx.insert(record); tx.insert(box)
        else:
            tx.replace(record, expected_revision=row.revision)
            tx.replace(box, expected_revision=outbox.revision)

    @staticmethod
    def _public(state):
        return {'outcome': state['outcome'], 'liability_id': state['liability_id'],
                'authority': 'NONE', 'grants_replay': False}

    def start(self, principal, warrant, operation, reservation):
        return self._run(principal, Capability.COMMIT,
                         lambda tx: self.start_in_transaction(tx, warrant, operation, reservation))

    def start_in_transaction(self, tx, warrant, operation, reservation):
        """One fixture step marker, never authority to WRITE_LOCAL/EXEC_LOCAL.

        This initial adapter supports a single paired money/risk reservation ID.
        Separate reservation ledgers require a new reviewed atomic adapter.
        money_nano is interpreted in the warrant's currency; risk units require
        the trusted host's calibrated policy. This is not a live risk adapter.
        The trusted host supplies freshly verified target revision/fingerprint/DDR.
        """
        return self._start_in_transaction(tx, warrant, operation, reservation, local_zero=False)

    def start_local_zero(self, principal, warrant, operation, reservation):
        """Versioned USD0/risk-only START on this journal, not a second ledger.

        Host supplies the exact refreshed operation. Only the first acknowledged
        transaction returns local_step_now. It is never stored or replayed.
        """
        return self._run(principal, Capability.COMMIT, lambda tx:
            self._start_in_transaction(tx, warrant, operation, reservation, local_zero=True))

    def start_remote_zero(self, principal, warrant, operation, reservation):
        """Versioned remote START, with the same owner-wide UNKNOWN barrier.

        This marker alone is not a registered executor. Only the first ACK may
        release a separately validated Native remote route through ServiceGuard.
        """
        return self._run(principal,Capability.COMMIT,lambda tx:
            self._start_in_transaction(tx,warrant,operation,reservation,local_zero=False,remote_zero=True))

    def start_paid_worker(self, principal, warrant, operation, reservation):
        """Acknowledge a single signed-off, bounded model call on this journal."""
        return self._run(principal, Capability.COMMIT, lambda tx:
            self._start_in_transaction(tx, warrant, operation, reservation, local_zero=False, worker=True))

    def _start_in_transaction(self, tx, warrant, operation, reservation, *, local_zero, remote_zero=False,
                              worker=False, managed_effect=None, native_cpl=None, read_producer=None, read_review=None,
                              session_search=None):
        require(type(local_zero) is bool and type(remote_zero) is bool and not (local_zero and remote_zero),'INVALID_INTENT_VARIANT')
        zero=local_zero or remote_zero
        schema=REMOTE_ZERO_KIND if remote_zero else LOCAL_ZERO_KIND if local_zero else KIND
        marker_key='remote_step_now' if remote_zero else 'local_step_now' if local_zero else 'fixture_step_now'
        if worker:
            require(not zero, 'INVALID_INTENT_VARIANT')
            schema, marker_key = WORKER_KIND, 'worker_step_now'
        if native_cpl is not None:
            from runtime.mission.openrouter_cpl import OpenRouterCodingCPL

            require(not zero and not worker and managed_effect is None
                    and type(native_cpl) is OpenRouterCodingCPL, 'INVALID_INTENT_VARIANT')
            native_cpl.require_start(self, warrant, operation, reservation)
            schema, marker_key = NATIVE_CPL_KIND, 'native_cpl_step_now'
        principal = tx.context.principal
        require(tx.context.purpose is Capability.COMMIT, 'INVALID_INTENT_CONTEXT')
        self.ledger.core.require(principal, Capability.COMMIT, scope=self.ledger.scope)
        require(type(warrant) is EffectWarrant, 'INVALID_INTENT_WARRANT')
        require(type(operation) is dict and len(canonical_json_bytes(operation)) <= (65536 if zero else 4096),
                'INVALID_INTENT')
        operation = json.loads(canonical_json_bytes(operation))
        require(set(operation) == {'operation_class', 'target_fingerprint',
                                   'expected_target_revision', 'payload'}
                and operation['operation_class'] == warrant.operation_class
                and operation['target_fingerprint'] == warrant.target_fingerprint
                and operation['expected_target_revision'] == warrant.expected_target_revision
                and 'sha256:' + canonical_sha256(operation) == warrant.operation_hash,
                'INTENT_BINDING')
        require(type(reservation) is ReservationRequest
                and reservation.request_id == warrant.risk_reservation_id
                and reservation.task_id == warrant.task_id
                and reservation.request_digest == canonical_sha256(operation)
                and reservation.risk_units > 0, 'RESERVATION_BINDING')
        read_snapshot = None
        if read_producer is not None or (type(operation['payload']) is dict
                                         and operation['payload'].get('producer') == 'aioa.question.read.v1'):
            from runtime.mission.modular_read import ReadHost, Review, SCHEMA
            require(local_zero and managed_effect is None and warrant.operation_class == 'READ'
                    and type(read_producer) is ReadHost and read_producer.journal is self
                    and getattr(self, '_read_producer', None) is read_producer
                    and operation['payload']['producer'] == SCHEMA and type(read_review) is Review
                    and read_review.warrant == warrant and read_review.reservation == reservation
                    and read_review.operation == canonical_json_bytes(operation), 'READ_PRODUCER_REQUIRED')
            # This verified the same immutable transaction snapshot. Between
            # here and the epoch check only the validated READ data is inspected.
            checked = read_producer._verify(tx, read_review)
            if session_search is not None:
                read_snapshot = checked
        if worker:
            from runtime.mission.qualified_worker import verify_worker_operation
            verify_worker_operation(operation, warrant, reservation, principal)
        if zero:
            collaboration_remote = False
            if remote_zero:
                from runtime.mission.git_publish import (
                    ARTIFACT_OPERATION_SCHEMA, COLLABORATION_OPERATION_CLASS, COLLABORATION_OPERATION_SCHEMA,
                )

                from runtime.mission.selected_publication import (
                    OPERATION_CLASS as selected_class, QUALIFICATION_REQUIRED, require_review_operation,
                )

                if warrant.operation_class == selected_class:
                    require_review_operation(operation, session_id=principal.actor_session_id, epoch=warrant.lease_epoch)
                    # Qualification is a distinct source/host-bound actuator admission. A review payload grants none.
                    require(False, QUALIFICATION_REQUIRED)
                classes = ('GITHUB_CREATE_COMMIT_PR_V1', COLLABORATION_OPERATION_CLASS)
                collaboration_remote = warrant.operation_class == COLLABORATION_OPERATION_CLASS
            else:
                classes = ('READ', 'WORKSPACE_WRITE', 'SANDBOX_EXEC', 'DEPENDENCY_INSTALL', 'GIT_COMMIT',
                           'GIT_PUSH', 'GITHUB_DRAFT_PR', 'PORTABLE_RELEASE_ELASTIC_IP', 'PORTABLE_REARM_DEMO_V1')
            require(warrant.operation_class in classes
                    and warrant.money_reservation_id == 'NONE'
                    and warrant.authority_scope.monetary_ceiling.amount == 0
                    and reservation.money_nano == 0, 'LOCAL_ZERO_CONTRACT')
            payload = operation['payload']
            portable = not remote_zero and warrant.operation_class in ('PORTABLE_RELEASE_ELASTIC_IP', 'PORTABLE_REARM_DEMO_V1')
            if portable or collaboration_remote:
                require(warrant.authority_scope.monetary_ceiling.currency == 'USD', 'LOCAL_ZERO_USD_REQUIRED')
            native_v3 = (not remote_zero and not portable
                         and payload.get('schema') == 'aioa.local-operation.v3')
            artifact_remote = remote_zero and payload.get('schema') == ARTIFACT_OPERATION_SCHEMA
            expected_schema = (COLLABORATION_OPERATION_SCHEMA if collaboration_remote else
                               ARTIFACT_OPERATION_SCHEMA if artifact_remote else
                               'aioa.github-remote-operation.v1' if remote_zero else
                               'aioa.portable-rearm-operation.v1' if warrant.operation_class == 'PORTABLE_REARM_DEMO_V1' else
                               'aioa.portable-operation.v1' if portable else
                               'aioa.local-operation.v3' if native_v3 else 'aioa.local-operation.v2')
            require(payload.get('schema') == expected_schema
                    and payload.get('principal_session_id', payload.get('session_id')) == principal.actor_session_id
                    and payload.get('policy_epoch') == warrant.lease_epoch, 'LOCAL_ZERO_BINDING')
            if native_v3:
                physical = ('repository_dev', 'repository_inode',
                            'ref_directory_dev', 'ref_directory_inode')
                require(warrant.operation_class == 'GIT_COMMIT'
                        and all(type(payload.get(name)) is int and payload[name] > 0
                                for name in physical)
                        and type(payload.get('device_id')) is str
                        and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', payload['device_id'])
                        and type(payload.get('ref')) is str
                        and re.fullmatch(r'refs/heads/[A-Za-z0-9][A-Za-z0-9/_-]{0,127}', payload['ref'])
                        and '//' not in payload['ref'] and not payload['ref'].endswith('/')
                        and payload.get('old_oid') == '0' * 40
                        and type(payload.get('new_oid')) is str
                        and re.fullmatch(r'[a-f0-9]{40}', payload['new_oid'])
                        and payload.get('new_oid') == payload.get('commit_sha'),
                        'LOCAL_ZERO_PHYSICAL_BINDING')
            if collaboration_remote:
                from runtime.mission.github_collaboration import validate_collaboration_operation

                validate_collaboration_operation(operation, principal.actor_session_id, warrant.lease_epoch)
                require(reservation.risk_units == 1, 'GITHUB_RESOURCE_BINDING')
            elif remote_zero:
                from runtime.mission.git_publish import (
                    AIOA_GITHUB_APP_ID, AIOA_GITHUB_INSTALLATION_ID, AIOA_REPOSITORY_ID, REPOSITORY,
                    ARTIFACT_FIXTURE_REPOSITORY, ARTIFACT_FIXTURE_REPOSITORY_ID, DEMO_REPOSITORY_ID,
                )

                repository_id = ARTIFACT_FIXTURE_REPOSITORY_ID if artifact_remote else DEMO_REPOSITORY_ID
                if not artifact_remote and payload.get('repository_id') == AIOA_REPOSITORY_ID:
                    plan = payload.get('plan')
                    require(payload.get('mode') == 'LIVE' and type(plan) is dict
                            and plan.get('repository') == REPOSITORY
                            and plan.get('repository_id') == AIOA_REPOSITORY_ID
                            and plan.get('app_id') == AIOA_GITHUB_APP_ID
                            and plan.get('installation_id') == AIOA_GITHUB_INSTALLATION_ID
                            and type(plan.get('operation_id')) is str
                            and re.fullmatch('[a-f0-9]{32}', plan['operation_id'])
                            and plan.get('branch') == 'aioa/demo-' + plan['operation_id']
                            and plan.get('base_ref') == 'main'
                            and plan.get('draft') is True and plan.get('force') is False
                            and plan.get('merge') is False, 'GITHUB_REPOSITORY_DENIED')
                    repository_id = AIOA_REPOSITORY_ID
                require(type(payload.get('repository_id')) is int and payload['repository_id'] == repository_id,
                        'GITHUB_REPOSITORY_DENIED')
                if artifact_remote:
                    plan = payload.get('plan')
                    require(payload.get('mode') == 'OFFLINE_FIXTURE' and type(plan) is dict
                            and plan.get('schema') == 'aioa.github-artifact-plan.v1' and plan.get('scope') == 'TEST'
                            and plan.get('repository') == ARTIFACT_FIXTURE_REPOSITORY
                            and plan.get('repository_id') == repository_id,
                            'GITHUB_ARTIFACT_FIXTURE_REQUIRED')
        else:
            require(reservation.request_id == warrant.money_reservation_id
                    and 0 < reservation.money_nano <= warrant.authority_scope.monetary_ceiling.amount * 10**9,
                    'RESERVATION_BINDING')
        gov = self.governor
        gov._require(principal, Capability.COMMIT)
        require(reservation.model_id in principal.model_binding_ids, 'MODEL_BINDING_DENIED')
        now = gov._now()
        before = gov._load(tx) if read_snapshot is None else read_snapshot
        gov._epoch(before, warrant.lease_epoch)
        row, existing = self._verify_intent(tx, warrant, read_snapshot)
        if row is not None:
            require(existing['operation'] == operation
                    and existing['reservation'] == canonical_sha256(reservation), 'INTENT_BINDING')
            require(existing['schema'] == schema, 'INTENT_BINDING')
            return {marker_key: False, **self._public(existing)}
        self.ledger._check(warrant)
        # Conservative owner-wide barrier: revised intent/nonce cannot bypass
        # an unresolved send. A new effect requires independent resolution.
        # UNKNOWN budget holds remain authoritative even if an older intent's
        # resolution marker is malformed. No new START until reconciliation.
        require(not any(entry['state'] == 'UNKNOWN'
                        for entry in before['reservations'].values()), 'UNRESOLVED_INTENT')
        if session_search is not None and payload.get('brave_month') is None:
            from runtime.mission.owner_session_risk import pending_operations
            rows = pending_operations(gov, tx)
        else:
            rows = tx.scan(RecordKind.OPERATION, limit=1024)
        require(len(rows) < 1024, 'INTENT_HISTORY_QUOTA')
        require(not any(r.payload.get('schema') in INTENT_KINDS and r.payload.get('resolution') is None
                        for r in rows), 'UNRESOLVED_INTENT')
        if read_producer is not None and payload['brave_month'] is not None:
            # START is the durable monthly debit. Include unresolved reservations after restart.
            prior = (r.payload['operation']['payload'] for r in rows if r.payload.get('schema') == LOCAL_ZERO_KIND)
            used = sum(p.get('producer') == SCHEMA and p.get('brave_month') == payload['brave_month']
                       for p in prior)
            require(type(payload['brave_limit']) is int and used < payload['brave_limit'], 'MOD_AGENT_SEARCH_QUOTA')
        if zero or worker or native_cpl is not None:
            stored, approval = self.ledger.require_active_in_transaction(tx, warrant)
        else:
            stored, approval, active = self.ledger._load_unrevoked(tx, warrant)
            require(active == warrant and approval['consumption'] is None, 'WARRANT_INACTIVE')
        state = json.loads(canonical_json_bytes(before))
        gov._clock(state, now)
        window = None
        if session_search is not None or (type(operation['payload']) is dict
                                          and 'owner_session_read_v2' in operation['payload']):
            require(local_zero and not worker and not remote_zero and read_producer is not None
                    and read_review is not None and session_search is not None, 'INVALID_INTENT_BINDINGS')
            window = (self, read_producer, read_review, session_search, operation)
        entry, _ = gov._reserve_state(state, reservation, warrant.lease_epoch, now, read_window=window)
        require(entry['state'] == 'RESERVED', 'RESERVATION_INACTIVE')
        marker, _ = gov._dispatch_state(state, reservation.request_id, warrant.lease_epoch, now)
        require(marker['dispatch_now'], 'RESERVATION_INACTIVE')
        liability_id = 'intent-' + self._key(warrant)
        gov._unknown_state(state, reservation.request_id, warrant.lease_epoch,
                           canonical_sha256(liability_id), now)
        if read_producer is not None:
            self.ledger.consume_in_transaction(tx, warrant)
        else:
            approval['consumption'] = self.ledger._receipt(warrant)
            self.ledger._save(tx, warrant, approval, stored)
        intent = {'schema': schema,
                  'warrant_digest': warrant.digest(), 'operation': operation,
                  'reservation': canonical_sha256(reservation), 'epoch': warrant.lease_epoch,
                  'outcome': Unknown(liability_id).to_dict(), 'liability_id': liability_id,
                  'resolution': None}
        self._save(tx, warrant, intent)
        gov._write(tx, before, state, now, managed_effect=managed_effect)
        return {marker_key: True, **self._public(intent)}

    def inspect(self, principal, warrant):
        def read(tx):
            _, state = self._load(tx, warrant)
            require(state is not None, 'INTENT_REQUIRED')
            return self._public(state)
        return self._run(principal, Capability.READ, read)

    def reconcile(self, principal, warrant, epoch):
        """Independent readback outside the transaction; takeover is reconcile-only.

        A timeout/missing receipt leaves UNKNOWN and its reservation intact.
        A stale leader cannot commit a verifier result after epoch takeover.
        """
        self.ledger.core.require(principal, Capability.COMMIT, scope=self.ledger.scope)
        require(self.verifier is not None, 'INDEPENDENT_READBACK_REQUIRED')
        # Read validated immutable intent first; never accept remote resolution input.
        def read(tx):
            self.governor._epoch(self.governor._load(tx), epoch)
            _, state = self._load(tx, warrant)
            require(state is not None, 'INTENT_REQUIRED')
            return state['operation']
        operation = self._run(principal, Capability.COMMIT, read)
        resolution = self.verifier(operation)
        require(type(resolution) is Reconciliation
                and resolution.operation_digest == warrant.operation_hash, 'UNRESOLVED_READBACK')
        return self._run(principal, Capability.COMMIT,
                         lambda tx: self.apply_resolution_in_transaction(tx, warrant, epoch, resolution))

    def apply_resolution_in_transaction(self, tx, warrant, epoch, resolution, *, managed=None, read_review=None):
        """Apply independently verified truth inside the caller's existing tx."""
        require(tx.context.purpose is Capability.COMMIT, 'INVALID_INTENT_CONTEXT')
        self.ledger.core.require(tx.context.principal, Capability.COMMIT, scope=self.ledger.scope)
        require(type(resolution) is Reconciliation
                and resolution.operation_digest == warrant.operation_hash, 'UNRESOLVED_READBACK')
        gov = self.governor
        now = gov._now()
        if read_review is None:
            before = gov._load(tx)
            gov._epoch(before, epoch)
            row, intent = self._load(tx, warrant)
        else:
            from threading import get_ident
            from runtime.mission.modular_read import ReadHost, Review
            producer = getattr(self, '_read_producer', None)
            require(type(read_review) is Review and read_review.warrant == warrant and managed is None
                    and type(producer) is ReadHost and producer.journal is self
                    and producer._releasing == (read_review.key, get_ident())
                    and 'owner_session_read_v2' in json.loads(read_review.operation)['payload'],
                    'READ_PRODUCER_REQUIRED')
            # Derive the snapshot here. A caller can never supply an older state.
            before = producer._verify(tx, read_review)
            gov._epoch(before, epoch)
            row, intent = self._verify_intent(tx, warrant, before)
        if intent['resolution'] is not None:
            require(intent['resolution'] == resolution.to_dict(), 'RESOLUTION_CONFLICT')
            return self._public(intent)
        state = json.loads(canonical_json_bytes(before)); gov._clock(state, now)
        evidence_digest = canonical_sha256(resolution)
        reservation_id = (warrant.risk_reservation_id if intent['schema'] in (LOCAL_ZERO_KIND, REMOTE_ZERO_KIND)
                          else warrant.money_reservation_id)
        if _worker_no_post(tx, warrant, intent, resolution, self._worker_no_post_signer):
            # _load verified the original UNKNOWN reservation. Only the
            # selected host's pinned signer can attest a local no-POST.
            entry = state['reservations'][reservation_id]
            gov._release_state(state, entry, epoch)
            entry['evidence_digest'] = evidence_digest
        else:
            entry, changed = gov._settle_state(state, reservation_id, epoch, evidence_digest)
            if changed and 'owner_session_read_v2' in entry:
                # A synchronous V2 Applied readback accounts for the provisional
                # UNKNOWN of this exact START. No timeout/reconciliation refunds
                # risk or erases a failure from another effect.
                from threading import get_ident
                from runtime.mission.modular_read import SCHEMA
                producer = getattr(self, '_read_producer', None)
                circuit = state['circuits'][entry['provider_id']]
                key = canonical_sha256([SCHEMA, warrant.nonce])
                if (intent['schema'] == LOCAL_ZERO_KIND and resolution.outcome.to_dict()['contract_type'] == 'Applied'
                        and producer is not None and producer._releasing == (key, get_ident())
                        and circuit['state'] == 'CLOSED' and circuit['failures'] == 1
                        and before['reservations'][reservation_id]['state'] == 'UNKNOWN'):
                    circuit['failures'] -= 1
        intent.update(outcome=resolution.outcome.to_dict(), resolution=resolution.to_dict())
        self._save(tx, warrant, intent, row)
        managed_effect = None
        if managed is not None:
            from runtime.mission._guardian_sandbox import settlement_facts
            from runtime.mission.jobs import _finish_offline_host_in_transaction, write_job

            route, job, observation = managed
            managed_effect = settlement_facts(tx, route, warrant, before, state, observation)
            finished = json.loads(canonical_json_bytes(job))
            _finish_offline_host_in_transaction(gov, tx, state, finished, now)
            write_job(gov, tx, job, finished, now)
        gov._write(tx, before, state, now, managed_effect=managed_effect)
        return self._public(intent)

    def delivery(self, principal, warrant):
        """Read-only minimal publication projection. Retry delivery, never effect."""
        def read(tx):
            _, state = self._load(tx, warrant)
            require(state is not None and state['resolution'] is not None, 'OUTCOME_UNKNOWN')
            box = tx.get(RecordKind.OUTBOX, self._key(warrant))
            return {**self._public(state), 'delivery_revision': box.revision,
                    'delivery_state': box.payload['state']}
        return self._run(principal, Capability.READ, read)

    def acknowledge_delivery(self, principal, warrant, epoch, revision):
        def change(tx):
            self.governor._epoch(self.governor._load(tx), epoch)
            _, state = self._load(tx, warrant)
            require(state is not None and state['resolution'] is not None, 'OUTCOME_UNKNOWN')
            box = tx.get(RecordKind.OUTBOX, self._key(warrant))
            require(type(revision) is int and revision == box.revision, 'STALE_DELIVERY_REVISION')
            if box.payload['state'] == 'DELIVERED':
                return
            tx.replace(StoredRecord(RecordKind.OUTBOX, box.record_id, box.scope, box.revision + 1,
                       {**box.payload, 'state': 'DELIVERED'}), expected_revision=box.revision)
        return self._run(principal, Capability.COMMIT, change)
