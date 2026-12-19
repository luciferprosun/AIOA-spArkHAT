"""Host-owned target integrity facts in the existing Core transaction.

No second runner, executor or approval authority is provided here. Exact owner
adoption records management facts for existing inventory. A managed Portable
release retains complete write-boundary facts in the same target history.
The pure baseline codec alone does not authorize persistence or prove INIT.
No-release certification requires a fresh physical fence; automatic INIT/rearm stays closed.
"""

import json
import secrets
from dataclasses import asdict

from lab.archaioa.authority import RiskLevel
from lab.archaioa.faults import FaultTrace, opaque_id
from lab.archaioa.outcome import Applied, NotApplied, Unknown
from lab.archaioa.warrant import EffectWarrant

from runtime.core_admission import Capability, OwnerScope
from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
)
from runtime.memory_patch.persistence.ports import (
    RecordKind,
    StoredRecord,
    TransactionContext,
    TransactionView,
)
from runtime.mission.intent import INTENT_KINDS, CoreIntentJournal
from runtime.mission.liability import CoreLiabilityLedger, Reconciliation
from runtime.mission.target_settlement import (
    TARGET_ADOPTION_CLASS,
    TARGET_ADOPTION_KIND,
    TARGET_BINDING_KIND,
    TARGET_HEAD_KIND,
    TARGET_SETTLEMENT_PROFILE,
    ExistingTargetAdoption,
    FencedNoReleaseCertificate,
    TargetBinding,
    TargetExecutionAck,
    TargetObservation,
    TargetRearmWriteObservation,
    TargetWriteObservation,
    VerifiedNoReleaseSettlement,
    VerifiedRearmTargetSettlement,
    VerifiedTargetSettlement,
)
from runtime.mission.warrant import KIND as WARRANT_KIND
from runtime.mission.warrant import WarrantError, require

GENESIS = 'aioa-core-target-genesis.v1'
HEAD = TARGET_HEAD_KIND
HISTORY = 'aioa-core-target-history.v1'
PHYSICAL_HISTORY = 'aioa-core-target-history-portable.v1'
PHYSICAL_NO_RELEASE_HISTORY = 'aioa-core-target-history-portable-no-release.v1'
PHYSICAL_REARM_HISTORY = 'aioa-core-target-history-portable-rearm.v1'
_HISTORY_SCHEMAS = (HISTORY, PHYSICAL_HISTORY, PHYSICAL_NO_RELEASE_HISTORY, PHYSICAL_REARM_HISTORY)
REGISTRATION = 'aioa-core-target-registration.v1'
REGISTERED_GENESIS = 'aioa-core-target-registered-genesis.v1'
REGISTERED_HEAD = 'aioa-core-target-registered-head.v1'
MAX_TARGET_HISTORY = 128
PORTABLE_CLASS = 'PORTABLE_RELEASE_ELASTIC_IP'
PORTABLE_REARM_CLASS = 'PORTABLE_REARM_DEMO_V1'
_PORTABLE_CLASSES = (PORTABLE_CLASS, PORTABLE_REARM_CLASS)


def _json(value):
    return json.loads(canonical_json_bytes(value))


def _digest(value):
    require(type(value) is str and len(value) == 64
            and all(character in '0123456789abcdef' for character in value), 'TARGET_PROJECTION_INTEGRITY')
    return value


class CoreTargetProjection:
    profile = TARGET_SETTLEMENT_PROFILE

    def __init__(self, journal, liability, binding):
        require(type(journal) is CoreIntentJournal and type(liability) is CoreLiabilityLedger
                and type(binding) is TargetBinding and journal.ledger.core is liability.core
                and journal.ledger.runner is liability.runner
                and journal.ledger.scope == liability.scope == binding.scope, 'TARGET_PROJECTION_BINDING')
        self.journal, self.liability, self.binding = journal, liability, binding
        self.core, self.runner, self.scope = liability.core, liability.runner, liability.scope
        self.workspace, self.target_id = binding.workspace, binding.target_id
        # Exclude incarnation: a new object/epoch must not adopt the same name.
        self.head_key = canonical_sha256((HEAD, self.scope, self.workspace, self.target_id))
        self.genesis_key = canonical_sha256((GENESIS, self.head_key))
        self.registration_key = canonical_sha256((REGISTRATION, self.head_key))

    def history_key(self, warrant):
        require(type(warrant) is EffectWarrant, 'INVALID_TARGET_WARRANT')
        return canonical_sha256((HISTORY, self.head_key, warrant.digest()))

    def _revision(self, generation):
        return 'core-target-' + self.binding.digest()[:16] + '-' + format(generation, '08x')

    def _context(self, tx, *, write=False):
        require(self.journal.ledger.core is self.liability.core is self.core
                and self.journal.ledger.runner is self.liability.runner is self.runner
                and self.journal.ledger.scope == self.liability.scope == self.scope == self.binding.scope
                and self.workspace == self.binding.workspace and self.target_id == self.binding.target_id
                and self.head_key == canonical_sha256((HEAD, self.scope, self.workspace, self.target_id))
                and self.genesis_key == canonical_sha256((GENESIS, self.head_key))
                and self.registration_key == canonical_sha256((REGISTRATION, self.head_key)),
                'TARGET_PROJECTION_BINDING')
        self.core.require(tx.context.principal, tx.context.purpose, scope=self.scope)
        purpose = tx.context.purpose
        require(purpose is Capability.COMMIT if write else purpose in (
            Capability.READ, Capability.COMMIT, Capability.OWNER_APPROVAL)
            or purpose is Capability.MANAGE and type(tx) is TransactionView
            and tx._guardian_managed_attempt() is not None, 'TARGET_PROJECTION_CONTEXT')

    @classmethod
    def prepare_existing_adoption(cls, journal, liability, principal, *, workspace, target_id,
                                  state_root, resources_root, receipts_root, guard_fingerprint):
        """Retain a host-issued exact management request, before owner approval.

        The host captures guarded physical observations before calling this
        method. Only Core facts are written here; no inventory is created or
        mutated. Lost preparation ACK requires inspection, never re-preparation.
        """
        require(cls is CoreTargetProjection and type(journal) is CoreIntentJournal,
                'TARGET_PROJECTION_BINDING')
        journal.ledger.core.require(principal, Capability.COMMIT, scope=journal.ledger.scope)
        # Issue once outside the retryable transaction; this is not a credential.
        binding = TargetBinding(journal.ledger.scope, workspace, target_id,
                                'core-' + secrets.token_hex(16), guard_fingerprint)
        projection = cls(journal, liability, binding)
        def prepare(tx):
            return projection._prepare_adoption_in_transaction(tx, state_root, resources_root, receipts_root)
        request = projection.runner.run(TransactionContext(principal, Capability.COMMIT), prepare)
        return projection, request

    def _prepare_adoption_in_transaction(self, tx, state_root, resources_root, receipts_root):
        self._context(tx, write=True)
        state = self._adoption_gate(tx)
        self._require_no_named_adoption(tx)
        principal = tx.context.principal
        owner = canonical_sha256((principal.actor_session_id, principal.assignment_revision))
        request = ExistingTargetAdoption(self.binding, state_root, resources_root, receipts_root, state['epoch'], owner)
        tx.insert(StoredRecord(RecordKind.OPERATION, self.registration_key, self.scope, 1,
            {'schema': REGISTRATION, 'state': 'PREPARED', 'request': request.to_dict(),
             'request_digest': request.digest(), 'warrant': None, 'consumption': None, 'genesis_digest': None}))
        return request

    def _adoption_gate(self, tx, epoch=None):
        governor = self.journal.governor
        require(governor.core is self.core and governor.runner is self.runner
                and governor.policy.scope == self.scope, 'TARGET_PROJECTION_BINDING')
        state = governor._load(tx)
        governor._epoch(state, state['epoch'] if epoch is None else epoch)
        governor._clock(state, governor._now())
        require(state['kill'] is False, 'TARGET_ADOPTION_STOPPED')
        require(not any(value['state'] == 'UNKNOWN' for value in state['reservations'].values()),
                'UNRESOLVED_INTENT')
        return state

    def _target_rows(self, tx):
        rows = tx.scan(RecordKind.OPERATION, limit=1024)
        require(len(rows) < 1024, 'TARGET_HISTORY_SCAN_QUOTA')
        require(not any(row.payload.get('schema') in INTENT_KINDS
                        and row.payload.get('resolution') is None for row in rows), 'UNRESOLVED_INTENT')
        return rows

    def _require_no_named_adoption(self, tx):
        require(all(tx.get(RecordKind.OPERATION, key) is None
                    for key in (self.registration_key, self.genesis_key, self.head_key)),
                'TARGET_ADOPTION_BARRIER')
        rows = self._target_rows(tx)
        require(not any(row.payload.get('schema') in _HISTORY_SCHEMAS
                        and row.payload.get('target_key') == self.head_key for row in rows),
                'TARGET_ADOPTION_BARRIER')
        self._require_no_adoption_warrants(rows)

    def _require_no_adoption_warrants(self, rows):
        # The existing owner-wide warrant facts remain a stable named barrier.
        # This does not detect rollback or deletion of the entire Core history.
        for row in rows:
            value = row.payload
            if value.get('schema') == WARRANT_KIND:
                try:
                    warrant = EffectWarrant.from_dict(_json(value['root']))
                except (KeyError, TypeError, ValueError):
                    raise WarrantError('TARGET_ADOPTION_BARRIER_INTEGRITY') from None
                require(not any(ref.kind == TARGET_ADOPTION_KIND and ref.evidence_id == self.head_key
                                for ref in warrant.decision_dependency_root.evidence_refs),
                        'TARGET_ADOPTION_BARRIER')

    def _registration(self, tx):
        row = tx.get(RecordKind.OPERATION, self.registration_key)
        require(row is not None, 'TARGET_ADOPTION_REGISTRATION_REQUIRED')
        try:
            value = _json(row.payload)
            require(set(value) == {'schema', 'state', 'request', 'request_digest', 'warrant',
                    'consumption', 'genesis_digest'} and value['schema'] == REGISTRATION
                    and value['state'] in ('PREPARED', 'ADOPTED'), 'TARGET_ADOPTION_REGISTRATION_INTEGRITY')
            request = ExistingTargetAdoption.from_dict(value['request'])
            require(request.binding == self.binding and request.target_key == self.head_key
                    and request.digest() == value['request_digest'], 'TARGET_ADOPTION_REGISTRATION_INTEGRITY')
            if value['state'] == 'PREPARED':
                require(row.revision == 1 and value['warrant'] is None
                        and value['consumption'] is None and value['genesis_digest'] is None,
                        'TARGET_ADOPTION_REGISTRATION_INTEGRITY')
            else:
                require(row.revision == 2, 'TARGET_ADOPTION_REGISTRATION_INTEGRITY')
            return row, value, request
        except (KeyError, TypeError, ValueError, AttributeError):
            raise WarrantError('TARGET_ADOPTION_REGISTRATION_INTEGRITY') from None

    def _require_adoption_warrant(self, warrant, request):
        self._require_warrant_binding(warrant)
        require(type(request) is ExistingTargetAdoption and request.binding == self.binding
                and warrant.operation_class == TARGET_ADOPTION_CLASS
                and warrant.operation_hash == 'sha256:' + canonical_sha256(request.operation())
                and warrant.target_fingerprint == 'sha256:' + request.state_root
                and warrant.expected_target_revision == request.target_revision
                and warrant.lease_epoch == request.epoch, 'TARGET_ADOPTION_WARRANT_BINDING')
        require(warrant.authority_scope.monetary_ceiling.currency == 'USD'
                and warrant.authority_scope.monetary_ceiling.amount == 0
                and warrant.money_reservation_id == 'NONE'
                and warrant.authority_scope.risk_ceiling is RiskLevel.LOW
                and warrant.risk_reservation_id == 'NONE', 'TARGET_ADOPTION_ZERO_USD_REQUIRED')
        refs = [ref for ref in warrant.decision_dependency_root.evidence_refs if ref.kind == TARGET_ADOPTION_KIND]
        require(refs == [request.evidence()], 'TARGET_ADOPTION_WARRANT_BINDING')

    @staticmethod
    def _adoption_commitment(request, warrant, consumption):
        return canonical_sha256({'request': request.to_dict(), 'warrant': warrant.to_dict(),
                                 'consumption': consumption})

    def adopt_existing_in_transaction(self, tx, warrant, current):
        """Atomically consume exact owner approval and persist management facts.

        The supplied observation was captured outside SQL under the host's
        still-held physical guard. This method cannot prove or create that
        guard. It never executes Portable INIT, rearm, remediation or readback.
        """
        self._context(tx, write=True)
        require(type(current) is ExistingTargetAdoption, 'TARGET_ADOPTION_REQUEST_BINDING')
        row, state, request = self._registration(tx)
        require(state['state'] == 'PREPARED' and current == request, 'TARGET_ADOPTION_PREIMAGE_CHANGED')
        self._require_adoption_warrant(warrant, request)
        self._adoption_gate(tx, request.epoch)
        owner = canonical_sha256((tx.context.principal.actor_session_id,
                                  tx.context.principal.assignment_revision))
        require(owner == request.owner_session_digest, 'TARGET_ADOPTION_OWNER_CHANGED')
        self.journal.ledger.require_active_in_transaction(tx, warrant, consumed=False)
        require(tx.get(RecordKind.OPERATION, self.head_key) is None
                and tx.get(RecordKind.OPERATION, self.genesis_key) is None, 'TARGET_ADOPTION_BARRIER')
        require(not any(candidate.payload.get('schema') in _HISTORY_SCHEMAS
                        and candidate.payload.get('target_key') == self.head_key
                        for candidate in self._target_rows(tx)), 'TARGET_ADOPTION_BARRIER')
        consumption = self.journal.ledger.consume_in_transaction(tx, warrant)
        records = self.encode_existing_baseline(state_root=request.state_root,
            target_revision=request.target_revision, resources_root=request.resources_root,
            receipts_root=request.receipts_root)
        commitment = self._adoption_commitment(request, warrant, consumption)
        genesis = {**_json(records[0].payload), 'schema': REGISTERED_GENESIS, 'adoption_digest': commitment}
        genesis_digest = canonical_sha256(genesis)
        head = {**_json(records[1].payload), 'schema': REGISTERED_HEAD, 'adoption_digest': commitment,
                'genesis_digest': genesis_digest, 'history_digest': genesis_digest}
        tx.insert(StoredRecord(RecordKind.OPERATION, self.genesis_key, self.scope, 1, genesis))
        tx.insert(StoredRecord(RecordKind.OPERATION, self.head_key, self.scope, 1, head))
        tx.replace(StoredRecord(row.kind, row.record_id, self.scope, 2,
            {**state, 'state': 'ADOPTED', 'warrant': warrant.to_dict(), 'consumption': consumption,
             'genesis_digest': genesis_digest}), expected_revision=1)
        return {'kind': 'TARGET_ADOPTION_ONLY', 'warrant_digest': warrant.digest(),
                'request_digest': request.digest(), 'adoption_digest': commitment,
                'genesis_digest': genesis_digest, 'effect_verified': False, 'grants_replay': False}

    def _check_registered_genesis(self, tx, genesis):
        _row, state, request = self._registration(tx)
        require(state['state'] == 'ADOPTED', 'TARGET_ADOPTION_REGISTRATION_REQUIRED')
        try:
            warrant = EffectWarrant.from_dict(state['warrant'])
        except (KeyError, TypeError, ValueError):
            raise WarrantError('TARGET_ADOPTION_REGISTRATION_INTEGRITY') from None
        self._require_adoption_warrant(warrant, request)
        _stored, approval, active = self.journal.ledger._load(tx, warrant)
        consumption = self.journal.ledger._receipt(warrant)
        require(active == warrant and approval['root'] == warrant.to_dict()
                and approval['consumption'] == state['consumption'] == consumption,
                'TARGET_ADOPTION_CONSUMPTION_REQUIRED')
        witness = tx.get(RecordKind.APPROVAL, self.journal.ledger._key(warrant))
        require(witness is not None and witness.payload.get('schema') == 'aioa.warrant-owner-witness.v1'
                and witness.payload.get('warrant_digest') == warrant.digest()
                and type(witness.payload.get('revoked')) is bool
                and canonical_sha256((witness.payload.get('session_id'),
                                      witness.payload.get('assignment_revision'))) == request.owner_session_digest,
                'TARGET_ADOPTION_OWNER_WITNESS_REQUIRED')
        require(genesis['adoption_digest'] == self._adoption_commitment(request, warrant, consumption)
                and genesis['state_root'] == request.state_root
                and genesis['resources_root'] == request.resources_root
                and genesis['receipts_root'] == request.receipts_root
                and genesis['target_revision'] == request.target_revision
                and state['genesis_digest'] == canonical_sha256(genesis),
                'TARGET_ADOPTION_GENESIS_BINDING')

    def encode_existing_baseline(self, *, state_root, target_revision, resources_root, receipts_root):
        """Encode facts only; caller still needs the approved registration path."""
        opaque_id(target_revision, 'target_revision')
        genesis = {'schema': GENESIS, 'target_key': self.head_key, 'binding_digest': self.binding.digest(),
                   'state_root': _digest(state_root), 'target_revision': target_revision,
                   'resources_root': _digest(resources_root), 'receipts_root': _digest(receipts_root)}
        genesis_digest = canonical_sha256(genesis)
        head = {**genesis, 'schema': HEAD, 'generation': 0, 'genesis_digest': genesis_digest,
                'history_digest': genesis_digest, 'in_flight': None}
        return (StoredRecord(RecordKind.OPERATION, self.genesis_key, self.scope, 1, genesis),
                StoredRecord(RecordKind.OPERATION, self.head_key, self.scope, 1, head))

    def _require_warrant_binding(self, warrant):
        require(type(warrant) is EffectWarrant and warrant.owner_scope == canonical_sha256(self.scope),
                'TARGET_WARRANT_BINDING_REQUIRED')
        refs = [ref for ref in warrant.decision_dependency_root.evidence_refs if ref.kind == TARGET_BINDING_KIND]
        require(refs == [self.binding.evidence()], 'TARGET_WARRANT_BINDING_REQUIRED')

    def _liability_entry(self, tx, warrant, resolution):
        _, state = self.liability._load(tx, warrant.task_id)
        matches = [(identity, entry) for identity, entry in state['entries'].items()
                   if FaultTrace.from_dict(entry['trace']).operation_digest == warrant.operation_hash]
        require(len(matches) == 1, 'TARGET_LIABILITY_BINDING')
        identity, entry = matches[0]
        require(entry['resolution'] == resolution
                and (entry['record']['status'] == 'CLOSED') == (resolution is not None), 'TARGET_LIABILITY_BINDING')
        return identity

    def _check_no_release_certificate(self, warrant, certificate, target, resolution, *,
                                      row_revision, state, intent_revision, intent, liability_id):
        require(type(certificate) is FencedNoReleaseCertificate, 'NO_RELEASE_CERTIFICATE_REQUIRED')
        self.binding.require_observation(target)
        certificate.require_resolution(target, resolution)
        flight = state['in_flight']
        require(warrant.operation_class == PORTABLE_CLASS and state['schema'] == REGISTERED_HEAD
                and type(flight) is dict and flight['phase'] == 'STARTED' and flight['ack'] is None
                and flight['write_observation'] is None and flight['warrant'] == warrant.to_dict()
                and flight['warrant_digest'] == warrant.digest(), 'NO_RELEASE_START_REQUIRED')
        require(certificate.binding_digest == self.binding.digest()
                and certificate.warrant_digest == warrant.digest()
                and certificate.operation_digest == warrant.operation_hash
                and certificate.expected_head_revision == row_revision
                and certificate.generation == state['generation']
                and certificate.history_digest == state['history_digest']
                and certificate.head_digest == canonical_sha256(state)
                and certificate.intent_revision == intent_revision
                and certificate.intent_digest == canonical_sha256(intent)
                and certificate.consumption_digest == canonical_sha256(self.journal.ledger._receipt(warrant))
                and certificate.liability_id == liability_id
                and (certificate.state_root, certificate.resources_root, certificate.receipts_root)
                == (state['state_root'], state['resources_root'], state['receipts_root']),
                'NO_RELEASE_CERTIFICATE_BINDING')

    def _observation(self, value):
        require(type(value) is dict and type(value.get('scope')) is dict, 'TARGET_HISTORY_INTEGRITY')
        observation = TargetObservation(**{**value, 'scope': OwnerScope(**value['scope'])})
        self.binding.require_observation(observation)
        return observation

    def _write_observation(self, warrant, value, before, *, target=None):
        rearm = warrant.operation_class == PORTABLE_REARM_CLASS
        codec = TargetRearmWriteObservation if rearm else TargetWriteObservation
        observation = value if type(value) is codec else codec.parse(value)
        if rearm:
            self.binding.require_rearm_write(warrant, observation)
        else:
            self.binding.require_write(warrant, observation)
        require(warrant.operation_class in _PORTABLE_CLASSES
                and (observation.before_root, observation.before_resources_root, observation.before_receipts_root)
                == tuple(before), 'TARGET_WRITE_BEFORE_BINDING')
        if target is not None:
            require((observation.after_root, observation.resources_root, observation.receipts_root)
                    == (target.after_root, target.resources_root, target.receipts_root), 'TARGET_WRITE_READBACK_BINDING')
            if not rearm:
                require(observation.receipt_digest == target.receipt_digest, 'TARGET_WRITE_READBACK_BINDING')
        return observation

    def _write_operation_binding(self, observation, operation):
        payload = operation['payload']
        if type(observation) is TargetRearmWriteObservation:
            domain, request = payload['domain_input'], payload['request']
            require(operation['operation_class'] == PORTABLE_REARM_CLASS
                    and payload['schema'] == 'aioa.portable-rearm-operation.v1' and payload['tool'] == 'rearm_demo'
                    and payload['target_binding_digest'] == self.binding.digest()
                    and domain['binding'] == asdict(self.binding)
                    and observation.domain_digest == canonical_sha256(domain)
                    and observation.request_digest == canonical_sha256(request)
                    and request['domain_digest'] == observation.domain_digest
                    and observation.template_digest == domain['template_digest']
                    and (observation.before_root, observation.before_resources_root, observation.before_receipts_root)
                    == (domain['state_root'], domain['resources_root'], domain['receipts_root']),
                    'TARGET_REARM_WRITE_OPERATION_BINDING')
            return
        proposal = payload['domain_input']['proposal']
        require(payload['schema'] == 'aioa.portable-operation.v1'
                and payload['target_binding_digest'] == self.binding.digest()
                and observation.receipt_key_digest == canonical_sha256(
                    'local-exec:' + proposal['run_id'] + ':' + proposal['proposal_hash']),
                'TARGET_WRITE_OPERATION_BINDING')

    def _require_rearm_input(self, tx, warrant, operation, *, head_revision, state, histories):
        payload = operation['payload']
        domain, request = payload['domain_input'], payload['request']
        require(operation['operation_class'] == PORTABLE_REARM_CLASS
                and payload['schema'] == 'aioa.portable-rearm-operation.v1'
                and domain['schema'] == 'aioa.portable-rearm-domain-input.v1'
                and domain['binding'] == asdict(self.binding)
                and domain['head_revision'] == head_revision
                and domain['generation'] == state['generation']
                and domain['target_revision'] == state['target_revision']
                and domain['history_digest'] == state['history_digest']
                and domain['epoch'] == warrant.lease_epoch
                and (domain['state_root'], domain['resources_root'], domain['receipts_root'])
                == (state['state_root'], state['resources_root'], state['receipts_root']),
                'TARGET_REARM_PREIMAGE_BINDING')
        query = domain['query']
        releases = set()
        release_count = 0
        for history in histories.values():
            prior = EffectWarrant.from_dict(history['warrant'])
            _row, intent = self.journal._load(tx, prior)
            previous = intent['operation']['payload']
            if prior.operation_class in _PORTABLE_CLASSES:
                previous_run = (previous['request']['run_id'] if prior.operation_class == PORTABLE_REARM_CLASS
                                else previous['domain_input']['proposal']['run_id'])
                require(previous_run != request['run_id'] and prior.task_id != warrant.task_id
                        and previous['session_id'] != payload['session_id'] and prior.nonce != warrant.nonce,
                        'TARGET_REARM_NEW_RUN_REQUIRED')
            if history['schema'] == PHYSICAL_HISTORY:
                evidence = previous['domain_input']['evidence']['resource']
                if (evidence['resource_type'], evidence['resource_id'], evidence['region']) == (
                        query['resource_type'], query['resource_id'], query['region']):
                    releases.add(history['write_observation']['receipt_digest'])
                    release_count += 1
        require(domain['release_receipt_hashes'] == sorted(releases) and release_count == len(releases)
                and bool(releases), 'TARGET_REARM_COMPLETE_CORE_HISTORY')

    def _details(self, tx):
        self._context(tx)
        try:
            return self._checked_details(tx)
        except (KeyError, TypeError, AttributeError):
            raise WarrantError('TARGET_PROJECTION_INTEGRITY') from None

    def _checked_details(self, tx):
        row = tx.get(RecordKind.OPERATION, self.head_key)
        initial = tx.get(RecordKind.OPERATION, self.genesis_key)
        require(row is not None and initial is not None, 'TARGET_REGISTERED_BASELINE_REQUIRED')
        head, genesis = _json(row.payload), _json(initial.payload)
        baseline_fields = {'schema', 'target_key', 'binding_digest', 'state_root', 'target_revision',
                           'resources_root', 'receipts_root'}
        registered = genesis.get('schema') == REGISTERED_GENESIS
        if registered:
            baseline_fields = baseline_fields | {'adoption_digest'}
        require(set(genesis) == baseline_fields
                and genesis['schema'] == (REGISTERED_GENESIS if registered else GENESIS)
                and initial.revision == 1, 'TARGET_GENESIS_INTEGRITY')
        if registered:
            self._check_registered_genesis(tx, genesis)
        require(set(head) == baseline_fields | {'generation', 'genesis_digest', 'history_digest', 'in_flight'}
                and head['schema'] == (REGISTERED_HEAD if registered else HEAD)
                and head['target_key'] == genesis['target_key'] == self.head_key
                and head['binding_digest'] == genesis['binding_digest'] == self.binding.digest(),
                'TARGET_PROJECTION_BINDING')
        if registered:
            require(head['adoption_digest'] == genesis['adoption_digest'], 'TARGET_ADOPTION_GENESIS_BINDING')
        for value in (head, genesis):
            for name in ('state_root', 'resources_root', 'receipts_root'):
                _digest(value[name])
            opaque_id(value['target_revision'], 'target_revision')
        require(type(head['generation']) is int and 0 <= head['generation'] <= MAX_TARGET_HISTORY,
                'TARGET_HISTORY_QUOTA')
        digest = canonical_sha256(genesis)
        require(head['genesis_digest'] == digest, 'TARGET_GENESIS_INTEGRITY')
        rows = tx.scan(RecordKind.OPERATION, limit=1024)
        require(len(rows) < 1024, 'TARGET_HISTORY_SCAN_QUOTA')
        if not registered:
            # A coherent legacy rewrite cannot hide retained adoption facts.
            require(tx.get(RecordKind.OPERATION, self.registration_key) is None,
                    'TARGET_ADOPTION_LEGACY_DOWNGRADE')
            self._require_no_adoption_warrants(rows)
        history_rows = [candidate for candidate in rows if candidate.payload.get('schema') in _HISTORY_SCHEMAS
                        and candidate.payload.get('target_key') == self.head_key]
        require(len(history_rows) == head['generation'], 'TARGET_HISTORY_INTEGRITY')
        history_rows.sort(key=lambda candidate: candidate.payload['generation'])
        root, resources, receipts, revision = (genesis[name] for name in (
            'state_root', 'resources_root', 'receipts_root', 'target_revision'))
        last_head_revision = 1
        histories = {}
        for generation, record in enumerate(history_rows, 1):
            history = _json(record.payload)
            history_fields = {'schema', 'target_key', 'binding_digest', 'generation', 'previous_digest',
                              'warrant_digest', 'warrant', 'liability_id', 'observation', 'resolution', 'head_revision_after'}
            no_release = history.get('schema') == PHYSICAL_NO_RELEASE_HISTORY
            rearm = history.get('schema') == PHYSICAL_REARM_HISTORY
            sandbox = history['warrant']['operation_class'] == 'SANDBOX_EXEC'
            physical = history.get('schema') in (PHYSICAL_HISTORY, PHYSICAL_NO_RELEASE_HISTORY, PHYSICAL_REARM_HISTORY)
            extra_fields = ({'execution_ack', 'write_observation'} if rearm else {'no_release_certificate'}
                            if no_release else {'write_observation'} if physical else {'execution_ack'} if sandbox else set())
            require(set(history) == history_fields | extra_fields
                    and record.revision == 1 and type(history['generation']) is int
                    and history['generation'] == generation and history['previous_digest'] == digest
                    and history['binding_digest'] == self.binding.digest(), 'TARGET_HISTORY_INTEGRITY')
            warrant = EffectWarrant.from_dict(history['warrant'])
            self._require_warrant_binding(warrant)
            require(physical == (warrant.operation_class in _PORTABLE_CLASSES)
                    and rearm == (warrant.operation_class == PORTABLE_REARM_CLASS)
                    and (registered or not physical), 'TARGET_PHYSICAL_HISTORY_PROFILE')
            observation = self._observation(history['observation'])
            resolution = Reconciliation.from_dict(history['resolution'])
            require(type(resolution.outcome) is (NotApplied if no_release else Applied)
                    and record.record_id == self.history_key(warrant)
                    and history['warrant_digest'] == warrant.digest() and warrant.digest() not in histories
                    and observation.generation == generation - 1 and observation.before_root == root
                    and observation.operation_digest == resolution.operation_digest == warrant.operation_hash
                    and warrant.target_fingerprint == 'sha256:' + root
                    and warrant.expected_target_revision == revision
                    and observation.expected_head_revision > last_head_revision
                    and type(history['head_revision_after']) is int
                    and history['head_revision_after'] == observation.expected_head_revision + 1,
                    'TARGET_HISTORY_INTEGRITY')
            # Durable no-release history validates facts without reviving a live witness.
            if not no_release and not rearm:
                VerifiedTargetSettlement(resolution, observation)
            if sandbox:
                self._require_sandbox_ack(warrant, history['execution_ack'], observation)
            if physical and not no_release:
                observed = self._write_observation(warrant, history['write_observation'],
                    (root, resources, receipts), target=observation)
                if rearm:
                    acknowledgment = TargetExecutionAck(**history['execution_ack'])
                    self.binding.require_ack(warrant, acknowledgment)
                    VerifiedRearmTargetSettlement(resolution, observation, observed, acknowledgment)
            intent_row, intent = self.journal._load(tx, warrant)
            require(intent_row is not None and intent['resolution'] == history['resolution'],
                    'TARGET_HISTORY_INTENT_REQUIRED')
            if no_release:
                certificate = FencedNoReleaseCertificate.parse(history['no_release_certificate'])
                prior = {**genesis, 'schema': REGISTERED_HEAD, 'generation': generation - 1,
                    'state_root': root, 'resources_root': resources, 'receipts_root': receipts,
                    'target_revision': revision, 'genesis_digest': head['genesis_digest'], 'history_digest': digest,
                    'in_flight': {'phase': 'STARTED', 'warrant': warrant.to_dict(), 'warrant_digest': warrant.digest(),
                                  'ack': None, 'write_observation': None}}
                before_intent = {**intent, 'outcome': Unknown(intent['liability_id']).to_dict(), 'resolution': None}
                self._check_no_release_certificate(warrant, certificate, observation, resolution,
                    row_revision=last_head_revision + 1, state=prior, intent_revision=intent_row.revision - 1,
                    intent=before_intent, liability_id=history['liability_id'])
            elif physical:
                self._write_operation_binding(observed, intent['operation'])
                if rearm:
                    self._require_rearm_input(tx, warrant, intent['operation'], head_revision=last_head_revision,
                        state={'generation': generation - 1, 'target_revision': revision, 'history_digest': digest,
                            'state_root': root, 'resources_root': resources, 'receipts_root': receipts}, histories=histories)
            require(self._liability_entry(tx, warrant, history['resolution']) == history['liability_id'],
                    'TARGET_HISTORY_LIABILITY_REQUIRED')
            histories[warrant.digest()] = history
            digest = canonical_sha256(history)
            root, resources, receipts = observation.after_root, observation.resources_root, observation.receipts_root
            revision, last_head_revision = self._revision(generation), history['head_revision_after']
        require((head['state_root'], head['resources_root'], head['receipts_root'], head['target_revision'],
                 head['history_digest']) == (root, resources, receipts, revision, digest), 'TARGET_HEAD_HISTORY_LINK')
        flight = head['in_flight']
        if flight is None:
            require(row.revision == last_head_revision, 'TARGET_HEAD_REVISION')
        else:
            require(type(flight) is dict and 'warrant' in flight, 'TARGET_IN_FLIGHT_INTEGRITY')
            warrant = EffectWarrant.from_dict(flight['warrant'])
            physical = warrant.operation_class in _PORTABLE_CLASSES
            fields = {'phase', 'warrant', 'warrant_digest', 'ack'}
            require(set(flight) == (fields | {'write_observation'} if physical else fields)
                    and flight['phase'] in ('STARTED', 'RELEASED'), 'TARGET_IN_FLIGHT_INTEGRITY')
            self._require_warrant_binding(warrant)
            require(registered or not physical, 'TARGET_PHYSICAL_ADOPTION_REQUIRED')
            require(flight['warrant_digest'] == warrant.digest() and warrant.digest() not in histories
                    and warrant.target_fingerprint == 'sha256:' + root
                    and warrant.expected_target_revision == revision, 'TARGET_IN_FLIGHT_INTEGRITY')
            _, intent = self.journal._load(tx, warrant)
            require(intent is not None and intent['resolution'] is None, 'TARGET_IN_FLIGHT_INTENT_REQUIRED')
            self._liability_entry(tx, warrant, None)
            offset = 1 if flight['phase'] == 'STARTED' else 2
            if physical:
                if flight['phase'] == 'STARTED':
                    require(flight['write_observation'] is None, 'TARGET_WRITE_OBSERVATION_PHASE')
                else:
                    observed = self._write_observation(warrant, flight['write_observation'], (root, resources, receipts))
                    self._write_operation_binding(observed, intent['operation'])
            if flight['ack'] is not None:
                require(flight['phase'] == 'RELEASED', 'TARGET_ACK_PHASE')
                acknowledgment = TargetExecutionAck(**flight['ack'])
                self.binding.require_ack(warrant, acknowledgment)
                if warrant.operation_class == PORTABLE_REARM_CLASS:
                    observed.require_ack(acknowledgment)
                offset += 1
            require(row.revision == last_head_revision + offset, 'TARGET_HEAD_REVISION')
        return row, head, histories

    def load(self, tx):
        row, state, _ = self._details(tx)
        return row, state

    def _save_head(self, tx, row, state):
        tx.replace(StoredRecord(row.kind, row.record_id, self.scope, row.revision + 1, state),
                   expected_revision=row.revision)

    def _flight(self, tx, warrant):
        self._require_warrant_binding(warrant)
        row, state, histories = self._details(tx)
        require(type(warrant) is EffectWarrant and state['in_flight'] is not None
                and state['in_flight']['warrant_digest'] == warrant.digest()
                and warrant.digest() not in histories, 'TARGET_IN_FLIGHT_REQUIRED')
        return row, state

    def start_in_transaction(self, tx, warrant, operation, snapshot):
        self._context(tx, write=True)
        self._require_warrant_binding(warrant)
        row, state, histories = self._details(tx)
        physical = warrant.operation_class in _PORTABLE_CLASSES
        require(not physical or state['schema'] == REGISTERED_HEAD, 'TARGET_PHYSICAL_ADOPTION_REQUIRED')
        require(state['in_flight'] is None and state['generation'] < MAX_TARGET_HISTORY, 'TARGET_IN_FLIGHT_OR_QUOTA')
        require(snapshot.fingerprint == warrant.target_fingerprint == 'sha256:' + state['state_root']
                and snapshot.revision == warrant.expected_target_revision == state['target_revision']
                and 'sha256:' + canonical_sha256(operation) == warrant.operation_hash
                and self.binding.evidence() in snapshot.ddr.evidence_refs, 'TARGET_START_BINDING')
        intent_row, intent = self.journal._load(tx, warrant)
        require(intent_row is not None and intent['resolution'] is None, 'TARGET_START_INTENT_REQUIRED')
        if warrant.operation_class == PORTABLE_REARM_CLASS:
            self._require_rearm_input(tx, warrant, operation, head_revision=row.revision, state=state, histories=histories)
        state['in_flight'] = {'phase': 'STARTED', 'warrant': warrant.to_dict(),
                              'warrant_digest': warrant.digest(), 'ack': None}
        if physical:
            state['in_flight']['write_observation'] = None
        self._save_head(tx, row, state)

    def before_release_in_transaction(self, tx, warrant, operation, snapshot, *, write_observation=None):
        self._context(tx, write=True)
        row, state = self._flight(tx, warrant)
        require(state['in_flight']['phase'] == 'STARTED'
                and snapshot.fingerprint == 'sha256:' + state['state_root']
                and snapshot.revision == state['target_revision']
                and 'sha256:' + canonical_sha256(operation) == warrant.operation_hash, 'TARGET_RELEASE_BINDING')
        if warrant.operation_class in _PORTABLE_CLASSES:
            codec = TargetRearmWriteObservation if warrant.operation_class == PORTABLE_REARM_CLASS else TargetWriteObservation
            require(type(write_observation) is codec, 'TARGET_WRITE_OBSERVATION_REQUIRED')
            observed = self._write_observation(warrant, write_observation,
                (state['state_root'], state['resources_root'], state['receipts_root']))
            self._write_operation_binding(observed, operation)
            state['in_flight']['write_observation'] = observed.to_dict()
        else:
            require(write_observation is None, 'TARGET_WRITE_PROFILE_MISMATCH')
        state['in_flight']['phase'] = 'RELEASED'
        self._save_head(tx, row, state)

    def record_ack_in_transaction(self, tx, warrant, acknowledgment):
        self._context(tx, write=True)
        self._require_warrant_binding(warrant)
        self.binding.require_ack(warrant, acknowledgment)
        row, state = self._flight(tx, warrant)
        require(state['in_flight']['phase'] == 'RELEASED' and state['in_flight']['ack'] is None, 'TARGET_ACK_PHASE')
        if warrant.operation_class == PORTABLE_REARM_CLASS:
            observed = self._write_observation(warrant, state['in_flight']['write_observation'],
                (state['state_root'], state['resources_root'], state['receipts_root']))
            observed.require_ack(acknowledgment)
        state['in_flight']['ack'] = acknowledgment.to_dict()
        self._save_head(tx, row, state)

    def apply_resolution_in_transaction(self, tx, warrant, epoch, verified):
        self._context(tx, write=True)
        require(type(verified) in (VerifiedTargetSettlement, VerifiedNoReleaseSettlement, VerifiedRearmTargetSettlement),
                'VERIFIED_TARGET_OBSERVATION_REQUIRED')
        self.binding.require_observation(verified.target)
        row, state = self._flight(tx, warrant)
        target, resolution = verified.target, verified.resolution
        self.journal.governor._epoch(self.journal.governor._load(tx), epoch)
        no_release = type(verified) is VerifiedNoReleaseSettlement
        if no_release:
            verified.require_live(self, warrant)
            intent_row, intent = self.journal._load(tx, warrant)
            require(intent_row is not None and intent['resolution'] is None, 'NO_RELEASE_UNRESOLVED_INTENT_REQUIRED')
            self._check_no_release_certificate(warrant, verified.certificate, target, resolution,
                row_revision=row.revision, state=state, intent_revision=intent_row.revision, intent=intent,
                liability_id=self._liability_entry(tx, warrant, None))
        else:
            require(state['in_flight']['phase'] == 'RELEASED' and type(resolution.outcome) is Applied,
                    'TARGET_OWNED_APPLIED_CERTIFICATE_REQUIRED')
        require(target.expected_head_revision == row.revision and target.generation == state['generation']
                and target.before_root == state['state_root']
                and target.operation_digest == warrant.operation_hash, 'STALE_TARGET_OBSERVATION')
        acknowledgment = state['in_flight']['ack']
        rearm = warrant.operation_class == PORTABLE_REARM_CLASS
        require((type(verified) is VerifiedRearmTargetSettlement) == rearm, 'TARGET_REARM_SETTLEMENT_PROFILE')
        if rearm:
            require(acknowledgment is not None and acknowledgment == verified.execution_ack.to_dict()
                    and state['in_flight']['write_observation'] == verified.write_observation.to_dict(),
                    'TARGET_REARM_DURABLE_ACK_REQUIRED')
            verified.write_observation.require_ack(verified.execution_ack)
        if warrant.operation_class == 'SANDBOX_EXEC':
            self._require_sandbox_ack(warrant, acknowledgment, target)
        require(acknowledgment is None or acknowledgment['target_root'] == target.after_root, 'TARGET_ACK_READBACK_MISMATCH')
        generation = state['generation'] + 1
        history = {'schema': HISTORY, 'target_key': self.head_key, 'binding_digest': self.binding.digest(),
                   'generation': generation, 'previous_digest': state['history_digest'],
                   'warrant_digest': warrant.digest(), 'warrant': warrant.to_dict(),
                   'liability_id': self._liability_entry(tx, warrant, None),
                   'observation': asdict(target), 'resolution': resolution.to_dict(),
                   'head_revision_after': row.revision + 1}
        if no_release:
            history.update(schema=PHYSICAL_NO_RELEASE_HISTORY, no_release_certificate=verified.certificate.to_dict())
        elif warrant.operation_class in _PORTABLE_CLASSES:
            observed = self._write_observation(warrant, state['in_flight']['write_observation'],
                (state['state_root'], state['resources_root'], state['receipts_root']), target=target)
            history.update(schema=PHYSICAL_REARM_HISTORY if rearm else PHYSICAL_HISTORY, write_observation=observed.to_dict())
            if rearm:
                history['execution_ack'] = acknowledgment
        elif warrant.operation_class == 'SANDBOX_EXEC':
            history['execution_ack'] = acknowledgment
        tx.insert(StoredRecord(RecordKind.OPERATION, self.history_key(warrant), self.scope, 1, history))
        state.update(generation=generation, state_root=target.after_root,
                     resources_root=target.resources_root, receipts_root=target.receipts_root,
                     target_revision=self._revision(generation), history_digest=canonical_sha256(history), in_flight=None)
        self._save_head(tx, row, state)

    def _require_sandbox_ack(self, warrant, value, target):
        require(type(value) is dict, 'SANDBOX_TARGET_ACK_REQUIRED')
        acknowledgment = TargetExecutionAck(**value)
        self.binding.require_ack(warrant, acknowledgment)
        require(acknowledgment.ack_id == target.receipt_id and acknowledgment.ack_digest == target.receipt_digest
                and acknowledgment.target_root == target.after_root, 'SANDBOX_TARGET_ACK_READBACK_MISMATCH')

    def check_history_in_transaction(self, tx, warrant, intent):
        self._require_warrant_binding(warrant)
        _, state, histories = self._details(tx)
        if intent['resolution'] is None:
            require(state['in_flight'] is not None
                    and state['in_flight']['warrant_digest'] == warrant.digest(), 'TARGET_IN_FLIGHT_REQUIRED')
        else:
            history = histories.get(warrant.digest())
            require(history is not None and history['resolution'] == intent['resolution'], 'TARGET_HISTORY_REQUIRED')
