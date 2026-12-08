"""Route-less Native Guardian qualification for synthetic READ evidence."""

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
import math
import time

from lab.archaioa.authority import RiskLevel
from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.warrant import EffectWarrant
from runtime.core_admission import Capability
from runtime.memory_patch.audit import append_domain_event, decode_audit
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import ErrorCode
from runtime.memory_patch.persistence._guardian_native import _deny, _plain, native_producer
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord, TransactionContext
from runtime.mobile_gateway import wire
from runtime.mobile_gateway.owner_delegation import ApprovalBinding, ApprovalKeyChallenge
from runtime.mobile_gateway.synthetic_attestation import (
    AttestationScope, PreKeyChallenge, SyntheticAttestationPolicy, SyntheticIssuerStatus,
    verify_synthetic_attestation,
)
from runtime.red_hat.native_stop_gate import NativeStopCasGate

OP = RecordKind.OPERATION
RECEIPT = RecordKind.RECEIPT
PREFIX = 'aioa.native-read-fixture.'
SCHEMAS = {stage: PREFIX + stage + '.v1' for stage in ('device', 'session', 'enrollment', 'grant', 'receipt')}
OPERATION = 'NATIVE_READ_LINEAGE_QUALIFICATION_V1'
RESULT = 'QUALIFICATION_RECEIPT'


def _key(stage, identity):
    return 'native-read-fixture-' + stage + '-' + identity


def _check(condition):
    if not condition:
        _deny(ErrorCode.EVIDENCE_DENIED)


def _require_hex(value, pattern=wire.HEX64):
    _check(type(value) is str and pattern.fullmatch(value) is not None)


@dataclass(frozen=True, slots=True)
class SyntheticReadLineage:
    challenge: PreKeyChallenge
    binding: ApprovalBinding
    pairing_digest: str
    origin: str
    host_signature: str
    transport_signature: str
    possession_signature: str
    leaf_der: bytes
    policy: SyntheticAttestationPolicy
    status: SyntheticIssuerStatus
    status_signature: str

    def transport_statement(self):
        return {'schema': PREFIX + 'transport-proof.v1', 'scope': asdict(self.challenge.scope),
                'challenge_digest': self.challenge.attestation_nonce(), 'origin': self.origin,
                'pairing_digest': self.pairing_digest}

    def verify(self, host_spki, now):
        _check(type(self.challenge) is PreKeyChallenge and type(self.binding) is ApprovalBinding)
        _require_hex(self.pairing_digest)
        _check(wire.origin(self.origin) == self.origin)
        wire.verify(self.binding.transport_spki, self.transport_signature, self.transport_statement())
        verify_synthetic_attestation(
            self.challenge, self.host_signature, host_spki=host_spki, scope=self.challenge.scope,
            binding=self.binding, possession_signature=self.possession_signature, leaf_der=self.leaf_der,
            policy=self.policy, status=self.status, status_signature=self.status_signature,
            now=now, clock_floor=self.challenge.issued_at)

    def payloads(self):
        binder = self.binding
        challenge = self.challenge
        return (
            dict(schema=SCHEMAS['device'], device_id=binder.device_id, transport_spki=binder.transport_spki,
                 pairing_digest=self.pairing_digest, origin=self.origin),
            dict(schema=SCHEMAS['session'], scope=asdict(challenge.scope),
                 transport_signature=self.transport_signature),
            dict(schema=SCHEMAS['enrollment'], challenge=challenge.payload(), host_signature=self.host_signature,
                 approval_spki=binder.approval_spki, possession_signature=self.possession_signature,
                 leaf_digest=wire.digest(self.leaf_der), status_digest=self.policy.status_digest,
                 status_expires_at=self.status.expires_at),
        )

    def request_digest(self):
        return canonical_sha256(self.payloads())


def _match_warrant(warrant, scope, request_digest):
    authority = warrant.authority_scope
    _check(warrant.operation_class == OPERATION and authority.operation_classes == (OPERATION,)
           and warrant.operation_hash == 'sha256:' + request_digest
           and warrant.target_fingerprint == 'sha256:' + scope.device_id
           and warrant.expected_target_revision == str(scope.session_revision)
           and warrant.decision_dependency_root == DecisionDependencyRoot(())
           and warrant.owner_scope == scope.owner_scope_digest and warrant.lease_epoch == scope.epoch
           and authority.risk_ceiling is RiskLevel.LOW and authority.monetary_ceiling.amount == 0
           and authority.monetary_ceiling.currency == 'USD')


def _initial_lineage(scope):
    # The offline fixture has one session revision and one enrollment per request.
    _check(scope.session_revision == scope.enrollment_generation == 1)


def _witness(ledger, tx, warrant, scope, assignment_revision):
    witness = tx.get(RecordKind.APPROVAL, ledger._key(warrant))
    _check(type(assignment_revision) is int and witness is not None
           and witness.payload.get('schema') == 'aioa.warrant-owner-witness.v1'
           and witness.payload.get('warrant_digest') == warrant.digest()
           and witness.payload.get('session_id') == scope.core_instance
           and witness.payload.get('assignment_revision') == assignment_revision)
    return witness


def _audit_terms(row):
    binding = OperationBinding.bind(row.record_id, OPERATION, {'record_digest': row.payload_digest})
    identity = canonical_sha256([row.kind.value, row.record_id])
    return binding, _key('audit', identity), _key('proof', identity)


def _lineage_keys(challenge, warrant_key):
    return (_key('device', challenge.request_id), _key('session', challenge.request_id),
            _key('enrollment', challenge.nonce), _key('grant', warrant_key))


def _read_join(tx, receipt, ledger, host):
    """Decode and validate the immutable join, independently of live admission."""
    data = receipt.payload
    _check(receipt.revision == 1 and set(data) == {'schema', 'result', 'request_id', 'request_digest',
           'scope_digest', 'keys', 'observed_at', 'authority', 'automatic_retry'}
           and data['schema'] == SCHEMAS['receipt'] and data['result'] == RESULT and data['authority'] == 'NONE'
           and data['automatic_retry'] is False and data['scope_digest'] == canonical_sha256(tx.context.scope))
    _require_hex(data['request_id'], wire.HEX32)
    _require_hex(data['request_digest'])
    _check(receipt.record_id == _key('receipt', data['request_id'])
           and type(data['keys']) is tuple
           and len(data['keys']) == 4 and len(set(data['keys'])) == 4)
    rows = tuple(tx.get(OP, key) for key in data['keys'])
    _check(all(row is not None and row.revision == 1 and row.scope == tx.context.scope for row in rows))
    device, session, enrollment, grant = (_plain(row.payload) for row in rows)
    for payload, stage, fields in (
        (device, 'device', {'device_id', 'transport_spki', 'pairing_digest', 'origin'}),
        (session, 'session', {'scope', 'transport_signature'}),
        (enrollment, 'enrollment', {'challenge', 'host_signature', 'approval_spki', 'possession_signature',
                                    'leaf_digest', 'status_digest', 'status_expires_at'}),
        (grant, 'grant', {'warrant_key', 'warrant_digest', 'assignment_revision', 'admission_digest'}),
    ):
        _check(set(payload) == fields | {'schema'} and payload['schema'] == SCHEMAS[stage])
    scope = AttestationScope(**session['scope'])
    _initial_lineage(scope)
    saved = enrollment['challenge']
    challenge = PreKeyChallenge(scope, saved['request_id'], saved['nonce'], saved['issued_at'], saved['expires_at'])
    _check(saved == challenge.payload() and challenge.request_id == data['request_id']
           and scope.owner_scope_digest == data['scope_digest'] and scope.host_id == host.identity.audience
           and (scope.source_sha, scope.capsule_digest) == host.source and device['origin'] == host.origin
           and device['device_id'] == scope.device_id
           and tuple(data['keys']) == _lineage_keys(challenge, grant['warrant_key'])
           and canonical_sha256((device, session, enrollment)) == data['request_digest'])
    _require_hex(device['pairing_digest'])
    _require_hex(enrollment['leaf_digest'])
    _require_hex(enrollment['status_digest'])
    _require_hex(grant['admission_digest'])
    wire.verify(host.identity.spki, enrollment['host_signature'], saved)
    wire.verify(device['transport_spki'], session['transport_signature'],
                {'schema': PREFIX + 'transport-proof.v1', 'scope': session['scope'],
                 'challenge_digest': challenge.attestation_nonce(), 'origin': device['origin'],
                 'pairing_digest': device['pairing_digest']})
    binding = ApprovalBinding(scope.owner_scope_digest, scope.host_id, scope.device_id,
                              enrollment['approval_spki'], device['transport_spki'], scope.source_sha,
                              scope.capsule_digest, scope.core_instance, scope.admission_generation, scope.epoch)
    proof = ApprovalKeyChallenge(binding, scope.enrollment_generation, scope.session_id,
                                 challenge.attestation_nonce(), challenge.issued_at, challenge.expires_at)
    wire.verify(binding.approval_spki, enrollment['possession_signature'], proof.payload())
    _check(type(data['observed_at']) is int and type(enrollment['status_expires_at']) is int
           and challenge.issued_at <= data['observed_at'] < min(challenge.expires_at, enrollment['status_expires_at']))
    warrant_row = tx.get(OP, grant['warrant_key'])
    _check(warrant_row is not None)
    warrant = EffectWarrant.from_dict(_plain(warrant_row.payload['root']))
    _match_warrant(warrant, scope, data['request_digest'])
    _, state, active = ledger._load(tx, warrant)
    _check(ledger._key(warrant) == grant['warrant_key'] and grant['warrant_digest'] == warrant.digest()
           and active == warrant and state['consumption'] == ledger._receipt(warrant)
           and warrant.issued_at <= datetime.fromtimestamp(data['observed_at'], UTC) < warrant.expires_at)
    _witness(ledger, tx, warrant, scope, grant['assignment_revision'])
    admission_key = 'mobile-operator-' + scope.core_instance
    audit_key = 'mobile-audit-' + canonical_sha256([admission_key, scope.admission_revision])
    audit = tx.get(RecordKind.AUDIT, audit_key)
    _check(audit is not None and audit.payload['actor_id'] == scope.core_instance)
    event = decode_audit(audit)
    _check(event.resource_id == admission_key and event.state_after == 'MOBILE_OPERATOR_ADMISSION'
           and event.content_hashes['content'] == grant['admission_digest'])
    return rows


class NativeLineageQualification:
    def __init__(self, foundation):
        self.foundation = foundation

    @native_producer
    def record(self, owner_capture, capture, evidence, warrant):
        """Consume a dedicated synthetic Warrant and return an inert receipt."""
        from .native_authority import NativeAccessUse, NativeCapacityCoreView, NativePhase

        f = self.foundation
        guard = f.runner._factory._guardian_binding
        gate = getattr(f.runner, 'execution_gate', None)
        _check(guard is not None and guard.managed and guard.native is f.access
               and guard.ledger is f.ledger and guard.governor is f.governor
               and type(gate) is NativeStopCasGate and getattr(f.core, 'execution_gate', None) is gate
               and type(evidence) is SyntheticReadLineage and type(warrant) is EffectWarrant)
        f.access.require_capture(capture, Capability.COMMIT)
        f.access.require_capture(owner_capture, Capability.OWNER_APPROVAL)
        _check(capture.use is owner_capture.use is NativeAccessUse.CONTROL
               and owner_capture.native_digest == capture.native_digest
               and owner_capture.assignment_revision == capture.assignment_revision)
        f.owner._require_qualified_operator()
        now = int(time.time())
        evidence.verify(f.identity.spki, now)
        challenge = evidence.challenge
        scope = challenge.scope
        _initial_lineage(scope)
        request_digest = evidence.request_digest()
        _match_warrant(warrant, scope, request_digest)
        warrant_key = f.ledger._key(warrant)
        keys = _lineage_keys(challenge, warrant_key)
        receipt_key = _key('receipt', challenge.request_id)
        payloads = (*evidence.payloads(), dict(schema=SCHEMAS['grant'], warrant_key=warrant_key,
                    warrant_digest=warrant.digest(), assignment_revision=capture.assignment_revision,
                    admission_digest=capture.native_digest))
        receipt = StoredRecord(RECEIPT, receipt_key, f.ledger.scope, 1, dict(schema=SCHEMAS['receipt'],
            result=RESULT, request_id=challenge.request_id, request_digest=request_digest,
            scope_digest=scope.owner_scope_digest, keys=keys, observed_at=now, authority='NONE', automatic_retry=False))
        rows = tuple(StoredRecord(OP, key, f.ledger.scope, 1, data)
                     for key, data in zip(keys, payloads, strict=True))
        bundles = tuple((row, *_audit_terms(row)) for row in (*rows, receipt))

        def final_check(tx, *, consumed=True):
            f.access.require_capture(capture, Capability.COMMIT, tx=tx)
            f.access.require_capture(owner_capture, Capability.OWNER_APPROVAL)
            wall, mono = time.time(), time.monotonic()
            current = f.governor._load(tx)
            f.governor._clock(current, int(wall))
            f.governor._epoch(current, scope.epoch)
            wall_elapsed = wall - capture.captured_at.timestamp()
            mono_elapsed = mono - capture.monotonic_at
            _check(f.lifecycle.phase is NativePhase.ACTIVE and f.lifecycle._fence is None
                   and not current['kill'] and f.runner.execution_gate is gate and f.core.execution_gate is gate
                   and evidence.origin == f.owner.origin
                   and scope.owner_scope_digest == f.mobile.owner_scope_digest
                   and scope.core_instance == capture.instance_id
                   and (scope.source_sha, scope.capsule_digest) == capture.source
                   and scope.admission_revision == capture.native_revision
                   and scope.admission_generation == capture.admission_generation
                   and scope.composition_digest == capture.composition_digest
                   and scope.fence_revision == capture.fence_sequence
                   and 0 <= wall_elapsed and 0 <= mono_elapsed and abs(wall_elapsed - mono_elapsed) < 1
                   and now <= wall < min(challenge.expires_at, evidence.status.expires_at,
                                         warrant.expires_at.timestamp(), scope.deadline())
                   and scope.tls_expires_at <= math.floor(capture.tls_expires)
                   and scope.admission_expires_at <= min(
                       math.floor(capture.captured_at.timestamp() + capture.auth_deadline - capture.monotonic_at),
                       math.floor(capture.principal.expires_at.timestamp()),
                       math.floor(owner_capture.principal.expires_at.timestamp())))
            NativeCapacityCoreView.read_in_transaction(tx, f).require_idle()
            f.ledger.require_active_in_transaction(tx, warrant, consumed=consumed)
            _witness(f.ledger, tx, warrant, scope, capture.assignment_revision)

        def save(tx):
            _check(self is f.lineage_qualification and tx.context.principal is capture.principal
                   and owner_capture.assignment_revision == capture.assignment_revision)
            final_check(tx, consumed=False)
            _check(all(tx.get(row.kind, row.record_id) is None for row, *_ in bundles))
            f.ledger.consume_in_transaction(tx, warrant)
            for row, operation, audit, proof in bundles:
                tx.insert(row)
                append_domain_event(tx, operation, event_id=audit, proof_id=proof,
                    resource_id=row.record_id, before=None, after=row.payload['schema'],
                    content_digest=row.payload_digest, at=datetime.fromtimestamp(now, UTC))
            _read_join(tx, receipt, f.ledger, f.owner)
            return _plain(receipt.payload)

        with f.lifecycle._admission_boundary():
            return f.runner.run(TransactionContext(capture.principal, Capability.COMMIT), save)

    def readback(self, principal, request_id, request_digest):
        """READ only. An absent exact receipt leaves the outcome HELD."""
        f = self.foundation
        _require_hex(request_id, wire.HEX32)
        _require_hex(request_digest)
        guard = f.runner._factory._guardian_binding
        _check(guard is not None and guard.managed and guard.native is f.access)

        def read(tx):
            receipt = tx.get(RECEIPT, _key('receipt', request_id))
            if receipt is None or receipt.payload.get('request_digest') != request_digest:
                return None
            guard.validate_history(tx)
            return _plain(receipt.payload)

        return f.runner.run(TransactionContext(principal, Capability.READ), read)
