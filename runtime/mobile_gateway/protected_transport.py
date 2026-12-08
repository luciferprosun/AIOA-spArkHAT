"""Offline-only READ transport producers on the managed Native Guardian."""

import math
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime

from runtime.core_admission import Capability
from runtime.memory_patch.audit import append_domain_event, decode_audit
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence._guardian_native import (
    AUDIT, BOX, OP, RECEIPT, _ORIGINS, _ORIGINALS, _captures, _code, _deny, _plain, native_producer,
    NativeProducers,
)
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import StoredRecord, TransactionContext
from runtime.red_hat.native_stop_gate import NativeStopCasGate

from . import wire
from .service import SCHEMA as MOBILE_SCHEMA, require

SCHEMA = 'aioa.native-read-transport.receipt.v1'
STAMP = 'transport_lineage'
OWNER = {'pairing_invite', 'pairing_approve', 'pairing_revoke'}
STATES = {
    'pairing_invite': ('INVITE',),
    'pairing_begin': ('INVITE', 'REQUEST', 'PAIRING_NONCE'),
    'pairing_approve': ('REQUEST', 'DEVICE'),
    'pairing_status': ('REQUEST', 'PAIRING_NONCE'),
    'pairing_complete': ('REQUEST', 'PAIRING_NONCE', 'SESSION'),
    'session_challenge': ('DEVICE', 'RECONNECT_CHALLENGE'),
    'session_reconnect': ('DEVICE', 'RECONNECT_CHALLENGE', 'SESSION'),
    'authenticate': ('SESSION', 'NONCE'),
    'session_revoke': ('SESSION',),
    'pairing_revoke': ('DEVICE', 'SESSION'),
    'observe': ('OBSERVATION',),
}
PREFIXES = {
    'INVITE': 'invite-', 'REQUEST': 'pairing-', 'PAIRING_NONCE': 'pairing-nonce-',
    'DEVICE': 'device-', 'RECONNECT_CHALLENGE': 'challenge-', 'SESSION': 'session-device-',
    'NONCE': 'nonce-', 'OBSERVATION': 'observation-',
}
FIELDS = {
    'INVITE': 'packet used core_instance_id',
    'REQUEST': ('phase device_id request_id request_digest device_spki device_name sas expires_at '
                'core_instance_id audience origin source_sha capsule_digest owner_scope_digest nonce_count'),
    'PAIRING_NONCE': 'request_sha256',
    'DEVICE': ('device_id device_spki device_name audience origin owner_scope_digest revoked approved_at '
               'approval_request_digest approval_instance_id approval_source_sha approval_capsule_digest '
               'nonce_count challenge_count scope'),
    'RECONNECT_CHALLENGE': ('device_id challenge_id challenge_nonce expires_at used approval_request_digest '
                            'core_instance_id source_sha capsule_digest audience owner_scope_digest origin'),
    'SESSION': ('device_spki device_id session_id source_sha capsule_digest owner_scope_digest expires_at revoked '
                'nonce_count audience core_instance_id approval_request_digest origin binding_id token_hash'),
    'NONCE': 'proof_sha256 session_id nonce method path',
    'OBSERVATION': 'device_id session_id proof signature core_instance_id',
}
STAMP_FIELDS = {
    'instance', 'admission_key', 'admission_revision', 'admission_digest', 'assignment_revision',
    'generation', 'fence', 'composition', 'epoch', 'source', 'capsule', 'scope', 'audience', 'origin',
}


def _state(payload):
    name = payload['state'].removeprefix('MOBILE_')
    return {'PAIRING_INVITE': 'INVITE', 'PAIRING_REQUEST': 'REQUEST'}.get(name, name)


def _receipt_key(action, request_id, digest):
    return 'native-read-transport-' + canonical_sha256([action, request_id, digest])


def _terms(row):
    binding = OperationBinding.bind(row.record_id, 'NATIVE_READ_TRANSPORT', {'receipt_digest': row.payload_digest})
    return binding, row.record_id + '-audit', row.record_id + '-proof'


def _check(ok):
    if not ok:
        _deny()


class TransportWrites:
    """Stage projections in the original transaction and coalesce revisions."""

    def __init__(self, view, stamp, deadline, now):
        self.view, self.stamp, self.deadline, self.now = view, stamp, deadline, now
        self.rows = {}
        self.checked = []

    def get(self, kind, key):
        return self.rows[key][1] if kind is OP and key in self.rows else self.view.get(kind, key)

    def scan(self, kind, *, limit, states):
        _check(kind is OP)
        rows = {r.record_id: r for r in self.view.scan(kind, limit=limit, states=states)}
        for key, (_, row) in self.rows.items():
            if row.payload['state'] in states:
                rows[key] = row
        return tuple(rows[key] for key in sorted(rows)[:limit])

    def record(self, key, data, prior, at):
        current = self.get(OP, key)
        _check(current == prior and abs(at - self.now) <= 1 and len(self.rows) < 4)
        original = self.rows[key][0] if key in self.rows else prior
        revision = original.revision + 1 if original else 1
        row = StoredRecord(OP, key, self.view.context.scope, revision, {'schema': MOBILE_SCHEMA, **data})
        self.rows[key] = (original, row)
        return row

    def require_current(self, row, *, allow_revoked=False):
        require(row is not None, 403)
        data = row.payload
        expiry = (data['packet']['invite']['expires_at'] if _state(data) == 'INVITE'
                  else data.get('expires_at', self.deadline))
        require(data.get(STAMP) == self.stamp and self.now < expiry
                and (allow_revoked or not data.get('revoked', False)), 403)
        self.checked.append(expiry)

    def require_session(self, row, *, allow_revoked=False):
        self.require_current(row, allow_revoked=allow_revoked)
        data = row.payload
        device = self.get(OP, 'mobile-device-' + data['device_id'])
        self.require_current(device)
        require(data['binding_id'] == data['device_id'] and data['origin'] == self.stamp['origin']
                and data['device_spki'] == device.payload['device_spki']
                and data['approval_request_digest'] == device.payload['approval_request_digest'], 403)

    def require_observation(self, session):
        row = self.get(OP, 'mobile-session-device-' + session.data['device_id'])
        revoked = session.path == wire.BASE + '/session/revoke'
        self.require_session(row, allow_revoked=revoked)
        require(row.payload['session_id'] == session.data['session_id'], 403)
        nonce = self.get(OP, 'mobile-nonce-' + wire.digest((session.data['session_id'] + session.nonce).encode()))
        require(nonce is not None and nonce.payload.get(STAMP) == self.stamp
                and (nonce.payload['method'], nonce.payload['path']) == (session.method, session.path), 403)


def _entry(action, callback):
    from runtime.meta_hackathon.runtime_adapter import NativeMobileComposition
    from .pairing import Pairing
    from .service import MobileGateway

    entry, name = {
        'pairing_invite': (Pairing.owner, 'save'),
        'pairing_approve': (Pairing.owner, 'approve'),
        'pairing_revoke': (Pairing.owner, 'revoke'),
        'pairing_begin': (Pairing.handle, 'begin'),
        'pairing_status': (Pairing.handle, 'access'),
        'pairing_complete': (Pairing.handle, 'access'),
        'session_challenge': (Pairing.handle, 'reconnect'),
        'session_reconnect': (Pairing.handle, 'reconnect'),
        'authenticate': (MobileGateway._authenticate, 'consume'),
        'session_revoke': (MobileGateway._dispatch, 'revoke'),
        'observe': (MobileGateway._observe, 'observe'),
    }[action]
    original = _ORIGINALS[entry]
    ingress = NativeMobileComposition._operator_request if action in OWNER else MobileGateway.handle
    _check(entry in _ORIGINS.get() and ingress in _ORIGINS.get()
           and callback.__code__ is _code(original, name) and callback.__globals__ is original.__globals__)
    return _captures(callback)


@native_producer
def run(gateway, action, request, callback, capture):
    from runtime.meta_hackathon.native_authority import NativeAccessUse

    f = gateway.native_host.foundation
    gate = f.owner._transport_gate
    guard = f.runner._factory._guardian_binding
    _check(f.mobile is gateway and gateway.protected_transport and guard is not None and guard.managed
           and guard.native is f.access and guard.governor is f.governor and guard.ledger is f.ledger
           and type(gate) is NativeStopCasGate and f.runner.execution_gate is gate and f.core.execution_gate is gate)
    cells = _entry(action, callback)
    _check(cells.get('g', gateway) is gateway and getattr(cells.get('self'), 'g', gateway) is gateway
           and (cells.get('self') is gateway or getattr(cells.get('self'), 'g', None) is gateway))
    purpose = Capability.OWNER_APPROVAL if action in OWNER else Capability.COMMIT
    if purpose is Capability.COMMIT:
        _check(capture is None)
        with f.access.capture(purpose, use=NativeAccessUse.CONTROL) as admitted:
            return _commit(gateway, action, request, callback, admitted, gate)
    return _commit(gateway, action, request, callback, capture, gate)


@native_producer
def _commit(gateway, action, request, callback, capture, gate):
    from runtime.meta_hackathon.native_authority import NativeAccessUse

    f = gateway.native_host.foundation
    purpose = Capability.OWNER_APPROVAL if action in OWNER else Capability.COMMIT
    f.access.require_capture(capture, purpose)
    _check(capture.use is NativeAccessUse.CONTROL)
    request_digest = wire.digest(wire.canonical(request))
    request_id = request.get('nonce') or request.get('request_id') or secrets.token_hex(16)
    receipt_key = _receipt_key(action, request_id, request_digest)
    receipt_kind = OP if action in OWNER else RECEIPT
    admission_deadline = math.floor(min(
        capture.captured_at.timestamp() + capture.auth_deadline - capture.monotonic_at, capture.tls_expires,
    ))
    deadline = min(admission_deadline, math.floor(capture.principal.expires_at.timestamp()))

    def fence(tx, *, epoch):
        f.access.require_capture(capture, purpose, tx=tx)
        f.lifecycle.require_execution()
        state = f.governor._load(tx)
        wall, mono = time.time(), time.monotonic()
        observed = int(wall)
        f.governor._clock(state, observed)
        f.governor._epoch(state, epoch if epoch is not None else state['epoch'])
        _check(f.runner.execution_gate is f.core.execution_gate is gate
               and (not state['kill'] or action in ('pairing_revoke', 'session_revoke'))
               and wall < deadline
               and abs((wall - capture.captured_at.timestamp()) - (mono - capture.monotonic_at)) < 1)
        if 'issued_at' in request:
            require(abs(observed - request['issued_at']) <= 30)
        return state, observed

    def prepare(tx):
        governor, now = fence(tx, epoch=None)
        epoch = governor['epoch']
        require(tx.get(receipt_kind, receipt_key) is None, 409)
        stamp = dict(instance=capture.instance_id, admission_key=capture.native_record_id,
                     admission_revision=capture.native_revision, admission_digest=capture.native_digest,
                     assignment_revision=capture.assignment_revision, generation=capture.admission_generation,
                     fence=capture.fence_sequence, composition=capture.composition_digest, epoch=epoch,
                     source=capture.source[0], capsule=capture.source[1], scope=gateway.owner_scope_digest,
                     audience=gateway.identity.audience, origin=gateway.origin)
        staged = TransportWrites(tx, stamp, admission_deadline, now)
        result = callback(staged)
        projections, expected = [], {}
        from runtime.memory_patch.persistence._guardian_native import _pair

        for key, (prior, row) in staged.rows.items():
            data = _plain(row.payload)
            # Keep authority lineage fixed across nonce/CAS bookkeeping.
            if prior is not None and action not in ('pairing_approve', 'session_challenge',
                                                      'pairing_complete', 'session_reconnect'):
                data[STAMP] = _plain(prior.payload[STAMP])
            elif prior is not None and data['state'] not in (
                    'MOBILE_DEVICE', 'MOBILE_RECONNECT_CHALLENGE', 'MOBILE_SESSION'):
                data[STAMP] = _plain(prior.payload[STAMP])
            else:
                data[STAMP] = stamp
            row = StoredRecord(OP, key, tx.context.scope, row.revision, data)
            projections.append((prior, row))
            version = canonical_sha256([key, row.revision])
            expected.update(_pair(key, 'mobile-audit-' + version,
                                  'mobile-outbox-' + version, replace=prior is not None))
        _validate_bundle(action, stamp, projections, now)
        _validate_request(action, request, lambda key: tx.get(OP, key),
                          projections, stamp, now, gateway.identity.spki)
        receipt = StoredRecord(receipt_kind, receipt_key, tx.context.scope, 1, dict(
            schema=SCHEMA, action=action, request_id=request_id, request_digest=request_digest,
            observed_at=now, lineage=stamp, governor_version=governor['version'], request=request,
            authority='NONE', automatic_retry=False,
            rows=[dict(key=r.record_id, revision=r.revision, data=_plain(r.payload)) for _, r in projections]))
        terms = _terms(receipt)
        expected.update({(receipt_kind, receipt_key): False, (AUDIT, terms[1]): False, (BOX, terms[2]): False})

        def final(view):
            final_governor, observed = fence(view, epoch=epoch)
            _check(final_governor['version'] == governor['version']
                   and observed < min(staged.checked, default=deadline))

        return expected, (projections, receipt, terms, result), final

    def save(tx):
        _check(tx.context.principal is capture.principal)
        # Attached by Guardian from the exact registered plan on this attempt.
        plan = tx._adapter._guardian.native_plan
        _check(plan.transport_prepare is prepare)
        projections, receipt, (binding, audit, proof), result = plan.transport_payload
        now = receipt.payload['observed_at']
        for prior, row in projections:
            data = _plain(row.payload)
            data.pop('schema')
            gateway._record(tx, row.record_id, data, prior, at=now)
        tx.insert(receipt)
        append_domain_event(tx, binding, event_id=audit, proof_id=proof,
                            resource_id=receipt.record_id, before=None, after=SCHEMA,
                            content_digest=receipt.payload_digest, at=datetime.fromtimestamp(now, UTC))
        return result

    # Check before capturing the store and again at Guardian's final prepare.
    with f.lifecycle._admission_boundary():
        _check(tuple(gateway.missions.source_probe()) == capture.source)
        return gateway._run(purpose, save, capture.principal)


def producer_plan(access, context, cells):
    f = access.foundation
    capture = cells['capture']
    gateway = cells['gateway']
    _check(run in _ORIGINS.get() and gateway is f.mobile and gateway.protected_transport
           and capture.principal is context.principal)
    access.require_capture(capture, context.purpose)
    return cells['prepare']


def _validate_bundle(action, stamp, pairs, now):
    """Validate the closed projection families and per-action bundle shape."""
    allowed = STATES[action]
    states = []
    for prior, row in pairs:
        data = row.payload
        state = _state(data)
        states.append(state)
        _check(data['schema'] == MOBILE_SCHEMA and state in allowed
               and row.record_id.startswith('mobile-' + PREFIXES[state])
               and set(data[STAMP]) == STAMP_FIELDS
               and all(data[STAMP][k] == stamp[k] for k in ('scope', 'audience', 'origin', 'composition'))
               and row.revision == (1 if prior is None else prior.revision + 1))
        fields = set(FIELDS[state].split()) | {'schema', 'state', STAMP}
        if state == 'DEVICE' and 'recent_nonces' in data:
            fields.add('recent_nonces')
        _check(set(data) == fields)
        if prior is not None:
            _check(prior.payload['state'] == data['state'])
        for key, field in (('core_instance_id', 'instance'), ('owner_scope_digest', 'scope'),
                           ('audience', 'audience'), ('origin', 'origin'),
                           ('source_sha', 'source'), ('capsule_digest', 'capsule')):
            _check(key not in data or data[key] == data[STAMP][field])
        if state in ('DEVICE', 'SESSION', 'REQUEST'):
            _check(data['device_id'] == wire.digest(wire.unbase64(data['device_spki'])))
            wire.public_key(data['device_spki'])
        if state in ('DEVICE', 'SESSION', 'RECONNECT_CHALLENGE'):
            _check(row.record_id == 'mobile-' + PREFIXES[state] + data['device_id'])
        if state == 'DEVICE':
            _check(data['scope'] == 'STATUS_READ_ONLY' and type(data['revoked']) is bool
                   and wire.HEX64.fullmatch(data['approval_request_digest'])
                   and (data['approval_instance_id'], data['approval_source_sha'], data['approval_capsule_digest'])
                   == (data[STAMP]['instance'], data[STAMP]['source'], data[STAMP]['capsule']))
        if state == 'SESSION':
            _check(data['binding_id'] == data['device_id'] and wire.HEX32.fullmatch(data['session_id'])
                   and wire.HEX64.fullmatch(data['token_hash']) and 0 <= data['nonce_count'] <= 512
                   and type(data['revoked']) is bool)
        if state == 'REQUEST':
            _check(row.record_id == 'mobile-pairing-' + data['request_id']
                   and data['phase'] in ('PENDING', 'APPROVED', 'COMPLETED'))
        if action in ('pairing_begin', 'pairing_approve', 'pairing_complete', 'session_challenge',
                      'session_reconnect', 'authenticate') and 'expires_at' in data:
            _check(now < data['expires_at'])
    required = set(allowed) - ({'SESSION'} if action == 'pairing_revoke' else set())
    _check(required <= set(states) <= set(allowed) and len(states) == len(set(states)))
    by_state = {_state(row.payload): (prior, row.payload) for prior, row in pairs}
    if 'REQUEST' in by_state:
        prior, request = by_state['REQUEST']
        phase = {'pairing_begin': (None, 'PENDING'), 'pairing_approve': ('PENDING', 'APPROVED'),
                 'pairing_complete': ('APPROVED', 'COMPLETED')}.get(action)
        if phase is not None:
            _check((prior.payload['phase'] if prior else None, request['phase']) == phase)
        else:
            _check(prior is not None and prior.payload['phase'] == request['phase'])
        for name in ('DEVICE', 'SESSION'):
            if name in by_state:
                data = by_state[name][1]
                _check(data['device_id'] == request['device_id']
                       and data['approval_request_digest'] == request['request_digest'])
    if 'SESSION' in by_state:
        prior, session = by_state['SESSION']
        if action in ('pairing_complete', 'session_reconnect'):
            _check(not session['revoked'] and session['nonce_count'] == 0 and session[STAMP] == stamp
                   and (prior is None or session['session_id'] != prior.payload['session_id']))
        else:
            _check(prior is not None)
            old, updated = _plain(prior.payload), _plain(session)
            if action == 'authenticate':
                _check(not old['revoked'])
                old['nonce_count'] += 1
            else:
                old['revoked'] = True
            _check(old == updated)
    if action == 'pairing_revoke':
        prior, device = by_state['DEVICE']
        _check(prior is not None and device['revoked'] is True
               and _plain(device) == dict(_plain(prior.payload), revoked=True))
    if action == 'session_reconnect':
        device = by_state['DEVICE'][1]
        challenge = by_state['RECONNECT_CHALLENGE'][1]
        session = by_state['SESSION'][1]
        _check(challenge['used'] is True and challenge['device_id'] == session['device_id'] == device['device_id']
               and challenge['approval_request_digest'] == session['approval_request_digest']
               == device['approval_request_digest'])


def _validate_request(action, request, lookup, pairs, stamp, now, host_spki):
    from .pairing import COMMON, EXTRA, OWNER_FIELDS

    data = {_state(row.payload): row for _, row in pairs}
    if action in OWNER:
        _check(set(request) == OWNER_FIELDS[action] and request['op'] == action)
        if action == 'pairing_invite':
            invite = data['INVITE'].payload['packet']
            wire.verify(host_spki, invite['signature'], _plain(invite['invite']))
            _check(invite['invite']['owner_scope_digest'] == stamp['scope']
                   and invite['invite']['issued_at'] <= now < invite['invite']['expires_at'])
        elif action == 'pairing_approve':
            pending = data['REQUEST'].payload
            _check(all(pending[k] == request[k] for k in ('request_id', 'request_digest', 'sas')))
        else:
            _check(request['device_id'] == data['DEVICE'].payload['device_id'])
        return
    if action in EXTRA:
        _check(set(request) == COMMON | EXTRA[action] and request['schema'] == 'aioa.mobile.pairing-request.v1'
               and type(request['issued_at']) is int and abs(now - request['issued_at']) <= 30
               and request['audience'] == stamp['audience'] and request['origin'] == stamp['origin']
               and (request['source_sha'], request['capsule_digest']) == (stamp['source'], stamp['capsule']))
        group, suffix = action.split('_', 1)
        path = wire.BASE + '/' + group + '/' + suffix
        proof = {k: v for k, v in request.items() if k != 'signature'}
        proof.update(method='POST', path=path)
        wire.verify(request['device_spki'], request['signature'], proof)
        if group == 'pairing':
            pending = data['REQUEST']
            nonce = data['PAIRING_NONCE']
            _check(pending.payload['device_spki'] == request['device_spki']
                   and pending.payload['request_id'] == request['request_id'] and pending.payload[STAMP] == stamp
                   and nonce.record_id == 'mobile-pairing-nonce-' + wire.digest(
                       wire.canonical([pending.record_id, request['nonce']]))
                   and nonce.payload['request_sha256'] == wire.digest(wire.canonical(request)))
            if action == 'pairing_complete':
                device = lookup('mobile-device-' + pending.payload['device_id'])
                _check(device is not None and not device.payload['revoked'] and device.payload[STAMP] == stamp
                       and device.payload['device_spki'] == pending.payload['device_spki']
                       and device.payload['approval_request_digest'] == pending.payload['request_digest'])
            if action == 'pairing_begin':
                invite = data['INVITE']
                old = lookup(invite.record_id)
                _check(old is not None and not old.payload['used'] and invite.payload['used']
                       and old.payload[STAMP] == stamp
                       and _plain(old.payload['packet']) == request['invite'] == _plain(invite.payload['packet'])
                       and now < invite.payload['packet']['invite']['expires_at']
                       and pending.payload['request_digest'] == wire.digest(wire.canonical(proof)))
        else:
            device, challenge = data['DEVICE'], data['RECONNECT_CHALLENGE']
            _check(device.payload['device_id'] == request['device_id']
                   and device.payload['device_spki'] == request['device_spki']
                   and device.payload[STAMP] == stamp and not device.payload['revoked']
                   and challenge.payload[STAMP] == stamp)
            if action == 'session_reconnect':
                old = lookup(challenge.record_id)
                _check(old is not None and old.payload[STAMP] == stamp and not old.payload['used']
                       and all(old.payload[k] == request[k] == challenge.payload[k]
                               for k in ('challenge_id', 'challenge_nonce')))
        return
    if action == 'observe':
        row = data['OBSERVATION']
        observation = row.payload
        session = lookup('mobile-session-device-' + request['device_id'])
        nonce = lookup('mobile-nonce-' + wire.digest((request['session_id'] + request['nonce']).encode()))
        _check(session is not None and nonce is not None and nonce.payload[STAMP] == stamp
               and session.payload[STAMP] == stamp and now < session.payload['expires_at']
               and (nonce.payload['method'], nonce.payload['path']) == (request['method'], request['path'])
               and (not session.payload['revoked'] or request['path'] == wire.BASE + '/session/revoke')
               and observation['device_id'] == request['device_id']
               and observation['session_id'] == session.payload['session_id'] == request['session_id']
               and _plain(observation['proof']) == request
               and row.record_id == 'mobile-observation-' + wire.digest(wire.canonical(
                   [request['session_id'], request['nonce'], request['path']])))
        wire.verify(host_spki, observation['signature'], request)
        return
    session = data['SESSION']
    old = lookup(session.record_id)
    _check(old is not None and old.payload[STAMP] == stamp and not old.payload['revoked']
           and now < old.payload['expires_at'])
    device = lookup('mobile-device-' + session.payload['device_id'])
    _check(device is not None and not device.payload['revoked'] and device.payload[STAMP] == stamp
           and device.payload['approval_request_digest'] == session.payload['approval_request_digest']
           and device.payload['device_spki'] == session.payload['device_spki'])
    nonce_key = 'mobile-nonce-' + wire.digest((session.payload['session_id'] + request['nonce']).encode())
    if action == 'authenticate':
        proof = {k: v for k, v in request.items() if k != 'signature'}
        nonce = data['NONCE']
        _check(nonce.record_id == nonce_key and nonce.payload['session_id'] == old.payload['session_id']
               and all(nonce.payload[k] == proof[k] for k in ('nonce', 'method', 'path'))
               and nonce.payload['proof_sha256'] == wire.digest(wire.canonical(proof))
               and proof['token_sha256'] == old.payload['token_hash']
               and proof['audience'] == stamp['audience']
               and (proof['source_sha'], proof['capsule_digest']) == (stamp['source'], stamp['capsule'])
               and abs(now - proof['issued_at']) <= 30
               and wire.route(proof['method'], proof['path'])[0] in ('status', 'status_page', 'revoke'))
        wire.verify(old.payload['device_spki'], request['signature'], proof)
    else:
        nonce = lookup(nonce_key)
        _check(request['session_id'] == old.payload['session_id'] and nonce is not None
               and nonce.payload[STAMP] == stamp and nonce.payload['method'] == 'POST'
               and nonce.payload['path'] == wire.BASE + '/session/revoke')


@dataclass(frozen=True, slots=True)
class TransportHistoryBinding:
    instance: str
    source: tuple[str, str]
    composition: str
    audience: str
    origin: str
    spki: str


def history(binding, policy, tx, rows, receipts, audits):
    """Account for each revision and its protected admission and receipt."""
    from runtime.mission.governor import _check_history_clock, _history_key

    latest = {}
    observed = set()
    owner_records = set()
    requests = set()
    ordered = []
    for receipt in (*receipts, *rows):
        if receipt.payload.get('schema') != SCHEMA:
            continue
        _, audit_key, _ = _terms(receipt)
        audit = tx.get(AUDIT, audit_key)
        _check(audit is not None)
        ordered.append((decode_audit(audit).sequence_number, receipt))
    for sequence, receipt in sorted(ordered, key=lambda item: item[0]):
        data = _plain(receipt.payload)
        stamp = data['lineage']
        action, ident, digest = data['action'], data['request_id'], data['request_digest']
        _check(receipt.revision == 1 and receipt.scope == tx.context.scope
               and set(data) == {'schema', 'action', 'request_id', 'request_digest', 'observed_at',
                                  'lineage', 'governor_version', 'request', 'authority', 'automatic_retry', 'rows'}
               and data['authority'] == 'NONE' and data['automatic_retry'] is False
               and action in STATES and receipt.kind is (OP if action in OWNER else RECEIPT)
               and wire.HEX32.fullmatch(ident) and wire.HEX64.fullmatch(digest)
               and receipt.record_id == _receipt_key(action, ident, digest)
               and digest == wire.digest(wire.canonical(data['request']))
               and ident == (data['request'].get('nonce') or data['request'].get('request_id') or ident)
               and set(stamp) == STAMP_FIELDS and stamp['scope'] == canonical_sha256(tx.context.scope)
               and stamp['audience'] == binding.audience and stamp['origin'] == binding.origin
               and (stamp['source'], stamp['capsule']) == binding.source
               and stamp['composition'] == binding.composition and stamp['instance'] == binding.instance
               and stamp['admission_key'] == 'mobile-operator-' + stamp['instance']
               and type(data['observed_at']) is int
               and all(type(stamp[k]) is int and stamp[k] >= 0 for k in
                       ('admission_revision', 'assignment_revision', 'generation', 'fence', 'epoch'))
               and stamp['admission_revision'] > 0 and stamp['epoch'] > 0)
        request = (action, ident)
        _check(request not in requests)
        requests.add(request)
        version = data['governor_version']
        _check(type(version) is int and 0 < version < 1024)
        governor_key = _history_key(policy, version)
        governor_row = tx.get(OP, governor_key)
        governor_audit = tx.get(AUDIT, 'governor-' + governor_key)
        next_audit = tx.get(AUDIT, 'governor-' + _history_key(policy, version + 1))
        _check(governor_row is not None and governor_audit is not None
               and decode_audit(governor_audit).sequence_number < sequence
               and (next_audit is None or sequence < decode_audit(next_audit).sequence_number))
        state = governor_row.payload['outcome']['state']
        _check(state['epoch'] == stamp['epoch']
               and (not state['kill'] or action in ('pairing_revoke', 'session_revoke')))
        _check_history_clock(policy, state, data['observed_at'])
        admission = tx.get(AUDIT, 'mobile-audit-' + canonical_sha256(
            [stamp['admission_key'], stamp['admission_revision']]))
        _check(admission is not None and admission.payload['actor_id'] == stamp['instance'])
        event = decode_audit(admission)
        _check(event.resource_id == stamp['admission_key'] and event.state_after == 'MOBILE_OPERATOR_ADMISSION'
               and event.content_hashes['content'] == stamp['admission_digest'] and event.sequence_number < sequence)
        pairs = []
        for saved in data['rows']:
            _check(set(saved) == {'key', 'revision', 'data'})
            row = StoredRecord(OP, saved['key'], tx.context.scope, saved['revision'], saved['data'])
            prior = latest.get(row.record_id)
            pairs.append((prior, row))
        _validate_bundle(action, stamp, pairs, data['observed_at'])
        _validate_request(action, data['request'], latest.get, pairs, stamp, data['observed_at'], binding.spki)
        for prior, row in pairs:
            latest[row.record_id] = row
            identity = canonical_sha256([row.record_id, row.revision])
            operation = OperationBinding.bind('mobile-op-' + identity, 'MOBILE_TRANSPORT_RECORD',
                dict(record_digest=row.payload_digest, source_sha=stamp['source'], capsule_digest=stamp['capsule'],
                     owner_scope_digest=stamp['scope'], audience=stamp['audience']))
            NativeProducers._audit(tx, audits, row.record_id, 'mobile-audit-' + identity, 'mobile-outbox-' + identity,
                                   operation, row.payload_digest, prior.payload['state'] if prior else None,
                                   row.payload['state'])
        operation, audit, proof = _terms(receipt)
        event = decode_audit(tx.get(AUDIT, audit))
        _check(event.actor_id == stamp['instance']
               and event.actor_type.value == ('USER' if action in OWNER else 'COMMIT_SERVICE'))
        NativeProducers._audit(tx, audits, receipt.record_id, audit, proof, operation, receipt.payload_digest, None, SCHEMA)
        (owner_records if receipt.kind is OP else observed).add(receipt.record_id)
    _check(latest == {row.record_id: row for row in rows if STAMP in row.payload})
    return latest.keys() | owner_records, observed


def _lookup_key(action, request_id, request_digest):
    _check(type(action) is str and action in STATES and type(request_id) is str and wire.HEX32.fullmatch(request_id)
           and type(request_digest) is str and wire.HEX64.fullmatch(request_digest))
    return (OP if action in OWNER else RECEIPT), _receipt_key(action, request_id, request_digest)


def _read_receipt(row, action, request_id, request_digest):
    data = row.payload
    _check(data['schema'] == SCHEMA and (data['action'], data['request_id'], data['request_digest'])
           == (action, request_id, request_digest))
    return {k: data[k] for k in ('action', 'request_id', 'request_digest', 'authority', 'automatic_retry')}


def readback(gateway, principal, action, request_id, request_digest):
    """Exact read-only lookup in an admitted graph, including after a lost ACK."""
    kind, key = _lookup_key(action, request_id, request_digest)
    guard = gateway.runner._factory._guardian_binding
    _check(gateway.protected_transport and guard is not None and guard.managed
           and guard.native is gateway.native_host.foundation.access)
    def read(tx):
        row = tx.get(kind, key)
        if row is None:
            return None
        guard.validate_history(tx)
        return _read_receipt(row, action, request_id, request_digest)

    return gateway.runner.run(TransactionContext(principal, Capability.READ), read)
