"""Existing signed mobile and Native capture paths with disposable trust inputs."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
import secrets
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from runtime.core_admission import AdmissionError, Capability, CoreAdmission
from runtime.memory_patch.errors import ErrorCode, MemoryPatchError
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, LocalCoreTransaction, RecordKind, TransactionView
from runtime.meta_hackathon.native_authority import NativeAccessUse
from runtime.mobile_gateway import wire
from runtime.mobile_gateway.pairing import Pairing
from runtime.mobile_gateway.protected_transport import TransportHistoryBinding, readback
from runtime.webapp import WebRuntimeService

from nz13_native_foundation_support import apply, approve, fixture_tls, initialize, review
from test_mobile_synthetic_attestation import identity
from test_native_openrouter_composition import build_protected_native_host


@pytest.fixture
def host(tmp_path, monkeypatch):
    native, _ = build_protected_native_host(tmp_path, monkeypatch, offline_read_transport=True)
    try:
        fixture_tls(native)
        assert initialize(native)['status'] == 'INITIALIZED'
        request_id = 'e' * 32
        target = native.operator_request(native.uid, {'op': 'sandbox_target_review', 'request_id': request_id})
        assert native.operator_request(native.uid, {'op': 'sandbox_target_approve', 'request_id': request_id,
            'review_digest': target['review_digest']})['status'] == 'ADOPTED'
        capacity = review(native)
        approve(native, capacity)
        assert apply(native, capacity)['status'] == 'APPLIED'
        yield native
    finally:
        assert native.close() == {'status': 'CLOSED', 'closed': True}
        assert native._transport_gate._closed


def test_protected_read_pairing_rotation_revocation_and_lost_ack(host, monkeypatch):
    mobile = host.mobile
    assert host._transport_gate is host.core.execution_gate is host.runner.execution_gate
    device = identity()
    reader = host.core.local_operator(Capability.READ)
    capture = host.foundation.access.capture(Capability.READ, use=NativeAccessUse.READ)
    prior = dict(admission_digest=capture.native_digest, assignment_revision=capture.assignment_revision,
                 admission_generation=capture.admission_generation, fence_sequence=capture.fence_sequence)
    capture.close()

    def owner(op, **fields):
        return host.operator_request(host.uid, dict(op=op, **fields))

    def packet(path, *, signer=device, **fields):
        data = dict(schema='aioa.mobile.pairing-request.v1', device_spki=signer.spki,
                    nonce=secrets.token_hex(16), issued_at=int(time.time()), audience=host.identity.audience,
                    origin=host.origin, source_sha=host.source[0], capsule_digest=host.source[1], **fields)
        data['signature'] = signer.sign(dict(data, method='POST', path=wire.BASE + path))
        return data

    def send(path, data):
        return mobile.handle('POST', wire.BASE + path, {}, wire.canonical(data))

    def signed(session, path='/status', method='GET'):
        body = b'' if method == 'GET' else b'{}'
        nonce, issued = secrets.token_hex(16), int(time.time())
        proof = wire.request_proof(method, wire.BASE + path, body, token=session['token'], nonce=nonce,
            issued_at=issued, audience=host.identity.audience, source_sha=host.source[0], capsule_digest=host.source[1])
        headers = {'Authorization': 'Bearer ' + session['token'], 'X-AIOA-Nonce': nonce,
            'X-AIOA-Issued-At': str(issued), 'X-AIOA-Audience': host.identity.audience,
            'X-AIOA-Source-SHA': host.source[0], 'X-AIOA-Capsule': host.source[1],
            'X-AIOA-Signature': device.sign(proof)}
        return lambda: mobile.handle(method, wire.BASE + path, headers, body)

    with pytest.raises(MemoryPatchError):
        Pairing(mobile).owner(host.operator_principal(), {'op': 'pairing_invite'})
    assert mobile.handle('POST', wire.BASE + '/approve', {}, b'{}')[0] == 501
    console = SimpleNamespace(meta_owner=host, mobile_only=True, mobile_gateway=mobile, _mobile_console_uid=host.uid)
    with pytest.raises(wire.MobileError) as browser_denied:
        WebRuntimeService.mobile_operator_request(console, {'op': 'pairing_invite'})
    assert browser_denied.value.status == 403
    invite = owner('pairing_invite')
    ident = 'b' * 32
    begin = packet('/pairing/begin', invite=invite, request_id=ident, device_name='Fixture phone')
    code, response = send('/pairing/begin', begin)
    assert code == 200, response
    pending = response['data']
    assert send('/pairing/begin', begin)[0] == 409
    complete = packet('/pairing/complete', request_id=ident)
    assert send('/pairing/complete', complete)[0] == 403
    assert owner('pairing_approve', **{k: pending[k] for k in ('request_id', 'request_digest', 'sas')})['state'] == 'APPROVED'
    assert send('/pairing/complete', packet('/pairing/complete', signer=identity(), request_id=ident))[0] == 401
    code, result = send('/pairing/complete', complete)
    assert code == 200, result
    session = result['data']
    status = signed(session)
    assert status()[0] == 200
    assert status()[0] == 409
    code, result = send('/session/challenge', packet('/session/challenge', device_id=device.audience))
    assert code == 200, result
    challenge = result['data']
    reconnect = packet('/session/reconnect', **{k: challenge[k] for k in
                       ('device_id', 'challenge_id', 'challenge_nonce')})
    original = LocalCoreTransaction.commit

    def lose_ack(tx):
        plan = tx._guardian.native_plan
        original(tx)
        if plan is not None and plan.transport_payload:
            raise OSError('fixture: committed reconnect acknowledgment lost')

    with monkeypatch.context() as fault:
        fault.setattr(LocalCoreTransaction, 'commit', lose_ack)
        assert send('/session/reconnect', reconnect)[0] == 503
    digest = wire.digest(wire.canonical(reconnect))
    exact = readback(mobile, reader, 'session_reconnect', reconnect['nonce'], digest)
    assert exact == dict(action='session_reconnect', request_id=reconnect['nonce'], request_digest=digest,
                         authority='NONE', automatic_retry=False)
    assert readback(mobile, reader, 'session_reconnect', reconnect['nonce'], '0' * 64) is None
    assert readback(mobile, reader, 'session_reconnect', '0' * 32, digest) is None
    with pytest.raises(MemoryPatchError):
        readback(mobile, reader, 'session_reconnect', 'invalid', digest)
    assert send('/session/reconnect', reconnect)[0] == 409
    assert signed(session)()[0] == 401

    manager = host.core.local_operator(Capability.MANAGE)
    host.foundation.governor.set_kill(manager, True)
    assert send('/session/challenge', packet('/session/challenge', device_id=device.audience))[0] == 503
    assert readback(mobile, reader, 'session_reconnect', reconnect['nonce'], digest) == exact
    host.foundation.governor.set_kill(manager, False)

    with pytest.raises(AdmissionError):
        readback(mobile, replace(reader, scope=replace(reader.scope, slot_id='wrong-slot')),
                 'session_reconnect', reconnect['nonce'], digest)
    scan = TransactionView.scan
    for corrupt in (lambda rows: rows + rows[-1:], lambda rows: rows[:-1]):
        def invalid_history(view, kind, **kwargs):
            rows = scan(view, kind, **kwargs)
            return corrupt(rows) if kind is RecordKind.RECEIPT else rows
        with monkeypatch.context() as fault:
            fault.setattr(TransactionView, 'scan', invalid_history)
            with pytest.raises(MemoryPatchError):
                readback(mobile, reader, 'session_reconnect', reconnect['nonce'], digest)

    code, response = send('/session/challenge', packet('/session/challenge', device_id=device.audience))
    assert code == 200, response
    challenge = response['data']
    code, response = send('/session/reconnect', packet('/session/reconnect', **{k: challenge[k] for k in
                          ('device_id', 'challenge_id', 'challenge_nonce')}))
    assert code == 200, response
    fresh_session = response['data']
    assert signed(fresh_session, '/session/revoke', 'POST')()[0] == 200
    assert signed(fresh_session)()[0] == 401
    assert owner('pairing_revoke', device_id=device.audience)['revoked']
    assert send('/session/challenge', packet('/session/challenge', device_id=device.audience))[0] == 403
    assert readback(mobile, reader, 'session_reconnect', reconnect['nonce'], digest) == exact
    host.foundation.governor.set_kill(manager, True)

    # The execution profile keeps its spent NEW_ONLY store fenced after exit.
    assignment = host.core._assignment
    store_path = host.runner._factory.path
    store = host.runner._factory._guardian_store
    binding = TransportHistoryBinding(host.instance_id, host.source, host.foundation.spec.digest,
                                      host.identity.audience, host.origin, host.identity.spki)
    policy = host.foundation.governor.policy
    assert host.close() == {'status': 'CLOSED', 'closed': True}
    original_store = sha256(store_path.read_bytes()).digest()
    restarted = CoreAdmission(assignment)
    try:
        with pytest.raises(MemoryPatchError) as denied:
            LocalCoreRecordFactory.for_deployment(restarted, restarted.local_operator(Capability.MANAGE))
        assert denied.value.code is ErrorCode.RECOVERY_REQUIRED
        with pytest.raises(MemoryPatchError):
            readback(mobile, reader, 'session_reconnect', reconnect['nonce'], digest)
        assert sha256(store_path.read_bytes()).digest() == original_store
    finally:
        restarted.close()
    payload = dict(store=asdict(store.identity), records_identity=store.file, marker_identity=store.marker,
                   image_sha256=original_store.hex(), transport=asdict(binding), policy=asdict(policy),
                   exact=exact, **prior)
    payload['store']['mode'] = store.identity.mode.value
    result = subprocess.run([sys.executable, '-B', 'tests/_guardian_historical_process.py'],
                            input=json.dumps(payload), text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    print(result.stdout.strip())
