"""Synthetic fixtures only. No host port, Chromium, H1 or production credentials."""
from dataclasses import replace
from hashlib import sha256
import json
import socket
import unittest
from unittest.mock import Mock, patch

import test_live44_h2_authority as authority
import test_live44_h2_native_evidence as fixtures
from runtime.browser_agent.sparkhat_browser import (
    _h2_broker as broker, _h2_kernel as kernel, _h2_native_evidence as native, _h2_transport as transport,
)
from runtime.browser_agent.sparkhat_browser._h2_http import CASES_SHA256, FRAME_LIMIT, _Held, _read_closed_input
from runtime.core_admission import Capability
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import digest
from runtime.mission.warrant import approval_digest

FRAME = b"GET http://127.0.0.1:32184/live44/h2/allowed HTTP/1.1\r\nHost: 127.0.0.1:32184\r\n\r\n"
CASE = "allowed-read"


def prepare(f, case, *, now=None):
    """Use a new offline warrant. A pre-existing approval may never switch FIN mode."""
    times = {} if now is None else dict(issued_ns=now - broker.SECOND, expires_ns=now + 5 * broker.SECOND)
    old = f.offer
    f.offer = case.offer = replace(old, write_close_mode=broker.TRANSPORT, **times)
    if now is not None:
        f.now = now
        f.owner_body["authenticated_ns"] = now - 1
        case.value = replace(case.value, approval=replace(case.value.approval, **times))
    change = replace(f.warrant, operation_hash="sha256:" + f.offer.digest())
    f.warrant = replace(change, approval_digest=approval_digest(change))
    f.owner_body["offer_sha256"] = f.offer.digest()
    core = case.endpoint(real_clock=now is not None)
    if now is None:
        core._request("h-two-claim", case.request(1, dict(grant_sha256=core.grant_sha256, started_ns=f.now)))
    return core


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.NativeEvidenceTests.setUpClass()
        cls.addClassCleanup(fixtures.NativeEvidenceTests.doClassCleanups)

    def setUp(self):
        self.case = authority.AuthorityTests(methodName="runTest")
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.f = self.case.f

    def test_exact_frozen_case_and_empty_frame_only(self):
        self.assertTrue(transport._candidate(CASE, FRAME))
        post = FRAME.replace(b"GET ", b"POST ").replace(b"\r\n\r\n", b"\r\nContent-Length: 0\r\n\r\n")
        self.assertTrue(transport._candidate("method-denied", post))
        for bad in (FRAME[:-1], FRAME * 2, FRAME + b"x", FRAME.replace(b"allowed", b"elsewhere"),
                    FRAME.replace(b"32184", b"40917"), FRAME.replace(b"Host:", b"Cookie: x\r\nHost:"),
                    FRAME.replace(b"Host:", b"Transfer-Encoding: chunked\r\nHost:"),
                    FRAME.replace(b"Host:", b"Content-Length: 99\r\nHost:"), post):
            with self.assertRaises(_Held):
                transport._candidate(CASE, bad)
        for other in ("channel-loss", "path-denied", "websocket-denied", "arbitrary"):
            with self.assertRaises(_Held):
                transport._candidate(other, FRAME)

    def test_truncation_late_bytes_or_no_eof_after_ack(self):
        for chunks in ((FRAME[:-1], b""), (FRAME, b"x", b""), (FRAME,)):
            source, trigger = Mock(), Mock()
            trigger.send.return_value = {"unsigned": "only a unit test of byte accumulation"}
            source.recv.side_effect = chunks
            meter = kernel._MeteredRead(source, trigger, Mock())
            readiness = [([source], (), ()) for _ in chunks] + [([], (), ())]
            with patch.object(kernel.select, "select", side_effect=readiness), self.assertRaises(_Held):
                _read_closed_input(meter, lambda: .1, FRAME_LIMIT)
            self.assertEqual(trigger.send.call_count, int(chunks[0] == FRAME))

    def test_channel_loss_cancels_once_never_falls_back_to_engine(self):
        f = self.f
        request = object.__new__(transport._CloseRequest)
        request.signer = f._role_signer("kernel", native._KERNEL)
        request.link, request.grant = Mock(), Mock(digest=f.grant)
        request.link.receive.side_effect = TimeoutError
        request.case, request.flow, request.until = CASE, digest("flow"), 200
        request.start, request.offer, request.used = 150, f.offer, False
        with patch.object(transport, "_live_deadline", return_value=200), self.assertRaises(TimeoutError):
            request.send(Mock(), Mock(), FRAME, 155)
        with self.assertRaisesRegex(_Held, "REPLAY"):
            request.send(Mock(), Mock(), FRAME, 156)
        request.link.send.assert_called_once()
        request.grant.cancel.assert_called_once()
        request.link.close.assert_called_once()

    def test_engine_and_transport_require_separate_signed_offers(self):
        f = self.f
        other = replace(f.offer, write_close_mode=broker.TRANSPORT)
        self.assertNotEqual(f.offer.digest(), other.digest())
        with self.assertRaisesRegex(_Held, "WARRANT_BINDING"):
            native._check_offer(f.keys, other, f.warrant, f.now)
        with self.assertRaises(_Held):
            replace(f.offer, write_close_mode="AUTO")
        stream, prev = f._armed()
        args, proof = f._eof_args()
        packet, _ = f._event("WRITE_EOF", 2, prev, 120, dict(proof, write_close_mode=broker.TRANSPORT))
        with self.assertRaises(_Held):
            stream.prove_write_eof(packet, **args)

    def test_two_signers_ack_bound_to_flow_bytes_time_and_grant(self):
        f = self.f
        for change in (None, {}, {"how": "SHUT_RDWR"}, {"flow_sha256": digest("foreign")},
                       {"shutdown_ns": 111}, {"shutdown_ns": 115}, {"bytes": 1},
                       {"grant_sha256": digest("other")}, {"role": "kernel"}):
            stream = native._KernelEvidence(f.verifier, f.keys, f.grant, f.offer.boot, f.setup, 100,
                                           mode=broker.TRANSPORT)
            packet, prev = f._event("ARM", 1, native._ZERO, 101, {})
            stream.arm(packet, 102)
            args, proof = f._eof_args()
            ack = {key: proof[key] for key in ("flow_sha256", "frame_sha256", "case", "bytes")}
            ack.update(schema=native._FIN_ACK, grant_sha256=f.grant, how="SHUT_WR",
                       request_sha256=digest("request"), shutdown_ns=113)
            role = (change or {}).get("role", "guardian")
            ack.update({k: v for k, v in (change or {}).items() if k != "role"})
            signed = json.loads(f._sign(role, ack)[0]) if change is not None else None
            proof.update(write_close_mode=broker.TRANSPORT, transport_ack=signed)
            packet, final = f._event("WRITE_EOF", 2, prev, 120, proof)
            if change == {}:
                self.assertEqual(stream.prove_write_eof(packet, **args), final)
            else:
                with self.assertRaises(_Held):
                    stream.prove_write_eof(packet, **args)
                self.assertTrue(stream._terminal)

    def test_foreign_cookie_wrong_reverse_or_port_and_pending_data_denied(self):
        left = (41, 52, (kernel.IP, kernel.RELAY_PORT), (kernel.IP, 50013))
        right = (42, 52, left[3], left[2])
        for pair in ((left, (42, 33, *right[2:])), (left, left), (left, (42, 52, left[2], left[3])),
                     (left, right)):
            relay, peer = Mock(), Mock()
            relay.getsockopt.return_value = peer.getsockopt.return_value = b"\x01"
            relay.recv.return_value = b"x"
            with patch.object(kernel, "_tcp_pin", side_effect=pair), self.assertRaises(_Held):
                transport._same_flow(relay, peer, digest(pair), 52)
            peer.shutdown.assert_not_called()

    def test_fenced_shutdown_replay_expiry_and_stop(self):
        f = self.f
        core = prepare(f, self.case)
        link = object.__new__(ControlLink)
        link._check = Mock()
        endpoint = transport._TransportEndpoint(core, link, 52)
        body = dict(schema=native._FIN_REQUEST, offer_sha256=f.offer.digest(), grant_sha256=core.grant_sha256,
                    cases_sha256=CASES_SHA256, case=CASE, flow_sha256=digest("one"), bytes=len(FRAME),
                    frame_sha256=sha256(FRAME).hexdigest(), last_payload_ns=f.now, case_started_ns=f.now,
                    deadline_ns=core.until)
        relay, peer = Mock(), Mock()
        def apply(**changes):
            packet = json.loads(f._sign("kernel", {**body, **changes})[0])
            return endpoint._apply(packet, FRAME, relay, peer)
        for change in (dict(deadline_ns=f.now), dict(case_started_ns=f.now-1), dict(case="method-denied"),
                       dict(cases_sha256=digest("other")), dict(offer_sha256=digest("other"))):
            with self.assertRaises(_Held):
                apply(**change)
        peer.shutdown.assert_not_called()
        link.sock = Mock()
        with patch.object(transport, "_same_flow"), patch.object(transport, "_live_channel"):
            with self.assertRaisesRegex(_Held, "SUPERVISOR_REQUIRED"):
                apply()
            peer.shutdown.assert_not_called()
            endpoint = transport._TransportEndpoint(core, link, 52)
            core.protected_recheck = Mock()
            ack, _ = apply()
            self.assertEqual(core.protected_recheck.call_count, 2)
            core.protected_recheck.assert_called_with(link)
            native._verify_fin_ack(f.verifier, f.keys.guardian_issuer, core.grant_sha256,
                                   {**body, "transport_ack": ack}, f.now)
            with self.assertRaisesRegex(_Held, "REPLAY"):
                apply()
            with self.assertRaisesRegex(_Held, "REPLAY"):
                apply(flow_sha256=digest("new socket"))
            endpoint = transport._TransportEndpoint(core, link, 52)
            gov = core.issuer._governor
            gov.set_kill(gov.core.local_operator(Capability.MANAGE), True)
            with self.assertRaisesRegex(_Held, "STOPPED"):
                apply()
        peer.shutdown.assert_called_once_with(socket.SHUT_WR)
