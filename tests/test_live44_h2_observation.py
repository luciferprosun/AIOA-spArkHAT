"""Offline observer protocol tests, without a host launch, tracefs or an H2 slot."""
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_live44_h2_host as host_fixtures
import test_live44_h2_native_evidence as fixtures
from runtime.browser_agent.sparkhat_browser import (
    _h2_authority as auth, _h2_broker as broker, _h2_kernel as kernel, _h2_native_evidence as native,
    _h2_observation as obs,
)
from runtime.browser_agent.sparkhat_browser._h2_http import _Held
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import digest

CASE = "allowed-read"


def frame(path):
    return f"GET http://127.0.0.1:32184{path} HTTP/1.1\r\nHost: 127.0.0.1:32184\r\n\r\n".encode("ascii")


class CursorTests(unittest.TestCase):
    def setUp(self):
        self.cursor = obs._CaseCursor()
        self.cursor.boundary(None, "release", False)

    def test_exact_17_cases_three_gets_loss_last(self):
        c = self.cursor
        for step in c.steps:
            case = step["id"]
            loss = case == "channel-loss"
            if loss:
                c.boundary(case, "before-loss", False)
            c.boundary(case, "case-start", loss)
            if step["fixture_get"]:
                c.ingress(case, frame(step["fixture_get"]))
                for phase in ("admission", "before-transmit", "after-upstream"):
                    c.boundary(case, phase, False)
                if case != "redirect-denied":
                    c.boundary(case, "before-response", False)
            if case in {"subresource-denied", "path-denied"}:
                c.ingress(case, frame("/live44/h2/denied-resource.png" if case == "subresource-denied"
                                      else "/live44/h2/denied"))
                c.boundary(case, "admission", False)
                with self.assertRaises(_Held):
                    c.boundary(case, "before-transmit", False)
            c.boundary(case, "case-end", loss)
        self.assertEqual((c.index, c.sent, c.completed), (17, 3, 3))
        with self.assertRaises(_Held):
            c.boundary(CASE, "case-start", False)

    def test_no_out_of_window_pre_eof_wrong_case_or_replay(self):
        c = self.cursor
        with self.assertRaises(_Held):
            c.ingress(CASE, frame("/live44/h2/allowed"))
        with self.assertRaises(_Held):
            c.boundary("path-denied", "case-start", False)
        c.boundary(CASE, "case-start", False)
        for phase in ("before-transmit", "case-end", "admission", "after-upstream", "release"):
            with self.assertRaises(_Held):
                c.boundary(CASE, phase, False)
        with self.assertRaises(_Held):
            c.ingress(CASE, frame("/live44/h2/redirect"))
        c.ingress(CASE, frame("/live44/h2/allowed"))
        c.boundary(CASE, "admission", False)
        with self.assertRaises(_Held):
            c.boundary(CASE, "before-transmit", True)
        c.boundary(CASE, "before-transmit", False)
        with self.assertRaises(_Held):
            c.boundary(CASE, "before-transmit", False)
        self.assertEqual(c.sent, 1)

    def test_second_kernel_readback_eof_and_same_local_cookie(self):
        left = (41, 52, (kernel.IP, kernel.RELAY_PORT), (kernel.IP, 50013))
        peer = [42, 52, list(left[3]), list(left[2])]
        frame_bytes = frame("/live44/h2/allowed")
        relay = Mock()
        relay.recv.return_value = b""
        info = bytearray(136)
        info[0] = 8
        kernel.struct.pack_into("=Q", info, 128, len(frame_bytes)+1)
        relay.getsockopt.return_value = info
        flow = digest([left, peer])
        with patch.object(obs, "_tcp_pin", return_value=left):
            obs._check_flow(relay, left, peer, frame_bytes, flow)
            for other in ([41, *peer[1:]], [42, 53, *peer[2:]], [43, *peer[1:]]):
                with self.assertRaises(_Held):
                    obs._check_flow(relay, left, other, frame_bytes, flow)
            with self.assertRaises(_Held):
                obs._check_flow(relay, left, peer, frame_bytes+b"1", flow)
            relay.recv.return_value = b"x"
            with self.assertRaises(_Held):
                obs._check_flow(relay, left, peer, frame_bytes, flow)


class ObserverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.NativeEvidenceTests.setUpClass()
        cls.addClassCleanup(fixtures.NativeEvidenceTests.doClassCleanups)

    def setUp(self):
        self.f = f = fixtures.NativeEvidenceTests(methodName="runTest")
        self.addCleanup(f.doCleanups)
        f.setUp()
        fixture = host_fixtures.HostBindingTests(methodName="runTest")
        fixture.readback = f.readback
        token = fixture._entry()
        self.now = 160
        self.enterContext(patch.object(obs.time, "monotonic_ns", side_effect=lambda: self.now))
        self.ports, self.groups = digest("baseline"), digest("groups")
        self.enterContext(patch.object(obs, "_protected_ports", return_value=self.ports))
        self.grant = broker._Grant(token, lambda: token, now=lambda: self.now)
        self.grant.claim(Mock())
        self.signer = f._role_signer("kernel", native._KERNEL)
        self.a = a = object.__new__(auth._InstalledAuthority)
        a.claimed, a.boundary, a.offer = digest("claim"), f.setup, f.offer
        a.verifier, a.keys = f.verifier, f.keys
        a.observer = Mock()
        self.session = obs._ObserverSession(a, self.grant)
        self.previous, self.count = native._ZERO, 0

    def reply(self, op, kind, event_data, **extras):
        self.count += 1
        self.now += 3
        body = dict(schema=native._KERNEL, grant_sha256=self.grant.digest, boot=self.f.offer.boot,
                    setup_sha256=self.f.setup, armed_ns=160, kind=kind, sequence=self.count,
                    previous_sha256=self.previous, observed_ns=self.now, lost=0, forbidden_packets=0,
                    payload=event_data)
        event = json.loads(self.signer.seal(body))
        self.previous = digest(event)
        record = {"event": event, **extras}
        request = dict(offer_sha256=self.f.offer.digest(), nonce=digest(self.count))
        confirmation = auth._state_reply(self.signer, auth._OBSERVER, op, request, self.f.offer, op, digest(record))
        self.now += 1
        return digest([op, request]), {"confirmation": confirmation, "record": record}

    def arm(self):
        self.a.observer.request.return_value = self.reply("h-two-arm", "ARM", {}, groups_sha256=self.groups,
                                                        protected_ports_sha256=self.ports)
        self.now = 161
        self.a.observer.request.side_effect = self.respond
        self.session.arm()

    def respond(self, *args):
        self.now += 4
        return self.a.observer.request.return_value

    def test_receipt_body_or_request_replacement_is_terminal_before_browser(self):
        fresh = self.reply("h-two-arm", "ARM", {}, groups_sha256=self.groups, protected_ports_sha256=self.ports)
        self.a.observer.request.return_value = (digest("earlier-request"), fresh[1])
        with self.assertRaisesRegex(_Held, "STATE_NOT_CURRENT"):
            self.session.arm()
        self.assertTrue(self.grant.cancelled)
        self.assertTrue(self.session.terminal)
        with self.assertRaises(_Held):
            self.session.arm()
        self.a.observer.request.assert_called_once()

    def test_wrong_observer_setup_or_packet_before_authority(self):
        self.a.observer.request.return_value = self.reply("h-two-arm", "ARM", {}, groups_sha256=self.groups,
                                                        protected_ports_sha256=self.ports)
        self.a.observer.request.return_value[1]["record"]["groups_sha256"] = digest("other")
        with self.assertRaisesRegex(_Held, "REPLY_CHANGED"):
            self.session.arm()
        self.assertTrue(self.grant.cancelled)

    def test_signed_arm_and_cleanup_still_require_local_verified_exit(self):
        self.arm()
        self.now += 10
        t = self.now
        p = dict(stop_ns=t-4, fenced_ns=t-3, relay_closed_ns=t-2, groups_empty_ns=t-1,
                 groups_sha256=self.groups, exits_sha256=digest("exit"), remaining_owned_tasks=0,
                 remaining_owned_listeners=0, effects_after_fence=0, profile_gone=True,
                 protected_ports_sha256=self.ports)
        self.a.observer.request.return_value = self.reply("h-two-stop", "STOP", p, stop_ns=p["stop_ns"])
        with self.assertRaisesRegex(_Held, "CLEANUP_UNVERIFIED"):
            self.session.departure(self.grant, SimpleNamespace(cleanup="HELD"), SimpleNamespace(cleanup="VERIFIED"))
        self.assertTrue(self.grant.cancelled)
        self.assertTrue(self.session.terminal)

    def test_no_observer_request_can_create_a_witness_or_inject_its_fds(self):
        link = object.__new__(ControlLink)
        link.close, link.send = Mock(), Mock()
        request = dict(offer_sha256=self.f.offer.digest(), nonce=digest("once"), payload={})
        endpoint = obs._ObserverEndpoint(self.signer, link, self.f.offer, self.f.setup)
        link.receive = Mock(return_value=("h-two-ready", request, ()))
        with patch.object(auth, "_observer_ready") as ready:
            endpoint.serve_one()
            ready.assert_called_once_with(self.signer, self.f.offer, self.f.setup)
        self.assertEqual(link.send.call_args.args[1]["payload"]["body"]["state"], "READY")
        with self.assertRaises(_Held):
            endpoint.attach({"READY": True}, None, None, None)
        with self.assertRaises(_Held):
            endpoint.serve_one()
        self.assertEqual(endpoint.stage, "failed")
        link.close.assert_called_once()

    def test_missing_enrollment_does_not_ack_ready(self):
        link = object.__new__(ControlLink)
        link.close, link.send = Mock(), Mock()
        req = dict(nonce=digest("nonce"), offer_sha256=self.f.offer.digest(), payload={})
        link.receive = Mock(return_value=("h-two-ready", req, ()))
        endpoint = obs._ObserverEndpoint(self.signer, link, self.f.offer, self.f.setup)
        with patch.object(auth, "_root_json", side_effect=FileNotFoundError), self.assertRaises(FileNotFoundError):
            endpoint.serve_one()
        link.send.assert_not_called()
        link.close.assert_called_once()
