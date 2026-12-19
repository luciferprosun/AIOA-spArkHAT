"""Offline observer protocol tests, without a host launch, tracefs or an H2 slot."""
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_live44_h2_host as host_fixtures
import test_live44_h2_native_evidence as fixtures
from runtime.browser_agent.sparkhat_browser import (
    _h2_authority as auth, _h2_broker as broker, _h2_kernel as kernel, _h2_native_evidence as native,
    _h2_observation as obs, _h2_remote as remote,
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
        self.pair = digest("two pinned workers")

    def bootstrap(self):
        req = dict(nonce=digest("boot-nonce"), offer_sha256=self.f.offer.digest())
        packet = auth._state_reply(self.signer, auth._OBSERVER, "h-two-bootstrap", req,
                                   self.f.offer, "BOOTSTRAP", digest("initial trace"))
        self.a.observer.request.return_value = (digest(["h-two-bootstrap", req]), packet)
        self.session.bootstrap()
        # Model only the preceding committed handoff for these signed ACK tests.
        self.session.offered = self.pair
        self.a.observer.request.reset_mock()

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
        if kind == "ARM":
            record.update(bootstrap_sha256=self.session.bootstrap_sha, pair_sha256=self.pair,
                          overlap_sha256=digest("overlap"))
        request = dict(offer_sha256=self.f.offer.digest(), nonce=digest(self.count))
        confirmation = auth._state_reply(self.signer, auth._OBSERVER, op, request, self.f.offer, op, digest(record))
        self.now += 1
        return digest([op, request]), {"confirmation": confirmation, "record": record}

    def arm(self):
        self.bootstrap()
        self.a.observer.request.return_value = self.reply("h-two-arm", "ARM", {}, groups_sha256=self.groups,
                                                        protected_ports_sha256=self.ports)
        self.now = 161
        self.a.observer.request.side_effect = self.respond
        self.session.arm(self.pair)

    def test_signed_arm_requires_prior_bootstrap(self):
        with self.assertRaisesRegex(_Held, "BOOTSTRAP_REQUIRED"):
            self.session.arm(self.pair)
        self.assertTrue(self.grant.cancelled)
        self.a.observer.request.assert_not_called()

    def endpoint(self):
        link = object.__new__(ControlLink)
        link.close, link.send = Mock(), Mock()
        endpoint = obs._ObserverEndpoint(self.signer, link, self.f.offer, self.f.setup)
        self.addCleanup(endpoint.boot_stack.close)
        return endpoint

    def request_boot(self, ep, claim):
        data = dict(grant_sha256=self.grant.digest, claim_sha256=claim, protected_ports_sha256=self.ports,
                    setup_sha256=self.f.setup, deadline_ns=self.grant.active_ns)
        req = dict(nonce=digest("boot-nonce"), offer_sha256=self.f.offer.digest(), payload=data)
        ep.link.receive = Mock(return_value=("h-two-bootstrap", req, ()))
        ep.serve_one()

    def test_operator_cannot_supply_a_missing_protected_claim(self):
        ep = self.endpoint()
        with self.assertRaisesRegex(_Held, "BOOTSTRAP_CHANGED"):
            self.request_boot(ep, digest("claimed"))
        ep.link.send.assert_not_called()
        ep.link.close.assert_called_once()

    def test_observer_rejects_cached_owner_or_reused_claim(self):
        ep = self.endpoint()
        with patch.object(auth, "_observer_ready"):
            owner, claim, _ = self.f._claim_packets(owner_changes={"cached": True})
            with self.assertRaises(_Held):
                ep.bind_claim(self.grant, claim, self.f.warrant, owner)
            self.assertIsNone(ep.admitted)
            ep = self.endpoint()
            owner, claim, seal = self.f._claim_packets()
            ep.bind_claim(self.grant, claim, self.f.warrant, owner)
            self.assertEqual(ep.claim, seal)
            with self.assertRaises(_Held):
                ep.bind_claim(self.grant, claim, self.f.warrant, owner)

    def test_different_claim_on_wire_cancels_the_bound_grant(self):
        ep = self.endpoint()
        owner, claim, _ = self.f._claim_packets()
        with patch.object(auth, "_observer_ready"):
            ep.bind_claim(self.grant, claim, self.f.warrant, owner)
            with self.assertRaisesRegex(_Held, "BOOTSTRAP_CHANGED"):
                self.request_boot(ep, digest("other"))
        self.assertTrue(self.grant.cancelled)
        ep.link.send.assert_not_called()
        ep.link.close.assert_called_once()

    def test_bootstrap_trace_loss_is_terminal_and_closes_handles(self):
        ep = self.endpoint()
        owner, claim, seal = self.f._claim_packets()
        closed = Mock()
        ep.boot_stack.callback(closed)
        with patch.object(auth, "_observer_ready"), patch.object(auth, "_root_json"), patch.object(
                auth, "_check_enrollment", return_value=self.f.keys), patch(
                "runtime.browser_agent.sparkhat_browser._h2_bootstrap._BootstrapTrace") as sensor:
            ep.bind_claim(self.grant, claim, self.f.warrant, owner)
            sensor.return_value.read.side_effect = _Held("trace lost")
            with self.assertRaisesRegex(_Held, "trace lost"):
                self.request_boot(ep, seal)
        self.assertTrue(self.grant.cancelled)
        self.assertEqual(ep.stage, "failed")
        closed.assert_called_once()
        ep.link.send.assert_not_called()
        ep.link.close.assert_called_once()

    def test_arm_for_another_pair_cannot_open_this_pair(self):
        self.bootstrap()
        self.a.observer.request.return_value = self.reply("h-two-arm", "ARM", {}, groups_sha256=self.groups,
                                                        protected_ports_sha256=self.ports)
        with self.assertRaisesRegex(_Held, "BASELINE_CHANGED"):
            self.session.arm(digest("different leaders"))
        self.assertTrue(self.grant.cancelled)
        self.assertIsNone(self.session.stream)

    def respond(self, *args):
        self.now += 4
        return self.a.observer.request.return_value

    def test_receipt_body_or_request_replacement_is_terminal_before_browser(self):
        self.bootstrap()
        fresh = self.reply("h-two-arm", "ARM", {}, groups_sha256=self.groups, protected_ports_sha256=self.ports)
        self.a.observer.request.return_value = (digest("earlier-request"), fresh[1])
        with self.assertRaisesRegex(_Held, "STATE_NOT_CURRENT"):
            self.session.arm(self.pair)
        self.assertTrue(self.grant.cancelled)
        self.assertTrue(self.session.terminal)
        with self.assertRaises(_Held):
            self.session.arm(self.pair)
        self.a.observer.request.assert_called_once()

    def test_wrong_observer_setup_or_packet_before_authority(self):
        self.bootstrap()
        self.a.observer.request.return_value = self.reply("h-two-arm", "ARM", {}, groups_sha256=self.groups,
                                                        protected_ports_sha256=self.ports)
        self.a.observer.request.return_value[1]["record"]["groups_sha256"] = digest("other")
        with self.assertRaisesRegex(_Held, "REPLY_CHANGED"):
            self.session.arm(self.pair)
        self.assertTrue(self.grant.cancelled)

    def test_signed_arm_and_cleanup_still_require_local_verified_exit(self):
        self.arm()
        self.now += 10
        t = self.now
        # A separate disposable assessor. Reach the final lifecycle check through both receipts.
        key = self.f.keys_directory / "test-assessor.pem"
        fixtures._openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        self.f.private_keys["assessor"] = key
        public = fixtures._openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:].hex()
        self.a.enrollment = dict(assessor_public_key=public)
        self.session.initial = SimpleNamespace(profile=(7, 9), browser_init=SimpleNamespace(mount="mnt:[42]"))
        terminal = dict(grant=self.grant.digest, groups=self.groups, event=self.session.stream._previous,
                        claim=self.a.claimed)
        req = dict(nonce=digest("quiesce"), offer_sha256=self.f.offer.digest())
        ack = auth._state_reply(self.signer, auth._OBSERVER, "h-two-quiesced", req,
                                self.f.offer, "QUIESCED", digest(terminal))
        signed = self.f._sign("assessor", dict(schema=remote.RETIRE, grant_sha256=self.grant.digest,
                groups_sha256=self.groups, protected_ports_sha256=self.ports, profile=[7, 9],
                browser_mount=42, fenced_ns=t-3, read_ns=t, mount_released=True, profile_destroyed=True,
                launchers_reaped=True, listener_count=0, remaining_owned_tasks=0, post_fence_effects=0))[0]
        p = dict(stop_ns=t-4, fenced_ns=t-3, relay_closed_ns=t-2, groups_empty_ns=t-1,
                 groups_sha256=self.groups, exits_sha256=digest("exit"), remaining_owned_tasks=0,
                 remaining_owned_listeners=0, effects_after_fence=0, profile_gone=True,
                 protected_ports_sha256=self.ports)
        self.a.observer.request.side_effect = [(digest(["h-two-quiesced", req]), ack),
                self.reply("h-two-stop", "STOP", p, stop_ns=p["stop_ns"], retirement=json.loads(signed))]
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
