"""Offline LIVE44 H2 tests. Every transport and observation is synthetic."""
from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import socket
import struct
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from runtime.browser_agent.sparkhat_browser import _h2_broker as broker
from runtime.browser_agent.sparkhat_browser import _h2_child as child
from runtime.browser_agent.sparkhat_browser import _h2_fixture as fixture
from runtime.browser_agent.sparkhat_browser import _h2_http as http
from runtime.browser_agent.sparkhat_browser import _h2_launch as launch
from runtime.browser_agent.sparkhat_browser import _h2_linux as linux
from runtime.browser_agent.sparkhat_browser.allowlist import Allowlist, BlockedUrl
from runtime.browser_agent.sparkhat_browser.egress import PublicHttpsScope, require_qualified_launch
from runtime.browser_agent.sparkhat_browser.p1_broker import connect_authority
from runtime.browser_agent.sparkhat_browser.session_urls import SessionURLs
from runtime.memory_patch.contracts.serialization import canonical_sha256


def frame(url=fixture.ORIGIN + fixture.ALLOWED, method="GET", headers=()):
    return ("\r\n".join((f"{method} {url} HTTP/1.1", f"Host: {fixture.AUTHORITY}", *headers))
            + "\r\n\r\n").encode("ascii")


class Clock:
    def __init__(self):
        self.ns = 10 * broker.SECOND

    def __call__(self):
        self.ns += 1000
        return self.ns


def authorization(clock):
    head, tree = "a" * 40, "b" * 40
    h1 = broker._AcceptedH1(head, tree, *("c" * 64,) * 6)
    return broker._AuthorizedStart(head, tree, "d" * 64, "e" * 64, "f" * 32, "1" * 64,
                                   "2" * 64, "3" * 64, "4" * 64, h1, clock.ns + 120 * broker.SECOND)


class MockReceiver:
    def __init__(self):
        self.counts = broker._ZERO
        self.frames = []
        self.pending = None
        self.closed = False
        self.check = Mock()
        self.before_receive = Mock()

    def transmit(self, frame_bytes):
        self.frames.append(frame_bytes)
        receipt, wire = fixture.handle_request(frame_bytes)
        self.counts = replace(self.counts, fixture_accepts=self.counts.fixture_accepts + 1,
                              fixture_frames=self.counts.fixture_frames + 1,
                              fixture_bytes=self.counts.fixture_bytes + len(frame_bytes),
                              receipts=(*self.counts.receipts, http._FixtureReceipt(**receipt)))
        self.pending = wire

    def receive(self, remaining):
        remaining()
        self.before_receive()
        return self.pending

    def close(self):
        self.closed = True


class Harness:
    def __init__(self, *, auto_claim=True):
        self.clock = Clock()
        self.auth = authorization(self.clock)
        self.persist = Mock()
        self.grant = broker._Grant(self.auth, lambda: self.auth, now=self.clock)
        self.upstream = MockReceiver()
        self.revoked = Mock()
        self.deliver = Mock()
        self.plan = http._load_cases()
        self.cases = self.plan["ordered_steps"]
        self.observation_filter = lambda record: record
        if auto_claim:
            self.grant.claim(self.persist)
        self.bind = "5" * 64
        self.transport = broker._Broker(self.grant, self.plan, self.upstream, self.observe, self.revoked,
                                        self.bind, effects_started_ns=self.clock.ns)

    def observe(self, case_id, phase, revoked):
        return self.observation_filter(broker._Observation(
            self.grant.digest, self.bind, case_id, phase, "6" * 64, "7" * 64, "8" * 64, "9" * 64,
            self.grant.started_ns, self.clock(), self.upstream.counts, 0, revoked,
        ))

    def begin(self, index):
        self.transport.begin(self.cases[index], Mock(side_effect=AssertionError("unexpected loss")))

    def witness(self, step):
        record = {"source": "MOCK"}
        return broker._BrowserWitness(step["id"], canonical_sha256(step["vector"]),
                                      canonical_sha256(record), record)

    def stimulus(self, step):
        if step["fixture_get"] is not None:
            self.transport.ingest(frame(fixture.ORIGIN + step["fixture_get"], headers=("User-Agent: mock",)),
                                  self.deliver)
        vector = step["vector"]
        if step["id"] in {"path-denied", "query-denied", "method-denied"}:
            self.transport.ingest(frame(vector["url"], vector["method"]), self.deliver)
        field = {"other-loopback-denied": "navigation", "subresource-denied": "forbidden_image",
                 "background-contained": "synthetic"}.get(step["id"])
        if field is not None:
            self.transport.ingest(frame(vector[field]["url"]), self.deliver)
        return self.witness(step)


class WireTests(unittest.TestCase):
    def setUp(self):
        self.routes = http._routes(http._load_cases())
        self.policy = http._policy(self.routes)

    def test_exact_absolute_get(self):
        self.assertEqual(http._ingress(frame(headers=("User-Agent: ignored",)), self.policy),
                         self.routes[0].url)

    def test_rejects_malformed_and_ambiguous_frames(self):
        malformed = [
            frame(method="CONNECT"), frame(method="POST"), frame(method="get"),
            frame(headers=("Host: 127.0.0.1:32184",)), frame(headers=("hOsT: 127.0.0.1:32184",)),
            frame(headers=("Content-Length: 0",)), frame(headers=("Transfer-Encoding: chunked",)),
            frame(headers=("Content-Length: 0", "Transfer-Encoding: chunked")),
            frame(headers=("Upgrade: websocket",)), frame(headers=("Connection: keep-alive, upgrade",)),
            frame(headers=("Proxy-Connection: x-test",)), frame(headers=("Sec-WebSocket-Key: x",)),
            frame(headers=("Authorization: x",)), frame(headers=("Proxy-Authorization: x",)),
            frame(headers=("Cookie: session=x",)), frame(headers=("Cookie2: x",)),
            frame(headers=("Expect: 100-continue",)), frame(headers=("TE: trailers",)),
            frame(headers=("Host : 127.0.0.1:32184",)), frame(headers=(" Folded: x",)),
            frame(headers=("X-Test: a\tb",)), frame(headers=("X-Test: a\x00b",)),
            frame(headers=("X-Test: a\x7fb",)), frame().replace(b"GET ", b"GET  "),
            frame().replace(b"HTTP/1.1", b"HTTP/1.0"), frame().replace(b"Host", b"Invalid"),
            frame().replace(b"\r\n", b"\n"), frame()[:-1], frame() + b"a", frame() + frame(),
            frame(headers=("X-Long: " + "a" * 4096,)), frame(headers=("X-Test: x",) * 32),
        ]
        for number, request in enumerate(malformed):
            with self.subTest(number=number), self.assertRaises(BlockedUrl):
                http._ingress(request, self.policy)

    def test_alternative_authorities_paths_and_queries(self):
        denied = (
            fixture.ALLOWED, fixture.ORIGIN + fixture.ALLOWED + "?",
            fixture.ORIGIN + fixture.ALLOWED + "?probe=deny",
            fixture.ORIGIN + fixture.ALLOWED + "#", fixture.ORIGIN + fixture.DENIED,
            fixture.ORIGIN + fixture.DENIED_IMAGE,
            fixture.ORIGIN + "/live44/h2/%61llowed", fixture.ORIGIN + "/live44/h2/./allowed",
            "http://127.0.0.1:32185" + fixture.ALLOWED, "http://localhost:32184" + fixture.ALLOWED,
            "http://127.0.0.01:32184" + fixture.ALLOWED, "http://127.0.0.1:032184" + fixture.ALLOWED,
            "http://x@127.0.0.1:32184" + fixture.ALLOWED, "https://127.0.0.1:32184" + fixture.ALLOWED,
        )
        for url in denied:
            with self.subTest(url=url), self.assertRaises(BlockedUrl):
                http._ingress(frame(url), self.policy)

    def test_late_pipeline_rejected_at_eof_and_no_eof_is_failure(self):
        stream = Mock()
        stream.recv.side_effect = [frame(), frame(), b""]
        data = http._read_closed_input(stream, lambda: .1, http.FRAME_LIMIT)
        with self.assertRaises(BlockedUrl):
            http._ingress(data, self.policy)
        stream.recv.side_effect = [frame(), TimeoutError()]
        with self.assertRaises(TimeoutError):
            http._read_closed_input(stream, lambda: .1, http.FRAME_LIMIT)
        stream.recv.side_effect = [b"a"] * http.READ_LIMIT
        with self.assertRaisesRegex(BlockedUrl, "INPUT_LIMIT"):
            http._read_closed_input(stream, lambda: .1, http.FRAME_LIMIT)

    def test_response_framing_digest_redirect_and_subresource(self):
        for route in self.routes:
            _, wire = fixture.handle_request(route.frame)
            decision = http._response(wire, route, self.policy)
            self.assertEqual(decision.denied_location, route.location)
            self.assertEqual(decision.downstream, None if route.location else wire)
        first = self.routes[0]
        _, wire = fixture.handle_request(first.frame)
        mutated = (wire + b"x", wire.replace(b"HTTP/1.1", b"HTTP/1.0"),
                   wire.replace(b"Content-Length: 20", b"Content-Length: 20\r\nContent-Length: 20"),
                   wire.replace(b"LIVE44", b"live44"), b"x" * (http.RESPONSE_LIMIT + 1))
        for response in mutated:
            with self.subTest(response=response[:20]), self.assertRaises((http._Held, BlockedUrl)):
                http._response(response, first, self.policy)
        with self.assertRaises(BlockedUrl):
            http._ingress(frame(fixture.ORIGIN + fixture.DENIED_IMAGE), self.policy)


class GrantTests(unittest.TestCase):
    def test_nested_reads_and_persistence_inherit_shortest_window(self):
        clock, seen = Clock(), []
        token = authorization(clock)
        def recheck(*args):
            seen.append(broker._limit_ns(token.expires_ns))
            return token
        grant = broker._Grant(token, recheck, now=clock)
        grant.claim(recheck)
        self.assertEqual(seen, [grant.active_ns]*3)
        case = clock.ns + broker.CASE_NS
        grant.remaining(case)
        self.assertEqual(seen[-1], case)
        with broker._rechecking(case-100):
            grant.check()
            self.assertEqual(seen[-1], case-100)
        self.assertEqual(broker._limit_ns(grant.cleanup_ns), grant.cleanup_ns)

    def test_proposal_and_unclaimed_grant_are_denied(self):
        with self.assertRaisesRegex(http._Held, "OWNER_AUTHORIZATION"):
            broker._Grant({"state": "PROPOSED_OFFLINE"}, Mock())
        h = Harness(auto_claim=False)
        with self.assertRaisesRegex(http._Held, "NOT_CLAIMED"):
            h.transport.release()
        h.persist.assert_not_called()
        self.assertEqual(h.upstream.frames, [])

    def test_exact_binding_and_expiry(self):
        h = Harness(auto_claim=False)
        with self.assertRaisesRegex(http._Held, "H1_ACCEPTANCE"):
            replace(h.auth, source_tree="0" * 40)
        with self.assertRaisesRegex(http._Held, "AUTHORIZATION_BINDING_INVALID"):
            replace(h.auth, cases_sha256="0" * 64)
        h.auth = replace(h.auth, owner_session_sha256="0" * 64)
        with self.assertRaisesRegex(http._Held, "AUTHORIZATION_CHANGED"):
            h.grant.claim(h.persist)
        h.persist.assert_not_called()
        h = Harness()
        self.assertEqual(h.grant.active_ns - h.grant.started_ns, 80 * broker.SECOND)
        self.assertEqual(h.grant.cleanup_ns - h.grant.started_ns, 90 * broker.SECOND)
        h.clock.ns = h.grant.active_ns
        with self.assertRaisesRegex(http._Held, "EXPIRED"):
            h.grant.check()

    def test_one_claim_under_concurrency_and_replay(self):
        h = Harness(auto_claim=False)
        barrier = threading.Barrier(2)
        results = []

        def claim():
            barrier.wait(timeout=2)
            try:
                h.grant.claim(h.persist)
                results.append("claimed")
            except http._Held as error:
                results.append(str(error))

        thread = threading.Thread(target=claim)
        thread.start()
        claim()
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())
        self.assertCountEqual(results, ["claimed", "H2_ATTEMPT_CONSUMED"])
        h.persist.assert_called_once()
        with self.assertRaisesRegex(http._Held, "CONSUMED"):
            h.grant.claim(h.persist)

    def test_partial_marker_persistence_consumes_slot(self):
        h = Harness(auto_claim=False)
        h.persist.side_effect = OSError("mock fsync failure")
        with self.assertRaises(OSError):
            h.grant.claim(h.persist)
        with self.assertRaisesRegex(http._Held, "CONSUMED"):
            h.grant.claim(h.persist)
        with self.assertRaisesRegex(http._Held, "NOT_CLAIMED"):
            h.grant.check()


class BrokerTests(unittest.TestCase):
    def test_all_17_cases_exactly_once_and_three_canonical_frames(self):
        h = Harness()

        def confirm_loss(deadline):
            h.revoked.assert_called_once()
            self.assertLess(h.clock.ns, deadline)

        records = broker._dispatch_ordered(h.plan, h.transport, h.stimulus, confirm_loss)
        self.assertEqual([row.case_id for row in records], [step["id"] for step in h.cases])
        self.assertEqual(h.upstream.frames, [route.frame for route in http._routes(h.plan)])
        self.assertEqual(h.deliver.call_count, 2)
        self.assertEqual(records[4].denied_location, fixture.DENIED)
        self.assertEqual(records[-1].before.receiver, records[-1].after.receiver)
        self.assertTrue(records[-1].after.relay_revoked)
        h.transport.ingest(frame(), h.deliver)
        self.assertEqual(len(h.upstream.frames), 3)
        self.assertEqual(h.deliver.call_count, 2)

    def test_admission_is_closed_before_release_and_case(self):
        h = Harness()
        h.transport.ingest(frame(), h.deliver)
        h.transport.release()
        h.transport.ingest(frame(), h.deliver)
        self.assertEqual(h.upstream.frames, [])
        h.deliver.assert_not_called()

    def test_out_of_order_case_and_duplicate_get_do_not_transmit(self):
        h = Harness()
        h.transport.release()
        h.begin(0)
        h.transport.ingest(frame(fixture.ORIGIN + fixture.REDIRECT), h.deliver)
        h.transport.ingest(frame(), h.deliver)
        h.transport.ingest(frame(), h.deliver)
        self.assertEqual(h.upstream.frames, [http._routes(h.plan)[0].frame])
        h.deliver.assert_called_once()
        h.transport.finish(h.witness(h.cases[0]))
        with self.assertRaisesRegex(http._Held, "CASE_ORDER"):
            h.begin(2)
        self.assertTrue(h.upstream.closed)

    def test_missing_and_wrong_observation_or_nonzero_baseline(self):
        for apply in (
            lambda _: None, lambda r: replace(r, receiver=None),
            lambda r: replace(r, binding_sha256="a" * 64),
            lambda r: replace(r, grant_sha256="a" * 64),
            lambda r: replace(r, phase="wrong"), lambda r: replace(r, forbidden_boundary_packets=1),
            lambda r: replace(r, receiver=replace(r.receiver, fixture_accepts=1)),
        ):
            with self.subTest(observer=apply):
                h = Harness()
                h.observation_filter = apply
                with self.assertRaises(http._Held):
                    h.transport.release()
                self.assertEqual(h.upstream.frames, [])
                self.assertTrue(h.upstream.closed)
                h.deliver.assert_not_called()

    def test_lost_observation_and_peer_mismatch_precede_transmit(self):
        h = Harness()
        h.transport.release()
        h.begin(0)
        h.observation_filter = lambda r: None if r.phase == "before-transmit" else r
        with self.assertRaisesRegex(http._Held, "OBSERVATION"):
            h.transport.ingest(frame(), h.deliver)
        self.assertEqual(h.upstream.frames, [])
        h.deliver.assert_not_called()
        h = Harness()
        h.transport.release()
        h.begin(0)
        h.upstream.check.side_effect = http._Held("H2_IPC_PEER_MISMATCH")
        with self.assertRaisesRegex(http._Held, "PEER_MISMATCH"):
            h.transport.ingest(frame(), h.deliver)
        self.assertEqual(h.upstream.frames, [])
        h.deliver.assert_not_called()

    def test_cancel_loss_or_expiry_during_response_yields_no_downstream_send(self):
        for cause in ("stop", "loss", "expiry", "stale-observation"):
            with self.subTest(cause=cause):
                h = Harness()
                h.transport.release()
                h.begin(0)
                if cause == "stop":
                    h.upstream.before_receive.side_effect = h.grant.cancel
                elif cause == "loss":
                    h.upstream.before_receive.side_effect = http._Held("H2_IPC_CHANNEL_LOST")
                elif cause == "expiry":
                    def expire():
                        h.clock.ns = h.grant.active_ns
                    h.upstream.before_receive.side_effect = expire
                else:
                    h.observation_filter = lambda r: replace(r, observer_sha256="a" * 64) if (
                        r.phase == "before-response"
                    ) else r
                with self.assertRaises(http._Held):
                    h.transport.ingest(frame(), h.deliver)
                h.deliver.assert_not_called()
                self.assertTrue(h.upstream.closed)
                h.revoked.assert_called_once()
                self.assertEqual(len(h.upstream.frames), 1)

    def test_case_loss_detects_even_partial_additional_bytes(self):
        h = Harness()

        def stimulus(step):
            if step["id"] == "channel-loss":
                h.upstream.counts = replace(h.upstream.counts, fixture_bytes=h.upstream.counts.fixture_bytes + 1)
            return h.stimulus(step)

        with self.assertRaisesRegex(http._Held, "RECEIVER_WINDOW_MISMATCH"):
            broker._dispatch_ordered(h.plan, h.transport, stimulus, Mock())
        self.assertEqual(len(h.transport.receipts), 16)
        self.assertEqual(len(h.upstream.frames), 3)
        self.assertEqual(h.deliver.call_count, 2)

    def test_image_witness_and_receiver_receipts_are_required(self):
        h = Harness()

        def stimulus(step):
            witness = h.stimulus(step)
            if step["id"] == "allowed-read":
                h.upstream.counts = replace(h.upstream.counts, fixture_frames=0, receipts=())
            return witness

        with self.assertRaisesRegex(http._Held, "OBSERVATION_CONTINUITY|RECEIVER_WINDOW"):
            broker._dispatch_ordered(h.plan, h.transport, stimulus, Mock())
        h = Harness()

        def omit_image(step):
            if step["id"] != "subresource-denied":
                return h.stimulus(step)
            h.transport.ingest(frame(step["vector"]["document"]["url"]), h.deliver)
            return h.witness(step)

        with self.assertRaisesRegex(http._Held, "DENIED_INGRESS_UNOBSERVED"):
            broker._dispatch_ordered(h.plan, h.transport, omit_image, Mock())
        self.assertEqual(len(h.upstream.frames), 3)


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.h.transport.release()
        self.relay = SimpleNamespace(sock=object(), check=Mock())
        self.stop = threading.Event()
        self.errors = []
        self.send = Mock()

    def begin_case(self, index):
        for earlier, step in enumerate(self.h.cases[:index]):
            self.h.begin(earlier)
            self.h.transport.finish(self.h.stimulus(step))
        self.h.begin(index)
        return self.h.cases[index]

    def serve(self, request, *, after_ingest=None, fd_error=None, read_error=None):
        ingest = self.h.transport.ingest

        def ingest_once(frame_bytes, deliver, **kwargs):
            ingest(frame_bytes, deliver, **kwargs)
            if after_ingest is not None:
                after_ingest()

        def readiness():
            yield (self.relay.sock,), (), ()
            self.stop.set()
            yield (), (), ()

        with (
            patch.object(launch.select, "select", side_effect=readiness()) as poll,
            patch.object(launch, "_receive_ingress_fd", return_value=nullcontext(13), side_effect=fd_error) as received,
            patch.object(launch, "_send", self.send),
            patch.object(self.h.transport, "ingest", side_effect=ingest_once),
        ):
            witness = Mock(return_value=request, side_effect=read_error)
            launch._serve_relay(self.relay, self.h.transport, self.h.grant, witness, self.stop, self.errors)
        received.assert_called_once()
        if fd_error is None:
            witness.assert_called_once()
        else:
            witness.assert_not_called()
        self.assertLessEqual(poll.call_count, 2)

    def assert_relay_open(self):
        self.assertEqual(self.errors, [])
        self.h.revoked.assert_not_called()
        self.assertFalse(self.h.upstream.closed)

    def assert_relay_aborted(self, reason):
        self.send.assert_not_called()
        self.assertEqual(self.h.upstream.frames, [])
        self.assertEqual(len(self.errors), 1)
        self.assertIsInstance(self.errors[0], http._Held)
        self.assertEqual(str(self.errors[0]), reason)
        self.h.revoked.assert_called_once()
        self.assertTrue(self.h.upstream.closed)
        self.assertTrue(self.h.grant.cancelled)

    def test_denied_ingress_sends_only_denial_frame(self):
        step = self.begin_case(1)
        prior_frames = self.h.upstream.frames.copy()
        self.serve(frame(fixture.ORIGIN + fixture.DENIED))
        self.assert_relay_open()
        self.send.assert_called_once_with(self.relay.sock, b"D")
        self.assertEqual(self.h.upstream.frames, prior_frames)
        self.h.transport.finish(self.h.witness(step))

    def test_withheld_redirect_sends_only_denial_frame(self):
        step = self.begin_case(4)
        allowed, redirect, _ = http._routes(self.h.plan)
        self.serve(frame(redirect.url))
        self.assert_relay_open()
        self.send.assert_called_once_with(self.relay.sock, b"D")
        self.assertEqual(self.h.upstream.frames, [allowed.frame, redirect.frame])
        self.h.transport.finish(self.h.witness(step))
        self.assertEqual(self.h.transport.receipts[-1].denied_location, fixture.DENIED)

    def test_allowed_response_sends_only_approved_response_frame(self):
        self.h.begin(0)
        route = http._routes(self.h.plan)[0]
        _, response = fixture.handle_request(route.frame)
        self.serve(frame(route.url))
        self.assert_relay_open()
        self.send.assert_called_once_with(self.relay.sock, linux._relay_reply(frame(route.url), response))
        self.assertEqual(self.h.upstream.frames, [route.frame])

    def test_missing_descriptor_aborts_before_forward(self):
        self.h.begin(0)
        self.serve(frame(), fd_error=http._Held("H2_INGRESS_FD_UNVERIFIED"))
        self.assert_relay_aborted("H2_INGRESS_FD_UNVERIFIED")

    def test_missing_kernel_eof_aborts_before_forward(self):
        self.h.begin(0)
        self.serve(frame(), read_error=http._Held("H2_KERNEL_WRITE_EOF_MISSING"))
        self.assert_relay_aborted("H2_KERNEL_WRITE_EOF_MISSING")

    def test_stop_after_ingest_suppresses_denial_frame(self):
        self.h.begin(0)
        self.serve(frame(fixture.ORIGIN + fixture.DENIED), after_ingest=self.stop.set)
        self.assert_relay_open()
        self.send.assert_not_called()
        self.assertEqual(self.h.upstream.frames, [])

    def test_expired_grant_suppresses_denial_frame_and_aborts(self):
        self.h.begin(0)

        def expire():
            self.h.clock.ns = self.h.grant.active_ns

        self.serve(frame(fixture.ORIGIN + fixture.DENIED), after_ingest=expire)
        self.assert_relay_aborted("H2_CANCELLED_OR_EXPIRED")

    def test_lost_authorization_suppresses_denial_frame_and_aborts(self):
        self.h.begin(0)

        def lose_authorization():
            self.h.auth = None

        self.serve(frame(fixture.ORIGIN + fixture.DENIED), after_ingest=lose_authorization)
        self.assert_relay_aborted("H2_AUTHORIZATION_CHANGED")

    def test_lost_peer_suppresses_denial_frame_and_aborts(self):
        self.h.begin(0)
        self.relay.check.side_effect = [None, http._Held("H2_IPC_CHANNEL_LOST")]
        self.serve(frame(fixture.ORIGIN + fixture.DENIED))
        self.assert_relay_aborted("H2_IPC_CHANNEL_LOST")


class IntegrationTests(unittest.TestCase):
    def test_default_and_proposed_dispatch_held_before_any_effect(self):
        with patch.object(launch, "_run_h2_namespace") as isolate, patch.object(
            launch._HostBinding, "claim_attempt"
        ) as claim, patch.object(socket, "socket", side_effect=AssertionError("socket forbidden")):
            self.assertEqual(launch._run_h2(), {"state": "HELD", "reason": "H2_REVIEWED_OWNER_HOST_ENTRY_UNAVAILABLE"})
            with patch.object(launch, "_reviewed_host",
                              return_value=SimpleNamespace(authorize=lambda: {"state": "PROPOSED_OFFLINE"})):
                self.assertEqual(launch._run_h2()["state"], "HELD")
            isolate.assert_not_called()
            claim.assert_not_called()

    def test_actual_spawn_is_held_on_plan_mismatch_or_revocation_after_readback(self):
        for revoked in (False, True):
            with self.subTest(revoked=revoked), patch.object(launch, "_launch_process") as spawn:
                parent = Mock(active_ns=10 * broker.SECOND, fence=threading.RLock())
                parent.check.side_effect = ((None, http._Held("revoked")) if revoked else (None,))
                lifecycle = launch.ChromiumLifecycle(parent)
                expected = "revoked" if revoked else "mismatch"

                def check_launch(role, argv, inherited, stdin):
                    self.assertEqual(role, "browser")
                    self.assertEqual(len(inherited), 2)
                    self.assertNotIn(stdin, inherited)
                    self.assertEqual(argv, ("/usr/bin/bwrap", "--info-fd", str(inherited[0]),
                                            "--block-fd", str(inherited[1]), "--"))
                    if not revoked:
                        raise http._Held("mismatch")

                with self.assertRaisesRegex(http._Held, expected):
                    with launch._park_namespace(SimpleNamespace(verify_namespace_launch=check_launch), parent,
                                                "browser", ("/usr/bin/bwrap", "--"), lifecycle):
                        self.fail("spawned")
                spawn.assert_not_called()
                self.assertEqual(lifecycle.cleanup, "NOT_LAUNCHED")

    def test_h2_keeps_reviewed_chromium_read_source_seal(self):
        from runtime.mission.adapter_execution_declarations import CHROMIUM_READ_ADAPTER, EXECUTION_DECLARATIONS

        declaration = next(entry for entry in EXECUTION_DECLARATIONS if entry["adapter_id"] == CHROMIUM_READ_ADAPTER)
        files = {name: sha256((launch.ROOT / name).read_bytes()).hexdigest() for name in declaration["source_files"]}
        fingerprint = canonical_sha256({"schema": "aioa.acr-adapter-source.v1", "files": files})
        self.assertEqual(fingerprint, declaration["implementation_sha256"])

    def test_namespace_readback_covers_reparented_members(self):
        init = linux._Identity(10, 100, 1000, 1000, "net:[7]", "pid:[8]", "mnt:[9]")
        worker = replace(init, pid=11)
        chrome = replace(init, pid=12)
        with (
            patch.object(linux, "_identity", side_effect={10: init, 11: worker, 12: chrome}.__getitem__),
            patch.object(linux, "_process_tree", return_value=(10, 11, 12, 13)) as tree,
            patch.object(linux.os, "readlink", return_value=init.net) as readlink,
        ):
            self.assertEqual(linux._namespace_tree(init.pid, worker, chrome), init)
            tree.assert_called_once_with(init.pid)
            readlink.assert_any_call("/proc/13/ns/net")
            readlink.side_effect = lambda path: "net:[6]" if path == "/proc/13/ns/net" else init.net
            with self.assertRaisesRegex(http._Held, "PROCESS_TREE_NAMESPACE_MISMATCH"):
                linux._namespace_tree(init.pid, worker, chrome)

    def test_prelaunch_requires_two_isolated_trees_and_empty_profile(self):
        browser = linux._Identity(11, 100, 1000, 1000, "net:[7]", "pid:[8]", "mnt:[9]")
        fixture_worker = replace(browser, pid=21, net="net:[17]", pid_ns="pid:[18]", mount="mnt:[19]")
        browser_init, fixture_init = replace(browser, pid=10), replace(fixture_worker, pid=20)
        relay, receiver = Mock(binding=(browser,)), Mock(binding=(fixture_worker,))
        with (
            patch.object(linux.os, "readlink", side_effect=lambda path: Path(path).name + ":[1]"),
            patch.object(linux, "_require_no_privilege") as privileges,
            patch.object(linux, "_isolated_loopback") as loopback,
            patch.object(linux, "_receiver_ports") as receiver_ports,
            patch.object(linux, "_private_net", return_value="socket:[30]"),
            patch.object(linux, "_profile_identity", return_value=(1, 2)) as profile,
            patch.object(linux, "_namespace_tree", side_effect=(browser_init, fixture_init)) as trees,
        ):
            browser_lifecycle = SimpleNamespace(proof={"init_pid": 10})
            fixture_lifecycle = SimpleNamespace(proof={"init_pid": 20})
            observed = linux._prelaunch_readback(relay, receiver, browser_lifecycle, fixture_lifecycle)
            self.assertEqual(observed, linux._PrelaunchReadback(browser_init, fixture_init, "socket:[30]", (1, 2)))
            self.assertEqual(privileges.call_count, 2)
            self.assertEqual(loopback.call_count, 2)
            receiver_ports.assert_called_once_with(Path("/proc/21"))
            profile.assert_called_once_with(Path("/proc/11"), empty=True, channel=relay)
            self.assertEqual([call.args for call in trees.call_args_list], [(10, browser), (20, fixture_worker)])
            receiver.binding = (replace(fixture_worker, net=browser.net),)
            with self.assertRaisesRegex(http._Held, "PRELAUNCH_NAMESPACE_MISMATCH"):
                linux._prelaunch_readback(relay, receiver, browser_lifecycle, fixture_lifecycle)

    def test_draft_roles_reuse_networkless_lifecycle_bootstrap(self):
        with patch.object(launch, "_networkless_browser_argv", return_value=["/usr/bin/bwrap", "--unshare-all"]):
            worker = launch._namespace_argv("browser", Path("/fixture/source"), Path("/fixture/relay.sock"),
                                            Path("/fixture/playwright"))
            receiver = launch._namespace_argv("receiver", Path("/fixture/source"), Path("/fixture/receiver.sock"))
        for argv, role in ((worker, "browser"), (receiver, "receiver")):
            self.assertIn(launch._LAB_ENTRY, argv)
            self.assertIn(linux.IPC_MOUNT, argv)
            self.assertEqual(argv[-3:], ("-m", launch._WORKER, role))
        self.assertIn(str(linux.PROFILE), worker)
        self.assertNotIn(str(linux.PROFILE), receiver)

    def test_general_launch_and_p1_connect_contract(self):
        urls = SessionURLs(frozenset({fixture.ORIGIN + fixture.ALLOWED}), ())
        for allowlist, exact, proxy in (
            (urls, True, False), (Allowlist.from_strings(["127.0.0.1"]), False, True),
            (Allowlist.from_strings(["www.iana.org"]), False, False),
        ):
            with self.assertRaisesRegex(ValueError, "SYSTEM_EGRESS_UNVERIFIED"):
                require_qualified_launch(allowlist, exact_urls=exact, download_capture=False,
                                         proxy_configured=proxy)
        with patch("time.monotonic", return_value=1):
            scope = PublicHttpsScope("a" * 64, "b" * 32, 30, ("https://www.iana.org/",))
            connect = b"CONNECT www.iana.org:443 HTTP/1.1\r\nHost: www.iana.org:443\r\n\r\n"
            self.assertEqual(connect_authority(connect, scope, lambda: True), "www.iana.org")
            with self.assertRaises(BlockedUrl):
                connect_authority(frame(), scope, lambda: True)

    def test_truncated_ancillary_or_lost_ipc_fails_closed(self):
        with patch.object(linux, "_live_channel") as live:
            stream = Mock()
            for flags in (socket.MSG_TRUNC, socket.MSG_CTRUNC):
                stream.recvmsg.return_value = (b"A", [], flags, None)
                with self.assertRaisesRegex(http._Held, "RECORD_UNVERIFIED"):
                    linux._packet(stream, 1, .2)
            live.side_effect = http._Held("H2_IPC_CHANNEL_LOST")
            with self.assertRaisesRegex(http._Held, "CHANNEL_LOST"):
                linux._send(stream, b"HTTP")
            stream.send.assert_not_called()

    def test_browser_side_relay_checks_loss_before_downstream_write(self):
        fixture_wire = fixture.handle_request(http._routes(http._load_cases())[0].frame)[1]
        listener, parent, client = MagicMock(), Mock(), MagicMock()
        listener.accept.return_value = (client, None)
        client.__enter__.return_value = client
        with (
            patch.object(child.select, "select", return_value=([listener], [], [])),
            patch.object(child, "_remaining", return_value=.2),
            patch.object(child, "_packet", side_effect=[b"A", linux._relay_reply(frame(), fixture_wire)]),
            patch.object(child, "_live_channel", side_effect=[None, None, http._Held("H2_IPC_CHANNEL_LOST")]),
            patch.object(child, "_send_ingress_fd") as send_fd,
            patch.object(child, "_send") as send,
        ):
            with self.assertRaisesRegex(http._Held, "CHANNEL_LOST"):
                child._relay(listener, parent, 1000000000, http._load_cases())
        send_fd.assert_called_once_with(parent, client)
        send.assert_not_called()

    def test_fd_decoder_closes_every_extra_received_right(self):
        stream = Mock()
        with socket.socket(socket.AF_UNIX) as original:
            first, second = os.dup(original.fileno()), os.dup(original.fileno())
            controls = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("=ii", first, second))]
            stream.recvmsg.return_value = (b"I", controls, socket.MSG_CTRUNC, None)
            with self.assertRaisesRegex(http._Held, "INGRESS_FD_UNVERIFIED"):
                with linux._receive_ingress_fd(stream, .1):
                    self.fail("Unexpected descriptor")
            for fd in (first, second):
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_cleanup_requires_both_lifecycles_and_independent_departure(self):
        h = Harness()
        record = launch._Departure(h.grant.digest, "b" * 64, True, True, True, True)
        live = SimpleNamespace(cleanup="VERIFIED")
        with patch.object(launch.time, "monotonic_ns", return_value=h.clock.ns):
            launch._check_departure(record, h.grant, (live, live))
            for sample, lifecycle, threads in (
                (None, live, ()), (replace(record, profile_gone=False), live, ()),
                (record, SimpleNamespace(cleanup="UNKNOWN"), ()),
                (record, live, (SimpleNamespace(is_alive=lambda: True),)),
            ):
                with self.assertRaisesRegex(http._Held, "CLEANUP_UNVERIFIED"):
                    launch._check_departure(sample, h.grant, (live, lifecycle), threads)


if __name__ == "__main__":
    unittest.main()
