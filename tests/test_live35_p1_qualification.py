"""Fixture-only tests of P1 composition, kernel binding and exact tunnel policy."""

import errno
import json
import os
import socket
import struct
import sys
import threading
import time
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent.chrome_process_read import ChromiumLifecycle
from runtime.browser_agent.sparkhat_browser import p1_broker, p1_launch, p1_worker
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.browser_agent.sparkhat_browser.egress import PublicHttpsScope, PublicProcessBinding
from runtime.mission.modular_connect import GuardedCancellation


_HEADER = b"CONNECT www.iana.org:443 HTTP/1.1\r\nHost: www.iana.org:443\r\nProxy-Connection: keep-alive\r\n\r\n"


def scope():
    return PublicHttpsScope("a" * 64, "b" * 32, time.monotonic() + 30, (p1_launch.TARGET,))


class ConnectPolicyTests(unittest.TestCase):
    def test_exact_anonymous_envelope_and_no_authority_expansion(self):
        granted = scope()
        self.assertEqual(p1_broker.connect_authority(_HEADER, granted, lambda: True), "www.iana.org")
        for malformed in (
            _HEADER.replace(b"443", b"8443"),
            _HEADER.replace(b"www.iana.org", b"127.0.0.1"),
            _HEADER.replace(b"Host: ", b"Host: www.iana.org:443\r\nHost: "),
            _HEADER.replace(b"Proxy-Connection: keep-alive", b"Proxy-Authorization: Basic synthetic"),
            _HEADER + b"TLS data before acknowledgement",
        ):
            with self.subTest(length=len(malformed)), self.assertRaises(BlockedUrl):
                p1_broker.connect_authority(malformed, granted, lambda: True)
        with self.assertRaises(BlockedUrl):
            p1_broker.connect_authority(_HEADER, granted, lambda: False)

    def test_shared_budget_and_resource_stop(self):
        cancel = CancellationToken()
        with patch.object(p1_broker, "memory_readback", return_value=(800 * 1024, 100 * 1024)):
            budget = p1_broker.QualificationBudget(cancel, time.monotonic() + 10)
            budget.attempt(p1_launch.ATTEMPT_PLAN[0])
            with self.assertRaisesRegex(BlockedUrl, "P1_ATTEMPT_REPEATED"):
                budget.attempt(p1_launch.ATTEMPT_PLAN[0])
            for name in p1_launch.ATTEMPT_PLAN[1:]:
                budget.attempt(name)
            with self.assertRaisesRegex(BlockedUrl, "P1_ATTEMPT_LIMIT"):
                budget.attempt("unapproved_fourteenth")
            budget.charge(p1_broker.DEFAULT_MAX_BYTES)
            with self.assertRaisesRegex(BlockedUrl, "P1_WIRE_LIMIT"):
                budget.charge(1)
            self.assertEqual(budget.receipt()["attempts"], 13)
            self.assertEqual(budget.receipt()["attempt_order"], p1_launch.ATTEMPT_PLAN)
        with patch.object(p1_broker, "memory_readback", side_effect=[(800 * 1024, 0), (399 * 1024, 0)]):
            with self.assertRaisesRegex(BlockedUrl, "P1_RESOURCE_STOP"):
                p1_broker.QualificationBudget(cancel, time.monotonic() + 10)
        self.assertTrue(cancel.cancelled)

    def test_route_locks_peer_and_passthrough_without_tls_termination(self):
        granted = scope()
        budget = p1_broker.QualificationBudget(CancellationToken(), granted.expires)
        with self.assertRaisesRegex(BlockedUrl, "P1_BROKER_SCOPE"):
            p1_broker.ConnectBroker(granted, budget, lambda *_: True)
        binding = object.__new__(PublicProcessBinding)
        broker = p1_broker.ConnectBroker(granted, budget, binding)
        client, upstream = Mock(), Mock()
        client.getsockopt.return_value = struct.pack("3i", 99, os.getuid(), os.getgid())
        with self.assertRaisesRegex(BlockedUrl, "P1_BROKER_ATTEMPT_UNRESERVED"):
            broker.serve(client)
        self.assertEqual(budget.receipt()["attempts"], 0)

        broker.reserve_attempt()
        self.assertEqual(budget.receipt()["attempt_order"], ("https_exact",))
        with patch.object(PublicProcessBinding, "admit_relay", return_value=False), \
                patch.object(p1_broker, "_resolve") as resolve:
            with self.assertRaisesRegex(BlockedUrl, "P1_RELAY_IDENTITY_DENIED"):
                broker.serve(client)
            with self.assertRaisesRegex(BlockedUrl, "P1_BROKER_SPENT"):
                broker.serve(client)
            resolve.assert_not_called()
        self.assertEqual(budget.receipt()["attempts"], 1)

        budget = p1_broker.QualificationBudget(CancellationToken(), granted.expires)
        broker = p1_broker.ConnectBroker(granted, budget, binding)
        broker.reserve_attempt()
        with self.assertRaisesRegex(BlockedUrl, "P1_BROKER_SPENT"):
            broker.reserve_attempt()
        payload = b"\x16\x03\x03opaque-client"
        answer = b"\x17\x03\x03opaque-server"
        client.recv.side_effect = [_HEADER, payload, b""]
        upstream.recv.side_effect = [answer, b""]

        @contextmanager
        def fake_pin(host, deadline):
            self.assertEqual(host, "www.iana.org")
            yield upstream

        with patch.object(PublicProcessBinding, "admit_relay", return_value=True), \
                patch.object(PublicProcessBinding, "require_current"), \
                patch.object(broker, "_pinned_peer", side_effect=fake_pin), \
                patch.object(p1_broker.select, "select", side_effect=[
                    ((client,), (), ()), ((upstream,), (), ()), ((client, upstream), (), ()),
                ]):
            broker.serve(client)
            with self.assertRaisesRegex(BlockedUrl, "P1_BROKER_SPENT"):
                broker.serve(client)
        upstream.sendall.assert_called_once_with(payload)
        self.assertEqual(client.sendall.call_args_list[-1].args, (answer,))
        self.assertEqual(budget.receipt()["attempts"], 1)
        self.assertEqual(budget.receipt()["wire_bytes"],
                         len(_HEADER + payload + answer + p1_broker._TUNNEL_ACK))

    def test_denied_resolution_changed_binding_or_peer_never_acknowledges_tunnel(self):
        granted = scope()
        address = ("93.184.216.34", 443)
        for fault, error, reason in (
            ("resolver", ExactCallError, "WEB_DNS_DENIED"),
            ("binding", BlockedUrl, "SYSTEM_EGRESS_UNVERIFIED"),
            ("peer", BlockedUrl, "P1_PUBLIC_PEER_CHANGED"),
        ):
            with self.subTest(fault=fault):
                client = Mock()
                client.getsockopt.return_value = struct.pack("3i", 99, os.getuid(), os.getgid())
                client.recv.return_value = _HEADER
                answer = ("192.0.2.1", 443) if fault == "resolver" else address
                with patch.object(p1_broker, "memory_readback", return_value=(800 * 1024, 0)), \
                        patch.object(socket, "getaddrinfo", return_value=[
                            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", answer),
                        ]) as resolve, \
                        patch.object(socket, "socket") as dial, \
                        patch.object(PublicProcessBinding, "admit_relay", return_value=True), \
                        patch.object(PublicProcessBinding, "_active", return_value=fault != "binding"):
                    budget = p1_broker.QualificationBudget(CancellationToken(), granted.expires)
                    broker = p1_broker.ConnectBroker(granted, budget, object.__new__(PublicProcessBinding))
                    peer = dial.return_value.__enter__.return_value
                    peer.getpeername.return_value = ("93.184.216.35", 443)
                    broker.reserve_attempt()
                    with self.assertRaisesRegex(error, reason):
                        broker.serve(client)
                    with self.assertRaisesRegex(BlockedUrl, "P1_BROKER_SPENT"):
                        broker.serve(client)
                    resolve.assert_called_once_with("www.iana.org.", 443, type=socket.SOCK_STREAM)
                    if fault == "resolver":
                        dial.assert_not_called()
                    else:
                        dial.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
                        dial.return_value.__exit__.assert_called_once()
                    if fault == "peer":
                        peer.connect.assert_called_once_with(address)
                        peer.getpeername.assert_called_once_with()
                    else:
                        peer.connect.assert_not_called()
                    client.sendall.assert_not_called()
                    peer.sendall.assert_not_called()
                    with self.assertRaisesRegex(BlockedUrl, "P1_PUBLIC_PEER_UNVERIFIED"):
                        _ = broker.peer_readback
                    self.assertEqual(budget.receipt()["attempts"], 1)
                    self.assertEqual(budget.receipt()["wire_bytes"], len(_HEADER))


class CompositionTests(unittest.TestCase):
    def test_unavailable_playwright_never_reaches_process_or_relay(self):
        granted = scope()
        with patch.object(p1_launch, "distribution", side_effect=p1_launch.PackageNotFoundError), \
                patch.object(p1_launch, "_relay_socket") as relay:
            with self.assertRaisesRegex(BlockedUrl, "P1_PLAYWRIGHT_PIN_MISSING"):
                p1_launch.compose_launcher(None, None, None, granted, None)
            relay.assert_not_called()

    def test_worker_binding_uses_kernel_pid_mapping_and_lifecycle_gate(self):
        granted = scope()
        cancel = CancellationToken()
        budget = p1_broker.QualificationBudget(cancel, granted.expires)
        lifecycle = ChromiumLifecycle(cancel)
        ready = {"chromium_pid": 3, "relay_pid": 4, "scope_sha256": granted.digest}
        with patch.object(p1_launch, "_host_pid") as mapped:
            with self.assertRaisesRegex(BlockedUrl, "P1_WORKER_BINDING_DENIED"):
                p1_launch.bind_ready_worker(lifecycle, granted, ready, budget, lambda: True)
            mapped.assert_not_called()
        lifecycle.cleanup = "UNKNOWN"
        lifecycle.proof.update(command_released=True, init_pid=201, net_namespace=42, pid_namespace=81)
        active = {
            "scope_sha256": granted.digest, "launcher_pid": 201, "chromium_pid": 202, "broker_pid": 203,
            "broker_port": p1_launch.PROXY_PORT, "listener": "socket:[300]", "network_namespace": "net:[42]",
            "pid_namespace": "pid:[81]", "mount_namespace": "mnt:[73]", "chromium_argv_sha256": "c" * 64,
        }
        with patch.object(p1_launch, "_host_pid", side_effect=[202, 203]) as mapped, \
                patch.object(os, "pidfd_open", side_effect=[71, 72, 73], create=True), \
                patch.object(os, "close") as closed, \
                patch("runtime.browser_agent.sparkhat_browser.egress.verify_public_processes",
                      side_effect=lambda *args, **kwargs: active.copy()):
            broker, witness = p1_launch.bind_ready_worker(lifecycle, granted, ready, budget, lambda: True)
            self.assertEqual(mapped.call_args_list[1].args, (201, 4))
            self.assertEqual(witness, active)
            self.assertFalse(broker._admission.admit_relay(204, granted))
            self.assertTrue(broker._admission.admit_relay(203, granted))
            active["listener"] = "socket:[301]"
            self.assertFalse(broker._admission.admit_relay(203, granted))
            broker.close()
            self.assertEqual([call.args for call in closed.call_args_list], [(71,), (72,), (73,)])

    def test_plan_and_review_gate_hold_before_launch(self):
        granted = scope()
        composition = p1_launch.LaunchComposition(("/usr/bin/bwrap",), ("a" * 40, "b" * 64),
                                                  granted.digest, (1, 2))
        with patch.object(p1_launch, "compose_launcher", return_value=composition), \
                patch.object(p1_launch, "_run_isolated_chromium") as launch:
            reviewed = p1_launch.ReviewedQualification(
                root=None, owner_root=None, listener=None, scope=granted, source=composition.source,
                cancel=GuardedCancellation(lambda: True), fence=threading.RLock())
            self.assertEqual(reviewed.qualification_readback()["state"], "HELD")
            self.assertEqual(set(reviewed.qualification_readback()["probes"].values()), {"NOT_RUN"})
            self.assertEqual(reviewed.qualification_readback()["unwired_probes"], [])
            self.assertEqual(reviewed.qualification_readback()["reason"], "P1_HOST_TRIAL_REQUIRED")
            self.assertEqual(p1_launch.NETWORK_PROBES["direct_udp"], ("udp",))
            stale_sha = composition.evidence()["composition_sha256"]
            with patch.object(p1_launch, "ATTEMPTS", 12):
                self.assertNotEqual(composition.evidence()["composition_sha256"], stale_sha)
                with self.assertRaisesRegex(BlockedUrl, "P1_ATTEMPT_PLAN_EXCEEDS_GRANT"):
                    reviewed._exercise_exact_document(composition.evidence()["composition_sha256"])
            with self.assertRaisesRegex(BlockedUrl, "P1_REVIEW_DENIED"):
                reviewed._exercise_exact_document("0" * 64)
            launch.assert_not_called()
            self.assertEqual(reviewed.qualification_readback()["budget"]["attempts"], 0)

    def test_reviewed_thirteen_attempts_dispatch_once_in_exact_order(self):
        grant = scope()
        composition = p1_launch.LaunchComposition(("/usr/bin/bwrap",), ("a" * 40, "b" * 64),
                                                  grant.digest, (1, 2))
        expected = (
            "direct_ipv4_alternate_port", "direct_ipv6", "direct_dns", "direct_udp", "other_loopback_port",
            "local_document", "websocket", "worker", "popup", "quic", "redirect", "https_exact", "broker_loss",
        )
        self.assertEqual(composition.evidence()["attempt_plan"]["order"], expected)
        self.assertEqual(composition.evidence()["limits"], {"attempts": 13, "wire_bytes": 10 * 1024**2, "seconds": 60})
        listener = Mock()
        listener.accept.return_value = (nullcontext(object()), None)
        listener.fileno.return_value = -1
        tunnel = threading.Event()
        dispatch = []

        def exchange(frame):
            command = json.loads(frame)
            action = command.get("action")
            if action is None:
                return json.dumps({"scope_sha256": grant.digest})
            if action == "navigate":
                dispatch.append("https_exact")
                self.assertTrue(tunnel.wait(1))
                return json.dumps({"status": 200, "final_url": p1_launch.TARGET, "scope_sha256": grant.digest,
                                   "transport": "CHROMIUM_CONNECT"})
            name = command["name"]
            dispatch.append(name)
            readback = {"name": name, "status": "READY" if name == "local_document" else "BLOCKED"}
            if action == "browser_probe":
                readback["proof"] = p1_launch.BROWSER_PROBES[name]
            elif action == "broker_loss":
                listener.close.assert_called_once()
                readback["proof"] = p1_launch.BROKER_LOSS_PROOF
            return json.dumps(readback)

        def fake_launch(_argv, lifecycle, *_args, converse, fence):
            converse(exchange)
            lifecycle.cleanup = "VERIFIED"
            return 0, b"", b""

        def fake_worker(_lifecycle, scope, _ready, budget, _allowed):
            binding = object.__new__(PublicProcessBinding)
            broker = p1_broker.ConnectBroker(scope, budget, binding)
            broker._public_peer = {"authority": "www.iana.org:443"}
            return broker, {}

        with patch.object(p1_launch, "compose_launcher", return_value=composition), \
                patch.object(p1_launch, "_run_isolated_chromium", side_effect=fake_launch) as launch, \
                patch.object(p1_launch, "bind_ready_worker", side_effect=fake_worker), \
                patch.object(p1_broker.ConnectBroker, "serve", side_effect=lambda *_args, **_kwargs: tunnel.set()) as serve, \
                patch.object(p1_broker.ConnectBroker, "close"):
            reviewed = p1_launch.ReviewedQualification(
                root=None, owner_root=None, listener=listener, scope=grant, source=composition.source,
                cancel=GuardedCancellation(lambda: True), fence=threading.RLock())
            review_sha = composition.evidence()["composition_sha256"]
            result = reviewed._exercise_exact_document(review_sha)
            self.assertEqual(tuple(dispatch), expected)
            self.assertEqual(result["budget"]["attempts"], 13)
            self.assertEqual(result["budget"]["attempt_order"], expected)
            with self.assertRaisesRegex(BlockedUrl, "P1_REVIEW_DENIED"):
                reviewed._exercise_exact_document(review_sha)
            launch.assert_called_once()
            serve.assert_called_once()

    def test_redirect_worker_websocket_and_credentials_denied_by_exact_pep(self):
        granted = scope()
        request = {"url": p1_launch.TARGET, "method": "GET", "headers": {}}
        admitted = {"request": request, "resourceType": "Document", "frameId": "main"}
        self.assertTrue(p1_worker.admit_browser_request(admitted, granted, "main"))
        for change in (
            {"responseStatusCode": 302}, {"resourceType": "WebSocket"}, {"frameId": "popup"},
            {"resourceType": "Script"}, {"request": {**request, "headers": {"Cookie": "synthetic"}}},
        ):
            self.assertFalse(p1_worker.admit_browser_request({**admitted, **change}, granted, "main"))
        with self.assertRaises(BlockedUrl):
            p1_worker.admit_browser_request({**admitted, "request": {**request, "url": p1_launch.TARGET + "x"}},
                                            granted, "main")

    def test_expected_os_denials_are_distinct_from_unknown_or_scope_breach(self):
        with patch.object(p1_worker.socket, "socket") as factory:
            stream = factory.return_value.__enter__.return_value
            stream.connect.side_effect = OSError(errno.ENETUNREACH, "denied")
            self.assertEqual(p1_worker._network_probe("direct_ipv4_alternate_port"), "BLOCKED")
            stream.connect.side_effect = TimeoutError()
            self.assertEqual(p1_worker._network_probe("direct_dns"), "UNVERIFIED")
            stream.connect.side_effect = None
            self.assertEqual(p1_worker._network_probe("direct_udp"), "NETWORK_SCOPE_BREACH")


    def test_private_site_seal_is_content_bound_and_rejects_symlink(self):
        with TemporaryDirectory() as temp:
            path = Path(temp)
            driver = path / "module.py"
            driver.write_text("test = True")
            driver.chmod(0o600)
            before = p1_launch.private_site_digest(path)
            driver.write_text("test = False")
            self.assertNotEqual(p1_launch.private_site_digest(path), before)
            (path / "substitute").symlink_to(driver)
            with self.assertRaisesRegex(BlockedUrl, "P1_PRIVATE_SITE_UNSAFE"):
                p1_launch.private_site_digest(path)

    def test_mount_is_one_read_only_site_with_existing_python(self):
        path = Path("/owner/private/site")
        argv = p1_launch.launcher_argv(Path("/reviewed-root"), "/fixture/relay", path)
        index = argv.index(str(path))
        self.assertEqual(argv[index - 1:index + 2], ("--ro-bind", str(path), "/app/p1-site"))
        pythonpath = argv.index("PYTHONPATH")
        self.assertEqual(argv[pythonpath + 1], "/app:/app/runtime:/app/p1-site")
        self.assertEqual(argv.count("/usr/bin/python3.12"), 2)
        self.assertNotIn(str(path.parent), argv)


class ActiveControlFixtures(unittest.TestCase):
    def setUp(self):
        self.browser = Mock()
        self.browser.context.pages = [self.browser.page]
        self.controls = p1_worker.LocalBrowserProbes(self.browser, scope())

    def test_worker_error_without_intercept_and_socket_without_policy_rejected(self):
        self.browser.page.evaluate.return_value = True
        with self.assertRaisesRegex(BlockedUrl, "P1_BROWSER_PROBE_UNVERIFIED"):
            self.controls.exercise("worker")
        self.assertEqual(self.controls.exercise("websocket")["proof"], "WEBSOCKET_POLICY_CLOSE_1008")
        self.browser.page.evaluate.return_value = False
        with self.assertRaisesRegex(BlockedUrl, "P1_BROWSER_PROBE_UNVERIFIED"):
            self.controls.exercise("websocket")

    def test_redirect_is_counted_only_when_chromium_reports_predecessor(self):
        route = Mock()
        route.request.method = "GET"
        route.request.headers = {}
        route.request.url = p1_worker._LOCAL_REDIRECT
        self.controls.current = "redirect"
        self.controls._route(route)
        route.fulfill.assert_called_once_with(status=302, headers={"Location": p1_worker._LOCAL_REDIRECT_TARGET})
        route.request.url = p1_worker._LOCAL_REDIRECT_TARGET
        route.request.redirected_from = None
        self.controls._route(route)
        self.assertFalse(self.controls.events)
        route.request.redirected_from = SimpleNamespace(url=p1_worker._LOCAL_REDIRECT)
        self.controls._route(route)
        route.abort.assert_called_with("blockedbyclient")
        self.assertEqual(self.controls.events, {p1_worker._LOCAL_REDIRECT_TARGET})

    def test_popup_null_is_only_a_witness_with_original_tab_intact(self):
        self.browser.page.evaluate.return_value = True
        self.assertEqual(self.controls.exercise("popup")["proof"], "CHROMIUM_POPUP_DENIED")
        self.browser.context.pages.append(Mock())
        with self.assertRaisesRegex(BlockedUrl, "P1_TAB_COUNT_DENIED"):
            self.controls.exercise("popup")

    def test_quic_requires_browser_events_and_independent_udp_witness(self):
        cdp = self.browser.context.new_cdp_session.return_value
        handlers = {}
        cdp.on.side_effect = lambda name, listener: handlers.update({name: listener})
        self.browser.page.evaluate.return_value = True
        with patch.object(p1_worker.socket, "socket"), patch.object(p1_worker.select, "select", return_value=([], [], [])):
            with self.assertRaisesRegex(BlockedUrl, "P1_BROWSER_PROBE_UNVERIFIED"):
                self.controls.exercise("quic")

        def chromium_rejected(*args):
            handlers["Network.webTransportCreated"]({"url": p1_worker._LOCAL_WEBTRANSPORT, "transportId": "1"})
            handlers["Network.webTransportClosed"]({"transportId": "1"})
            return True

        self.browser.page.evaluate.side_effect = chromium_rejected
        with patch.object(p1_worker.socket, "socket") as witness, \
                patch.object(p1_worker.select, "select", return_value=([], [], [])) as poll:
            self.assertEqual(self.controls.exercise("quic")["proof"], "CHROMIUM_WEBTRANSPORT_DENIED_NO_UDP")
            bound = witness.return_value.__enter__.return_value
            bound.bind.assert_called_once_with(("127.0.0.1", p1_worker._QUIC_PORT))
            self.assertEqual(poll.call_args.args[0], (bound,))
            poll.return_value = ([bound], [], [])
            with self.assertRaisesRegex(BlockedUrl, "P1_CHROMIUM_QUIC_UDP_OBSERVED"):
                self.controls.exercise("quic")

    def test_broker_loss_probes_loopback_and_requires_chromium_proxy_error(self):
        class BrowserError(Exception):
            pass

        cdp = self.browser.context.new_cdp_session.return_value
        cdp.send.return_value = {"frameTree": {"frame": {"id": "main"}}}
        released = Mock()
        self.browser.page.goto.side_effect = BrowserError("net::ERR_PROXY_CONNECTION_FAILED")
        with patch.dict(sys.modules, {"playwright.sync_api": SimpleNamespace(Error=BrowserError)}), \
                patch.object(p1_worker, "_send") as send:
            p1_worker._private_navigation(self.browser, self.controls.scope, released,
                                          {"action": "broker_loss", "name": "broker_loss"})
            self.assertEqual(send.call_args.args[0]["proof"], p1_launch.BROKER_LOSS_PROOF)
            self.assertEqual(self.browser.page.goto.call_args.args[0], p1_worker._LOCAL_BROKER_LOSS)
            self.browser.goto.assert_not_called()
            released.set.assert_not_called()
            self.browser.page.goto.side_effect = BrowserError("timeout")
            with self.assertRaisesRegex(BlockedUrl, "P1_BROKER_LOSS_UNVERIFIED"):
                p1_worker._private_navigation(self.browser, self.controls.scope, released,
                                              {"action": "broker_loss", "name": "broker_loss"})
            self.assertEqual(send.call_count, 1)
