"""Fixture-only tests of P1 composition, kernel binding and exact tunnel policy."""

import errno
import os
import socket
import struct
import threading
import time
import unittest
from contextlib import contextmanager
from unittest.mock import Mock, patch

from providers.exact import CancellationToken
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
            for _ in range(p1_broker.ATTEMPTS):
                budget.attempt()
            with self.assertRaisesRegex(BlockedUrl, "P1_ATTEMPT_LIMIT"):
                budget.attempt()
            budget.charge(p1_broker.DEFAULT_MAX_BYTES)
            with self.assertRaisesRegex(BlockedUrl, "P1_WIRE_LIMIT"):
                budget.charge(1)
            self.assertEqual(budget.receipt()["attempts"], 10)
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
        with patch.object(PublicProcessBinding, "admit_relay", return_value=False), \
                patch.object(p1_broker, "_resolve") as resolve:
            with self.assertRaisesRegex(BlockedUrl, "P1_RELAY_IDENTITY_DENIED"):
                broker.serve(client)
            resolve.assert_not_called()
        self.assertEqual(budget.receipt()["attempts"], 1)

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
        self.assertEqual(budget.receipt()["wire_bytes"],
                         len(_HEADER + payload + answer + p1_broker._TUNNEL_ACK))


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

    def test_partial_probe_plan_stays_held_with_zero_launch(self):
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
            with self.assertRaisesRegex(BlockedUrl, "P1_ACTIVE_PROBES_UNBOUND"):
                reviewed._exercise_exact_document(composition.evidence()["composition_sha256"])
            launch.assert_not_called()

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
