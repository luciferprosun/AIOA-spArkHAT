"""Offline data integrity only. No grant, launch, listener, or reachable target."""
from copy import deepcopy
from dataclasses import asdict, replace
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from runtime.browser_agent.sparkhat_browser import p1_bridge as bridge, p1_launch as launch
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.memory_patch.contracts.serialization import canonical_sha256 as seal
from runtime.mission.spark_p1_qualification import SparkP1Qualification
from runtime.browser_agent import public_navigation as nav


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.owner = seal("test-session")
        self.site = seal("test-site")
        self.source = ("a" * 40, seal("test-capsule"))
        self.scope = seal("test-scope")
        self.witness = dict(scope_sha256=self.scope, launcher_pid=71, chromium_pid=72,
                            broker_pid=73, broker_port=launch.PROXY_PORT, processes=(71, 72, 73, 82),
                            listener="socket:[17]", network_namespace="net:[32]", pid_namespace="pid:[34]",
                            mount_namespace="mnt:[37]", chromium_argv_sha256=seal("test-argv"))
        self.data = dict(
            process_binding={**self.witness, "sha256": seal(self.witness)},
            network_probes=dict.fromkeys(launch.NETWORK_PROBES, "BLOCKED"),
            browser_probes={k: dict(name=k, status="READY" if k == "local_document" else "BLOCKED", proof=v)
                            for k, v in launch.BROWSER_PROBES.items()},
            broker_loss=dict(name="broker_loss", status="BLOCKED", proof=launch.BROKER_LOSS_PROOF),
            budget=dict(attempt_order=launch.ATTEMPT_PLAN, attempts=13, resource_stop=False,
                        wire_bytes=500000, initial_available_kib=700000, initial_swap_kib=0),
            public_peer=dict(authority=urlsplit(launch.TARGET).hostname + ":443", dns_answers_sha256=seal("test-dns"),
                             connected_peer_sha256=seal("test-address")),
            broker=dict(status=200, transport="CHROMIUM_CONNECT", final_url=launch.TARGET, scope_sha256=self.scope),
            cleanup="VERIFIED")
        self.binding = bridge.EgressBinding(os.getpid(), self.owner, self.source, self.site,
                                            seal("plan"), seal("composition"), self.scope, seal(self.data))

    def test_digest_is_only_a_measurement(self):
        self.assertEqual(bridge._checked_result(self.data, self.scope), seal(self.data))
        self.assertNotIn(self.owner, repr(self.binding))
        with self.assertRaises(BlockedUrl):
            bridge._checked_result(self.data, seal("unrelated scope"))
        with self.assertRaises(BlockedUrl):
            bridge._checked_result({**self.data, "fixture": True}, self.scope)

    def test_loss_of_probe_peer_or_cleanup_rejected(self):
        for path, replacement in (
                (("cleanup",), "UNKNOWN"), (("broker", "status"), True),
                (("broker", "transport"), "SPARK_BROKERED_DOM"), (("broker", "final_url"), "https://example.org/"),
                (("broker", "scope_sha256"), seal("other")), (("public_peer", "authority"), "localhost:443"),
                (("public_peer", "connected_peer_sha256"), "0" * 64), (("public_peer", "dns_answers_sha256"), ""),
                (("budget", "attempts"), 12), (("budget", "attempt_order"), launch.ATTEMPT_PLAN[::-1]),
                (("budget", "wire_bytes"), 1 << 29), (("budget", "resource_stop"), True),
                (("budget", "initial_available_kib"), 399 * 1024), (("network_probes",), {}),
                (("browser_probes", "redirect", "proof"), "UNVERIFIED"), (("broker_loss", "status"), "UNKNOWN"),
                (("process_binding", "chromium_pid"), 80), (("process_binding",), {"fixture": True})):
            with self.subTest(path=path):
                data = deepcopy(self.data)
                part = data
                for field in path[:-1]:
                    part = part[field]
                part[path[-1]] = replacement
                with self.assertRaisesRegex(BlockedUrl, "P1_RECEIPT_UNVERIFIED"):
                    bridge._checked_result(data, self.scope)

    def test_rehash_does_not_cover_up_invalid_processes(self):
        for change in (dict(processes=(71, 72)), dict(processes=(71, 72, 72, 73)),
                       dict(broker_pid=72), dict(launcher_pid=True), dict(listener="socket:[0]"),
                       dict(network_namespace="mnt:[5]"), dict(scope_sha256=seal("other")), dict(broker_port=40917)):
            with self.subTest(change=change):
                proof = {**self.witness, **change}
                data = dict(self.data, process_binding={**proof, "sha256": seal(proof)})
                with self.assertRaises(BlockedUrl):
                    bridge._checked_result(data, self.scope)

    def test_an_unrelated_session_source_site_or_process_cannot_reuse_proof(self):
        self.assertTrue(self.binding.matches(self.owner, self.source, self.site))
        for change in (dict(owner_session=seal("foreign")), dict(source=self.source[::-1]),
                       dict(private_site_sha256=None), dict(process_id=os.getpid()+1)):
            self.assertFalse(replace(self.binding, **change).matches(self.owner, self.source, self.site))

    def test_no_bridge_acceptance_from_serialized_receipt(self):
        trial = bridge.P1QualificationBridge(root=None, owner_root=".", source=self.source,
                                             private_site_sha256=self.site, owner_guard=lambda: None)
        with self.assertRaisesRegex(BlockedUrl, "P1_RECEIPT_UNVERIFIED"):
            trial.settled_binding(self.owner, {}, {"result": self.data, "state": "DISPATCHED"})
        with patch.object(nav, "_source", return_value=self.source):
            broker = nav.PublicNavigationBroker()
            chat = SimpleNamespace(connect=SimpleNamespace(browser_broker=broker), closed=False)
            job = chat.spark_p1 = SparkP1Qualification(chat, self.site)
            job.verified_source = self.source
            for value in (asdict(self.binding), self.binding):
                job.egress_binding = value
                with self.assertRaisesRegex(nav.ExactCallError, "P1_RECEIPT_UNVERIFIED"):
                    broker.activate_spark(job)
            with self.assertRaisesRegex(nav.ExactCallError, "P1_RECEIPT_UNVERIFIED"):
                broker.qualified_egress(self.owner)

    def test_stop_and_prune_drop_local_identity(self):
        job = SparkP1Qualification(SimpleNamespace(connect=SimpleNamespace(browser_broker=None)), self.site)
        for action in (lambda: job.stop(self.owner), lambda: job.prune(set()), job.close):
            job.egress_binding = self.binding
            job.verified_source = self.source
            job.stop(seal("foreign"))
            self.assertIs(job.egress_binding, self.binding)
            action()
            self.assertIsNone(job.egress_binding)
            self.assertIsNone(job.verified_source)
