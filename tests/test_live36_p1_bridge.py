"""LIVE-36 fixture tests: orchestration bridge + Spark tool contract.

Fixture only. The fake reviewed qualification proves bridge sequencing,
consent binding, expiry and cleanup; it is not LIVE evidence and never
launches Chromium.
"""

import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from runtime.browser_agent.sparkhat_browser import p1_bridge
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.mission.spark_tool_contract import SparkObservation, SparkToolCall, dispatch_spark_tool

OWNER = "a" * 64
SOURCE = ("c" * 40, "d" * 64)
SITE_SHA = "e" * 64


class FakeReviewed:
    """Fixture stand-in for ReviewedQualification (sequencing only)."""

    instances = []

    def __init__(self, *, root, owner_root, listener, scope, source, cancel, fence,
                 private_site_sha256=None):
        self.scope = scope
        self.listener = listener
        self.cancel = cancel
        self.dispatched = []
        FakeReviewed.instances.append(self)

    def qualification_readback(self):
        return {"state": "HELD", "reason": "P1_HOST_TRIAL_REQUIRED",
                "composition": {"composition_sha256": "f" * 64},
                "probes": {}, "unwired_probes": [], "budget": {}, "cleanup": "NOT_LAUNCHED"}

    def dispatch_exact(self, reviewed_sha256):
        self.dispatched.append(reviewed_sha256)
        return {"cleanup": "VERIFIED", "budget": {"attempts": 13}}


class BridgeTests(unittest.TestCase):
    def setUp(self):
        FakeReviewed.instances.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.owner_root = Path(self.tmp.name)
        os.chmod(self.owner_root, 0o700)
        self.guard_calls = 0

    def tearDown(self):
        self.tmp.cleanup()

    def guard(self):
        self.guard_calls += 1

    def bridge(self, guard=None):
        return p1_bridge.P1QualificationBridge(
            root=Path("/nonexistent"), owner_root=self.owner_root, source=SOURCE,
            private_site_sha256=SITE_SHA, owner_guard=guard or self.guard,
            reviewed_factory=FakeReviewed)

    def composed(self, bridge):
        plan = bridge.prepare_plan()
        bridge.authorize_plan(plan["plan_sha256"], OWNER)
        return bridge.compose()

    def test_full_sequence_dispatch_once_and_cleanup(self):
        bridge = self.bridge()
        composed = self.composed(bridge)
        self.assertEqual(composed["state"], "COMPOSED")
        self.assertEqual(composed["composition_sha256"], "f" * 64)
        relay = list(self.owner_root.glob("p1-relay-*.sock"))
        self.assertEqual(len(relay), 1)
        self.assertEqual(stat.S_IMODE(relay[0].stat().st_mode), 0o600)
        receipt = bridge.confirm_and_dispatch("f" * 64)
        self.assertEqual(receipt["state"], "DISPATCHED")
        self.assertEqual(receipt["cleanup"], "VERIFIED")
        self.assertEqual(FakeReviewed.instances[0].dispatched, ["f" * 64])
        self.assertEqual(list(self.owner_root.glob("p1-relay-*.sock")), [])
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_STATE_DENIED"):
            bridge.confirm_and_dispatch("f" * 64)

    def test_plan_consent_is_not_composition_consent(self):
        bridge = self.bridge()
        self.composed(bridge)
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_COMPOSITION_CONSENT_DENIED"):
            bridge.confirm_and_dispatch("0" * 64)
        self.assertEqual(FakeReviewed.instances[0].dispatched, [])
        self.assertEqual(list(self.owner_root.glob("p1-relay-*.sock")), [])
        self.assertEqual(bridge.receipt()["state"], "HELD")

    def test_wrong_plan_and_bad_session_denied_before_grant(self):
        bridge = self.bridge()
        bridge.prepare_plan()
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_PLAN_CONSENT_DENIED"):
            bridge.authorize_plan("0" * 64, OWNER)
        plan = bridge._plan.evidence()
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_OWNER_SESSION_DENIED"):
            bridge.authorize_plan(plan["plan_sha256"], "not-a-session")
        self.assertEqual(FakeReviewed.instances, [])

    def test_owner_guard_failure_fails_closed(self):
        def denied():
            raise BlockedUrl("OWNER_SESSION_DENIED")

        bridge = self.bridge(guard=denied)
        plan = bridge.prepare_plan()
        with self.assertRaisesRegex(BlockedUrl, "OWNER_SESSION_DENIED"):
            bridge.authorize_plan(plan["plan_sha256"], OWNER)

    def test_expired_grant_never_dispatches(self):
        bridge = self.bridge()
        self.composed(bridge)
        FakeReviewed.instances[0].scope = FakeReviewed.instances[0].scope
        bridge._composition.scope = type("S", (), {"expires": time.monotonic() - 1})()
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_GRANT_EXPIRED"):
            bridge.confirm_and_dispatch("f" * 64)
        self.assertEqual(FakeReviewed.instances[0].dispatched, [])
        self.assertEqual(list(self.owner_root.glob("p1-relay-*.sock")), [])

    def test_stop_always_available_and_cleans_relay(self):
        bridge = self.bridge()
        self.composed(bridge)
        receipt = bridge.stop()
        self.assertEqual(receipt["state"], "STOPPED")
        self.assertEqual(list(self.owner_root.glob("p1-relay-*.sock")), [])
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_STATE_DENIED"):
            bridge.confirm_and_dispatch("f" * 64)

    def test_state_order_enforced(self):
        bridge = self.bridge()
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_STATE_DENIED"):
            bridge.compose()
        with self.assertRaisesRegex(BlockedUrl, "P1_BRIDGE_STATE_DENIED"):
            bridge.confirm_and_dispatch("f" * 64)


class ToolContractTests(unittest.TestCase):
    def test_pep_denied_and_unqualified_are_held_not_success(self):
        call = SparkToolCall("spark_browser.open", (("url", "https://www.iana.org/"),))
        self.assertEqual(dispatch_spark_tool(call, pep=lambda c: False)["state"], "HELD")
        held = dispatch_spark_tool(call, pep=lambda c: True)
        self.assertEqual(held["reason"], "SPARK_BROWSER_NOT_QUALIFIED")
        self.assertIsNone(held["observation"])

    def test_qualified_executor_observation_has_receipt(self):
        call = SparkToolCall("spark_browser.read", (("url", "https://www.iana.org/"),))
        result = dispatch_spark_tool(call, pep=lambda c: True,
                                     executor=lambda c: SparkObservation({"title": "IANA"}, "OFFLINE_FIXTURE", "a" * 64))
        self.assertEqual(result["state"], "OBSERVED")
        self.assertEqual(result["observation"], {"title": "IANA"})
        self.assertIn("observation_sha256", result["receipt"])
        self.assertIn("call_sha256", result["receipt"])

    def test_stop_requires_a_session_and_cleanup_readback(self):
        call = SparkToolCall("spark_browser.stop")
        self.assertEqual(dispatch_spark_tool(call, pep=lambda c: True)["state"], "HELD")
        for cleanup, state in (("PENDING", "STOP_REQUESTED"), ("UNKNOWN", "UNKNOWN"), ("VERIFIED", "STOPPED")):
            stop = dispatch_spark_tool(call, pep=lambda c: True, stop=lambda: cleanup)
            self.assertEqual(stop["state"], state)
            self.assertFalse(stop["receipt"]["automatic_retry"])
        denied = dispatch_spark_tool(call, pep=lambda c: False, stop=lambda: self.fail("not the owner"))
        self.assertEqual(denied["state"], "HELD")

    def test_unknown_tool_and_unverified_result(self):
        call = SparkToolCall("spark_browser.read", (("url", "https://www.iana.org/"),))
        result = dispatch_spark_tool(call, pep=lambda c: True, executor=lambda c: {"title": "no readback"})
        self.assertEqual(result["state"], "UNKNOWN")
        self.assertIsNone(result["observation"])
        unknown = dispatch_spark_tool(SparkToolCall("spark_browser.eval"),
                                      pep=lambda c: True, executor=lambda c: {})
        self.assertEqual(unknown["reason"], "SPARK_TOOL_UNKNOWN")

    def test_protected_tools_marked(self):
        call = SparkToolCall("spark_browser.download", (("url", "https://x.example/f"),))
        self.assertTrue(call.evidence()["protected"])


if __name__ == "__main__":
    unittest.main()
