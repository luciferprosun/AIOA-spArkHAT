"""The existing authenticated projection and the exact ACR coding resource."""

import json
import unittest
from unittest.mock import patch

import test_acr05_coding_mission as lifecycle
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.mission import mission_capabilities as catalog
from runtime.mobile_gateway.wire import RESPONSE_LIMIT
from runtime.providers.config import ProviderManager


class AdapterProjectionTests(unittest.TestCase):
    def test_release_checks_all_source_bindings_without_granting_execution(self):
        self.assertEqual(len(catalog._ADAPTER_MANIFESTS), 21)
        for key in catalog._ADAPTER_MANIFESTS:
            with self.subTest(adapter=key):
                row = catalog._declared(key)
                self.assertEqual(row["authority"], "NONE")
                catalog._check_manifest(row)
                if row["scope"] == "DESCRIPTIVE":
                    with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_DISABLED"):
                        catalog.checked_adapter_binding(key, scope="TEST")
        chromium = "mission.local-chromium-read"
        binding = catalog.checked_adapter_binding(chromium, scope="TEST")
        self.assertEqual(binding["adapter_id"], chromium)
        with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_DISABLED"):
            catalog.checked_adapter_binding(chromium, scope="LIVE")
        with patch.object(catalog, "_implementation_sha256", return_value="0" * 64):
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH"):
                catalog.checked_adapter_binding(chromium, scope="TEST")

    def test_one_catalog_projects_legacy_subset_and_scoped_advisory_status(self):
        with patch.object(ProviderManager, "strict_status", side_effect=AssertionError("credential path")):
            result = catalog.project(None)
        universal = result["adapter_manifests"]
        self.assertEqual(catalog.validate_adapter_manifests(canonical_json_bytes(universal)), universal)
        manifests = {entry["adapter_id"]: entry for entry in universal["adapters"]}
        self.assertEqual(result["github_adapter_manifests"]["adapters"],
                         [manifests[adapter_id] for adapter_id in catalog._GITHUB_ADAPTER_IDS])
        self.assertLessEqual(len(canonical_json_bytes(result)), RESPONSE_LIMIT)
        descriptors = {entry["adapter_id"]: entry for entry in result["adapters"]}
        self.assertEqual(set(descriptors), set(manifests))
        self.assertEqual({entry["family"] for entry in descriptors.values()},
                         {"MODEL_PROVIDER", "GITHUB", "MCP", "EXECUTION", "MEMORY", "INTERFACE", "NATIVE"})
        self.assertEqual({entry["qualification"] for entry in descriptors.values()}, {"NOT_QUALIFIED"})
        self.assertEqual(result["authority"], "NONE")
        self.assertFalse(result["acceptance_granted"])
        native = descriptors["native.qualified-git"]
        self.assertEqual((native["production"], native["availability"]["state"]), ("DISABLED", "DISABLED"))
        for adapter_id in ("provider.nebius", "native.qualified-git", "mcp.core-mission-read"):
            with self.subTest(adapter=adapter_id), self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_DISABLED"):
                catalog.checked_adapter_binding(adapter_id, scope="TEST")

    def test_duplicate_builtin_identity_and_capability_are_closed(self):
        raw = catalog._ADAPTER_MANIFESTS[catalog.CODING_WORKER_ADAPTER]
        with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_DUPLICATE"):
            catalog._catalog((raw, raw))
        alternate = json.loads(raw)
        alternate["adapter_id"] = "another.coding-worker"
        with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_DUPLICATE"):
            catalog._catalog((raw, canonical_json_bytes(alternate)))

    def test_only_observed_core_bindings_are_reported_available(self):
        flow = lifecycle.CodingMissionLifecycleTests()
        self.addCleanup(flow.doCleanups)
        flow.setUp()
        result = flow.request("coding_mission_capabilities", {}, Capability.READ)
        descriptors = {row["adapter_id"]: row for row in result["adapters"]}
        for adapter_id, scope in ((catalog.CODING_WORKER_ADAPTER, "TEST"), (catalog.OPENROUTER_ADAPTER, "TEST"),
                                  (catalog.SQLITE_ADAPTER, "LOCAL_CORE")):
            self.assertEqual(descriptors[adapter_id]["availability"], {"state": "BOUND", "scope": scope})
            self.assertEqual(descriptors[adapter_id]["qualification"], "NOT_QUALIFIED")
        self.assertEqual(descriptors["interface.mobile-gateway"]["availability"]["state"], "HOST_BINDING_NOT_OBSERVED")
        self.assertEqual(flow.fixture.calls, [])

    def test_worker_manifest_drift_denies_start_before_factory_or_durable_transition(self):
        flow = lifecycle.CodingMissionLifecycleTests()
        self.addCleanup(flow.doCleanups)
        flow.setUp()
        flow.authorize()
        adapter_id = catalog.CODING_WORKER_ADAPTER
        rows = dict(catalog._ADAPTER_MANIFESTS)
        changed = json.loads(rows[adapter_id])
        changed["audit"].append("TEST_REVIEW_REVISION")
        changed["manifest_sha256"] = canonical_sha256(changed, exclude_fields=("manifest_sha256",))
        rows[adapter_id] = canonical_json_bytes(changed)
        with patch.object(catalog, "_ADAPTER_MANIFESTS", rows):
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                flow.act("start")
            self.assertEqual(flow.act("status")["coding"]["state"], "QUEUED")
            self.assertEqual(flow.act("stop")["stage"], "STOPPED")
        self.assertEqual(flow.fixture.fixture_workers, 0)


if __name__ == "__main__":
    unittest.main()
