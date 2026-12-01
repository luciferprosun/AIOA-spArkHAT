"""Adapter source confinement and current authority for a new CI observation."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_acr03_coding_ci as ci_fixture
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.mission import mission_capabilities as catalog


class AdapterIntegrityTests(unittest.TestCase):
    def test_signed_binding_schema_is_exact(self):
        adapter = catalog.GITHUB_REPOSITORY_ADAPTER
        current = catalog.checked_adapter_binding(adapter, scope="TEST")
        self.assertEqual(set(current), {"adapter_id", "adapter_version", "manifest_sha256", "implementation_sha256"})
        for field, value in (("adapter_version", True), ("adapter_id", "another.adapter"),
                             ("implementation_sha256", "0" * 64)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                catalog.require_current_adapter_binding(adapter, {**current, field: value}, scope="TEST")

    def test_source_pins_deny_an_ancestor_symlink_and_a_nonregular_file(self):
        adapter = catalog.GITHUB_REPOSITORY_ADAPTER
        manifest = json.loads(catalog._ADAPTER_MANIFESTS[adapter])
        with tempfile.TemporaryDirectory() as home:
            root = Path(home) / "package"
            root.mkdir()
            (root / "runtime").symlink_to(catalog._SOURCE_ROOT / "runtime", target_is_directory=True)
            with patch.object(catalog, "_SOURCE_ROOT", root):
                with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH"):
                    catalog.checked_adapter_binding(adapter, scope="TEST")
                (root / "runtime").unlink()
                first = root / manifest["source_files"][0]
                first.parent.mkdir(parents=True)
                os.mkfifo(first, 0o600)
                with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH"):
                    catalog.checked_adapter_binding(adapter, scope="TEST")

    def test_manifest_drift_mid_observation_cannot_fetch_again_or_replace_history(self):
        case = ci_fixture.CodingCITests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        identifier = catalog.GITHUB_CI_ADAPTER
        rows = dict(catalog._ADAPTER_MANIFESTS)
        updated = json.loads(rows[identifier])
        updated["audit"].append("TEST_MANIFEST_REVISION")
        updated["manifest_sha256"] = canonical_sha256(updated, exclude_fields=("manifest_sha256",))
        rows[identifier] = canonical_json_bytes(updated)

        with patch.object(case.fixture, "read_transport", return_value=(200, b"{}")) as transport:
            target = case.bind()
        with patch("runtime.mission.coding_ci.observe_github_ci", return_value=case.report(target)):
            previous = case.request("observe_github_ci", Capability.MANAGE)

        def observe(_target, _checks, get):
            path = "/repos/" + target.repository
            get(path)
            with patch.object(catalog, "_ADAPTER_MANIFESTS", rows):
                get(path)

        with (patch("runtime.mission.coding_ci.observe_github_ci", side_effect=observe),
              self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE")):
            case.request("observe_github_ci", Capability.MANAGE)
        transport.assert_called_once()
        with patch.object(catalog, "_ADAPTER_MANIFESTS", rows):
            self.assertEqual(case.request("get_github_ci", Capability.READ), previous)


if __name__ == "__main__":
    unittest.main()
