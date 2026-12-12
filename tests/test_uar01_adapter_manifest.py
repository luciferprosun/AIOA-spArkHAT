"""Offline contract tests for the GitHub mission adapter manifests."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runtime.core_admission import Capability
from runtime.mcp_bridge.github_collaboration import WRITE_KINDS
from runtime.mission import mission_capabilities as manifests
from runtime.mission.coding_collaboration import COLLABORATION_CAPABILITIES
from runtime.mission.coding_mission import MISSION_ACTION_CAPABILITIES
from runtime.mission.warrant import WarrantError


ROW_FIELDS = {
    "schema", "adapter_id", "adapter_version", "implementation_sha256", "source_files",
    "capabilities", "routes", "schemas", "destinations", "filesystem", "credentials",
    "limits", "evidence", "redaction", "audit", "provenance", "scope", "production",
    "authority", "manifest_sha256", "methods", "repository", "transport",
}


def encode(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def manifest_digest(row):
    body = {key: value for key, value in row.items() if key != "manifest_sha256"}
    return hashlib.sha256(encode(body)).hexdigest()


class GitHubAdapterManifestTests(unittest.TestCase):
    def setUp(self):
        self.projection = manifests.project(None)
        self.envelope = self.projection["github_adapter_manifests"]
        self.raw = encode(self.envelope)

    def test_round_trip_has_only_the_four_fixture_adapters(self):
        self.assertEqual(set(self.envelope), {"schema", "adapters"})
        self.assertEqual(self.envelope["schema"], "aioa.acr-github-adapter-manifests.v1")
        self.assertEqual(self.projection["authority"], "NONE")
        self.assertFalse(self.projection["acceptance_granted"])
        self.assertEqual(self.projection["live"], {"models": "HELD", "github": "HELD", "native_writer": "NOT_QUALIFIED"})
        validated = manifests.validate_adapter_manifests(self.raw)
        self.assertEqual(encode(validated), self.raw)
        expected = {
            manifests.GITHUB_REPOSITORY_ADAPTER: {"repository_inspection": "inspect_enrolled_export"},
            manifests.GITHUB_PUBLICATION_ADAPTER: {
                "remote_commit_publication": "create_commit", "branch_creation": "create_ref",
                "draft_pull_request": "create_draft_pull_request",
            },
            manifests.GITHUB_COLLABORATION_ADAPTER: {
                "issue_creation": "create_issue", "issue_comment": "issue_comment",
                "pull_request_comment": "pr_comment", "review_reply": "review_reply",
            },
            manifests.GITHUB_CI_ADAPTER: {"github_ci": "observe_exact_head"},
        }
        self.assertEqual(len(validated["adapters"]), len(expected))
        self.assertEqual({row["adapter_id"] for row in validated["adapters"]}, set(expected))
        for row in validated["adapters"]:
            identity = row["adapter_id"]
            with self.subTest(adapter=identity):
                self.assertEqual(set(row), ROW_FIELDS)
                self.assertEqual(row["schema"], "aioa.acr-github-adapter-manifest.v1")
                self.assertIs(type(row["adapter_version"]), int)
                self.assertEqual(row["adapter_version"], 2)
                self.assertEqual((row["scope"], row["production"], row["authority"]),
                                 ("TEST", "DISABLED", "NONE"))
                transport = "LOCAL_EXPORT" if identity == manifests.GITHUB_REPOSITORY_ADAPTER else "OFFLINE_FIXTURE"
                self.assertEqual(row["transport"], transport)
                self.assertEqual(row["capabilities"], expected[identity])
                self.assertTrue(row["source_files"])
                self.assertRegex(row["implementation_sha256"], r"\A[0-9a-f]{64}\Z")
                digest = row["manifest_sha256"]
                self.assertEqual(digest, manifest_digest(row))
                self.assertEqual(manifests.require_adapter(identity, scope="TEST", version=2), digest)
                manifests.require_current_adapter(identity, digest, scope="TEST")
        self.assertTrue(set().union(*expected.values()) <= set(self.projection["capabilities"]))

    def test_manifest_routes_match_registered_actions_and_permissions(self):
        rows = {row["adapter_id"]: row for row in self.envelope["adapters"]}
        expected_routes = {
            manifests.GITHUB_REPOSITORY_ADAPTER: {"coding_mission_inspect": Capability.MANAGE},
            manifests.GITHUB_PUBLICATION_ADAPTER: {
                "coding_mission_prepare_publication": Capability.MANAGE,
                "coding_mission_approve_publication": Capability.OWNER_APPROVAL,
                "coding_mission_dispatch_publication": Capability.COMMIT,
                "coding_mission_reconcile_publication": Capability.COMMIT,
            },
            manifests.GITHUB_COLLABORATION_ADAPTER: {
                "read_github_collaboration": Capability.READ,
                "prepare_github_collaboration": Capability.READ,
                "approve_github_collaboration": Capability.OWNER_APPROVAL,
                "dispatch_github_collaboration": Capability.COMMIT,
                "reconcile_github_collaboration": Capability.COMMIT,
                "coding_mission_prepare_report": Capability.MANAGE,
                "coding_mission_approve_report": Capability.OWNER_APPROVAL,
                "coding_mission_dispatch_report": Capability.COMMIT,
                "coding_mission_reconcile_report": Capability.COMMIT,
            },
            manifests.GITHUB_CI_ADAPTER: {"coding_mission_observe_ci": Capability.MANAGE},
        }
        registered = {**MISSION_ACTION_CAPABILITIES, **COLLABORATION_CAPABILITIES}
        standalone_ci = {"observe_github_ci", "get_github_ci"}
        for identity, routes in expected_routes.items():
            with self.subTest(adapter=identity):
                declared = set(rows[identity]["routes"])
                self.assertTrue(routes.keys() <= declared)
                self.assertEqual({action: registered.get(action) for action in routes}, routes)
                self.assertEqual(declared - registered.keys(),
                                 standalone_ci if identity == manifests.GITHUB_CI_ADAPTER else set())
        collaboration = rows[manifests.GITHUB_COLLABORATION_ADAPTER]
        self.assertEqual(set(collaboration["capabilities"].values()), WRITE_KINDS)
        self.assertEqual(set(collaboration["credentials"]["permissions_by_operation"]), WRITE_KINDS)
        self.assertEqual(rows[manifests.GITHUB_CI_ADAPTER]["methods"], ["GET"])

    def test_projection_and_validation_return_detached_metadata(self):
        first = self.envelope["adapters"][0]
        identity, digest = first["adapter_id"], first["manifest_sha256"]
        first["capabilities"].clear()
        parsed = manifests.validate_adapter_manifests(self.raw)
        self.assertEqual(encode(parsed), self.raw)
        parsed["adapters"][0]["capabilities"].clear()
        self.assertEqual(encode(manifests.project(None)["github_adapter_manifests"]), self.raw)
        self.assertEqual(encode(manifests.validate_adapter_manifests(self.raw)), self.raw)
        self.assertEqual(manifests.require_adapter(identity, scope="TEST"), digest)

    def test_denies_unknown_identity_version_live_scope_and_stale_approval(self):
        identity = manifests.GITHUB_PUBLICATION_ADAPTER
        current = manifests.checked_adapter_binding(identity, scope="TEST")
        with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
            manifests.require_current_adapter_binding(identity, {**current, "adapter_version": 1}, scope="TEST")
        for unknown in ("unregistered.adapter", "provider.openai"):
            with self.subTest(adapter=unknown), self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_UNKNOWN"):
                manifests.require_adapter(unknown, scope="TEST")
        for version in (0, 1, 3, True, "2", None):
            with self.subTest(version=version), self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_VERSION_UNKNOWN"):
                manifests.require_adapter(identity, scope="TEST", version=version)
        with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_DISABLED"):
            manifests.require_adapter(identity, scope="LIVE")
        approved = manifests.require_adapter(identity, scope="TEST")
        with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_DISABLED"):
            manifests.require_current_adapter(identity, approved, scope="LIVE")
        stale = hashlib.sha256(b"a previous fixture manifest").hexdigest()
        self.assertNotEqual(approved, stale)
        with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
            manifests.require_current_adapter(identity, stale, scope="TEST")

    def test_duplicate_identity_and_json_keys_are_rejected(self):
        rows = self.envelope["adapters"]
        for repeated_rows in ([*rows[:-1], rows[0]], [*rows, rows[0]]):
            duplicate = {**self.envelope, "adapters": repeated_rows}
            with self.subTest(count=len(repeated_rows)), self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_DUPLICATE"):
                manifests.validate_adapter_manifests(encode(duplicate))
        for raw in (
            b'{"schema":"duplicate",' + self.raw[1:],
            self.raw.replace(b'"adapter_id":', b'"adapter_id":"duplicate","adapter_id":', 1),
        ):
            with self.subTest(length=len(raw)), self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_MANIFEST_SCHEMA"):
                manifests.validate_adapter_manifests(raw)

    def test_pre_extraction_approvals_are_stale(self):
        approvals = {
            manifests.GITHUB_REPOSITORY_ADAPTER: (
                "19288135ebbfc3e34c03d66035d24a28a4a593db7e64d835656d7548d6c68ab6",
                "10c247ad6ab66fbec0e36dadbd6a030f116f7d306feb323b8f78d1c9751df935",
            ),
            manifests.GITHUB_PUBLICATION_ADAPTER: (
                "9d990ae53e1d0a1d78566eb4b9f712f5a58bd262cc717253f99e8305ca24b1aa",
                "4e3a9482a515e3dc64b2c9b63a23360ccec74b638fd6889fdbd2f70c9fa4b019",
            ),
        }
        for adapter, (old_manifest, old_implementation) in approvals.items():
            with self.subTest(adapter=adapter):
                current = manifests.checked_adapter_binding(adapter, scope="TEST")
                manifests.require_current_adapter_binding(adapter, current, scope="TEST")
                with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                    manifests.require_current_adapter(adapter, old_manifest, scope="TEST")
                for stale in (
                    {"manifest_sha256": old_manifest, "implementation_sha256": old_implementation},
                    {"implementation_sha256": old_implementation},
                ):
                    with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                        manifests.require_current_adapter_binding(adapter, {**current, **stale}, scope="TEST")

    def test_bad_manifest_digest_is_rejected(self):
        for digest in ("invalid-digest", hashlib.sha256(b"different manifest").hexdigest()):
            altered = copy.deepcopy(self.envelope)
            altered["adapters"][0]["manifest_sha256"] = digest
            with self.subTest(digest=digest), self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_MANIFEST_MISMATCH"):
                manifests.validate_adapter_manifests(encode(altered))

    def test_policy_changes_fail_even_with_recomputed_digest(self):
        changes = {
            "permissions": {"credentials": {
                "reference": "CORE_GITHUB_APP_INSTALLATION",
                "permissions": {"contents": "write", "pull_requests": "write", "administration": "write"},
            }},
            "credential material": {"credentials": {"value": "synthetic test content"}},
            "command": {"command": "unapproved-command"},
            "dynamic import": {"module": "unregistered.module"},
            "destination": {"destinations": ["https://unapproved.invalid:443"]},
            "filesystem traversal": {"filesystem": {"access": "READ", "root": "../other-export",
                                                     "symlinks": "DENY"}},
            "production": {"production": "ENABLED"},
            "transport": {"transport": "LIVE"},
            "implementation digest": {"implementation_sha256": hashlib.sha256(b"unreviewed source").hexdigest()},
        }
        for name, updates in changes.items():
            altered = copy.deepcopy(self.envelope)
            row = next(item for item in altered["adapters"]
                       if item["adapter_id"] == manifests.GITHUB_PUBLICATION_ADAPTER)
            row.update(updates)
            row["manifest_sha256"] = manifest_digest(row)
            with self.subTest(policy=name), self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_MANIFEST_MISMATCH"):
                manifests.validate_adapter_manifests(encode(altered))

    def test_source_pins_reject_changed_bytes_and_matching_symlinks(self):
        row = next(item for item in self.envelope["adapters"]
                   if item["adapter_id"] == manifests.GITHUB_REPOSITORY_ADAPTER)
        identity = row["adapter_id"]
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            files = {path for item in self.envelope["adapters"] for path in item["source_files"]}
            for path in files:
                relative = Path(path)
                self.assertFalse(relative.is_absolute())
                self.assertNotIn("..", relative.parts)
                original_source = repo / relative
                self.assertEqual(original_source.resolve(strict=True), original_source)
                fixture = source_root / relative
                fixture.parent.mkdir(parents=True, exist_ok=True)
                fixture.write_bytes(original_source.read_bytes())
            with patch.object(manifests, "_SOURCE_ROOT", source_root):
                self.assertEqual(encode(manifests.validate_adapter_manifests(self.raw)), self.raw)
                approved = manifests.require_adapter(identity, scope="TEST")

                fixture = source_root / row["source_files"][0]
                original = fixture.read_bytes()
                fixture.write_bytes(original + b"\n# fixture drift\n")
                with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH"):
                    manifests.require_current_adapter(identity, approved, scope="TEST")

                unchanged = source_root / "matching-source.py"
                unchanged.write_bytes(original)
                fixture.unlink()
                fixture.symlink_to(unchanged)
                with self.assertRaisesRegex(WarrantError, "GITHUB_ADAPTER_IMPLEMENTATION_MISMATCH"):
                    manifests.validate_adapter_manifests(self.raw)
