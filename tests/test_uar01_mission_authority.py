import json
import unittest
from unittest.mock import patch

import test_acr05_coding_mission as lifecycle
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.mission import mission_capabilities
from runtime.mission.git_publish import CoreRemoteGitRoute
from runtime.mission.mission_authority import MissionStageAction


def revised_catalog(adapter_id):
    catalog = dict(mission_capabilities._ADAPTER_MANIFESTS)
    manifest = json.loads(catalog[adapter_id])
    manifest["audit"].append("DOCUMENT_REVISION_TEST")
    manifest["manifest_sha256"] = canonical_sha256(manifest, exclude_fields=("manifest_sha256",))
    catalog[adapter_id] = canonical_json_bytes(manifest)
    return catalog


class MissionAdapterAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.flow = lifecycle.CodingMissionLifecycleTests()
        self.addCleanup(self.flow.doCleanups)
        self.flow.setUp()

    def test_owner_rejects_plan_prepared_for_old_manifest(self):
        self.flow.intake()
        plan = self.flow.act("plan")["plan"]
        with patch.object(mission_capabilities, "_ADAPTER_MANIFESTS",
                          revised_catalog(mission_capabilities.GITHUB_PUBLICATION_ADAPTER)):
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                self.flow.act("authorize", reviewed_digest=plan["digest"])
            self.assertEqual(self.flow.act("status")["stage"], "WAITING_FOR_AUTHORIZATION")
            self.assertEqual(self.flow.act("stop")["stage"], "STOPPED")
        self.assertEqual(self.flow.fixture.calls, [])

    def test_inspection_drift_denies_source_access_and_preserves_stop(self):
        self.flow.intake()
        plan = self.flow.act("plan")["plan"]
        self.flow.act("authorize", reviewed_digest=plan["digest"])
        with (patch.object(mission_capabilities, "_ADAPTER_MANIFESTS",
                           revised_catalog(mission_capabilities.GITHUB_REPOSITORY_ADAPTER)),
              patch.object(self.flow.tasks.capsules, "source_probe") as probe):
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                self.flow.act("inspect")
            probe.assert_not_called()
            self.assertIsNone(self.flow.act("status")["inspection"])
            self.assertEqual(self.flow.act("stop")["stage"], "STOPPED")
        self.assertEqual(self.flow.fixture.fixture_workers, 0)

    def test_publication_rechecks_mission_claim_at_serialized_start(self):
        plan = self.flow.publication(dispatch=False)
        fixture = self.flow.fixture
        mission = self.flow.mission
        original_action = mission._action
        original_dispatch = CoreRemoteGitRoute.dispatch

        def changed_action(proposal, stage):
            action = original_action(proposal, stage)
            if stage == "PUBLICATION":
                action = MissionStageAction(stage, canonical_sha256([action.resource_digest, "changed resource"]))
            return action

        def after_preflight(route, *args, **kwargs):
            with patch.object(mission, "_action", changed_action):
                return original_dispatch(route, *args, **kwargs)

        with patch.object(CoreRemoteGitRoute, "dispatch", after_preflight):
            with self.assertRaisesRegex(ValueError, "GITHUB_ADAPTER_AUTHORIZATION_STALE"):
                self.flow.act("dispatch_publication")
        self.assertTrue(fixture.calls)
        self.assertEqual(fixture.posts(), [])
        reader = fixture.p(Capability.READ)
        _, warrant, _ = fixture.publication._restore(reader, Capability.READ, plan["operation_id"])
        _, intent = fixture.journal._run(reader, Capability.READ, lambda tx: fixture.journal._load(tx, warrant))
        self.assertIsNone(intent)


if __name__ == "__main__":
    unittest.main()
