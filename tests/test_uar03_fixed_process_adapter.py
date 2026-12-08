"""Exercise the fixed-process manifest fence without starting a sandbox."""

import json
from pathlib import Path
import tempfile
from types import MappingProxyType
import unittest
from unittest.mock import patch

from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.persistence.ports import RecordKind
from runtime.meta_hackathon import agent_operations
from runtime.meta_hackathon.runtime_adapter import OfflineMetaComposition
from runtime.mission import mission_capabilities
from runtime.mission.adapter_execution_declarations import FIXED_PROCESS_ADAPTER
from runtime.mission.sandbox_contracts import SandboxRecipe, SandboxRegistry
from runtime.mission.sandbox_linux import LinuxSandboxBroker, TrustedSandboxConfig


class FixedProcessAdapterTests(unittest.TestCase):
    def test_stale_review_denies_warrant_and_start_and_preserves_stop(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        host = OfflineMetaComposition(root, source_probe=lambda: ("1" * 40, "a" * 64))
        self.addCleanup(host.close)
        service = host.missions
        owner = host.core.local_operator(Capability.OWNER_APPROVAL)
        reader = host.core.local_operator(Capability.READ)
        profile = {"purpose": "fixture-proposal-only"}
        profile_digest = canonical_sha256(profile)
        recipe = SandboxRecipe(
            "recipe:sensorbridge-v1", "fixture:sensorbridge", profile_digest, "b" * 64, "c" * 64,
        )
        # The real route and journal admit proposals against this inert fixture
        # descriptor. There are no runtime files or a prepared sandbox.
        config = TrustedSandboxConfig(
            root / "unprepared-sandbox", canonical_json_bytes(profile), profile_digest,
            SandboxRegistry("workspace-sensorbridge", (recipe,)), b"{}", b"{}",
        )
        service.bind_agent_tools(config, owner)
        request = {"schema": "aioa.agent-proposal.v2", "recipe_id": "sensorbridge-v1",
                   "provider_id": "meta_model_api", "request_id": "1" * 32}
        preview = service.propose_agent(request, reader)
        binding = mission_capabilities.checked_adapter_binding(FIXED_PROCESS_ADAPTER, scope="TEST")
        self.assertEqual(preview["adapter_binding"], binding)

        def retained_preview(tx):
            row = tx.get(RecordKind.OPERATION, preview["task_id"])
            return json.loads(canonical_json_bytes(row.payload))

        original = service._run(Capability.READ, retained_preview)
        approval = original["approval_payload"]
        self.assertEqual(preview["preview_digest"], canonical_sha256(approval))
        self.assertEqual(preview["task_digest"], canonical_sha256({
            "task_id": original["task_id"], "request_digest": original["request_digest"],
            "source_sha": original["source_sha"], "capsule_digest": original["capsule_digest"],
            "manifest": approval["operation"]["payload"]["manifest"],
            "owner_scope": service.scope.binding(), "device_id": original["device_id"],
            "adapter_binding": binding,
        }))

        manifests = dict(mission_capabilities._ADAPTER_MANIFESTS)
        revised = json.loads(manifests[FIXED_PROCESS_ADAPTER])
        self.assertEqual(revised.pop("manifest_sha256"), binding["manifest_sha256"])
        revised["audit"].append("REVIEWED_AUDIT_REVISION")
        revised["manifest_sha256"] = canonical_sha256(revised)
        manifests[FIXED_PROCESS_ADAPTER] = canonical_json_bytes(revised)

        with (
            patch.object(mission_capabilities, "_ADAPTER_MANIFESTS", MappingProxyType(manifests)),
            patch.object(agent_operations, "_warrant", side_effect=AssertionError("Unexpected warrant")) as warrant,
            patch.object(LinuxSandboxBroker, "dispatch", side_effect=AssertionError("Unexpected broker dispatch")) as dispatch,
        ):
            with self.assertRaisesRegex(ValueError, "ADAPTER_AUTHORIZATION_STALE"):
                service.run_agent(preview["task_id"], preview["preview_digest"], owner)
            self.assertEqual(original, service._run(Capability.READ, retained_preview))
            self.assertEqual({}, service.agent_governor.inspect(reader)["reservations"])
            self.assertFalse(service.agent_view(preview["task_id"], reader)["stop_requested"])
            self.assertEqual("AGENT_STOPPED", service.agent_stop(preview["task_id"], reader)["state"])
            self.assertEqual("AGENT_STOPPED", service.reconcile_agent(preview["task_id"], reader)["state"])

            fresh = service.propose_agent(dict(request, request_id="2" * 32), reader)
            self.assertEqual(revised["manifest_sha256"], fresh["adapter_binding"]["manifest_sha256"])
            warrant.assert_not_called()
            dispatch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
