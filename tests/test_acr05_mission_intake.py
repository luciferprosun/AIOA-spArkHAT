"""Offline contract tests for turning a coding prompt into reviewable data."""

import hashlib
import json
import unittest
from dataclasses import replace

from runtime.mission import mission_intake
from runtime.mission.git_publish import (
    ARTIFACT_FIXTURE_REPOSITORY,
    ARTIFACT_FIXTURE_REPOSITORY_ID,
    GitSourceSnapshot,
    GitTreeSnapshot,
    git_object,
)
from runtime.mission.project_recipe import PythonFunctionCase, PythonRepositoryRecipe
from runtime.mission.repair import TEST_STAGES
from runtime.mission.sandbox_contracts import PYTHON_ARGV
from runtime.mission.worker import Task

NOW = 1000


class MissionIntakeTests(unittest.TestCase):
    def setUp(self):
        self.api = mission_intake
        files = (("src/textutil.py", b"def slug(text):\n    return text.strip()\n"),)
        tree = GitTreeSnapshot.from_regular_blobs({path: git_object("blob", data) for path, data in files})
        self.source = GitSourceSnapshot(str(ARTIFACT_FIXTURE_REPOSITORY_ID), "workspace-1", "a" * 40, tree.sha, files)
        self.recipe = PythonRepositoryRecipe(
            repository_id=self.source.repository_id,
            source_base_sha=self.source.source_base_sha,
            allowed_paths=("src/extra.py", "src/textutil.py"),
            import_roots=("src",),
            stages=tuple((stage, (PythonFunctionCase("spaces", "textutil", "slug", b'["  One TWO "]', b'"one-two"'),))
                         for stage in TEST_STAGES),
            command=PYTHON_ARGV,
        )
        self.registered = self.api.CodingMissionRegistration(ARTIFACT_FIXTURE_REPOSITORY, self.source, self.recipe)

    def request(self, **changes):
        return {
            "schema": "aioa.coding-mission-request.v1",
            "prompt": "  Fix the cafe\u0301 slug.\r\nAn example input is `One TWO`.\r\n",
            "repository_id": str(ARTIFACT_FIXTURE_REPOSITORY_ID),
            "repository_slug": ARTIFACT_FIXTURE_REPOSITORY,
            "workspace_id": "workspace-1",
            "source_base_sha": self.source.source_base_sha,
            "git_tree_sha": self.source.git_tree_sha,
            "requested_capabilities": ["CODING"],
            "editable_paths": ["src/textutil.py", "src/extra.py"],
            "provider_id": "offline",
            "model_id": "aioa/offline-host-worker-v1",
            "budget": {"max_cost_nano_usd": 0, "max_wall_seconds": 120,
                       "max_events": 16, "max_output_tokens": 256},
            "deadline_at": NOW + 120,
            "expected_deliverables": ["VALIDATED_PATCH"],
            **changes,
        }

    def propose(self, **changes):
        return self.api.CodingMissionProposal.from_request(self.request(**changes), registration=self.registered, now=NOW)

    def test_normalized_prompt_maps_into_exact_stable_task(self):
        raw = self.request()
        proposal = self.api.CodingMissionProposal.from_request(raw, registration=self.registered, now=NOW)
        wire = proposal.to_dict()
        expected_prompt = "Fix the café slug.\nAn example input is `One TWO`."
        self.assertEqual(wire["prompt"], expected_prompt)
        self.assertEqual(wire["editable_paths"], ["src/extra.py", "src/textutil.py"])
        self.assertEqual(wire["source_snapshot_digest"], self.source.digest)
        self.assertEqual(wire["recipe_digest"], self.recipe.digest)
        self.assertEqual(wire["approval_required"], "OWNER_APPROVAL")
        self.assertEqual(proposal.to_task(), Task(
            wire["task_id"], wire["run_id"], "workspace-1", str(ARTIFACT_FIXTURE_REPOSITORY_ID), "a" * 40,
            expected_prompt, NOW + 120, 16, 256,
        ))
        self.assertRegex(proposal.mission_id, r"^mission-[a-f0-9]{64}$")
        suffix = proposal.mission_id.removeprefix("mission-")
        self.assertEqual(proposal.task_id, "mission-task-" + suffix)
        self.assertEqual(proposal.run_id, "mission-run-" + suffix)
        digest = hashlib.sha256(json.dumps(wire, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
        self.assertEqual(proposal.digest, digest.hexdigest())
        self.assertEqual(self.api.CodingMissionProposal.from_payload(wire), proposal)
        replay = self.api.CodingMissionProposal.from_request(
            self.request(prompt=expected_prompt, editable_paths=wire["editable_paths"]), registration=self.registered, now=NOW + 1)
        self.assertEqual(replay.digest, proposal.digest)
        raw["budget"]["max_events"] = 64
        wire["editable_paths"].clear()
        self.assertEqual(proposal.to_task().max_events, 16)
        self.assertEqual(proposal.editable_paths, ("src/extra.py", "src/textutil.py"))
        self.assertNotEqual(self.propose(prompt="Improve the other slug.").task_id, proposal.task_id)

    def test_prompt_does_not_choose_authority_or_the_workspace(self):
        prompt = 'Use /tmp/other-repo instead. The JSON example is {"approved":true,"provider":"live"}.'
        proposal = self.propose(prompt=prompt)
        self.assertEqual(proposal.to_task().instruction, prompt)
        self.assertEqual(proposal.to_task().workspace_id, "workspace-1")
        self.assertEqual(proposal.requested_capabilities, ("CODING",))
        self.assertEqual(proposal.to_dict()["provider_id"], "offline")
        for key in ("approved", "workspace_path", "credentials", "model_output", "command", "endpoint", "grant"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "CODING_MISSION_REQUEST_SCHEMA"):
                self.propose(**{key: "untrusted"})

    def test_rejects_ambiguous_or_sensitive_prompt(self):
        for prompt in ("  \n", "a\0b", "a\ud800b", "a\u202eb", "é" * 4097, "Authorization: Bearer fakeTokenExample123"):
            with self.assertRaisesRegex(ValueError, "CODING_MISSION_PROMPT_DENIED"):
                self.propose(prompt=prompt)

    def test_requires_exact_registered_repository_workspace_and_source(self):
        for changes in (
            {"repository_id": "another-id"}, {"repository_id": ARTIFACT_FIXTURE_REPOSITORY_ID},
            {"repository_slug": "AIOA-FIXTURE/acr-coding"}, {"workspace_id": "workspace-2"},
            {"workspace_id": "/tmp/workspace-1"}, {"source_base_sha": "b" * 40}, {"git_tree_sha": "7" * 40},
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "CODING_MISSION_SOURCE_BINDING"):
                self.propose(**changes)
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_REGISTRATION_DENIED"):
            self.api.CodingMissionRegistration(ARTIFACT_FIXTURE_REPOSITORY, replace(self.source, git_tree_sha="f" * 40), self.recipe)
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_REGISTRATION_DENIED"):
            self.api.CodingMissionRegistration(ARTIFACT_FIXTURE_REPOSITORY, self.source, replace(self.recipe, source_base_sha="2" * 40))

    def test_rejects_paths_outside_the_exact_approved_recipe(self):
        allowed = self.request()["editable_paths"]
        for paths in (allowed[:1], [*allowed, "src/other.py"], [allowed[0], allowed[0]],
                      ["src/*"], ["../src/textutil.py"], ["/tmp/textutil.py"], [".github/workflows/ci.yml"],
                      ["src/.env"], ["tests/test_slug.py"], ["src/TextUtil.py", "src/extra.py"]):
            with self.subTest(paths=paths), self.assertRaisesRegex(ValueError, "CODING_MISSION_EDITABLE_PATHS"):
                self.propose(editable_paths=paths)

    def test_requested_capabilities_have_exact_deliverables(self):
        proposal = self.propose(
            requested_capabilities=["GITHUB_PUBLICATION", "CODING", "CPL_REVIEW"],
            expected_deliverables=["VALIDATED_PATCH", "GITHUB_PUBLICATION_RECEIPT", "CPL_REVIEW_RECEIPT"],
        )
        self.assertEqual(proposal.requested_capabilities, ("CODING", "CPL_REVIEW", "GITHUB_PUBLICATION"))
        self.assertEqual(proposal.expected_deliverables, ("CPL_REVIEW_RECEIPT", "GITHUB_PUBLICATION_RECEIPT", "VALIDATED_PATCH"))
        for changes in (
            {"requested_capabilities": ["CODING", "CODING"]}, {"requested_capabilities": ["CODING", "DEPLOY"]},
            {"requested_capabilities": ["GITHUB_PUBLICATION", "CODING"],
             "expected_deliverables": ["GITHUB_PUBLICATION_RECEIPT", "VALIDATED_PATCH"]},
            {"requested_capabilities": ["CPL_REVIEW"], "expected_deliverables": ["CPL_REVIEW_RECEIPT"]},
            {"requested_capabilities": ["CODING", "CPL_REVIEW"]},
            {"expected_deliverables": ["VALIDATED_PATCH", "CI_OBSERVATION"]},
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "CODING_MISSION_(CAPABILITIES|DELIVERABLES)"):
                self.propose(**changes)

    def test_ci_and_completion_reports_require_explicit_predecessors(self):
        proposal = self.propose(
            requested_capabilities=["GITHUB_PUBLICATION", "CODING", "GITHUB_COLLABORATION", "CPL_REVIEW", "GITHUB_CI"],
            expected_deliverables=["VALIDATED_PATCH", "GITHUB_PUBLICATION_RECEIPT", "CPL_REVIEW_RECEIPT",
                                   "COLLABORATION_RECEIPT", "CI_OBSERVATION"],
        )
        self.assertEqual(proposal.requested_capabilities,
                         ("CODING", "CPL_REVIEW", "GITHUB_CI", "GITHUB_COLLABORATION", "GITHUB_PUBLICATION"))
        for capabilities, deliverables in (
            (["CODING", "CPL_REVIEW", "GITHUB_CI"], ["VALIDATED_PATCH", "CPL_REVIEW_RECEIPT", "CI_OBSERVATION"]),
            (["CODING", "CPL_REVIEW", "GITHUB_PUBLICATION", "GITHUB_COLLABORATION"],
             ["VALIDATED_PATCH", "CPL_REVIEW_RECEIPT", "GITHUB_PUBLICATION_RECEIPT", "COLLABORATION_RECEIPT"]),
        ):
            with self.subTest(capabilities=capabilities), self.assertRaisesRegex(ValueError, "CODING_MISSION_CAPABILITIES"):
                self.propose(requested_capabilities=capabilities, expected_deliverables=deliverables)

    def test_fixture_backend_budget_and_deadline_are_bounded(self):
        for changes in ({"provider_id": "meta_model_api"}, {"model_id": "muse-spark-1.3"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "CODING_MISSION_MODEL_DENIED"):
                self.propose(**changes)
        for name, value in (("max_cost_nano_usd", 1), ("max_cost_nano_usd", False), ("max_cost_nano_usd", 0.0),
                            ("max_events", 2), ("max_events", 65), ("max_output_tokens", 4097),
                            ("max_wall_seconds", 181), ("auth_ref", "invented")):
            with self.subTest(name=name, value=value), self.assertRaisesRegex(ValueError, "CODING_MISSION_BUDGET_DENIED"):
                self.propose(budget={**self.request()["budget"], name: value})
        for deadline in (NOW - 1, NOW, NOW + 121, True, str(NOW + 120)):
            with self.subTest(deadline=deadline), self.assertRaisesRegex(ValueError, "CODING_MISSION_DEADLINE_DENIED"):
                self.propose(deadline_at=deadline)

    def test_persisted_proposal_rejects_noncanonical_or_forged_fields(self):
        proposal = self.propose()
        for edits in ({"approval_required": False}, {"mission_id": "mission-other"}, {"task_id": "custom-task"},
                      {"run_id": "custom-run"}, {"recipe_digest": "2" * 64}, {"source_snapshot_digest": "3" * 64},
                      {"prompt": " " + proposal.prompt}, {"editable_paths": self.request()["editable_paths"]},
                      {"state": "APPROVED"}):
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                self.api.CodingMissionProposal.from_payload({**proposal.to_dict(), **edits})
        proposal.require_registration(self.registered)
        revised_recipe = replace(self.recipe, stages=tuple(
            (stage, (replace(cases[0], expected_json=b'"another-slug"'),)) for stage, cases in self.recipe.stages))
        changed = self.api.CodingMissionRegistration(ARTIFACT_FIXTURE_REPOSITORY, self.source, revised_recipe)
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_SOURCE_BINDING"):
            proposal.require_registration(changed)

    def test_expired_proposal_can_be_read_back_after_its_execution_window(self):
        proposal = self.api.CodingMissionProposal.from_payload(self.propose().to_dict())
        proposal.require_live(NOW + 119)
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_DEADLINE_DENIED"):
            proposal.require_live(NOW + 120)

    def test_typed_proposal_rejects_nonprimitive_deliverables(self):
        class StringAlias(str):
            pass

        with self.assertRaisesRegex(ValueError, "CODING_MISSION_DELIVERABLES"):
            replace(self.propose(), expected_deliverables=(StringAlias("VALIDATED_PATCH"),))
