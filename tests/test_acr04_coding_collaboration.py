"""The coding mission exposes only the existing Core's collaboration authority."""

import unittest
from dataclasses import asdict
from unittest.mock import patch

from runtime.core_admission import Capability

# isort: split
import test_acr02_coding_publication as fixture


class CodingCollaborationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.PublicationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.tasks = self.fixture.tasks
        self.task = self.fixture.case.task

    def request(self, action, payload, capability=Capability.READ):
        return self.fixture.case.runtime.coding_request(action, payload, principal=self.fixture.p(capability))

    def bind(self):
        from runtime.mission.github_collaboration import CoreGitHubCollaboration

        self.tasks.bind_github_collaboration(CoreGitHubCollaboration(
            self.fixture.journal, self.fixture.liability, self.fixture.source,
            identity=self.fixture.case.identity, installation_id=73,
            readback_transport=self.fixture.read_transport,
        ))

    def report(self, kind):
        return self.request("prepare_github_report", {
            "task_id": self.task.task_id, "report_kind": kind,
            "kind": "pr_comment", "number": 7, "target_id": 702,
        })

    def test_mission_view_uses_existing_task_and_marks_missing_ports_blocked(self):
        result = self.request("github_mission_status", {"task_id": self.task.task_id})
        self.assertEqual(result["task"]["task_id"], self.task.task_id)
        self.assertEqual(result["capabilities"]["collaboration"], "BLOCKED")
        self.assertEqual(result["capabilities"]["native_git_writer"], "NOT_QUALIFIED")
        self.assertFalse(result["acceptance_granted"])

    def test_inert_progress_report_binds_task_and_requires_owner_approval(self):
        self.bind()
        preview = self.report("TASK_PROGRESS")
        self.assertIn(self.task.digest, preview["plan"]["body"])
        self.assertEqual(preview["plan"]["report_kind"], "TASK_PROGRESS")
        self.assertFalse(preview["remote_write_allowed"])
        request = {"task_id": self.task.task_id, "plan": preview["plan"],
                   "reviewed_digest": preview["adapter_review_digest"]}
        with self.assertRaisesRegex(ValueError, "CORE_ADMISSION_DENIED"):
            self.request("approve_github_collaboration", request)
        result = self.request("approve_github_collaboration", request, Capability.OWNER_APPROVAL)
        self.assertEqual(result["operation_id"], preview["operation_id"])
        self.assertEqual(self.fixture.posts(), [])

    def test_unverified_failure_cannot_be_rendered_as_a_verified_report(self):
        self.bind()
        with self.assertRaisesRegex(ValueError, "GITHUB_REPORT_CI_EVIDENCE_REQUIRED"):
            self.report("CI_FAILURE_SUMMARY")

    def test_failure_report_quotes_only_bound_check_identity(self):
        from runtime.mcp_bridge.github_ci import GitHubCITarget, GitHubRequiredCheck
        from runtime.mission.coding_ci import CoreCodingCIBinding

        self.bind()
        target = GitHubCITarget(fixture.ARTIFACT_FIXTURE_REPOSITORY_ID,
            fixture.ARTIFACT_FIXTURE_REPOSITORY, 7, self.task.source_base_sha,
            self.fixture.case.snapshot.git_tree_sha, "main")
        self.tasks.bind_github_ci(CoreCodingCIBinding(
            target, (GitHubRequiredCheck(41, "certify", 77),), self.fixture.read_transport,
        ))
        observation = {
            "schema": "aioa.github-ci-observation.v1", "target": asdict(target), "status": "FAIL",
            "required_checks": [{"workflow_id": 41, "state": "FAIL", "run_id": 12,
                                 "run_attempt": 2, "check_id": 53, "diagnostics": {"failed_tests": []}}],
            "workflows": [], "recommendations": ["REVIEW_REQUIRED_CI_FAILURE"],
        }
        with patch("runtime.mission.coding_ci.observe_github_ci", return_value=observation):
            self.request("observe_github_ci", {"task_id": self.task.task_id}, Capability.MANAGE)
        report = self.report("CI_FAILURE_SUMMARY")["plan"]
        self.assertIn(f"PR #7 head `{self.task.source_base_sha}`", report["body"])
        self.assertIn("attempt `2` check `53` failed", report["body"])
        with self.assertRaisesRegex(ValueError, "GITHUB_REPORT_PULL_BINDING"):
            self.request("prepare_github_report", {"task_id": self.task.task_id,
                "report_kind": "CI_FAILURE_SUMMARY", "kind": "pr_comment", "number": 8, "target_id": 702})
        self.assertEqual(self.fixture.posts(), [])
