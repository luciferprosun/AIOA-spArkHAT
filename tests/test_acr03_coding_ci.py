"""The existing coding controller owns CI evidence, never CI authority."""

import json
import unittest
from dataclasses import asdict
from unittest.mock import patch

from runtime.core_admission import Capability

# isort: split
import test_acr02_coding_publication as fixture


class CodingCITests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.PublicationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.tasks = self.fixture.tasks
        self.runtime = self.fixture.case.runtime
        self.task = self.fixture.case.task
        self.payload = {"task_id": self.task.task_id}

    def request(self, action, capability):
        return self.runtime.coding_request(action, self.payload, principal=self.fixture.p(capability))

    def test_unbound_ci_admits_no_observation(self):
        with self.assertRaisesRegex(ValueError, "CODING_CI_UNBOUND"):
            self.request("observe_github_ci", Capability.MANAGE)

    def bind(self, *, head=None, tree=None, publication_id=None):
        from runtime.mcp_bridge.github_ci import GitHubCITarget, GitHubRequiredCheck
        from runtime.mission.coding_ci import CoreCodingCIBinding

        target = GitHubCITarget(
            fixture.ARTIFACT_FIXTURE_REPOSITORY_ID,
            fixture.ARTIFACT_FIXTURE_REPOSITORY,
            7,
            head or self.task.source_base_sha,
            tree or self.fixture.case.snapshot.git_tree_sha,
            "main",
        )
        self.tasks.bind_github_ci(CoreCodingCIBinding(
            target, (GitHubRequiredCheck(41, "certify (3.12)", 77),), self.fixture.read_transport,
            publication=self.fixture.publication if publication_id else None,
            publication_id=publication_id,
        ))
        return target

    @staticmethod
    def report(target):
        return {"schema": "aioa.github-ci-observation.v1", "status": "FAIL", "reason": "CHECK_FAILED",
                "target": asdict(target), "required_checks": [], "workflows": [], "recommendations": []}

    def test_retained_advisory_reaches_cpl_without_authority_or_dispatch(self):
        target = self.bind()
        with patch("runtime.mission.coding_ci.observe_github_ci", return_value=self.report(target)):
            receipt = self.request("observe_github_ci", Capability.MANAGE)
        self.assertEqual(self.request("get_github_ci", Capability.READ), receipt)
        self.assertEqual(receipt["scope"], "TEST")
        self.assertEqual(receipt["authority"], "NONE")
        self.assertFalse(receipt["acceptance_granted"])
        with patch.object(self.tasks.cpl.service, "plan_coding", return_value={"plan_hash": "1" * 64}) as preview:
            self.fixture.case.plan()
        context = json.loads(preview.call_args.args[1]["evidence"])
        self.assertEqual(context["github_ci_advisory"]["status"], "FAIL")
        self.assertEqual(context["github_ci_advisory"]["authority"], "NONE")
        self.assertEqual(self.fixture.posts(), [])

    def test_observer_cannot_replace_the_qualified_head(self):
        target = self.bind()
        report = self.report(target)
        report["target"]["head_sha"] = "1" * 40
        with (patch("runtime.mission.coding_ci.observe_github_ci", return_value=report),
              self.assertRaisesRegex(ValueError, "CODING_CI_OBSERVATION_BINDING")):
            self.request("observe_github_ci", Capability.MANAGE)
        self.assertIsNone(self.request("get_github_ci", Capability.READ))

    def test_ci_binds_to_existing_verified_publication(self):
        plan = self.fixture.prepare()
        self.fixture.approve(plan)
        self.fixture.dispatch(plan)
        saved = self.fixture.packet(plan)
        target = self.bind(head=saved["receipt"]["commit_sha"], tree=saved["receipt"]["tree_sha"],
                           publication_id=plan.operation_id)
        with patch("runtime.mission.coding_ci.observe_github_ci", return_value=self.report(target)):
            receipt = self.request("observe_github_ci", Capability.MANAGE)
        self.assertEqual(receipt["publication_receipt_sha256"], saved["receipt_sha256"])
