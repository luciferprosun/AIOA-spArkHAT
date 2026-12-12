"""The same Core's fixture missions require exact, nonreplayable operator decisions."""

import threading
import unittest
from dataclasses import replace
from unittest.mock import patch

import test_acr05_mission_demo as demo

from runtime.core_admission import Capability
from runtime.memory_patch.persistence.ports import RecordKind
from runtime.mission.coding_mission import MISSION_ACTION_CAPABILITIES
from runtime.mission.mission_intake import (
    MISSION_CAPABILITIES,
    MISSION_DELIVERABLES,
    MISSION_MODEL_ID,
    MISSION_PROVIDER_ID,
    MISSION_REQUEST_SCHEMA,
    CodingMissionProposal,
)
from runtime.providers.exact import CancellationToken


class CodingMissionLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.fixture = demo.mission_fixture()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.tasks = self.fixture.tasks
        self.case = self.fixture.case
        self.mission = self.tasks._coding_mission
        self.mission_id = self.task_id = None

    def request(self, action, payload, purpose):
        return self.case.runtime.coding_request(action, payload, principal=self.fixture.p(purpose))

    def act(self, name, **fields):
        action = "coding_mission_" + name
        payload = fields if name == "intake" else {"mission_id": self.mission_id, **fields}
        return self.request(action, payload, MISSION_ACTION_CAPABILITIES[action])

    def intake(self):
        fields = self.mission.registration.to_dict()
        del fields["source_snapshot_digest"], fields["recipe_digest"]
        result = self.act("intake", **fields, schema=MISSION_REQUEST_SCHEMA, prompt=demo.PROMPT,
            requested_capabilities=list(MISSION_CAPABILITIES), expected_deliverables=list(MISSION_DELIVERABLES.values()),
            provider_id=MISSION_PROVIDER_ID, model_id=MISSION_MODEL_ID, deadline_at=int(self.case.now.timestamp()) + 170,
            budget={"max_cost_nano_usd": 0, "max_wall_seconds": 180, "max_events": 64, "max_output_tokens": 256})
        self.mission_id, self.task_id = result["mission_id"], result["task_id"]
        return result

    def authorize(self):
        self.intake()
        plan = self.act("plan")
        self.act("authorize", reviewed_digest=plan["plan"]["digest"])
        self.act("inspect")

    def coding(self):
        self.authorize()
        self.act("start")
        self.assertTrue(self.tasks.wait(self.task_id, 15))

    def approve_cpl(self):
        preview = self.act("plan_cpl")
        self.act("approve_cpl", **{name: preview[name] for name in ("run_id", "plan_hash", "nonce")})

    def publication(self, *, dispatch=True):
        self.coding()
        self.approve_cpl()
        self.assertTrue(self.tasks.wait(self.task_id, 15))
        plan = self.act("prepare_publication")
        self.act("approve_publication", reviewed_digest=plan["plan_digest"])
        if dispatch:
            self.assertEqual(self.act("dispatch_publication")["outcome"]["contract_type"], "Applied")
        return plan

    def test_signed_intake_requires_source_inspection_and_exact_decision(self):
        intake = self.intake()
        self.assertEqual(intake["stage"], "TASK_RECEIVED")
        self.assertIsNone(intake["authorization"])
        task = CodingMissionProposal.from_payload(intake["proposal"]).to_task()
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_TASK_RESERVED"):
            self.request("create_task", {"task": task.to_dict()}, Capability.MANAGE)
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_TASK_RESERVED"):
            self.request("start", {"task_id": self.task_id}, Capability.MANAGE)
        plan = self.act("plan")
        self.assertEqual(plan["stage"], "PLAN_PROPOSED")
        self.assertEqual(self.act("status")["stage"], "WAITING_FOR_AUTHORIZATION")
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_EXACT_REVIEW_REQUIRED"):
            self.act("authorize", reviewed_digest="e" * 64)
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_OWNER_APPROVAL_REQUIRED"):
            self.act("inspect")
        self.act("authorize", reviewed_digest=plan["plan"]["digest"])
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_STAGE_CLAIM_REQUIRED"):
            self.act("start")
        with (
            patch.object(self.tasks.capsules, "source_probe", return_value=replace(
                self.case.source, source_base_sha="1" * 40)),
            self.assertRaisesRegex(ValueError, "CODING_MISSION_SOURCE_DRIFT"),
        ):
            self.act("inspect")
        self.assertEqual(self.fixture.fixture_workers, 0)
        self.act("inspect")
        self.act("start")
        self.assertTrue(self.tasks.wait(self.task_id, 15))
        status = self.act("status")
        self.assertEqual(status["stage"], "CPL_REVIEW")
        self.assertIn("TRUSTED_VALIDATION", status["completed_operations"])
        self.assertTrue(status["memory_hat"])
        self.assertEqual(self.fixture.posts(), [])
        self.assertEqual(self.case.calls, [])

    def test_stop_before_plan_prevents_a_later_release(self):
        self.intake()
        self.assertEqual(self.act("stop")["stage"], "STOPPED")
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_TASK_INACTIVE"):
            self.act("plan")

    def test_stop_during_coding_cancels_pending_trusted_work(self):
        self.authorize()
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        original = self.tasks.run_factory

        def wait_before_run(task, cancel):
            entered.set()
            self.assertTrue(release.wait(10))
            return original(task, cancel)

        with patch.object(self.tasks, "run_factory", side_effect=wait_before_run):
            result = self.act("start")
            self.assertTrue(entered.wait(5))
            self.assertNotIn("CODING", result["completed_operations"])
            self.assertEqual(self.act("stop")["stage"], "STOPPED")
            release.set()
            self.assertTrue(self.tasks.wait(self.task_id, 15))
        self.assertIsNone(self.act("status")["coding"]["capsule_digest"])
        self.assertEqual(self.fixture.executed_tests, [])
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_STOPPED"):
            self.act("start")

    def test_stop_between_cpl_calls_denies_next_fixture_post(self):
        self.coding()
        self.case.fault = "before_post"
        self.approve_cpl()
        self.assertTrue(self.case.entered.wait(5))
        self.act("stop")
        self.case.release.set()
        self.assertTrue(self.tasks.wait(self.task_id, 15))
        status = self.act("status")
        self.assertEqual(status["stage"], "STOPPED")
        self.assertEqual(status["cpl"]["status"], "CANCELLED")
        self.assertEqual(len(self.case.calls), 1)
        self.assertEqual(self.fixture.posts(), [])

    def test_stop_revokes_exact_publication_warrant_and_legacy_dispatch_cannot_spend_it(self):
        plan = self.publication(dispatch=False)
        reader = self.fixture.p(Capability.READ)
        commit = self.fixture.p(Capability.COMMIT)
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_STAGE_CLAIM_REQUIRED"):
            self.fixture.publication.dispatch(commit, reader, plan["operation_id"], cancel=CancellationToken())
        self.assertEqual(self.act("stop")["stage"], "STOPPED")
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_STOPPED"):
            self.act("dispatch_publication")
        ledger = self.fixture.journal.ledger
        _, warrant, _ = self.fixture.publication._restore(reader, Capability.READ, plan["operation_id"])
        witness = self.tasks._run(reader, Capability.READ, lambda tx: tx.get(RecordKind.APPROVAL, ledger._key(warrant)))
        self.assertIs(witness.payload["revoked"], True)
        self.assertEqual(self.fixture.posts(), [])

    def test_stale_ci_blocks_report_and_never_recovers_with_an_implicit_retry(self):
        self.publication()
        self.fixture.created_pull["head"]["sha"] = "a" * 40
        evidence = self.act("observe_ci")
        self.assertEqual(evidence["observation"]["status"], "STALE")
        self.assertEqual(self.act("status")["stage"], "BLOCKED")
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_CI_UNVERIFIED"):
            self.act("prepare_report")
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_STAGE_ALREADY_CLAIMED"):
            self.act("observe_ci")
        self.assertIsNone(self.fixture.fixture_comment)

    def test_report_preflight_rejects_a_changed_pr_head_without_a_post(self):
        self.publication()
        self.assertEqual(self.act("observe_ci")["observation"]["status"], "PASS")
        report = self.act("prepare_report")
        self.act("approve_report", reviewed_digest=report["plan_digest"])
        with self.assertRaisesRegex(ValueError, "CODING_MISSION_REPORT_RESERVED"):
            self.request("dispatch_github_collaboration", {"operation_id": report["operation_id"]}, Capability.COMMIT)
        self.fixture.created_pull["head"]["sha"] = "a" * 40
        before = self.fixture.posts()
        with self.assertRaisesRegex(ValueError, "GITHUB_COLLABORATION_GET_UNVERIFIED"):
            self.act("dispatch_report")
        self.assertEqual(self.fixture.posts(), before)
        self.assertEqual(self.act("status")["stage"], "BLOCKED")

    def test_lost_publication_ack_uses_only_explicit_existing_get_reconciliation(self):
        self.publication(dispatch=False)
        self.fixture.lost_after = "pulls"
        with self.assertRaisesRegex(ValueError, "UNKNOWN_NO_RETRY"):
            self.act("dispatch_publication")
        self.assertEqual(self.act("status")["stage"], "UNKNOWN_HELD")
        self.assertEqual(self.act("stop")["stage"], "UNKNOWN_HELD")
        before = self.fixture.posts()
        with self.assertRaises(ValueError):
            self.act("dispatch_publication")
        self.assertEqual(self.act("reconcile_publication")["outcome"]["contract_type"], "Applied")
        view = self.act("status")
        self.assertEqual(view["stage"], "STOPPED")
        self.assertTrue(view["publication"]["observation"]["remote_effect_verified"])
        self.assertEqual(self.fixture.posts(), before)


if __name__ == "__main__":
    unittest.main()
