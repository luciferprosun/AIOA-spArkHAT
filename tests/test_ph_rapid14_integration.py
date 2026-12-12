"""PH14 offline integration using explicit bindings on the existing Core."""
import hashlib
import json
from time import monotonic
import unittest
from unittest.mock import Mock, patch

import runtime
from critical_loop.review import canonical_sha256
from providers.exact import ExactCallError
from runtime.browser_agent import chrome_process_read as chromium
from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment
from runtime.mcp_bridge.github_remote import GitHubAppCredentialSource
from runtime.mission import dom_outline
from runtime.mission.coding_ci import CoreCodingCIBinding
from runtime.mission.github_collaboration import CoreGitHubCollaboration
from runtime.mission.git_publish import ARTIFACT_FIXTURE_REPOSITORY, ARTIFACT_FIXTURE_REPOSITORY_ID
from runtime.mission.liability import CoreLiabilityLedger
from runtime.mission.question import QUESTION_LIMITS
from runtime.mission.read_agent import CoreReadAgent
from tools.admission import PublicFileReads

import test_acr01_coding_cpl as coding
import test_acr03_github_ci as github
from test_read_agent import decision


class OfflineIntegration(unittest.TestCase):
    def setUp(self):
        self.case = coding.CodingCPLTests()
        self.case.repository_id = str(ARTIFACT_FIXTURE_REPOSITORY_ID)
        self.addCleanup(self.case.doCleanups)
        # Reuse the Core binding without executing candidate code or validation stages.
        with patch.object(self.case, "validate", return_value=(None, None, None)):
            self.case.setUp()

    def request(self, action, payload, capability, principal=None):
        return self.case.runtime.coding_request(
            action, payload, principal=principal or self.case.principal(capability),
        )

    def browser_outline(self):
        case = self.case
        read_files = {"README.md": hashlib.sha256(case.repo_case.repo.files["README.md"]).hexdigest()}
        agent = CoreReadAgent(
            core=case.core, scope=case.scope, loop=case.service,
            reads=PublicFileReads(case.base, read_files),
            trace_root=case.root / "browser-trace",
            limits=QUESTION_LIMITS, model=coding.FIXTURE_MODEL,
            hat={"name": "coding", "role": "Fixture", "instructions": "Read the approved fixture."},
            guard=lambda: None, chromium_fixture=True,
        )
        self.addCleanup(agent.close)
        # The production facade validates the binding. This fixture supplies the TEST service.
        case.runtime._cpl_service = case.service
        case.runtime.bind_read_agent(agent)
        original = case.fixture_response

        def response(index, connection):
            request = case.calls[-1]
            material = json.loads(request["messages"][-1]["content"])
            if "initial_draft" not in material:
                return original(index, connection)
            rows = json.loads(material["knowledge_evidence"])["observations"]
            answer = decision("read_browser_fixture")
            if rows:
                receipt, = rows
                answer = decision("complete", answer=json.loads(receipt["data"])["text"],
                                  receipts=[receipt["receipt"]])
            body = json.dumps({
                "id": f"browser-fixture-{index}", "model": request["model"],
                "choices": [{"message": {"content": answer}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }).encode()
            reply = Mock(status=200, chunked=False)
            reply.getheader.side_effect = {"Content-Length": str(len(body))}.get
            reply.isclosed.side_effect = [False, True]
            reply.read1.return_value = body
            return reply

        def synthetic_dom(invocation, *, cancel, deadline):
            cancel.authorize_launch(deadline)
            cancel.cleanup = "VERIFIED"
            return chromium._verify_mission_dom(chromium._expected_mission_dom(invocation), invocation)

        session = "ph14-reader"
        plan = agent.prepare(session, case.principal(Capability.PROPOSE), {
            "goal": "Read the approved synthetic fixture.", "request_id": "1" * 32,
        })
        run_id = plan["run_id"]
        self.assertEqual(plan["plan"]["owner_scope_sha256"], canonical_sha256(case.scope.binding()))
        self.assertEqual(plan["plan"]["tools"], ["read_browser_fixture"])
        with (
            patch.object(case, "fixture_response", side_effect=response),
            patch.object(chromium, "read_mission_fixture", side_effect=synthetic_dom) as read,
        ):
            case.runtime.agent_run(
                session=session, principal=case.principal(Capability.OWNER_APPROVAL),
                run_id=run_id, approval={k: plan[k] for k in ("nonce", "review_digest")},
                session_expires=monotonic() + 30,
            )
            agent._thread.join(15)
            self.assertFalse(agent._thread.is_alive())
            read.assert_called_once()
        reader = case.principal(Capability.READ)
        result = agent.read(session, reader, run_id)
        self.assertEqual(result["status"], "COMPLETED", result)
        self.assertEqual(len(case.calls), 10)
        artifact = agent.read(session, reader, run_id, "artifact")
        self.assertEqual(artifact["type"], "READ_EVIDENCE")
        self.assertTrue(artifact["integrity"]["ok"])
        receipt, = artifact["result"]["receipts"]
        self.assertEqual(result["cited_receipts"], [receipt["receipt"]])
        outline = dom_outline.read_dom_outline(agent, session, reader, run_id)
        dom_outline.verify_dom_outline(agent, session, reader, run_id, outline)
        projected = json.loads(outline)
        self.assertEqual(projected["version"], "DOM_OUTLINE_V1")
        self.assertEqual(projected["content_use"], "UNTRUSTED_DISPLAY_ONLY")
        self.assertEqual(projected["receipt_sha256"], receipt["receipt"])
        with self.assertRaisesRegex(ExactCallError, "RUN_NOT_FOUND"):
            dom_outline.read_dom_outline(agent, "foreign-session", reader, run_id)
        foreign = CoreAdmission(LocalOwnerAssignment(
            case.scope, frozenset({Capability.READ}), frozenset({"coding"}),
            frozenset({coding.FIXTURE_MODEL}), operator_approved=True,
        ))
        self.addCleanup(foreign.close)
        with self.assertRaisesRegex(ValueError, "CORE_ADMISSION_DENIED"):
            dom_outline.read_dom_outline(agent, session, foreign.local_operator(Capability.READ), run_id)
        return projected

    def test_browser_evidence_and_independent_ci_report_stop(self):
        case = self.case
        outline = self.browser_outline()
        write = Mock(side_effect=AssertionError("STOP must fence the fake GitHub effect"))
        target = github.GitHubCITarget(
            ARTIFACT_FIXTURE_REPOSITORY_ID, ARTIFACT_FIXTURE_REPOSITORY, 7,
            case.task.source_base_sha, case.snapshot.git_tree_sha, "main",
        )
        remote = github.GitHubFixture(conclusion="failure", target=target)

        def get(method, path, payload, bearer, _cancel, _timeout):
            self.assertEqual((method, payload, bearer), ("GET", None, None))
            return 200, json.dumps(remote.get(path)).encode()

        case.tasks.bind_github_ci(CoreCodingCIBinding(target, github.REQUIRED, get))
        source = GitHubAppCredentialSource(case.root / "unused", mode="OFFLINE_FIXTURE", transport=write)
        collaboration = CoreGitHubCollaboration(
            case.journal, CoreLiabilityLedger(case.core, case.runner, case.scope), source,
            identity=case.identity, installation_id=73, readback_transport=get,
        )
        case.tasks.bind_github_collaboration(collaboration)
        task = {"task_id": case.task.task_id}
        with self.assertRaisesRegex(ValueError, "CORE_ADMISSION_DENIED"):
            self.request("create_task", {"task": case.task.to_dict()}, Capability.MANAGE,
                         principal=case.principal(Capability.READ))
        with self.assertRaisesRegex(ValueError, "CODING_REQUEST_SCHEMA"):
            self.request("create_task", {"task": case.task.to_dict(), "outline": outline}, Capability.MANAGE)
        self.assertEqual(remote.calls, [])

        self.request("create_task", {"task": case.task.to_dict()}, Capability.MANAGE)
        self.assertIsNone(self.request("get_github_ci", task, Capability.READ))
        report_request = {**task, "report_kind": "CI_FAILURE_SUMMARY",
                          "kind": "pr_comment", "number": 7, "target_id": 222}
        with self.assertRaisesRegex(ValueError, "GITHUB_REPORT_CI_EVIDENCE_REQUIRED"):
            self.request("prepare_github_report", report_request, Capability.READ)
        with self.assertRaisesRegex(ValueError, "CORE_ADMISSION_DENIED"):
            self.request("observe_github_ci", task, Capability.MANAGE,
                         principal=case.principal(Capability.READ))
        self.assertEqual(remote.calls, [])

        receipt = self.request("observe_github_ci", task, Capability.MANAGE)
        self.assertEqual(self.request("get_github_ci", task, Capability.READ), receipt)
        self.assertEqual((receipt["scope"], receipt["authority"], receipt["acceptance_granted"]),
                         ("TEST", "NONE", False))
        self.assertIsNone(receipt["publication_receipt_sha256"])
        observation = receipt["observation"]
        self.assertEqual(observation["status"], "FAIL")
        self.assertEqual(observation["target"]["head_sha"], target.head_sha)
        self.assertEqual(observation["target"]["tree_sha"], target.tree_sha)
        check, = observation["required_checks"]
        self.assertEqual((check["run_id"], check["run_attempt"], check["check_id"]), (610, 2, 712))
        preview = self.request("prepare_github_report", report_request, Capability.READ)
        self.assertEqual((preview["scope"], preview["authority"], preview["remote_write_allowed"]),
                         ("TEST", "NONE", False))
        body = preview["plan"]["body"]
        self.assertIn(canonical_sha256(receipt), body)
        self.assertIn(case.task.digest, body)
        self.assertNotIn(outline["receipt_sha256"], body)
        self.assertNotIn(outline["entries"][0]["label"], body)

        approval = {**task, "plan": preview["plan"], "reviewed_digest": outline["projection_sha256"]}
        with self.assertRaisesRegex(ValueError, "GITHUB_COLLABORATION_EXACT_REVIEW_REQUIRED"):
            self.request("approve_github_collaboration", approval, Capability.OWNER_APPROVAL)
        approval["reviewed_digest"] = preview["adapter_review_digest"]
        with self.assertRaisesRegex(ValueError, "CORE_ADMISSION_DENIED"):
            self.request("approve_github_collaboration", approval, Capability.OWNER_APPROVAL,
                         principal=case.principal(Capability.READ))
        approved = self.request("approve_github_collaboration", approval, Capability.OWNER_APPROVAL)
        self.assertEqual(approved["operation_id"], preview["operation_id"])
        operation = {"operation_id": preview["operation_id"]}
        before = list(remote.calls)
        stopped = self.request("stop_github_collaboration", operation, Capability.OWNER_APPROVAL)
        self.assertEqual(stopped, {"status": "STOPPED", "automatic_retry": False})
        with self.assertRaisesRegex(ValueError, "^WARRANT_REVOKED$"):
            self.request("dispatch_github_collaboration", operation, Capability.COMMIT)
        retained = self.request("get_github_collaboration", operation, Capability.READ)
        self.assertEqual(retained["status"], "STOPPED")
        self.assertIsNone(retained["receipt"])
        self.assertEqual(remote.calls, before)
        write.assert_not_called()
