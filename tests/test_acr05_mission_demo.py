"""Exercise the existing conversation and Mission Control with disposable ports."""

import http.client
import json
import threading
import unittest
from dataclasses import replace
from unittest.mock import patch

import test_acr02_coding_publication as publication_fixture
from webapp import CODING_MISSION_CHAT_INTENT, WebRuntimeService, make_server

from runtime.core_admission import Capability
from runtime.mcp_bridge.github_ci import GitHubRequiredCheck
from runtime.mission.coding_tasks import CodingRun
from runtime.mission.git_publish import ARTIFACT_FIXTURE_REPOSITORY
from runtime.mission.github_collaboration import CoreGitHubCollaboration
from runtime.mission.mission_intake import (
    MISSION_CAPABILITIES,
    MISSION_DELIVERABLES,
    MISSION_MODEL_ID,
    MISSION_PROVIDER_ID,
    MISSION_REQUEST_SCHEMA,
    CodingMissionRegistration,
)
from runtime.mission.patchset import BoundedPatchSetPolicy, _export_fresh_tree
from runtime.mission.project_recipe import PythonFunctionCase
from runtime.mission.repair import SandboxedCandidateProducer
from runtime.mission.repair_validation import (
    CoreRepositoryMaterializer,
    CoreSandboxValidation,
    pack_workspace,
)
from runtime.mission.worker import CandidateFile, CandidatePatch, SyntheticWorker

LOOPBACK_CONNECTION = http.client.HTTPConnection
PR_NUMBER = 7
PR_ID = 7007
CHECK = GitHubRequiredCheck(501, "CI / tests", 52)
PROMPT = "Add a whitespace helper module and normalize slugs. Validate the patch and prepare a draft PR and report."


class LocalValidation:
    """Real pinned Python oracle with the existing TEST sandbox receipt fixture."""

    def __init__(self, case, task, patchset, archive, executed):
        self.case, self.task, self.patchset, self.archive = case, task, patchset, archive
        self.executed = executed

    def run(self, stage):
        result = self.case.validation_stage(self.task, stage, self.patchset, self.archive)
        test_count = len(dict(self.case.recipe.stages)[stage])
        self.executed.append({"stage": stage, "status": result.status, "cases": test_count})
        return result

    def close(self):
        return 0


class _MissionFixture:
    """A single ACR-01/02 Core with ACR-03/04 disposable GitHub endpoints."""

    def setUp(self):
        source_case = publication_fixture.coding_fixture.source_fixture.GeneralRecipeTests
        original = source_case.profile

        def recipe(instance):
            profile = original(instance)
            extra = PythonFunctionCase("collapse-spaces", "extra", "collapse", b'["  One   TWO "]', b'"One TWO"')
            return replace(profile, stages=tuple((stage, (*cases, extra)) for stage, cases in profile.stages))

        # The inherited baseline fixture prepares a different task whose candidate
        # only contains textutil. Skip that preparation in this demonstration.
        baseline = publication_fixture.coding_fixture.CodingCPLTests
        with patch.object(source_case, "profile", recipe), patch.object(baseline, "validate", return_value=(None,) * 3):
            super().setUp()
        self.fixture_comment = None
        self.executed_tests = []
        self.fixture_workers = 0
        self.validation_task = None
        self.materializer = self.validator = None
        self.tasks.run_factory = self.run_factory
        self.enterContext(patch.object(CoreRepositoryMaterializer, "materialize", autospec=True,
                                       side_effect=self.materialize))
        self.enterContext(patch.object(CoreSandboxValidation, "open", autospec=True,
                                       side_effect=self.open_validation))
        collaboration = CoreGitHubCollaboration(
            self.journal, self.liability, self.source, identity=self.case.identity,
            installation_id=73, readback_transport=self.read_transport,
        )
        self.tasks.bind_github_collaboration(collaboration)
        registration = CodingMissionRegistration(ARTIFACT_FIXTURE_REPOSITORY, self.case.snapshot, self.case.recipe)
        principals = {purpose.name: self.p(purpose) for purpose in (
            Capability.READ, Capability.MANAGE, Capability.OWNER_APPROVAL, Capability.COMMIT,
        )}
        self.tasks.bind_coding_mission(
            registration, publication=self.publication, ci_required_checks=(CHECK,),
            ci_transport=self.read_transport, report_target_id=PR_ID, reader=principals["READ"],
        )
        self.web = WebRuntimeService(runtime=self.case.runtime, coding_principals=principals)
        self.server = make_server("127.0.0.1", 0, self.web)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def run_factory(self, task, cancel):
        case = self.case
        self.fixture_workers += 1
        self.validation_task = task
        self.materializer = CoreRepositoryMaterializer(
            self.journal, self.unexpected_sandbox, profile=case.recipe, source_snapshot=case.snapshot,
            source_repository=self.repo.path, base_root=case.base, output_root=case.candidate_root, cancel=cancel,
        )
        self.validator = CoreSandboxValidation(self.journal, self.unexpected_sandbox, profile=case.recipe, cancel=cancel)
        candidate = CandidatePatch((
            CandidateFile("src/extra.py", 'def collapse(text):\n    return " ".join(text.split())\n'),
            CandidateFile("src/textutil.py", 'def slug(text):\n    return "-".join(text.lower().split())\n'),
        ))
        worker = SyntheticWorker((candidate,), model_id="acr05-fixture")
        producer = SandboxedCandidateProducer(task, worker, self.materializer, cancel=cancel)
        return CodingRun(producer, self.validator, case.base, case.source, "sha256:" + "f" * 64,
                         "fixture-target", task.deadline_at)

    def unexpected_sandbox(self, *_):
        self.fail("The offline demonstration uses fixture sandbox receipts")

    def materialize(self, materializer, task, session, candidate):
        self.assertIs(materializer, self.materializer)
        self.assertEqual(task, self.validation_task)
        _, archive = BoundedPatchSetPolicy().preview(
            self.case.base, source=self.case.source, task=task, worker_session_id=session.session_id, candidate=candidate,
        )
        path = self.case.candidate_root / ("candidate-" + session.session_id)
        _export_fresh_tree(path, tuple((entry["path"], entry["text"].encode(), entry["mode"])
                                       for entry in json.loads(archive)["files"]))
        return path

    def open_validation(self, validator, root, patchset):
        self.assertIs(validator, self.validator)
        return LocalValidation(self.case, self.validation_task, patchset,
                               pack_workspace(root, patchset), self.executed_tests)

    def write_transport(self, method, path, payload, bearer, cancel, timeout):
        if method == "POST" and path.endswith("/access_tokens"):
            self.app.permissions = {**payload["permissions"], "metadata": "read"}
        if (method, path) != ("POST", f"{self.prefix}/issues/{PR_NUMBER}/comments"):
            return super().write_transport(method, path, payload, bearer, cancel, timeout)
        self.assertEqual(bearer, self.app.token)
        self.assertIsNone(self.fixture_comment)
        self.calls.append(("app", method, path, payload))
        api = "https://api.github.com" + self.prefix
        self.fixture_comment = {"id": 8008, "url": api + "/issues/comments/8008",
                                "issue_url": f"{api}/issues/{PR_NUMBER}", **payload}
        return 201, json.dumps(self.fixture_comment).encode()

    def get(self, path):
        resource = path.removeprefix(self.prefix)
        if resource == f"/pulls/{PR_NUMBER}":
            pull = {**self.created_pull, "id": PR_ID, "url": "https://api.github.com" + path}
            return 200, json.dumps(pull).encode()
        if resource == "/issues/comments/8008":
            return 200, json.dumps(self.fixture_comment).encode()
        if resource == "/branches/main/protection/required_status_checks":
            checks = {"strict": True, "contexts": [CHECK.name],
                      "checks": [{"context": CHECK.name, "app_id": CHECK.app_id}]}
            return 200, json.dumps(checks).encode()
        if resource.startswith(("/actions/", "/check-runs/")):
            return 200, json.dumps(self.ci_resource(resource)).encode()
        return super().get(path)

    def ci_resource(self, resource):
        pull = {**self.created_pull, "id": PR_ID}
        head = pull["head"]["sha"]
        tree = self.repo.git("rev-parse", head + "^{tree}").decode().strip()
        status = {"status": "completed", "conclusion": "success"}
        if resource == f"/actions/runs?head_sha={head}&event=pull_request&per_page=10&page=1":
            return {"total_count": 1, "workflow_runs": [{**status, "id": 610, "run_number": 30,
                     "run_attempt": 1, "workflow_id": CHECK.workflow_id, "check_suite_id": 611,
                     "event": "pull_request", "repository": self.repository, "head_repository": self.repository,
                     "head_branch": pull["head"]["ref"], "head_sha": head,
                     "head_commit": {"id": head, "tree_id": tree}, "pull_requests": [pull]}]}
        if resource == "/actions/runs/610/attempts/1/jobs?per_page=20&page=1":
            return {"total_count": 1, "jobs": [{**status, "id": 710, "run_id": 610, "run_attempt": 1,
                     "head_sha": head, "name": CHECK.name, "steps": [],
                     "check_run_url": "https://api.github.com" + self.prefix + "/check-runs/712"}]}
        self.assertEqual(resource, "/check-runs/712")
        return {**status, "id": 712, "name": CHECK.name, "head_sha": head, "check_suite": {"id": 611},
                "app": {"id": CHECK.app_id}, "pull_requests": [pull], "output": {"annotations_count": 0}}

    def request_http(self, method, path, payload=None, *, intent=None, expected=200):
        headers = {"Content-Type": "application/json", "X-AIOA-Session-Token": self.web.csrf_token}
        if intent is not None:
            headers["X-AIOA-Intent"] = intent
        connection = LOOPBACK_CONNECTION("127.0.0.1", self.server.server_port, timeout=90)
        try:
            connection.request(method, path, None if payload is None else json.dumps(payload), headers)
            response = connection.getresponse()
            result = json.loads(response.read())
            self.assertEqual(response.status, expected, (path, result))
            return result
        finally:
            connection.close()

    def run_demo(self, output):
        route = "/api/agent/coding/"
        registry = self.request_http("GET", route + "mission-capabilities")
        registration = registry["registration"]
        fields = {name: registration[name] for name in (
            "repository_id", "repository_slug", "workspace_id", "source_base_sha", "git_tree_sha", "editable_paths",
        )}
        fields.update(schema=MISSION_REQUEST_SCHEMA, requested_capabilities=list(MISSION_CAPABILITIES),
                      expected_deliverables=list(MISSION_DELIVERABLES.values()),
                      provider_id=MISSION_PROVIDER_ID, model_id=MISSION_MODEL_ID,
                      deadline_at=int(self.case.now.timestamp()) + 175,
                      budget={"max_cost_nano_usd": 0, "max_wall_seconds": 180,
                              "max_events": 64, "max_output_tokens": 256})
        body = {"mode": "coding-mission", "prompt": PROMPT, "mission": fields}
        accepted = self.request_http("POST", "/api/chat", body, intent=CODING_MISSION_CHAT_INTENT, expected=201)
        self.assertIs(accepted["provider_call"], False)
        mission_id = accepted["mission"]["mission_id"]
        task_id = accepted["mission"]["task_id"]

        def act(name, **payload):
            action = "coding_mission_" + name
            return self.request_http("POST", route + action, {"mission_id": mission_id, **payload},
                                     intent="coding-" + action + "-v1")

        def status():
            result = self.request_http("GET", route + "missions/" + mission_id)
            output("MISSION_STAGE", stage=result["stage"])
            return result

        output("EXECUTION", local="Git, Python recipe oracle, Core, HTTP, patch and evidence verification",
               model="FIXTURE", sandbox_receipts="TEST", github="FIXTURE", live=registry["live"])
        self.assertEqual(status()["stage"], "TASK_RECEIVED")
        plan = act("plan")
        self.assertEqual(status()["stage"], "WAITING_FOR_AUTHORIZATION")
        act("authorize", reviewed_digest=plan["plan"]["digest"])
        status()
        act("inspect")
        act("start")
        self.assertTrue(self.tasks.wait(task_id, 15))
        status()
        cpl = act("plan_cpl")
        act("approve_cpl", **{field: cpl[field] for field in ("run_id", "plan_hash", "nonce")})
        self.assertTrue(self.tasks.wait(task_id, 15))
        status()
        publication = act("prepare_publication")
        self.assertEqual(status()["stage"], "WAITING_FOR_PUBLICATION_APPROVAL")
        act("approve_publication", reviewed_digest=publication["plan_digest"])
        act("dispatch_publication")
        status()
        act("observe_ci")
        status()
        report = act("prepare_report")
        act("approve_report", reviewed_digest=report["plan_digest"])
        act("dispatch_report")
        final = status()
        self.assertEqual(final["stage"], "COMPLETED", final)
        self.assertIs(final["acceptance_granted"], False)
        self.assertIsNotNone(self.fixture_comment)
        self.assertIsNotNone(final["collaboration"])
        ci = final["ci"]["observation"]
        receipt = final["publication"]["receipt"]
        self.assertEqual(ci["status"], "PASS")
        self.assertEqual((ci["target"]["pr_number"], ci["target"]["head_sha"], ci["target"]["tree_sha"]),
                         (PR_NUMBER, receipt["commit_sha"], receipt["tree_sha"]))
        for capability in ("repository_inspection", "trusted_validation", "critical_prompt_loop",
                           "github_ci", "completion_report", "memory_hat_evidence"):
            self.assertEqual(final["capabilities"][capability]["readiness"], "OFFLINE_VERIFIED")
        self.assertEqual(self.repo.git("rev-parse", "refs/heads/main").decode().strip(), self.repo.base)
        publication_posts = [path for path, _ in self.posts()
                             if path.startswith((self.prefix + "/git/", self.prefix + "/pulls"))]
        self.assertEqual(len(publication_posts), 4)
        output("RESULT", local_unit_checks=self.executed_tests, fixture_worker_runs=self.fixture_workers,
               fixture_cpl_responses=len(self.case.calls), fixture_git_publication_posts=len(publication_posts),
               fixture_completion_comment=True, pr=PR_NUMBER, head=receipt["commit_sha"], tree=receipt["tree_sha"],
               live_model_calls=0, live_aioa_github_writes=0, acceptance_granted=False)
        return final


def mission_fixture():
    class BoundFixture(_MissionFixture, publication_fixture.PublicationTests):
        pass

    return BoundFixture()


class MissionDemoTests(unittest.TestCase):
    def test_authentic_http_core_lifecycle_with_explicit_fixture_effects(self):
        fixture = mission_fixture()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.run_demo(lambda *_args, **_fields: None)


def main():
    fixture = mission_fixture()
    try:
        fixture.setUp()
        fixture.run_demo(lambda label, **fields: print(label, json.dumps(fields, sort_keys=True), flush=True))
    finally:
        fixture.doCleanups()


if __name__ == "__main__":
    main()
