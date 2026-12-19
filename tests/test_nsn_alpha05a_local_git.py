"""Synthetic coding/validation inputs with real disposable Core Git publication."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import threading
import time
import unittest
from unittest.mock import Mock, patch

from critical_loop.policy import Limits
from critical_loop.service import CriticalPromptLoopService
from lab.archaioa.warrant import EffectWarrant
from nz11_support import BareRepository
import test_acr01_coding_cpl as cpl_fixture
from test_acr05_mission_demo import LocalValidation
from tools.admission import PublicFileReads

from runtime.core_admission import AdmissionError, Capability, CoreAdmission
from runtime.main import create_runtime
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, RecordKind, TransactionRunner
from runtime.mission import git_publish
from runtime.mission.coding_cpl import FIXTURE_MODEL
from runtime.mission.coding_tasks import CodingRun, CoreCodingTasks
from runtime.mission.governor import CoreDualGovernor
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.patch_capsule import CorePatchCapsules
from runtime.mission.patchset import BoundedPatchSetPolicy, _export_fresh_tree
from runtime.mission.rapid_coding import RapidCodingWorkspace
from runtime.mission.read_agent import CoreReadAgent
from runtime.mission.repair import SandboxedCandidateProducer, TEST_STAGES
from runtime.mission.repair_validation import CoreRepositoryMaterializer, CoreSandboxValidation, pack_workspace
from runtime.mission.warrant import CoreWarrantLedger
from runtime.mission.worker import CandidateFile, CandidatePatch, SyntheticWorker
from runtime.mobile_gateway.wire import verify
from runtime.providers.exact import CancellationToken

CANDIDATE = 'def slug(text):\n    return "-".join(text.lower().split())\n'


class WorkspaceValidation(LocalValidation):
    closed = False

    def close(self):
        self.closed = True
        return super().close()


class LocalGitCompositionTests(unittest.TestCase):
    def setUp(self):
        case = self.case = cpl_fixture.CodingCPLTests()
        self.addCleanup(case.doCleanups)
        with patch.object(case, "validate", return_value=(None, None, None)):
            case.setUp()
        self.source = case.repo_case.repo
        self.target = BareRepository(case.root / "local-target.git", self.source.files)
        self.target.mark_disposable()
        self.assertEqual(self.target.base, self.source.base)
        self.binding = case.tasks.bind_local_git(self.source.path, self.target.path)
        self.case.tasks.run_factory = self.run_factory
        self.executed_tests = []
        self.candidates = []
        self.enterContext(patch.object(CoreRepositoryMaterializer, "materialize", autospec=True,
                                       side_effect=self.materialize_fixture))
        self.enterContext(patch.object(CoreSandboxValidation, "open", autospec=True,
                                       side_effect=self.validation_fixture))

    def request(self, action, payload, purpose):
        return self.case.request(action, payload, purpose=purpose)

    def run_factory(self, task, cancel):
        case = self.case
        unexpected = lambda *_: self.fail("No broker or worker subprocess is configured in this TEST")
        materializer = CoreRepositoryMaterializer(
            case.journal, unexpected, profile=case.recipe, source_snapshot=case.snapshot,
            source_repository=self.source.path, base_root=case.base, output_root=case.candidate_root, cancel=cancel,
        )
        validator = CoreSandboxValidation(case.journal, unexpected, profile=case.recipe, cancel=cancel)
        worker = SyntheticWorker((CandidatePatch((CandidateFile("src/textutil.py", CANDIDATE),)),),
                                 model_id="nsn-alpha-05a-fixture")
        return CodingRun(SandboxedCandidateProducer(task, worker, materializer, cancel=cancel), validator,
                         case.base, case.source, self.binding.target_fingerprint,
                         self.binding.target_revision, task.deadline_at)

    def materialize_fixture(self, materializer, task, session, candidate):
        case = self.case
        patchset, archive = BoundedPatchSetPolicy().preview(
            case.base, source=case.source, task=task, worker_session_id=session.session_id, candidate=candidate,
        )
        path = case.candidate_root / ("candidate-" + session.session_id)
        _export_fresh_tree(path, tuple((entry["path"], entry["text"].encode(), entry["mode"])
                                      for entry in json.loads(archive)["files"]))
        self.candidates.append(path)
        evidence = canonical_sha256(["fixture-materialization", task.digest, patchset.patchset_sha256])
        warrant, resolution = case.sandbox_intent(task, "MATERIALIZE", patchset, evidence)
        schema = "aioa.materialization.v1"
        record = {
            "schema": schema, "state": "MATERIALIZED", "task_digest": task.digest,
            "patchset_sha256": patchset.patchset_sha256, "worker_candidate_digest": candidate.digest,
            "profile_digest": case.recipe.digest, "source_base_sha": task.source_base_sha,
            "source_readback_digest": case.snapshot.digest, "final_tree_sha256": patchset.final_tree_sha256,
            "warrant": warrant.to_dict(), "warrant_digest": warrant.digest(), "evidence_digest": evidence,
        }

        def persist(tx):
            case.journal.apply_resolution_in_transaction(tx, warrant, 1, resolution)
            case.audit_evidence(tx, canonical_sha256([schema, patchset.patchset_sha256]), record,
                                "materialize", "CODING_MATERIALIZATION", "MATERIALIZED")

        case.journal._run(case.principal(Capability.COMMIT), Capability.COMMIT, persist)
        return path

    def validation_fixture(self, validator, root, patchset):
        return WorkspaceValidation(self.case, self.case.task, patchset, pack_workspace(root, patchset),
                                   self.executed_tests)

    def code(self):
        case = self.case
        task = {"task_id": case.task.task_id}
        self.assertEqual(self.request("create_task", {"task": case.task.to_dict()}, Capability.MANAGE)["state"], "QUEUED")
        self.request("start", task, Capability.MANAGE)
        self.assertTrue(case.tasks.wait(case.task.task_id, 10))
        return self.verify_candidate(task)

    def verify_candidate(self, task):
        case = self.case
        data = self.request("get_receipts", task, Capability.READ)
        self.assertEqual(data["state"], "REVIEW_REQUIRED", data)
        self.assertEqual(data["run_result"]["status"], "PATCH_READY")
        self.assertEqual([x["stage"] for x in self.executed_tests], list(TEST_STAGES))
        self.assertTrue(all(x["status"] == "PASS" and x["cases"] == 2 for x in self.executed_tests))
        self.assertEqual((self.candidates[0] / "src/textutil.py").read_text(), CANDIDATE)
        case.payload = {**task, "capsule_digest": data["capsule_digest"]}
        return task

    def code_through_read_agent(self):
        case = self.case
        workspace = RapidCodingWorkspace(tasks=case.tasks, run=self.run_factory(case.task, CancellationToken()),
                                         verification_principal=case.principal(Capability.READ))
        reads = PublicFileReads(case.base, {"README.md": hashlib.sha256(self.source.files["README.md"]).hexdigest()})
        agent = CoreReadAgent(core=case.core, scope=case.scope, loop=case.service, reads=reads,
                              trace_root=case.root / "read-missions", model=FIXTURE_MODEL,
                              limits=Limits(request_timeout_seconds=3, run_deadline_seconds=12),
                              hat={"name": "coding"}, guard=lambda: None, coding=workspace)
        self.addCleanup(agent.close)
        response_for_review = case.fixture_response

        def fixture_response(index, connection):
            request = case.calls[-1]
            shape = request.get("response_format", {}).get("json_schema", {}).get("name")
            if shape != "core_python_test_decision":
                return response_for_review(index, connection)
            material = json.loads(request["messages"][-1]["content"])
            observations = json.loads(material["knowledge_evidence"])["observations"]
            path = "src/textutil.py"
            answer, refs = "", []
            if not observations:
                action, args = "read_file", {"path": path}
            elif observations[-1]["operation"] == "read_file":
                readback = json.loads(observations[-1]["data"])
                action, args = "write_file", {"path": path, "text": CANDIDATE, "expected_sha256": readback["sha256"]}
            elif observations[-1]["operation"] == "write_file":
                action, args = "run_tests", {}
            else:
                self.assertEqual(observations[-1]["operation"], "run_tests")
                self.assertEqual(json.loads(observations[-1]["data"])["status"], "PASS")
                action, args = "complete", {}
                answer, refs = "The patch passed the independent TEST oracle.", [observations[-1]["receipt"]]
            content = json.dumps({"action": action, "arguments": json.dumps(args), "answer": answer, "receipts": refs})
            body = json.dumps({"model": request["model"], "id": "fixture-" + str(index),
                               "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                               "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}).encode()
            response = Mock(status=200, chunked=False)
            response.getheader.side_effect = {"Content-Length": str(len(body))}.get
            response.isclosed.side_effect = [False, True]
            response.read1.return_value = body
            return response

        session = "fixture-operator-session"
        plan = agent.prepare(session, case.principal(Capability.PROPOSE),
                             {"profile": "PYTHON_TEST", "goal": case.task.instruction, "request_id": "1" * 32})
        run_id = plan["run_id"]
        run_core = case.tasks._run
        lost = []

        def lose_promotion_ack(principal, purpose, callback):
            answer = run_core(principal, purpose, callback)
            if (purpose is Capability.COMMIT and callback.__module__ == "runtime.mission.coding_local_git"
                    and callback.__name__ == "persist"):
                lost.append(callback)
                raise CommitOutcomeUnknown()
            return answer

        with (patch.object(case, "fixture_response", side_effect=fixture_response),
              patch.object(case.tasks, "_run", side_effect=lose_promotion_ack)):
            agent.start(session, case.principal(Capability.OWNER_APPROVAL), run_id,
                        {"review_digest": plan["review_digest"], "nonce": plan["nonce"]},
                        session_expires=time.monotonic() + 150)
            agent._thread.join(25)
            self.assertFalse(agent._thread.is_alive())
        self.assertEqual(len(lost), 1)
        finished = agent.read(session, case.principal(Capability.READ), run_id)
        self.assertEqual(finished["status"], "COMPLETED", (finished.get("error"), finished.get("events")))
        self.assertEqual(finished["coding_review_task_id"], case.task.task_id)
        self.assertEqual([turn["reviews"] for turn in finished["turns"]], [3] * 4)
        self.assertEqual([observation["operation"] for observation in finished["receipts"]],
                         ["read_file", "write_file", "run_tests"])
        task = self.verify_candidate({"task_id": case.task.task_id})
        self.assertEqual(case.payload["capsule_digest"], finished["verified_candidate"]["capsule_sha256"])
        return task

    def review(self, task, *, verdict="ACCEPTED"):
        self.case.approve(self.case.plan())
        result = self.case.result()
        self.assertEqual(result["verdict"], verdict, result)
        self.assertFalse(result["publication_authorized"])
        if verdict == "ACCEPTED":
            artifact = self.case.tasks.cpl.verified_artifact(self.case.principal(Capability.READ), **self.case.payload)
            preview = self.request("review_effect", task, Capability.READ)["effect_preview"]
            self.assertEqual(preview["operation"]["payload"]["coding_artifact_digest"], artifact.digest)
            self.assertEqual(preview["operation"]["payload"]["capsule_digest"], artifact.capsule.digest)
            self.assertEqual(artifact.task, self.case.task)
            self.assertEqual((artifact.scope, artifact.authority, preview["authority"]), ("TEST", "NONE", "NONE"))
            return preview

    @staticmethod
    def exact(preview):
        return {key: preview[key] for key in ("task_id", "capsule_digest", "operation_digest")}

    def refs(self):
        return self.target.git("for-each-ref", "--format=%(refname)").decode().splitlines()

    def verify_local_readback(self, preview):
        payload = preview["operation"]["payload"]
        ref = payload["ref"]
        self.assertEqual(self.target.git("rev-parse", ref).decode().strip(), payload["commit_sha"])
        self.assertEqual(self.target.git("rev-parse", f"{ref}^{{tree}}").decode().strip(), payload["tree_sha"])
        self.assertEqual(self.target.git("rev-parse", f"{ref}^").decode().strip(), self.target.base)
        self.assertEqual(self.target.git("cat-file", "blob", f"{ref}:src/textutil.py"), CANDIDATE.encode())
        self.assertEqual(self.target.git("cat-file", "blob", f"{ref}:tests/test_textutil.py"),
                         self.source.files["tests/test_textutil.py"])
        self.assertEqual(self.target.git("rev-parse", "main").decode().strip(), self.target.base)
        key = "github-result-" + payload["capsule_digest"][:32]
        case = self.case
        record = case.journal._run(case.principal(Capability.READ), Capability.READ,
                                   lambda tx: tx.get(RecordKind.OPERATION, key))
        result = record.payload["result"]
        receipt = json.loads(canonical_json_bytes(result["receipt"]))
        verify(case.identity.spki, result["signature"], receipt)
        self.assertEqual(receipt["state"], "LOCAL_GIT_VERIFIED")
        for field in ("commit_sha", "tree_sha", "ref", "capsule_digest", "coding_artifact_digest"):
            self.assertEqual(receipt[field], payload[field])
        self.assertFalse(receipt["remote_write_performed"])
        self.verified_git_readback = {field: receipt[field] for field in (
            "commit_sha", "tree_sha", "ref", "capsule_digest", "coding_artifact_digest", "warrant_digest",
        )}
        return receipt

    def test_exact_cpl_and_separate_owner_warrant_for_real_git_readback(self):
        task = self.code_through_read_agent()
        with self.assertRaisesRegex(ValueError, "ACCEPTED_REVIEW_REQUIRED"):
            self.request("review_effect", task, Capability.READ)
        preview = self.review(task)
        reviewed = self.case.result()["proof"]["receipt"]["evidence"]
        self.assertRegex(reviewed["pre_generation_cpl"], "^[a-f0-9]{64}$")
        exact = self.exact(preview)
        with self.assertRaisesRegex(ValueError, "HUMAN_APPROVAL_REQUIRED"):
            self.request("apply", exact, Capability.COMMIT)
        with self.assertRaises(AdmissionError):
            self.request("approve", exact, Capability.COMMIT)
        with self.assertRaisesRegex(ValueError, "CODING_EXACT_APPROVAL_REQUIRED"):
            self.request("approve", {**exact, "operation_digest": "0" * 64}, Capability.OWNER_APPROVAL)
        self.assertEqual(self.refs(), ["refs/heads/main"])
        self.assertEqual(self.request("approve", exact, Capability.OWNER_APPROVAL)["state"], "APPROVED")
        principal = self.case.principal(Capability.COMMIT)
        route, warrant, reservation = self.binding.prepare_effect(
            principal, Capability.COMMIT, task["task_id"], exact["capsule_digest"], action="apply", historical=False,
        )
        with self.assertRaisesRegex(ValueError, "GIT_LOCAL_EFFECT_NOT_OWNED"):
            route.dispatch(principal, warrant, preview["operation"], reservation, cancel=CancellationToken())
        self.assertEqual(self.refs(), ["refs/heads/main"])
        self.assertEqual(self.request("apply", exact, Capability.COMMIT)["state"], "VERIFIED")
        self.verify_local_readback(preview)
        with self.assertRaisesRegex(ValueError, "HUMAN_APPROVAL_REQUIRED"):
            self.request("apply", exact, Capability.COMMIT)
        self.assertEqual(len(self.refs()), 2)

    def test_changed_candidate_or_source_blocks_approved_effect(self):
        task = self.code()
        exact = self.exact(self.review(task))
        self.request("approve", exact, Capability.OWNER_APPROVAL)
        candidate = self.candidates[0] / "src/textutil.py"
        candidate.write_text("def slug(text):\n    return text\n")
        with self.assertRaises(ValueError):
            self.request("apply", exact, Capability.COMMIT)
        candidate.write_text(CANDIDATE)
        self.drift_source()
        with self.assertRaisesRegex(ValueError, "SOURCE_DRIFT"):
            self.request("apply", exact, Capability.COMMIT)
        self.assertEqual(self.refs(), ["refs/heads/main"])
        self.assertEqual(self.request("read_status", task, Capability.READ)["state"], "APPROVED")

    def drift_source(self):
        changed = {**self.source.files, "README.md": b"Changed fixture source\n"}
        head = self.source.commit(changed, parent=self.source.base)
        self.source.git("update-ref", "refs/heads/main", head, self.source.base)

    def test_stop_before_ref_link_keeps_original_intent_without_commit(self):
        task = self.code()
        preview = self.review(task)
        exact = self.exact(preview)
        self.request("approve", exact, Capability.OWNER_APPROVAL)
        bounded = git_publish._bounded_git

        def stop_at_link(repository, argv, **kwargs):
            if argv[0] == "update-ref":
                original = kwargs["before_ref_link"]

                def stop():
                    self.request("stop", task, Capability.MANAGE)
                    original()

                kwargs["before_ref_link"] = stop
            return bounded(repository, argv, **kwargs)

        with patch.object(git_publish, "_bounded_git", side_effect=stop_at_link):
            self.assertEqual(self.request("apply", exact, Capability.COMMIT)["state"], "UNKNOWN")
        self.assertEqual(self.refs(), ["refs/heads/main"])
        historical = self.request("review_effect", task, Capability.READ)["effect_preview"]
        self.assertEqual(historical, preview)
        with self.assertRaisesRegex(ValueError, "HUMAN_APPROVAL_REQUIRED"):
            self.request("apply", exact, Capability.COMMIT)

    def test_lost_ack_reopens_original_warrant_and_reads_back_without_redispatch(self):
        task = self.code()
        preview = self.review(task)
        exact = self.exact(preview)
        self.request("approve", exact, Capability.OWNER_APPROVAL)
        real_git = git_publish._bounded_git
        cas = []

        def local_write(repository, argv, **kwargs):
            output = real_git(repository, argv, **kwargs)
            if argv[0] == "update-ref":
                cas.append(argv)
                raise OSError("TEST lost Git CAS acknowledgement")
            return output

        with patch.object(git_publish, "_bounded_git", side_effect=local_write):
            self.assertEqual(self.request("apply", exact, Capability.COMMIT)["state"], "UNKNOWN")
        self.assertEqual(len(cas), 1)
        case = self.case

        def warrant_digest():
            proof = case.journal._run(case.principal(Capability.READ), Capability.READ,
                                      lambda tx: self.binding._approval(tx, exact["capsule_digest"]))
            return EffectWarrant.from_dict(proof["warrant"]).digest()

        original_warrant = warrant_digest()
        old_session = case.principal(Capability.READ).actor_session_id
        case.tasks.close()
        case.service.close()
        case.runner.close()
        assignment, policy = case.core._assignment, case.governor.policy
        case.core.close()
        case.now += timedelta(seconds=181)
        (self.candidates[0] / "src/textutil.py").write_text("# Workspace changed after its effect\n")
        self.drift_source()
        case.core = CoreAdmission(assignment)
        self.addCleanup(case.core.close)
        case.runner = TransactionRunner(case.core, LocalCoreRecordFactory(case.root / "core.sqlite3", case.core))
        self.addCleanup(case.runner.close)
        case.ledger = CoreWarrantLedger(case.core, case.runner, case.scope, clock=lambda: case.now)
        case.governor = CoreDualGovernor(case.core, case.runner, policy)
        case.journal = CoreIntentJournal(case.ledger, case.governor)
        case.capsules = CorePatchCapsules(case.journal, case.identity, source_probe=case.probe)
        self.assertNotEqual(case.principal(Capability.READ).actor_session_id, old_session)
        service = CriticalPromptLoopService(case.manager, case.root / "trace")
        self.addCleanup(service.close)
        case.tasks = CoreCodingTasks(case.journal, case.capsules, cpl_binding=replace(case.binding, service=service))
        self.binding = case.tasks.bind_local_git(self.source.path, self.target.path)
        case.runtime = create_runtime(inspection_only=True, coding_tasks=case.tasks)
        self.addCleanup(case.runtime.close)
        self.assertEqual(self.request("review_effect", task, Capability.READ)["effect_preview"], preview)

        def read_only(repository, argv, **kwargs):
            self.assertNotIn(argv[0], ("update-ref", "hash-object"))
            return real_git(repository, argv, **kwargs)

        with patch.object(git_publish, "_bounded_git", side_effect=read_only):
            self.assertEqual(self.request("reconcile", task, Capability.COMMIT)["state"], "VERIFIED")
        self.assertEqual(warrant_digest(), original_warrant)
        self.assertEqual(self.verify_local_readback(preview)["warrant_digest"], original_warrant)
        self.assertEqual(len(self.refs()), 2)

    def test_pre_start_stop_preserves_preview_and_drain_tracks_owned_call(self):
        task = self.code()
        preview = self.review(task)
        exact = self.exact(preview)
        self.request("approve", exact, Capability.OWNER_APPROVAL)
        dispatch = git_publish.CoreRemoteGitRoute.dispatch
        entered, release = threading.Event(), threading.Event()

        def wait_before_start(route, *args, **kwargs):
            entered.set()
            self.assertTrue(release.wait(10))
            return dispatch(route, *args, **kwargs)

        with patch.object(git_publish.CoreRemoteGitRoute, "dispatch", wait_before_start), ThreadPoolExecutor(1) as pool:
            applied = pool.submit(self.request, "apply", exact, Capability.COMMIT)
            try:
                self.assertTrue(entered.wait(10))
                with self.assertRaisesRegex(ValueError, "CODING_EFFECT_ACTIVE"):
                    self.request("recover", task, Capability.MANAGE)
                with self.assertRaisesRegex(ValueError, "CODING_EFFECT_ACTIVE"):
                    self.request("reconcile", task, Capability.COMMIT)
                drained = self.case.tasks.drain(0)
                self.assertFalse(drained.drained)
                self.assertEqual([(work.kind, work.cancel_requested) for work in drained.work], [("EFFECT", True)])
            finally:
                release.set()
            self.assertEqual(applied.result(timeout=10)["state"], "UNKNOWN")
        self.assertTrue(self.case.tasks.drain(0).drained)
        self.assertEqual(self.request("review_effect", task, Capability.READ)["effect_preview"], preview)
        route, warrant, _ = self.binding.prepare_effect(
            self.case.principal(Capability.READ), Capability.READ, task["task_id"], exact["capsule_digest"],
            action="review_effect", historical=True,
        )
        self.assertIsNone(self.case.journal._run(
            self.case.principal(Capability.READ), Capability.READ, lambda tx: self.case.journal._load(tx, warrant)[1],
        ))
        self.assertEqual(route.historical_operation, preview["operation"])
        self.assertEqual(self.refs(), ["refs/heads/main"])

    def test_start_ack_loss_before_step_keeps_intent_and_denies_redispatch(self):
        task = self.code()
        preview = self.review(task)
        exact = self.exact(preview)
        self.request("approve", exact, Capability.OWNER_APPROVAL)
        with patch.object(git_publish.CoreRemoteGitRoute, "_dispatch_local_patch",
                          side_effect=OSError("TEST effect stopped before step marker")):
            self.assertEqual(self.request("apply", exact, Capability.COMMIT)["state"], "UNKNOWN")
        self.assertEqual(self.request("review_effect", task, Capability.READ)["effect_preview"], preview)
        self.assertEqual(self.request("reconcile", task, Capability.COMMIT)["state"], "UNKNOWN")
        with self.assertRaisesRegex(ValueError, "HUMAN_APPROVAL_REQUIRED"):
            self.request("apply", exact, Capability.COMMIT)
        self.assertEqual(self.refs(), ["refs/heads/main"])
