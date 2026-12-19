"""Contract tests on the existing Core journal and explicit offline transport."""

from dataclasses import replace
from datetime import UTC, datetime
import hashlib
import json
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric import ec

from critical_loop.policy import Limits
from critical_loop.review import CODING_ROLES
from critical_loop.service import SEQUENCE, CriticalPromptLoopService
from lab.archaioa.evidence import EvidenceRef
from lab.archaioa.outcome import Applied
from providers.config import ProviderManager
from providers.exact import ExactCallError
from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
from runtime.main import create_runtime
from runtime.memory_patch.audit import append_domain_event
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, RecordKind, StoredRecord, TransactionRunner
from runtime.mission.coding_advice import observed_failure
from runtime.mission.coding_cpl import FIXTURE_MODEL, CoreCodingCPLBinding, VerifiedCodingArtifact
from runtime.mission.coding_tasks import CoreCodingTasks
from runtime.mission.git_publish import GitSourceSnapshot
from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, ReservationRequest
from runtime.mission.governor import Limits as BudgetLimits
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.liability import Reconciliation
from runtime.mission.patch_capsule import CorePatchCapsules
from runtime.mission.patchset import BoundedPatchSetPolicy, _export_fresh_tree
from runtime.mission.qualified_worker import MAX_COST_NANO, MODEL, worker_lease_digest
from runtime.mission.repair import TEST_STAGES, AttemptReceipt, RepairLoopResult, ValidationStep
from runtime.mission.repository_worker import observe_calls
from runtime.mission.warrant import CoreWarrantLedger, approval_digest
from runtime.mission.worker import CandidateFile, CandidatePatch, Task
from runtime.mobile_gateway.wire import Identity, verify

import test_nz11_general_recipe as source_fixture
import lab_archaioa.test_warrant as warrant_fixture
import test_acg_local_coding as model_fixture


class CodingCPLTests(unittest.TestCase):
    repository_id = "text-repository"

    def setUp(self):
        repo_case = source_fixture.GeneralRecipeTests()
        repo_case.setUp()
        self.addCleanup(repo_case.doCleanups)
        self.repo_case = repo_case
        self.root = repo_case.root
        repo = repo_case.repo
        tree = repo.git("rev-parse", "refs/heads/main^{tree}").decode().strip()
        self.snapshot = GitSourceSnapshot(self.repository_id, "workspace-1", repo.base, tree, tuple(sorted(repo.files.items())))
        self.base = self.root / "export"
        self.source = self.snapshot.export(self.base)
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.task = Task("general-task", "general-run", self.snapshot.workspace_id, self.snapshot.repository_id,
                         repo.base, "Normalize whitespace and casing.", int(self.now.timestamp()) + 180,
                         max_output_tokens=256)
        self.recipe = replace(repo_case.profile(), repository_id=self.repository_id)
        self.scope = OwnerScope("acr-fixture", "local-owner", "coding-project", "fixture")
        self.core = CoreAdmission(LocalOwnerAssignment(self.scope, frozenset(Capability),
            frozenset({"coding"}), frozenset({FIXTURE_MODEL, MODEL}), operator_approved=True))
        self.addCleanup(self.core.close)
        factory = LocalCoreRecordFactory(self.root / "core.sqlite3", self.core)
        self.runner = TransactionRunner(self.core, factory)
        self.addCleanup(self.runner.close)
        self.ledger = CoreWarrantLedger(self.core, self.runner, self.scope, clock=lambda: self.now)
        limits = BudgetLimits(MAX_COST_NANO, 32)
        self.governor = CoreDualGovernor(self.core, self.runner, GovernorPolicy(
            self.scope, "acr-fixture", limits, limits, limits, failure_threshold=32))
        self.governor.start_epoch(self.principal(Capability.MANAGE))
        self.journal = CoreIntentJournal(self.ledger, self.governor)
        self.identity = Identity(ec.generate_private_key(ec.SECP256R1()))
        self.capsules = CorePatchCapsules(self.journal, self.identity, source_probe=self.probe)
        self.candidate_root = self.root / "candidates"
        self.candidate_root.mkdir(mode=0o700)

        self.calls, self.wire_bodies, self.fault, self.arbiter = [], [], None, "ACCEPT"
        self.entered, self.release = threading.Event(), threading.Event()
        self.addCleanup(self.release.set)
        self.manager = ProviderManager(self.root, fixture_base_url="http://127.0.0.1:1/api/v1", state_dir=self.root)
        self.service = CriticalPromptLoopService(self.manager, self.root / "trace")
        self.addCleanup(self.service.close)
        self.binding = CoreCodingCPLBinding(self.service, self.snapshot, self.recipe, self.base,
            self.candidate_root, (FIXTURE_MODEL,) * 4, Limits(request_timeout_seconds=3, run_deadline_seconds=12))
        self.tasks = CoreCodingTasks(self.journal, self.capsules, run_principal=self.principal(Capability.COMMIT),
            run_factory=lambda *_: self.fail("The offline candidate is already materialized"), cpl_binding=self.binding)
        self.runtime = create_runtime(inspection_only=True, coding_tasks=self.tasks)
        self.addCleanup(self.runtime.close)
        self.enterContext(patch("providers.exact.http.client.HTTPConnection", side_effect=self.fixture_connection))
        self.payload, self.path, self.patch = self.validate(self.task, "worker-first")

    def principal(self, purpose):
        return self.core.local_operator(purpose)

    def probe(self):
        repo = self.repo_case.repo
        head = repo.git("rev-parse", "refs/heads/main").decode().strip()
        tree = repo.git("rev-parse", "refs/heads/main^{tree}").decode().strip()
        if (head, tree) != (self.snapshot.source_base_sha, self.snapshot.git_tree_sha):
            raise ValueError("FIXTURE_SOURCE_DRIFT")
        self.snapshot.verify_export(self.base)
        return self.source

    def request(self, action, payload=None, *, purpose=Capability.MANAGE):
        return self.runtime.coding_request(action, payload if payload is not None else self.payload,
                                           principal=self.principal(purpose))

    def validate(self, task, worker, *, revised=False, files=None):
        """Observe known fixture code and retain settled synthetic sandbox records."""
        self.request("create_task", {"task": task.to_dict()})
        body = 'def slug(text):\n    return "-".join(text.lower().split())\n'
        if revised:
            body = 'def slug(text):\n    parts = text.lower().split()\n    return "-".join(parts)\n'
        path = self.candidate_root / ("candidate-" + worker)
        candidate = CandidatePatch((CandidateFile("src/textutil.py", body),) if files is None else files)
        patchset, archive = BoundedPatchSetPolicy().preview(self.base, source=self.source, task=task,
                                                           worker_session_id=worker, candidate=candidate)
        _export_fresh_tree(path, tuple((entry["path"], entry["text"].encode(), entry["mode"])
                                       for entry in json.loads(archive)["files"]))
        steps = tuple(self.validation_stage(task, stage, patchset, archive) for stage in TEST_STAGES)
        attempt = AttemptReceipt(0, worker, patchset.patchset_sha256, "PASS", steps, 0)
        result = RepairLoopResult(task.task_id, task.run_id, "PATCH_READY", ("INDEPENDENT_REVIEW", "PATCH_READY"),
                                  (attempt,), patchset, None)
        commit = self.principal(Capability.COMMIT)
        self.tasks._record_loop(commit, task, result)
        capsule = self.capsules.prepare(commit, task=task, source=self.source, base_root=self.base, final_root=path,
            result=result, target_fingerprint="sha256:" + "f" * 64, target_revision="fixture-target",
            expires_at=task.deadline_at)
        digest = capsule["receipt"]["capsule_digest"]
        self.tasks.attach_review(commit, task.task_id, digest)
        return {"task_id": task.task_id, "capsule_digest": digest}, path, patchset

    def validation_stage(self, task, stage, patchset, archive):
        spec = self.recipe.observation_spec(stage, archive, patchset)["files"]
        context = json.loads(spec["context.json"])
        report = {"schema": "aioa.python-observation.v2", "stage": stage, "profile_digest": self.recipe.digest,
                  "patchset_sha256": patchset.patchset_sha256,
                  "results": observe_calls(*(json.loads(spec[name]) for name in ("workspace.json", "imports.json", "calls.json")))}
        status, code, _ = self.recipe.test_observation(json.dumps(report) + "\n", stage, patchset)
        self.assertEqual((status, code), ("PASS", 0))
        evidence = canonical_sha256(report)
        warrant, resolution = self.sandbox_intent(task, stage, patchset, evidence)
        data = {"schema": "aioa.trusted-validation.v1", "stage": stage, "warrant_digest": warrant.digest(),
                "warrant": warrant.to_dict(), "operation_digest": warrant.operation_hash,
                "status": status, "exit_code": code, "patchset_sha256": patchset.patchset_sha256,
                "profile_digest": self.recipe.digest, "evidence_digest": evidence, "trusted_observer": self.recipe.trusted_observer,
                "source_base_sha": self.snapshot.source_base_sha, "test_count": context["test_count"]}

        def save(tx):
            self.journal.apply_resolution_in_transaction(tx, warrant, 1, resolution)
            key = canonical_sha256([data["schema"], warrant.digest()])
            self.audit_evidence(tx, key, data, "validation", "TRUSTED_TEST_REPORT", status)

        self.journal._run(self.principal(Capability.COMMIT), Capability.COMMIT, save)
        return ValidationStep(stage, status, code, patchset.patchset_sha256, self.recipe.digest, evidence, warrant.digest())

    def sandbox_intent(self, task, stage, patchset, evidence):
        original = warrant_fixture.WarrantTests().fixture()
        owner = canonical_sha256(self.scope)
        operation = {"operation_class": "SANDBOX_EXEC", "target_fingerprint": original.target_fingerprint,
            "expected_target_revision": original.expected_target_revision, "payload": {
                "schema": "aioa.local-operation.v2", "policy_epoch": 1,
                "principal_session_id": self.principal(Capability.COMMIT).actor_session_id,
                "fixture_stage": stage, "patch": patchset.patchset_sha256}}
        reservation_id = canonical_sha256(operation)
        end = datetime.fromtimestamp(task.deadline_at, UTC)
        warrant = replace(original, warrant_id="validation-" + reservation_id[:24], task_id=task.task_id,
            operation_class="SANDBOX_EXEC", owner_scope=owner, lease_epoch=1,
            money_reservation_id="NONE", risk_reservation_id=reservation_id,
            issued_at=self.now, expires_at=end, nonce=reservation_id, operation_hash="sha256:" + reservation_id,
            authority_scope=replace(original.authority_scope, owner_scope=owner, task_scope=task.task_id,
                operation_classes=("SANDBOX_EXEC",), monetary_ceiling=replace(original.authority_scope.monetary_ceiling, amount=original.authority_scope.monetary_ceiling.amount * 0),
                not_before=self.now, expires_at=end))
        warrant = replace(warrant, approval_digest=approval_digest(warrant))
        self.ledger.approve(self.principal(Capability.OWNER_APPROVAL), warrant)
        commit = self.principal(Capability.COMMIT)
        reservation = ReservationRequest(reservation_id, task.task_id, "local-validation", FIXTURE_MODEL, reservation_id, 0, 1)
        self.assertTrue(self.journal.start_local_zero(commit, warrant, operation, reservation)["local_step_now"])
        proof = EvidenceRef("fixture-test", "receipt", "sha256:" + evidence, "v1")
        readback = EvidenceRef("fixture-test-readback", "independent-readback", "sha256:" + reservation_id, "v1")
        return warrant, Reconciliation(warrant.operation_hash, Applied(proof.evidence_id), proof, readback)

    def audit_evidence(self, tx, key, data, prefix, label, state):
        row = StoredRecord(RecordKind.OPERATION, key, self.scope, 1, data)
        tx.insert(row)
        binding = OperationBinding.bind(prefix + "-" + key, label, {"record_digest": row.payload_digest})
        append_domain_event(tx, binding, event_id=prefix + "-audit-" + key, proof_id=prefix + "-proof-" + key,
            resource_id=key, before=None, after=state, content_digest=row.payload_digest, at=self.now)

    def fixture_connection(self, host, port, *, timeout):
        self.assertEqual((host, port), ("127.0.0.1", 1))
        index = len(self.calls) + 1
        connection = Mock(sock=None)

        def connect():
            if self.fault == "before_post" and index == 2:
                self.entered.set()
                self.assertTrue(self.release.wait(5))

        def send(method, path, body, headers):
            self.assertEqual((method, path), ("POST", "/api/v1/chat/completions"))
            self.wire_bodies.append(body)
            self.calls.append(json.loads(body))

        connection.connect.side_effect = connect
        connection.request.side_effect = send
        connection.getresponse.side_effect = lambda: self.fixture_response(index, connection)
        return connection

    def fixture_response(self, index, connection):
        request = self.calls[-1]
        material = json.loads(request["messages"][-1]["content"])
        if self.fault == "stop" and index == 2:
            self.entered.set()
            self.assertTrue(self.release.wait(5))
            connection.close.assert_called_once()
            raise OSError("Fixture transport interrupted")
        if self.fault == "ambiguous" and index == 2:
            raise OSError("Fixture response unavailable")
        if "observer_role" in material:
            content = json.dumps({"summary": "Fixture critic", "findings": [], "uncertainty": [], "evidence_conflicts": []})
            if self.fault == "missing_reviewer" and index == 3:
                content = "malformed review"
        elif "initial_draft" in material:
            candidate = json.loads(material["knowledge_evidence"])["candidate"]["patchset_sha256"]
            answer = {"candidate_digest": "0" * 64 if self.fault == "swapped_digest" else candidate, "verdict": self.arbiter}
            if self.fault == "authority":
                answer["publication_authorized"] = True
            content = json.dumps(answer)
        else:
            content = "Fixture advisory draft."
        body = json.dumps({"model": request["model"], "id": "fixture-" + str(index),
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}).encode()
        response = Mock(status=200, chunked=False)
        response.getheader.side_effect = {"Content-Length": str(len(body))}.get
        response.isclosed.side_effect = [False, True]
        response.read1.return_value = body
        return response

    def plan(self, payload=None):
        return self.request("plan_cpl", payload)

    def approve(self, plan, payload=None):
        params = {**(self.payload if payload is None else payload),
                  **{field: plan[field] for field in ("run_id", "plan_hash", "nonce")}}
        return self.request("approve_cpl", params, purpose=Capability.OWNER_APPROVAL)

    def result(self, payload=None):
        chosen = self.payload if payload is None else payload
        self.assertTrue(self.tasks.wait(chosen["task_id"], 10))
        return self.request("get_cpl", chosen, purpose=Capability.READ)

    def test_existing_cpl_and_exact_core_evidence(self):
        plan = self.plan()
        self.assertEqual(self.calls, [])
        with self.assertRaisesRegex(ExactCallError, "WARRANT_REQUIRED"):
            self.service.start(plan["run_id"], plan["plan_hash"], plan["nonce"])
        self.approve(plan)
        view = self.result()
        self.assertEqual((view["status"], view["verdict"]), ("COMPLETED", "ACCEPTED"), view)
        packet = view["proof"]
        receipt = packet["receipt"]
        verify(self.identity.spki, packet["signature"], receipt)
        self.assertEqual(receipt["evidence"]["source_commit"], self.snapshot.source_base_sha)
        self.assertEqual(receipt["evidence"]["source_git_tree"], self.snapshot.git_tree_sha)
        self.assertEqual(receipt["evidence"]["allowed_paths"], list(self.recipe.allowed_paths))
        self.assertEqual(receipt["candidate"]["patchset_sha256"], self.patch.patchset_sha256)
        self.assertEqual(len(receipt["evidence"]["validation"]), 3)
        self.assertEqual(receipt["budget"]["settlement"], "SETTLED")
        self.assertEqual(tuple(stage["stage"] for stage in receipt["stage_receipts"]), SEQUENCE)
        self.assertEqual({stage["candidate_digest"] for stage in receipt["stage_receipts"]}, {self.patch.patchset_sha256})
        self.assertEqual({stage["reported_model"] for stage in receipt["stage_receipts"]}, {FIXTURE_MODEL})
        self.assertEqual({stage["budget_digest"] for stage in receipt["stage_receipts"]},
                         {canonical_sha256(plan["plan"]["cost"])})
        self.assertEqual([stage["request_sha256"] for stage in receipt["stage_receipts"]],
                         [hashlib.sha256(body).hexdigest() for body in self.wire_bodies])
        self.assertEqual([json.loads(call["messages"][-1]["content"])["observer_role"] for call in self.calls[1:4]],
                         list(CODING_ROLES))
        self.assertNotIn("Operator tests remain protected", self.calls[0]["messages"][-1]["content"])
        self.assertIs(self.runtime._memory_patch_admission, self.core)
        with self.assertRaisesRegex(ExactCallError, "ALREADY_BOUND"):
            self.service.bind_coding(object())
        self.assertFalse(view["publication_authorized"])
        with self.assertRaises(ValueError):
            self.request("review_effect", {"task_id": self.task.task_id}, purpose=Capability.READ)
        read = self.principal(Capability.READ)
        artifact = self.tasks.cpl.verified_artifact(read, **self.payload)
        self.assertIsInstance(artifact, VerifiedCodingArtifact)
        self.assertEqual((artifact.scope, artifact.authority), ("TEST", "NONE"))
        self.assertEqual((artifact.task, artifact.capsule.digest), (self.task, self.payload["capsule_digest"]))
        self.assertEqual(artifact.patch.patchset, self.patch)
        self.assertEqual(dict(artifact.patch.postimages)["src/textutil.py"], (self.path / "src/textutil.py").read_bytes())
        self.assertEqual(artifact.source_git_tree, self.snapshot.git_tree_sha)
        expected = StoredRecord(RecordKind.RECEIPT, artifact.review_receipt_id, self.scope, 1, view["proof"])
        self.assertEqual(artifact.review_receipt_digest, expected.payload_digest)
        manifest = self.service.trace.root / receipt["run_id"] / "manifest.json"
        manifest.write_text("{}")
        self.assertEqual(self.result()["status"], "INVALIDATED")
        with self.assertRaisesRegex(ValueError, "TRACE_CHANGED"):
            self.tasks.cpl.verified_artifact(read, **self.payload)

    def test_stale_artifact_invalidates_acceptance_and_requires_a_new_run(self):
        self.approve(self.plan())
        self.assertEqual(self.result()["verdict"], "ACCEPTED")
        (self.path / "src/textutil.py").write_text("def slug(text):\n    return text\n")
        self.assertEqual(self.result()["status"], "INVALIDATED")
        with self.assertRaises(ValueError):
            self.tasks.cpl.verified_artifact(self.principal(Capability.READ), **self.payload)
        with self.assertRaises(ValueError):
            self.plan()
        new_task = replace(self.task, task_id="revised-task", run_id="revised-run")
        payload, _, revised = self.validate(new_task, "worker-revised", revised=True)
        self.assertNotEqual(self.patch.patchset_sha256, revised.patchset_sha256)
        self.approve(self.plan(payload), payload)
        self.assertEqual(self.result(payload)["verdict"], "ACCEPTED")
        self.assertEqual(len(self.calls), 10)

    def test_source_or_task_change_before_approval_denies_dispatch(self):
        plan = self.plan()
        second = replace(self.task, task_id="other-task", run_id="other-run")
        payload, *_ = self.validate(second, "other-worker")
        with self.assertRaisesRegex(ValueError, "CANDIDATE_CHANGED"):
            self.approve(plan, payload)
        self.repo_case.repo.git("update-ref", "refs/heads/main", self.repo_case.repo.commit(
            {**self.repo_case.repo.files, "README.md": b"Moved\n"}, self.snapshot.source_base_sha))
        with self.assertRaises(ValueError):
            self.approve(plan)
        self.assertEqual(self.calls, [])

    def test_selected_model_settlement_binds_the_materialized_candidate(self):
        from runtime.meta_hackathon import selected_coding as selected
        from runtime.mission import coding_cpl

        worker_candidate = CandidatePatch((CandidateFile("src/textutil.py", (self.path / "src/textutil.py").read_text()),))
        task, patchset = self.task, self.patch
        commit = self.principal(Capability.COMMIT)
        seed = model_fixture.LocalCodingTests()
        seed.setUp()
        seed.task = task
        self.addCleanup(seed.doCleanups)
        binding = seed.binding(selected_by=canonical_sha256(commit.actor_session_id), task_digest=task.digest,
                               expires_at=task.deadline_at)
        baseline_key = "sha256:" + "1" * 64
        failures = ((dict(self.recipe.stages)["FAST_TESTS"][0].case_id, "VALUE_MISMATCH"),)
        baseline = {"schema": "aioa.coding-source-test.v1", "task_digest": task.digest,
                    "source_sha": task.source_base_sha, "tree": self.snapshot.export_tree_sha256,
                    "profile": self.recipe.digest, "status": "FAIL", "failures": failures,
                    "tests_run": len(dict(self.recipe.stages)["FAST_TESTS"]), "evidence": "2" * 64,
                    "warrant": baseline_key}
        material_evidence = "3" * 64
        material_warrant, material_resolution = self.sandbox_intent(task, "MATERIALIZE", patchset, material_evidence)
        material_key = canonical_sha256(["aioa.materialization.v1", patchset.patchset_sha256])
        material = {"schema": "aioa.materialization.v1", "state": "MATERIALIZED", "task_digest": task.digest,
                    "patchset_sha256": patchset.patchset_sha256, "worker_candidate_digest": worker_candidate.digest,
                    "profile_digest": self.recipe.digest, "source_base_sha": task.source_base_sha,
                    "source_readback_digest": self.snapshot.digest, "final_tree_sha256": patchset.final_tree_sha256,
                    "warrant": material_warrant.to_dict(), "warrant_digest": material_warrant.digest(),
                    "evidence_digest": material_evidence}

        def seed_sandbox(tx):
            tx.insert(StoredRecord(RecordKind.OPERATION, "coding-backend-" + task.digest, self.scope, 1, binding.to_dict()))
            self.journal.apply_resolution_in_transaction(tx, material_warrant, 1, material_resolution)
            key = canonical_sha256([baseline["schema"], baseline_key])
            self.audit_evidence(tx, key, baseline, "validation", "CODING_SOURCE_TEST", "FAIL")
            self.audit_evidence(tx, material_key, material, "materialize", "CODING_MATERIALIZATION", "MATERIALIZED")

        self.journal._run(commit, Capability.COMMIT, seed_sandbox)
        payload = {"schema": "aioa.worker-model-call.v1", "session_id": commit.actor_session_id, "epoch": 1,
                   "scope": "LIVE", "endpoint": selected.BASE_URL + "/chat/completions", "provider": "nebius",
                   "model": MODEL, "max_cost_nano": MAX_COST_NANO, "deadline_at": task.deadline_at,
                   "price_checked_at": int(self.now.timestamp()), "repository_id": task.repository_id,
                   "workspace_id": task.workspace_id, "source_sha": task.source_base_sha, "task_id": task.task_id,
                   "task_digest": task.digest, "worker_session_id": patchset.worker_session_id,
                   "lease_digest": worker_lease_digest(commit, 1), "capsule_digest": "4" * 64,
                   "permit_digest": "5" * 64, "adapter_digest": "6" * 64, "wire_sha256": "7" * 64}
        operation = {"operation_class": selected.OP_CLASS, "target_fingerprint": "sha256:" + canonical_sha256(payload),
                     "expected_target_revision": task.source_base_sha, "payload": payload}
        observation = observed_failure(task, self.recipe, "FAST_TESTS", failures, baseline["evidence"], baseline_key)
        refs = {"binding": binding.digest, "workspace": self.snapshot.digest, "recipe": self.recipe.digest,
                "observation": canonical_sha256(observation), "billing": "8" * 64, "suite": "9" * 64}
        call_id = selected._call_id(task, binding, 0)
        host = SimpleNamespace(ledger=self.ledger, missions=SimpleNamespace(scope=self.scope), _auth_deadline=time.monotonic() + 60)
        warrant = selected._warrant(host, task, operation, 1, refs, call_id=call_id,
                                    nonce=canonical_sha256(["coding-turn", call_id])[:32])
        reserve = ReservationRequest(warrant.money_reservation_id, task.task_id, "nebius", MODEL,
                                     canonical_sha256(operation), MAX_COST_NANO, 1)
        release = {"schema": "aioa.worker-owner-release.v1", "warrant_digest": warrant.digest(),
                   "operation": operation, "reservation_digest": canonical_sha256(reserve)}
        approval = {"schema": "aioa.coding-model-approval.v1", "attempt": 0, "task_digest": task.digest,
                    "binding_digest": binding.digest, "test_observation": refs["observation"], "billing": refs["billing"],
                    "source_snapshot": self.snapshot.digest, "review_digest": "a" * 64,
                    "release": release, "warrant": warrant.to_dict()}

        def signed(kind, key, field, value):
            return StoredRecord(kind, key, self.scope, 1, {field: value, "signature": self.identity.sign(value)})

        def approve(tx):
            self.ledger.approve_in_transaction(tx, warrant)
            tx.insert(signed(RecordKind.APPROVAL, "coding-approval-" + call_id, "approval", approval))

        self.journal._run(self.principal(Capability.OWNER_APPROVAL), Capability.OWNER_APPROVAL, approve)
        self.assertTrue(self.journal.start_paid_worker(commit, warrant, operation, reserve)["worker_step_now"])
        ref = canonical_sha256(warrant.digest())
        receipt = {"schema": "aioa.qualified-worker-observation.v1", "scope": "LIVE", "authority": "NONE",
                   "model": MODEL, "task_digest": task.digest, "worker_session_id": patchset.worker_session_id,
                   "request_id_sha256": "b" * 64, "mailbox_status": "SUCCEEDED",
                   "usage": {"prompt_tokens": 100, "completion_tokens": 80, "total_tokens": 180},
                   "finish_reason": "stop", "candidate_digest": worker_candidate.digest,
                   "permit_digest": payload["permit_digest"], "warrant_digest": warrant.digest(),
                   "operation_hash": warrant.operation_hash, "reservation_digest": canonical_sha256(reserve)}

        def settle(tx):
            tx.insert(signed(RecordKind.RECEIPT, "worker-release-" + ref, "proof", release))
            tx.insert(signed(RecordKind.RECEIPT, "worker-" + ref, "receipt", receipt))
            turn = selected.retained_model_turn(tx, self.journal, self.identity, task, binding, 0, settle=True)
            self.assertEqual(turn["state"], "SETTLED")

        self.journal._run(commit, Capability.COMMIT, settle)
        settled_material = coding_cpl.read_materialization_evidence

        def wrong_worker(tx, patch_digest):
            data, evidence = settled_material(tx, patch_digest)
            return {**data, "worker_candidate_digest": "0" * 64}, evidence

        with patch.object(coding_cpl, "read_materialization_evidence", side_effect=wrong_worker):
            with self.assertRaisesRegex(ValueError, "MATERIALIZATION_BINDING"):
                self.plan()
        self.approve(self.plan())
        evidence = self.result()["proof"]["receipt"]["evidence"]["model"]
        self.assertEqual((evidence["provider"], evidence["model"]), ("nebius", MODEL))
        self.assertEqual(evidence["turns"][0]["worker_candidate_digest"], worker_candidate.digest)
        self.assertEqual(evidence["turns"][0]["patchset_sha256"], patchset.patchset_sha256)

    def test_missing_reviewer_denies_arbiter(self):
        self.fault = "missing_reviewer"
        self.approve(self.plan())
        receipt = self.result()["proof"]["receipt"]
        self.assertEqual((receipt["status"], receipt["verdict"], len(self.calls)), ("FAILED", None, 3))

    def test_arbiter_rejection_is_advisory_and_terminal(self):
        self.arbiter = "REJECT"
        self.approve(self.plan())
        self.assertEqual(self.result()["verdict"], "REJECTED")

    def test_model_cannot_bind_a_revised_digest_or_grant_authority(self):
        self.fault = "swapped_digest"
        self.approve(self.plan())
        self.assertEqual(self.result()["verdict"], "REVALIDATION_REQUIRED")
        alternative = replace(self.task, task_id="authority-task", run_id="authority-run")
        payload, *_ = self.validate(alternative, "authority-worker", revised=True)
        self.fault = "authority"
        self.approve(self.plan(payload), payload)
        view = self.result(payload)
        self.assertEqual((view["status"], view["verdict"], view["publication_authorized"]), ("FAILED", None, False))

    def test_unauthorized_provider_and_budget_exhaustion_block_before_transport(self):
        with patch.object(self.manager, "strict_status", return_value={"provider": "nebius", "enabled": True}):
            with self.assertRaisesRegex(ValueError, "PROVIDER_DENIED"):
                self.plan()
        plan = self.plan()
        epoch = self.governor.inspect(self.principal(Capability.READ))["epoch"]
        reserve = ReservationRequest("all-risk", "other-task", "openrouter", FIXTURE_MODEL, "9" * 64, 0, 29)
        self.governor.reserve(self.principal(Capability.COMMIT), reserve, epoch)
        with self.assertRaisesRegex(ValueError, "BUDGET_EXCEEDED"):
            self.approve(plan)
        self.assertEqual(self.calls, [])

    def test_stop_at_critic_holds_uncertain_stage_and_retires_worker(self):
        self.fault = "stop"
        self.approve(self.plan())
        self.assertTrue(self.entered.wait(5))
        self.request("stop", {"task_id": self.task.task_id})
        self.release.set()
        receipt = self.result()["proof"]["receipt"]
        self.assertEqual((receipt["status"], receipt["verdict"], len(self.calls)), ("CANCELLED", None, 2))
        self.assertEqual(receipt["budget"]["settlement"], "HELD")
        self.assertFalse(self.tasks.lifecycle_snapshot().work)

    def test_candidate_drift_at_final_post_boundary_rejects_stage(self):
        self.fault = "before_post"
        self.approve(self.plan())
        self.assertTrue(self.entered.wait(5))
        (self.path / "src/textutil.py").write_text("def slug(text):\n    return text\n")
        self.release.set()
        view = self.result()
        receipt = view["proof"]["receipt"]
        self.assertEqual((view["status"], view["verdict"]), ("INVALIDATED", None))
        self.assertEqual((receipt["status"], receipt["generation_requests"], len(self.calls)), ("FAILED", 1, 1))
        self.assertEqual(receipt["budget"]["settlement"], "SETTLED")

    def test_stop_at_final_post_boundary_preserves_only_observed_stage(self):
        self.fault = "before_post"
        self.approve(self.plan())
        self.assertTrue(self.entered.wait(5))
        self.request("stop", {"task_id": self.task.task_id})
        self.release.set()
        receipt = self.result()["proof"]["receipt"]
        self.assertEqual((receipt["status"], receipt["verdict"], len(self.calls)), ("CANCELLED", None, 1))
        self.assertEqual((receipt["generation_requests"], receipt["budget"]["settlement"]), (1, "SETTLED"))

    def test_ambiguous_response_retains_liability_and_never_resends(self):
        self.fault = "ambiguous"
        self.approve(self.plan())
        receipt = self.result()["proof"]["receipt"]
        self.assertEqual(receipt["budget"]["settlement"], "HELD")
        read = self.principal(Capability.READ)
        self.assertEqual(self.governor.inspect(read)["reservations"][receipt["budget"]["reservation"]]["state"], "UNKNOWN")
        self.assertEqual((len(receipt["stage_requests"]), len(receipt["stage_receipts"])), (2, 1))
        with self.assertRaisesRegex(ValueError, "UNRESOLVED_INTENT"):
            self.tasks.cpl.verified_artifact(read, **self.payload)
        self.tasks.close()
        self.service.close()
        recovered = CriticalPromptLoopService(self.manager, self.root / "trace")
        self.addCleanup(recovered.close)
        self.tasks = CoreCodingTasks(self.journal, self.capsules, run_principal=self.principal(Capability.COMMIT),
            run_factory=self.tasks.run_factory, cpl_binding=replace(self.binding, service=recovered))
        self.runtime = create_runtime(inspection_only=True, coding_tasks=self.tasks)
        self.addCleanup(self.runtime.close)
        self.assertEqual(self.result()["proof"]["receipt"], receipt)
        with self.assertRaisesRegex(ValueError, "REPLAY_DENIED"):
            self.approve(self.plan())
        self.assertEqual(len(self.calls), 2)

    def test_live_binding_and_publisher_cannot_be_released_by_fixture_approval(self):
        plan = self.plan()
        with patch.object(self.service, "scope", "LIVE"):
            with self.assertRaisesRegex(ValueError, "OPENROUTER_LIVE_HELD"):
                self.approve(plan)
        with self.assertRaisesRegex(ValueError, "PUBLICATION_UNBOUND"):
            CoreCodingTasks(self.journal, self.capsules, effect_factory=lambda *_: self.fail(), cpl_binding=self.binding)
        self.assertEqual(self.calls, [])
