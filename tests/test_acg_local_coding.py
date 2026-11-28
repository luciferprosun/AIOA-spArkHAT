"""Regression controls for the existing Core's selected-model coding path."""

import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
)
from runtime.meta_hackathon.native_authority import NativeHostCompositionConfig
from runtime.meta_hackathon.selected_coding import SelectedCodingWorker
from runtime.mission.coding_advice import (
    CodingAdviceContext,
    observed_failure,
    selected_policy,
    selected_profile,
)
from runtime.mission.git_publish import GitSourceSnapshot
from runtime.mission.project_recipe import PythonFunctionCase, PythonRepositoryRecipe
from runtime.mission.qualified_worker import MAX_COST_NANO, QualifiedModelWorker
from runtime.mission.repair import TEST_STAGES
from runtime.mission.repair_validation import pack_observed_tree
from runtime.mission.repository_worker import observe_calls
from runtime.mission.sandbox_bindings import SourceTestBinding
from runtime.mission.sandbox_contracts import PYTHON_ARGV
from runtime.mission.worker import CandidateFile, CandidatePatch, Task
from runtime.providers.coding_contracts import CodingBackendBindingV1
from runtime.providers.exact import CancellationToken


class LocalCodingTests(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.snapshot = GitSourceSnapshot(
            "arithmetic",
            "coding",
            "a" * 40,
            "b" * 40,
            (
                ("src/count.py", b"def twice(n):\n    return n\n"),
                ("tests/private.py", b"# hidden test material\n"),
            ),
        )
        self.task = Task(
            "arithmetic-task",
            "run-72",
            "coding",
            "arithmetic",
            "a" * 40,
            "Double an integer.",
            self.now + 250,
            max_output_tokens=256,
        )
        self.recipe = PythonRepositoryRecipe(
            "arithmetic",
            self.task.source_base_sha,
            ("src/count.py",),
            ("src",),
            tuple(
                (
                    stage,
                    (
                        PythonFunctionCase("positive", "count", "twice", b"[3]", b"6"),
                        PythonFunctionCase(
                            "negative", "count", "twice", b"[-2]", b"-4"
                        ),
                    ),
                )
                for stage in TEST_STAGES
            ),
            PYTHON_ARGV,
        )
        self.host_source = {"source_sha": "a" * 40, "capsule_digest": "b" * 64}
        self.profile = selected_profile(
            self.host_source,
            "1" * 32,
            1,
            {
                "account_evidence_sha256": "c" * 64,
                "reviewed_at": self.now - 5,
                "input_nano_per_token": 60,
                "output_nano_per_token": 240,
            },
        )
        self.policy = {
            "schema": "aioa.coding-run-policy.v1",
            "task_digest": self.task.digest,
            "selection_digest": self.profile.selection_digest,
            "max_model_calls": 2,
            "max_repairs": 1,
            "max_total_input_units": 4096,
            "max_total_output_tokens": 512,
            "model_risk_units": 2,
            "max_total_cost_nano_usd": 2 * MAX_COST_NANO,
            "issued_at": self.now - 2,
            "expires_at": self.now + 180,
        }

    def binding(self, **changes):
        policy = {**self.policy, **changes}
        return CodingBackendBindingV1(
            {
                "schema": "aioa.coding-backend-binding.v1",
                "selection": self.profile.to_dict(),
                "selection_digest": self.profile.selection_digest,
                "task_digest": self.task.digest,
                "run_policy": policy,
                "run_policy_digest": canonical_sha256(policy),
                "selected_by_session_digest": "e" * 64,
                "selected_at": self.now,
            }
        )

    def baseline(self):
        identity = self.snapshot.export(self.root / "export")
        marker = SourceTestBinding(self.task, identity.base_tree_sha256)
        spec = self.recipe.observation_spec(
            "FAST_TESTS",
            pack_observed_tree(self.root / "export", identity.base_tree_sha256),
            marker,
        )
        files = spec["files"]
        result = observe_calls(
            *(
                json.loads(files[n])
                for n in ("workspace.json", "imports.json", "calls.json")
            )
        )
        context = json.loads(files["context.json"])
        row = {
            "schema": "aioa.python-observation.v2",
            "stage": context["stage"],
            "profile_digest": context["profile_digest"],
            "patchset_sha256": context["patchset_sha256"],
            "results": result,
        }
        raw = canonical_json_bytes(row).decode() + "\n"
        status, code, failures = self.recipe.test_observation(raw, "FAST_TESTS", marker)
        self.assertEqual(
            (status, code, failures),
            (
                "FAIL",
                1,
                (("positive", "VALUE_MISMATCH"), ("negative", "VALUE_MISMATCH")),
            ),
        )
        return marker, observed_failure(
            self.task,
            self.recipe,
            "FAST_TESTS",
            failures,
            canonical_sha256(row),
            "sha256:" + "1" * 64,
        )

    def test_original_tree_feedback_reaches_exact_request_without_hidden_oracles(self):
        from test_qualified_model_worker import QualifiedWorkerTests
        from runtime.mission.qualified_worker import worker_lease_digest
        from runtime.mission.warrant import approval_digest

        marker, observation = self.baseline()
        advisory = CodingAdviceContext.from_observation(
            self.task, self.binding(), self.snapshot, self.recipe, observation, None, 0
        )
        self.assertIn("VALUE_MISMATCH", advisory.prompt())
        self.assertIn("def twice", advisory.prompt())
        self.assertIn("[BEGIN_UNTRUSTED_USER_PROMPT]", advisory.prompt())
        self.assertNotIn("hidden test material", advisory.prompt())
        self.assertNotIn('"expected"', advisory.prompt())
        self.assertNotIn("tests/private.py", advisory.prompt())
        with self.assertRaises(ValueError):
            self.recipe.context("FINAL_TESTS", marker)
        case = QualifiedWorkerTests(
            "test_one_post_yields_inert_advice_and_separate_usage"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        worker = QualifiedModelWorker.loopback(
            self.task,
            port=int(case.worker.connection.base_url.split(":")[-1].split("/")[0]),
            gate=case.gate,
            capsule_digest="c" * 64,
            lease_digest=worker_lease_digest(case.principal, 1),
            price_checked_at=self.now,
            coding_context=advisory,
        )
        # TEST scope exercises the original journal and HTTP loopback; no provider is contacted.
        case.worker = worker
        op = worker.operation(case.principal, 1)
        w = case.fx.warrant
        scope = replace(
            w.authority_scope,
            target_scope=op["target_fingerprint"],
            task_scope=self.task.task_id,
        )
        w = replace(
            w,
            task_id=self.task.task_id,
            operation_hash="sha256:" + canonical_sha256(op),
            authority_scope=scope,
            target_fingerprint=op["target_fingerprint"],
        )
        case.fx.warrant = replace(w, approval_digest=approval_digest(w))
        reservation = replace(
            case.request, task_id=self.task.task_id, request_digest=canonical_sha256(op)
        )
        worker.bind(case.fx.journal, case.principal, case.fx.warrant, reservation)
        case.fx.init()
        session = worker.start(self.task)
        worker.poll(session)
        worker.poll(session)
        self.assertEqual(len(case.calls), 1)
        self.assertEqual(advisory.prompt(), case.calls[0][1]["messages"][-1]["content"])
        self.assertEqual(worker.provider_receipt["receipt"]["scope"], "TEST")
        self.assertEqual(worker.result(session).candidate.files[0].path, "example.txt")
        token = worker._token
        worker.close()
        self.assertFalse(token.cancelled)
        self.assertEqual(worker.result(session).candidate.files[0].path, "example.txt")

    def test_repair_includes_previous_bytes_and_new_stage_and_refuses_escape(self):
        _, obs = self.baseline()
        candidate = CandidatePatch(
            (CandidateFile("src/count.py", "def twice(n):\n    return 0\n"),)
        )
        obs = observed_failure(
            self.task,
            self.recipe,
            "TARGETED_TESTS",
            (("negative", "ValueError"),),
            "d" * 64,
            "sha256:" + "a" * 64,
        )
        ctx = CodingAdviceContext.from_observation(
            self.task, self.binding(), self.snapshot, self.recipe, obs, candidate, 1
        )
        for detail in ("return 0", "TARGETED_TESTS", "ValueError"):
            self.assertIn(detail, ctx.prompt())
        for previous, attempt in (
            (candidate, 2),
            (CandidatePatch((CandidateFile("tests/private.py", "x=1\n"),)), 1),
        ):
            with self.subTest(attempt=attempt), self.assertRaises(ValueError):
                CodingAdviceContext.from_observation(
                    self.task,
                    self.binding(),
                    self.snapshot,
                    self.recipe,
                    obs,
                    previous,
                    attempt,
                )

    def test_expiry_budget_foreign_task_and_stop_prevent_dispatch(self):
        for changes in (
            {"max_total_cost_nano_usd": 1},
            {"max_total_input_units": 100},
            {"max_total_output_tokens": 100},
            {"model_risk_units": 1},
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(ValueError, "BUDGET_DENIED"),
            ):
                selected_policy(self.task, self.binding(**changes), now=self.now)
        with self.assertRaisesRegex(ValueError, "EXPIRED"):
            selected_policy(self.task, self.binding(), now=self.now + 181)
        with self.assertRaisesRegex(ValueError, "WORKER_NOT_READY"):
            selected_policy(
                replace(self.task, repository_id="other"), self.binding(), now=self.now
            )
        token = CancellationToken()
        worker = SelectedCodingWorker(object(), self.task, self.binding(), token)
        token.cancel()
        with self.assertRaisesRegex(ValueError, "STOPPED"):
            worker.start(self.task)
        self.assertIsNone(worker.current)

    def test_host_must_select_single_matching_profile_and_already_be_enrolled(self):
        from nz13_native_foundation_support import config_data
        from runtime.meta_hackathon.runtime_adapter import NativeMobileComposition

        body = config_data(self.root)
        body.update(
            schema="aioa.native-host-composition.v2",
            profile="OWNED_LOCAL_CODING_V1",
            coding_profiles=[self.profile.to_dict()],
        )
        spec = NativeHostCompositionConfig.from_dict(body)
        self.assertTrue(spec.selected_coding)
        with self.assertRaises(ValueError):
            NativeMobileComposition(
                self.root / "new-profile",
                origin="https://fixture.example.org",
                host_composition=spec,
            )
        from test_nz13_coding_profiles import synthetic_profile

        for profiles in (
            [],
            [synthetic_profile("CODEX").to_dict()],
            [self.profile.to_dict(), self.profile.to_dict()],
        ):
            with self.subTest(count=len(profiles)), self.assertRaises(ValueError):
                NativeHostCompositionConfig.from_dict(
                    {**body, "coding_profiles": profiles}
                )

    def test_public_binding_uses_same_core_and_denies_unavailable_worker(self):
        from main import create_runtime
        from test_nz13_coding_backend_binding import CodingBackendBindingTests

        case = CodingBackendBindingTests(
            "test_exact_idempotence_preserves_record_revision_time_and_digest"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        rt = create_runtime(
            inspection_only=True,
            coding_tasks=case.tasks,
            borrowed_admission=case.owner.core,
        )
        self.addCleanup(rt.close)
        selection = case.profiles[0]
        payload = {
            "task_id": case.task.task_id,
            "choice": case.choice(selection).to_dict(),
            "run_policy": case.policy().to_dict(),
        }
        result = rt.coding_request("bind_backend", payload, principal=case.owner_manage)
        retained = case.tasks.read_coding_backend(case.owner_read, case.task.task_id)
        self.assertEqual(result["binding_digest"], retained.digest)
        self.assertIs(rt._coding_tasks.journal.ledger.core, case.owner.core)
        with self.assertRaises(ValueError):
            rt.coding_request("bind_backend", payload, principal=case.owner_read)
        with self.assertRaisesRegex(ValueError, "CODING_MODEL_WORKER_NOT_READY"):
            rt.coding_request(
                "start", {"task_id": case.task.task_id}, principal=case.owner_manage
            )
        self.assertEqual(case.task_state(), "QUEUED")
        self.assertEqual(case.factory.calls, 0)
