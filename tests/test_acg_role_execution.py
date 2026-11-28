"""Regressions for selected-model entry to the disposable publication roles."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from runtime.core_admission import Capability
from runtime.memory_patch.audit import append_domain_event
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.meta_hackathon.selected_coding import publication_model_evidence
from runtime.mission.qualified_worker import BASE_URL, MAX_COST_NANO
from scripts.unification.native_s1.coding import OperatorPlan, task_recipe
from scripts.unification.native_s1.policy import profiles


class SelectedRoleTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.budget = {
            "max_calls": 2,
            "seconds": 180,
            "max_total_nano_usd": MAX_COST_NANO * 2,
            "max_total_input_units": 4096,
            "max_output_tokens": 128,
        }
        bundle = b"an inert input digest fixture"
        (self.dir / "initial.bundle").write_bytes(bundle)
        self.workload = {
            "schema": "aioa.acg.workload.v1",
            "source_sha": "a" * 40,
            "source_tree": "b" * 40,
            "source_bundle_sha256": hashlib.sha256(bundle).hexdigest(),
            "task": {
                "task_id": "acg-test",
                "workspace_id": "acg-space",
                "repository_id": "acg-repo",
                "run_id": "acg-run",
                "max_output_tokens": 128,
                "instruction": "Fix the fixture.",
            },
            "allowed_paths": ["src/answer.py"],
            "import_roots": ["src"],
            "cases": [
                {
                    "case_id": f"case-{i}",
                    "module": "answer",
                    "function": "f",
                    "arguments": [i],
                    "expected": i,
                }
                for i in range(3)
            ],
        }
        self.egress = {
            "schema": "aioa.acg.provider-egress.v1",
            "source_sha": "d" * 40,
            "image_sha256": "e" * 64,
            "boot_sha256": "f" * 64,
            "endpoint": BASE_URL + "/chat/completions",
            "restriction": "CORE_NEBIUS_ONLY",
        }

    def write_json(self, name, value):
        raw = json.dumps(value, sort_keys=True).encode()
        (self.dir / name).write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def load(self):
        plan = {
            "schema": "aioa.acg.operator-plan.v1",
            "budget": self.budget,
            "workload_sha256": self.write_json("workload.json", self.workload),
            "egress_sha256": self.write_json("egress.json", self.egress),
        }
        path = self.dir / "plan.json"
        digest = self.write_json(path.name, plan)
        # Real installed plans require root-owned ancestry. This test only
        # isolates validation and never invokes a role or opens any network.
        with patch(
            "scripts.unification.native_s1.coding.trusted", side_effect=Path.lstat
        ):
            return OperatorPlan.load(path, digest)

    def test_plan_binds_exact_source_cases_and_owner_budget(self):
        plan = self.load()
        task, recipe = task_recipe(plan.workload, plan.budget, now=1_000)
        self.assertEqual(task.deadline_at, 1_180)
        self.assertEqual(task.source_base_sha, recipe.source_base_sha)
        self.assertEqual([len(cases) for _, cases in recipe.stages], [3, 3, 3])
        for field, bad in (
            ("max_calls", 4),
            ("max_total_nano_usd", 0),
            ("seconds", 301),
            ("max_output_tokens", 127),
        ):
            with self.subTest(field=field):
                saved = self.budget[field]
                self.budget[field] = bad
                with self.assertRaises(ValueError):
                    self.load()
                self.budget[field] = saved
        self.egress["restriction"] = "ANY"
        with self.assertRaisesRegex(ValueError, "EXTERNAL_EGRESS_REQUIRED"):
            self.load()

    def test_unknown_source_and_task_are_denied_before_launch(self):
        self.workload["task"]["task_id"] = "historic-native69"
        with self.assertRaisesRegex(ValueError, "ACG_TASK_SCOPE"):
            self.load()
        self.workload["task"]["task_id"] = "acg-test"
        (self.dir / "initial.bundle").write_bytes(b"modified input")
        with self.assertRaisesRegex(ValueError, "ACG_INPUT_DIGEST"):
            self.load()

    def test_provider_network_rules_do_not_expand_writer_or_verifier_profile(self):
        case = ("a" * 32, "b" * 40, 1000)
        ref = "refs/heads/aioa/nz11-" + "c" * 32
        old = profiles(*case, exact_ref=ref)
        selected = profiles(*case, exact_ref=ref, selected=True)
        self.assertIn("network inet dgram,", selected["core"])
        self.assertNotIn("network inet dgram,", old["core"])
        for role in ("broker", "verifier", "sequencer"):
            self.assertEqual(old[role], selected[role])
        with self.assertRaisesRegex(ValueError, "ACG_ROLE_POLICY_SCOPE"):
            profiles(*case, exact_ref=ref, selected=True, persistent=True)

    def test_publication_checks_materialization_against_selected_settled_candidate(
        self,
    ):
        from test_acg_local_coding import LocalCodingTests
        from test_qualified_model_worker import QualifiedWorkerTests

        # A signed-terminal fixture is a narrow unit boundary. No AppArmor
        # role, live model, independent verifier or Git effect is invoked.
        case = LocalCodingTests(
            "test_host_must_select_single_matching_profile_and_already_be_enrolled"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        worker = QualifiedWorkerTests(
            "test_one_post_yields_inert_advice_and_separate_usage"
        )
        self.addCleanup(worker.doCleanups)
        worker.setUp()
        fx = worker.fx
        t = case.task
        binding = case.binding()
        capsule = SimpleNamespace(
            task_id=t.task_id,
            task_digest=t.digest,
            source_base_sha=t.source_base_sha,
            repository_id=t.repository_id,
            workspace_id=t.workspace_id,
            worker_session_id="selected-session",
            patchset_sha256="3" * 64,
            final_tree_sha256="4" * 64,
            test_profile_digest="5" * 64,
        )
        k = canonical_sha256(["aioa.materialization.v1", capsule.patchset_sha256])
        data = {
            "schema": "aioa.materialization.v1",
            "state": "MATERIALIZED",
            "task_digest": t.digest,
            "source_base_sha": t.source_base_sha,
            "worker_session_id": capsule.worker_session_id,
            "patchset_sha256": capsule.patchset_sha256,
            "final_tree_sha256": capsule.final_tree_sha256,
            "profile_digest": capsule.test_profile_digest,
            "candidate_digest": "6" * 64,
        }

        def save(tx):
            tx.insert(
                StoredRecord(
                    RecordKind.OPERATION,
                    "coding-backend-" + t.digest,
                    fx.ledger.scope,
                    1,
                    binding.to_dict(),
                )
            )
            row = StoredRecord(RecordKind.OPERATION, k, fx.ledger.scope, 1, data)
            tx.insert(row)
            op = OperationBinding.bind(
                "materialize-" + k,
                "CODING_MATERIALIZATION",
                {"record_digest": row.payload_digest},
            )
            append_domain_event(
                tx,
                op,
                event_id="materialize-audit-" + k,
                proof_id="materialize-outbox-" + k,
                resource_id=k,
                before=None,
                after="MATERIALIZED",
                content_digest=row.payload_digest,
                at=fx.ledger.clock(),
            )

        fx.journal._run(fx.p(), Capability.COMMIT, save)
        read = fx.p(Capability.READ)
        original = {
            "worker_session_id": capsule.worker_session_id,
            "mailbox_status": "SUCCEEDED",
            "candidate_digest": data["candidate_digest"],
        }

        def observe(receipt, state="SETTLED"):
            return {"state": state, "observation": {"receipt": receipt}}

        fn = lambda tx: publication_model_evidence(tx, fx.journal, object(), t, capsule)

        def verify(view):
            with patch(
                "runtime.meta_hackathon.selected_coding.retained_model_turn",
                side_effect=lambda *args: view if args[-1] == 0 else None,
            ):
                return fx.journal._run(read, Capability.READ, fn)

        proved = observe(original)
        self.assertEqual(verify(proved), proved)
        for view in (
            observe(original, "STARTED_OUTCOME_UNKNOWN"),
            observe({**original, "candidate_digest": "7" * 64}),
            observe({**original, "worker_session_id": "foreign"}),
            observe({**original, "mailbox_status": "FAILED"}),
        ):
            with (
                self.subTest(view=view),
                self.assertRaisesRegex(ValueError, "CODING_PUBLICATION_"),
            ):
                verify(view)
