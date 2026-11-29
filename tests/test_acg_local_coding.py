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

    def binding(self, *, selected_by=None, **changes):
        policy = {**self.policy, **changes}
        return CodingBackendBindingV1(
            {
                "schema": "aioa.coding-backend-binding.v1",
                "selection": self.profile.to_dict(),
                "selection_digest": self.profile.selection_digest,
                "task_digest": self.task.digest,
                "run_policy": policy,
                "run_policy_digest": canonical_sha256(policy),
                "selected_by_session_digest": selected_by or "e" * 64,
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
        case, worker = self.loopback(advisory)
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

    def test_oversized_context_is_a_definite_denial_before_sanitization(self):
        from unittest.mock import patch

        from runtime.mission.worker import WorkerError

        _, observation = self.baseline()
        source = b"# ordinary source comments\n" * 900
        snapshot = replace(self.snapshot, files=(("src/count.py", source),))
        with (patch("runtime.mission.coding_advice.sanitize_original_prompt") as sanitizer,
              self.assertRaisesRegex(WorkerError, "^CODING_MODEL_CONTEXT_BOUND$")):
            CodingAdviceContext.from_observation(
                self.task, self.binding(), snapshot, self.recipe, observation, None, 0,
            )
        sanitizer.assert_not_called()

    def test_prompt_preserves_unicode_source_and_repair_text(self):
        _, observation = self.baseline()
        original = 'def twice(n):\n    return "e\u0301\u200d"\n'
        revised = 'def twice(n):\n    return "a\u0301\u200c"\n'
        snapshot = replace(self.snapshot, files=(("src/count.py", original.encode()),))
        prior = CandidatePatch((CandidateFile("src/count.py", revised),))
        for attempt, candidate, expected in ((0, None, original), (1, prior, revised)):
            with self.subTest(attempt=attempt):
                context = CodingAdviceContext.from_observation(
                    self.task, self.binding(), snapshot, self.recipe, observation, candidate, attempt
                )
                material = context.prompt().split("[BEGIN_UNTRUSTED_USER_PROMPT]\n", 1)[1]
                payload = json.loads(material.split("\n[END_UNTRUSTED_USER_PROMPT]", 1)[0])
                self.assertEqual(payload["source_files"]["src/count.py"], expected)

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

    def model_intake(self):
        from test_nz13_coding_backend_binding import CodingBackendBindingTests

        from runtime.mission.coding_tasks import CoreCodingTasks
        from runtime.providers.coding_contracts import CodingBackendRegistry

        case = CodingBackendBindingTests(
            "test_exact_idempotence_preserves_record_revision_time_and_digest"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        source, capsule = case.owner.source
        profile = selected_profile(
            {"source_sha": source, "capsule_digest": capsule}, "a" * 32, 1,
            {"account_evidence_sha256": "c" * 64, "reviewed_at": self.now - 5,
             "input_nano_per_token": 60, "output_nano_per_token": 240},
        )
        controller = CoreCodingTasks(
            case.journal, case.capsules, coding_access=case.owner.foundation.access,
            coding_backend_registry=CodingBackendRegistry((profile,)), run_factory=case.factory,
            run_principal=case.owner_commit,
        )
        self.addCleanup(controller.close)
        return case, controller, profile

    def test_impossible_model_budget_is_denied_before_binding(self):
        case, controller, profile = self.model_intake()
        choice = case.choice(profile)
        bounded = replace(case.task, task_id="bounded-model-task", max_output_tokens=256)
        controller.request(case.owner_manage, "create_task", {"task": bounded.to_dict()})
        for task, cost in ((case.task, MAX_COST_NANO), (bounded, MAX_COST_NANO - 1)):
            with self.subTest(task=task.task_id), self.assertRaisesRegex(ValueError, "CODING_MODEL_BUDGET_DENIED"):
                controller.bind_coding_backend(
                    case.owner_manage, task.task_id, choice,
                    case.policy(profile, task, max_total_cost_nano_usd=cost),
                )
            self.assertIsNone(controller.read_coding_backend(case.owner_read, task.task_id))
        accepted = controller.bind_coding_backend(
            case.owner_manage, bounded.task_id, choice,
            case.policy(profile, bounded, max_total_cost_nano_usd=MAX_COST_NANO),
        )
        self.assertEqual(accepted, controller.read_coding_backend(case.owner_read, bounded.task_id))
        self.assertEqual(case.factory.calls, 0)

    def test_queued_task_policy_expiry_retires_unstarted_slot(self):
        from unittest.mock import patch

        from runtime.mission.coding_tasks import CodingModelAdmissionDenied, _require_selected_policy_fit

        case, controller, profile = self.model_intake()
        task = replace(case.task, task_id="expires-before-claim", max_output_tokens=256)
        controller.request(case.owner_manage, "create_task", {"task": task.to_dict()})
        binding = controller.bind_coding_backend(case.owner_manage, task.task_id, case.choice(profile),
            case.policy(profile, task, max_total_cost_nano_usd=MAX_COST_NANO)).to_dict()
        policy, selection = binding['run_policy'], binding['selection']
        checks = iter((policy['issued_at'] + 1, policy['expires_at']))

        def preflight(tx, task_id):
            self.assertEqual(task_id, task.task_id)
            _require_selected_policy_fit(task, selection, policy, next(checks))
            return task

        with (patch.object(controller, '_require_runnable_task', side_effect=preflight),
              self.assertRaisesRegex(CodingModelAdmissionDenied, '^CODING_MODEL_POLICY_EXPIRED$')):
            controller.request(case.owner_manage, 'start', {'task_id': task.task_id})
        view = controller.request(case.owner_read, 'read_status', {'task_id': task.task_id})
        self.assertEqual(view['state'], 'QUEUED')
        self.assertFalse(controller.lifecycle_snapshot().work)
        self.assertEqual(case.factory.calls, 0)

    def test_selected_native_admission_invalidation_interrupts_original_token(self):
        from types import SimpleNamespace

        from runtime.meta_hackathon.native_authority import NativeLifecycle, NativePhase

        lifecycle = NativeLifecycle(SimpleNamespace(runner=SimpleNamespace(), spec=SimpleNamespace(selected_coding=True)))
        selected, legacy = CancellationToken(), CancellationToken()
        lifecycle._phase = NativePhase.ACTIVE
        lifecycle._handles = {
            'coding': SimpleNamespace(role='CODING_WORKER', cancel=selected),
            'legacy': SimpleNamespace(role='LEGACY_MISSION', cancel=legacy),
        }
        lifecycle.invalidate_admission()
        self.assertEqual(lifecycle.phase, NativePhase.FENCED)
        self.assertTrue(selected.cancelled)
        self.assertFalse(legacy.cancelled)

    def test_model_receipts_expose_original_signed_review_and_validated_counts(self):
        from runtime.core_admission import Capability
        from runtime.memory_patch.audit import append_domain_event
        from runtime.memory_patch.persistence.idempotency import OperationBinding
        from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
        from runtime.mission.patch_capsule import KIND, ExecutionCapsule

        case, controller, profile = self.model_intake()
        task = replace(case.task, task_id="model-evidence-task", max_output_tokens=256)
        controller.request(case.owner_manage, "create_task", {"task": task.to_dict()})
        controller.bind_coding_backend(case.owner_manage, task.task_id, case.choice(profile),
                                       case.policy(profile, task, max_total_cost_nano_usd=MAX_COST_NANO))
        source = case.owner.foundation.spec.project_source
        scope = case.journal.ledger.scope
        warrants = tuple('sha256:' + char * 64 for char in '123')
        receipts = tuple(char * 64 for char in '456')
        stamp = int(time.time())
        capsule = ExecutionCapsule(
            task.task_id, task.run_id, task.workspace_id, task.repository_id, 'fixture-worker',
            task.source_base_sha, source.base_tree_sha256, 'd' * 64, task.digest,
            'e' * 64, 'f' * 64, 'a' * 64, canonical_sha256(scope), warrants, receipts,
            stamp, stamp + 60, 'sha256:' + 'b' * 64, 'fixture-target',
        )
        receipt = {'schema': 'aioa.patch-review-receipt.v1', 'state': 'REVIEW_REQUIRED',
                   'capsule': capsule.payload(), 'capsule_digest': capsule.digest, 'authority': 'NONE'}
        signed = {'receipt': receipt, 'signature': case.owner.identity.sign(receipt),
                  'signer_spki': case.owner.identity.spki}

        def seed(tx):
            def add(data, warrant, label):
                key = canonical_sha256([data['schema'], warrant])
                row = StoredRecord(RecordKind.OPERATION, key, scope, 1, data)
                tx.insert(row)
                binding = OperationBinding.bind('validation-' + key, label, {'record_digest': row.payload_digest})
                append_domain_event(tx, binding, event_id='validation-audit-' + key, proof_id='validation-proof-' + key,
                                    resource_id=key, before=None, after=data['status'], content_digest=row.payload_digest,
                                    at=case.journal.ledger.clock())

            baseline_warrant = 'sha256:' + '9' * 64
            add({'schema': 'aioa.coding-source-test.v1', 'task_digest': task.digest, 'source_sha': task.source_base_sha,
                 'status': 'FAIL', 'tests_run': 2, 'evidence': 'c' * 64, 'warrant': baseline_warrant},
                baseline_warrant, 'CODING_SOURCE_TEST')
            for index, (stage, warrant, evidence) in enumerate(zip(TEST_STAGES, warrants, receipts, strict=True), 1):
                add({'schema': 'aioa.trusted-validation.v1', 'stage': stage, 'status': 'PASS', 'exit_code': 0,
                     'warrant_digest': warrant, 'evidence_digest': evidence, 'profile_digest': capsule.test_profile_digest,
                     'patchset_sha256': capsule.patchset_sha256, 'source_base_sha': task.source_base_sha, 'test_count': index},
                    warrant, 'TRUSTED_TEST_REPORT')
            tx.insert(StoredRecord(RecordKind.OPERATION, canonical_sha256([KIND, capsule.digest]), scope, 1, signed))

        case.journal._run(case.owner_commit, Capability.COMMIT, seed)
        controller.attach_review(case.owner_commit, task.task_id, capsule.digest)
        view = controller.request(case.owner_read, "get_receipts", {"task_id": task.task_id})
        self.assertEqual(view['patch_review'], signed)
        self.assertEqual(view['baseline_test'], {'tests_run': 2, 'status': 'FAIL', 'evidence': 'c' * 64})
        self.assertEqual([entry['tests_run'] for entry in view['validation_tests']], [1, 2, 3])
        self.assertFalse(view['effects_registered'])

    def test_plaintext_fixture_cli_has_no_native_model_action(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        from runtime.mission.coding_tasks import run_coding_http_cli

        with patch("runtime.mission.coding_tasks.coding_http_request", return_value={}) as transport:
            with redirect_stdout(StringIO()):
                status = run_coding_http_cli([
                    "review_model", "--payload", '{"task_id":"model-task"}',
                    "--connection-file", str(self.root / "connection.json"),
                ])
        self.assertEqual(status, 5)
        transport.assert_not_called()

    def test_definite_model_start_denial_has_no_retry_or_unknown_outcome(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        from runtime.mission.worker import WorkerError

        host = SimpleNamespace(foundation=SimpleNamespace(lifecycle=SimpleNamespace(require_execution=lambda: None)))
        worker = SelectedCodingWorker(host, self.task, self.binding(), CancellationToken())
        session = object()
        start = Mock(side_effect=WorkerError("WORKER_START_DENIED"))
        worker.current = SimpleNamespace(
            worker=SimpleNamespace(start=start, mailbox=SimpleNamespace(session=session)),
            review={"expires_at": self.now + 60}, approved=True, dispatched=False,
        )
        with self.assertRaisesRegex(WorkerError, "^CODING_MODEL_START_DENIED$"):
            worker.poll(session)
        self.assertFalse(worker.current.dispatched)
        with self.assertRaisesRegex(WorkerError, "STOPPED"):
            worker.poll(session)
        start.assert_called_once_with(self.task)

    def test_transport_holds_post_guard_only_during_send(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import Mock, patch

        from runtime.providers.exact import ExactCallError, ExactRequest, generate_http_exact
        from runtime.providers.messages import ChatMessage

        order = []

        @contextmanager
        def release_guard(_body):
            order.append("enter")
            try:
                yield
            finally:
                order.append("exit")

        def read_response():
            order.append("response")
            raise OSError("test response unavailable")

        connection = Mock(sock=None)
        connection.request.side_effect = lambda *args: order.append("write")
        connection.getresponse.side_effect = read_response
        transport = SimpleNamespace(provider="nebius", model=self.profile.to_dict()["model_id"],
                                    base_url="http://127.0.0.1:8765/v1", api_key="TEST_ONLY")
        request = ExactRequest(transport.provider, transport.model, (ChatMessage("user", "test"),),
                               16, transport_scope="TEST")
        with (patch("runtime.providers.exact.http.client.HTTPConnection", return_value=connection),
              self.assertRaisesRegex(ExactCallError, "TRANSPORT_ERROR")):
            generate_http_exact(transport, request, CancellationToken(), time.monotonic() + 5,
                                fixture=True, before_send=release_guard)
        self.assertEqual(order, ["enter", "write", "exit", "response"])

    def test_paid_start_requires_the_original_uncancelled_controller_slot(self):
        import threading
        from contextlib import nullcontext
        from types import SimpleNamespace
        from unittest.mock import Mock

        from runtime.mission.worker import WorkerError

        for stopped in (False, True):
            with self.subTest(stopped=stopped):
                cancel = CancellationToken()
                handle = SimpleNamespace(cancel=cancel)
                controller = SimpleNamespace(_active_lock=threading.RLock(), closed=False,
                    _active={self.task.task_id: {'native_handle': handle, 'cancel': cancel,
                                               'thread': threading.current_thread()}})
                session = object()
                journal = Mock()

                def acknowledge(*args):
                    self.assertTrue(controller._active_lock._is_owned())
                    return {'worker_step_now': True}

                journal.start_paid_worker.side_effect = acknowledge
                worker = QualifiedModelWorker.__new__(QualifiedModelWorker)
                worker._lock = threading.RLock()
                worker._started = worker._closed = worker._released = False
                worker._bound = (journal, object(), SimpleNamespace(lease_epoch=1), object())
                worker._live_host = SimpleNamespace(coding_tasks=controller)
                worker.scope = 'LIVE'
                worker.coding_context = object()
                worker.mailbox = SimpleNamespace(task=self.task, session=session)
                worker._check_time = Mock()
                worker._qualified_host = Mock()
                worker._call_scope = lambda value: nullcontext(handle)
                worker.gate = Mock()
                worker.operation = Mock(return_value={})
                if stopped:
                    cancel.cancel()
                    with self.assertRaisesRegex(WorkerError, '^CODING_MODEL_START_FENCED$'):
                        worker.start(self.task)
                    journal.start_paid_worker.assert_not_called()
                else:
                    self.assertIs(worker.start(self.task), session)
                    journal.start_paid_worker.assert_called_once()

    def test_selected_model_cannot_prepare_a_git_effect_even_with_a_port(self):
        from types import SimpleNamespace

        from runtime.meta_hackathon.native_coding import NativeCodingHost
        from runtime.mission.warrant import WarrantError

        host = NativeCodingHost.__new__(NativeCodingHost)
        host.spec = SimpleNamespace(selected_coding=True)
        host.qualification_port = object()
        with self.assertRaisesRegex(WarrantError, '^CODING_MODEL_ONLY$'):
            host.local_git_binding(self.task.task_id, 'a' * 64)

    def test_unreadable_billing_is_definite_before_provider_preparation(self):
        import sqlite3
        from types import SimpleNamespace
        from unittest.mock import patch

        from runtime.mission.worker import WorkerError

        _, observation = self.baseline()
        host = SimpleNamespace(
            owner=SimpleNamespace(root=self.root),
            foundation=SimpleNamespace(
                lifecycle=SimpleNamespace(require_execution=lambda: None)
            ),
            source_snapshot=self.snapshot,
            profile=self.recipe,
            project_probe=lambda: None,
            test_source=lambda task, cancel: observation,
        )
        worker = SelectedCodingWorker(host, self.task, self.binding(), CancellationToken())
        with patch("runtime.meta_hackathon.selected_coding.read_nebius_api_key", return_value="TEST_ONLY"):
            with self.assertRaisesRegex(WorkerError, "^WORKER_ACCOUNT_REVIEW_REQUIRED$"):
                worker.start(self.task)
        self.assertIsNone(worker.current)
        self.assertEqual(worker.attempt, 0)

        from runtime.providers.live_gate import LiveCallBlocked

        billing = {"account_evidence_sha256": "c" * 64, "input_nano_per_token": 60,
                   "output_nano_per_token": 240, "reviewed_at": self.now - 5}
        for error in (LiveCallBlocked("TEST_ONLY"), sqlite3.OperationalError("TEST_ONLY")):
            with (self.subTest(error=type(error).__name__),
                  patch("runtime.meta_hackathon.selected_coding.read_nebius_api_key", return_value="TEST_ONLY"),
                  patch("runtime.meta_hackathon.selected_coding._billing", return_value=billing),
                  patch("runtime.meta_hackathon.selected_coding.one_call_gate", side_effect=error),
                  self.assertRaisesRegex(WorkerError, "^CODING_MODEL_LOCAL_EVIDENCE_REQUIRED$")):
                worker.start(self.task)
        self.assertIsNone(worker.current)

    def test_exact_approval_and_test_transport_cannot_settle_a_live_turn(self):
        """Exercise the selected supervisor while confining all HTTP to a test listener."""
        from contextlib import nullcontext
        from types import SimpleNamespace
        from unittest.mock import patch

        from cryptography.hazmat.primitives.asymmetric import ec
        from test_qualified_model_worker import QualifiedWorkerTests

        from runtime.core_admission import Capability
        from runtime.meta_hackathon import selected_coding
        from runtime.mission.worker import WorkerOutcomeUnknown
        from runtime.mobile_gateway.wire import Identity

        _, observation = self.baseline()
        case = QualifiedWorkerTests(
            "test_one_post_yields_inert_advice_and_separate_usage"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        fx = case.fx
        fx.gov.start_epoch(fx.p(Capability.MANAGE))
        foundation = SimpleNamespace(
            governor=fx.gov,
            core=fx.core,
            ledger=fx.ledger,
            intent_journal=fx.journal,
            lifecycle=SimpleNamespace(require_execution=lambda: None),
        )
        instance = SimpleNamespace(
            source=("a" * 40, "b" * 64),
            instance_id=fx.p().actor_session_id,
            ledger=fx.ledger,
            missions=SimpleNamespace(scope=fx.ledger.scope),
            _auth_deadline=time.monotonic() + 300,
            _require_qualified_operator=lambda: None,
            identity=Identity(ec.generate_private_key(ec.SECP256R1())),
        )
        host = SimpleNamespace(
            owner=instance,
            foundation=foundation,
            spec=SimpleNamespace(digest="f" * 64),
            source_snapshot=self.snapshot,
            profile=self.recipe,
            project_probe=lambda: None,
            test_source=lambda task, cancel: observation,
            authority=lambda purpose: nullcontext(fx.p(purpose)),
        )
        sw = SelectedCodingWorker(
            host,
            self.task,
            self.binding(selected_by=canonical_sha256(fx.p().actor_session_id)),
            CancellationToken(),
        )
        self.addCleanup(sw.close)
        port = int(case.worker.connection.base_url.split(":")[-1].split("/")[0])

        def offline_worker(task, *, api_key, **pins):
            case.worker = QualifiedModelWorker.loopback(task, port=port, **pins)
            return case.worker

        billing = {
            "account_evidence_sha256": "c" * 64,
            "input_nano_per_token": 60,
            "output_nano_per_token": 240,
            "reviewed_at": self.now - 5,
        }
        with (
            patch.object(selected_coding, "read_nebius_api_key", return_value=""),
            self.assertRaisesRegex(ValueError, "PROVIDER_HANDLE_UNAVAILABLE"),
        ):
            sw.start(self.task)
        with (
            patch.object(selected_coding, "read_nebius_api_key", return_value="TEST_ONLY"),
            patch.object(selected_coding, "_billing", return_value=billing),
            patch.object(
                selected_coding,
                "one_call_gate",
                return_value=(case.gate, None, "b" * 64),
            ),
            patch.object(QualifiedModelWorker, "live", side_effect=offline_worker),
        ):
            session = sw.start(self.task)
            review = sw.review()
            self.assertEqual(
                review["review_digest"], canonical_sha256(review["review"])
            )
            self.assertEqual(review["review"]["local_git_port"], "UNBOUND")
            self.assertEqual(sw.poll(session), ())
            with self.assertRaisesRegex(ValueError, "EXACT_REVIEW_REQUIRED"):
                sw.approve(fx.p(Capability.OWNER_APPROVAL), "0" * 64)
            with self.assertRaises(ValueError):
                sw.approve(fx.p(Capability.READ), review["review_digest"])
            self.assertEqual(case.calls, [])
            sw.approve(fx.p(Capability.OWNER_APPROVAL), review["review_digest"])
            with self.assertRaisesRegex(ValueError, "EXACT_REVIEW_REQUIRED"):
                sw.approve(fx.p(Capability.OWNER_APPROVAL), review["review_digest"])

            def read_turn(tx):
                return selected_coding.retained_model_turn(
                    tx, fx.journal, instance.identity, self.task, sw.binding, 0
                )

            approved = fx.journal._run(
                fx.p(Capability.READ), Capability.READ, read_turn
            )
            self.assertEqual(
                (approved["state"], approved["review_digest"], approved["readback"]),
                ("OWNER_APPROVED", review["review_digest"], None),
            )
            for _ in range(2):
                with self.assertRaises(WorkerOutcomeUnknown):
                    sw.poll(session)
            self.assertEqual(len(case.calls), 1)
            self.assertEqual(
                sw.current.worker.provider_receipt["receipt"]["scope"], "TEST"
            )
            self.assertIsNone(sw.previous)
            self.assertFalse(sw.current.settled)
            held = fx.journal._run(fx.p(Capability.READ), Capability.READ, read_turn)
            self.assertEqual(
                (held["state"], held["readback"]), ("STARTED_OUTCOME_UNKNOWN", None)
            )

    def test_credentials_in_decoded_proposals_are_rejected_and_deletions_are_valid(
        self,
    ):
        from runtime.mission.qualified_worker import _check_candidate_key

        sentinel = "private-fixture-handle"
        _check_candidate_key(
            CandidatePatch((CandidateFile("src/count.py", None),)), sentinel
        )
        for item in (
            CandidateFile("src/" + sentinel, None),
            CandidateFile("src/count.py", "return " + sentinel),
        ):
            with (
                self.subTest(path=item.path),
                self.assertRaisesRegex(ValueError, "CREDENTIAL_IN_RESPONSE"),
            ):
                _check_candidate_key(CandidatePatch((item,)), sentinel)

    def loopback(self, advisory):
        from test_qualified_model_worker import QualifiedWorkerTests

        from runtime.mission.qualified_worker import worker_lease_digest
        from runtime.mission.warrant import approval_digest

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
        return case, worker

    def test_complete_truncation_retains_usage_without_a_patch_or_retry(self):
        _, obs = self.baseline()
        advisory = CodingAdviceContext.from_observation(
            self.task, self.binding(), self.snapshot, self.recipe, obs, None, 0
        )
        for mode in ("length", "length_inconsistent"):
            with self.subTest(mode=mode):
                fixture, worker = self.loopback(advisory)
                fixture.response = mode
                session = worker.start(self.task)
                worker.poll(session)
                worker.poll(session)
                self.assertEqual(len(fixture.calls), 1)
                if mode == "length":
                    receipt = worker.provider_receipt["receipt"]
                    self.assertIsNone(receipt["candidate_digest"])
                    self.assertEqual(
                        (
                            receipt["finish_reason"],
                            receipt["usage"]["total_tokens"],
                            worker.result(session).status,
                        ),
                        ("length", 180, "FAILED"),
                    )
                else:
                    self.assertIsNone(worker.provider_receipt)
                    self.assertEqual(worker.result(session).status, "UNKNOWN")

    def test_native_binding_publishes_with_the_same_captured_principal_in_sql(self):
        from test_nz13_coding_backend_binding import CodingBackendBindingTests

        from runtime.mission.coding_tasks import CoreCodingTasks

        case = CodingBackendBindingTests(
            "test_exact_idempotence_preserves_record_revision_time_and_digest"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        access = case.owner.foundation.access
        controller = CoreCodingTasks(
            case.journal,
            case.capsules,
            native_access=access,
            coding_access=access,
            coding_backend_registry=case.registry,
            run_factory=case.factory,
        )
        self.addCleanup(controller.close)
        args = (
            case.owner_manage,
            case.task.task_id,
            case.choice(case.profiles[0]),
            case.policy(),
        )
        bound = controller.bind_coding_backend(*args)
        self.assertEqual(
            bound.digest,
            controller.read_coding_backend(case.owner_read, case.task.task_id).digest,
        )
        self.assertEqual(controller.bind_coding_backend(*args), bound)
        self.assertEqual(case.factory.calls, 0)
        self.assertEqual(access._originals, {})

        import threading

        from runtime.core_admission import Capability

        locked, release = threading.Event(), threading.Event()

        def concurrent_status():
            with controller._active_lock:
                locked.set()
                release.wait(2)

        holder = threading.Thread(target=concurrent_status)
        holder.start()
        try:
            self.assertTrue(locked.wait(1))
            with self.assertRaisesRegex(ValueError, "CODING_MODEL_RECOVERY_BUSY"):
                controller.request(
                    case.owner.core.local_operator(Capability.COMMIT),
                    "reconcile_model",
                    {"task_id": case.task.task_id, "attempt": 0},
                )
        finally:
            release.set()
            holder.join(3)

    def test_cold_readback_settles_only_signed_terminal_records_once(self):
        """Synthetic signed journal fixture. No worker transport or Git effect is invoked."""
        from types import SimpleNamespace

        from cryptography.hazmat.primitives.asymmetric import ec
        from test_qualified_model_worker import QualifiedWorkerTests

        from runtime.core_admission import Capability
        from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
        from runtime.meta_hackathon import selected_coding as selected
        from runtime.mission.governor import ReservationRequest
        from runtime.mobile_gateway.wire import Identity

        case = QualifiedWorkerTests(
            "test_one_post_yields_inert_advice_and_separate_usage"
        )
        self.addCleanup(case.doCleanups)
        case.setUp()
        fx = case.fx
        fx.gov.start_epoch(fx.p(Capability.MANAGE))
        principal = fx.p()
        identity = Identity(ec.generate_private_key(ec.SECP256R1()))
        binding = self.binding(selected_by=canonical_sha256(principal.actor_session_id))
        call_id = selected._call_id(self.task, binding, 0)
        task = self.task
        operation = case.worker.operation(principal, 1)
        payload = operation["payload"]
        payload.update(
            scope="LIVE",
            endpoint=selected.BASE_URL + "/chat/completions",
            repository_id=task.repository_id,
            workspace_id=task.workspace_id,
            source_sha=task.source_base_sha,
            task_id=task.task_id,
            task_digest=task.digest,
            deadline_at=task.deadline_at,
        )
        operation["target_fingerprint"] = "sha256:" + canonical_sha256(payload)
        host = SimpleNamespace(
            ledger=fx.ledger,
            missions=SimpleNamespace(scope=fx.ledger.scope),
            _auth_deadline=time.monotonic() + 200,
        )
        refs = {
            "binding": binding.digest,
            "observation": "2" * 64,
            "suite": "3" * 64,
            "workspace": "4" * 64,
            "recipe": "5" * 64,
            "billing": "6" * 64,
        }
        warrant = selected._warrant(
            host,
            task,
            operation,
            1,
            refs,
            call_id=call_id,
            nonce=canonical_sha256(["coding-turn", call_id])[:32],
        )
        reserve = ReservationRequest(
            warrant.money_reservation_id,
            task.task_id,
            "nebius",
            selected.MODEL,
            canonical_sha256(operation),
            MAX_COST_NANO,
            1,
        )
        release = {
            "schema": "aioa.worker-owner-release.v1",
            "warrant_digest": warrant.digest(),
            "operation": operation,
            "reservation_digest": canonical_sha256(reserve),
        }
        approval = {
            "schema": "aioa.coding-model-approval.v1",
            "attempt": 0,
            "task_digest": task.digest,
            "binding_digest": binding.digest,
            "test_observation": refs["observation"],
            "billing": refs["billing"],
            "source_snapshot": refs["workspace"],
            "composition": "8" * 64,
            "git_port": "UNBOUND",
            "review_digest": "7" * 64,
            "release": release,
            "warrant": warrant.to_dict(),
        }

        def record(kind, key, field, value):
            return StoredRecord(
                kind,
                key,
                fx.ledger.scope,
                1,
                {field: value, "signature": identity.sign(value)},
            )

        def approve(tx):
            fx.ledger.approve_in_transaction(tx, warrant)
            tx.insert(
                record(
                    RecordKind.APPROVAL,
                    "coding-approval-" + call_id,
                    "approval",
                    approval,
                )
            )

        fx.ledger._run(
            fx.p(Capability.OWNER_APPROVAL), Capability.OWNER_APPROVAL, approve
        )

        def view(settle=False, purpose=Capability.READ):
            return fx.journal._run(
                fx.p(purpose),
                purpose,
                lambda tx: selected.retained_model_turn(
                    tx, fx.journal, identity, task, binding, 0, settle=settle
                ),
            )

        self.assertEqual(view()["state"], "OWNER_APPROVED")
        fx.journal.start_paid_worker(principal, warrant, operation, reserve)
        ref = canonical_sha256(warrant.digest())
        self.assertEqual(
            view(True, Capability.COMMIT)["state"], "STARTED_OUTCOME_UNKNOWN"
        )
        fx.journal._run(
            principal,
            Capability.COMMIT,
            lambda tx: tx.insert(
                record(RecordKind.RECEIPT, "worker-release-" + ref, "proof", release)
            ),
        )
        self.assertEqual(
            view(True, Capability.COMMIT)["state"], "STARTED_OUTCOME_UNKNOWN"
        )
        receipt = {
            "schema": "aioa.qualified-worker-observation.v1",
            "authority": "NONE",
            "scope": "LIVE",
            "task_digest": task.digest,
            "worker_session_id": payload["worker_session_id"],
            "model": selected.MODEL,
            "request_id_sha256": "9" * 64,
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 80,
                "total_tokens": 180,
            },
            "candidate_digest": None,
            "mailbox_status": "FAILED",
            "finish_reason": "length",
            "permit_digest": payload["permit_digest"],
            "warrant_digest": warrant.digest(),
            "operation_hash": warrant.operation_hash,
            "reservation_digest": canonical_sha256(reserve),
        }
        fx.journal._run(
            principal,
            Capability.COMMIT,
            lambda tx: tx.insert(
                record(RecordKind.RECEIPT, "worker-" + ref, "receipt", receipt)
            ),
        )
        self.assertEqual(view()["state"], "RECEIPT_AWAITING_RECONCILIATION")
        self.assertEqual(
            fx.gov.inspect(fx.p(Capability.READ))["reservations"][reserve.request_id][
                "state"
            ],
            "UNKNOWN",
        )
        with self.assertRaises(ValueError):
            view(True, Capability.READ)
        # The original epoch remains in the consumed intent, while cold settlement runs on a new epoch.
        fx.gov.start_epoch(fx.p(Capability.MANAGE))
        settled = view(True, Capability.COMMIT)
        self.assertEqual(settled["state"], "SETTLED")
        proof = settled["readback"]["proof"]
        self.assertEqual(
            (
                proof["mailbox_status"],
                proof["usage"]["total_tokens"],
                proof["estimated_nano_usd"],
                proof["candidate"],
            ),
            ("FAILED", 180, 25200, None),
        )
        from runtime.mobile_gateway.wire import verify

        verify(
            identity.spki,
            settled["owner_approval"]["signature"],
            settled["owner_approval"]["approval"],
        )
        verify(
            identity.spki,
            settled["signed_release"]["signature"],
            settled["signed_release"]["proof"],
        )
        self.assertEqual(
            settled["warrant_witness"]["payload"]["warrant_digest"], warrant.digest()
        )
        self.assertEqual(view(), settled)
        self.assertEqual(view(True, Capability.COMMIT), settled)
        self.assertEqual(case.calls, [])

    def test_stop_while_model_holds_its_lock_returns_without_waiting_for_core(self):
        """A STOP thread may own the Core sequencer that a worker is waiting to acquire."""
        import threading
        from types import SimpleNamespace

        from runtime.mission.worker import WorkerOutcomeUnknown

        cancel = CancellationToken()
        worker = SelectedCodingWorker(None, self.task, self.binding(), cancel)
        session = object()
        worker.current = SimpleNamespace(
            worker=SimpleNamespace(mailbox=SimpleNamespace(session=session)),
            dispatched=True,
            settled=False,
        )
        with self.assertRaisesRegex(ValueError, "SESSION_CHANGED"):
            worker.cancel(object())
        self.assertFalse(cancel.cancelled)
        held, release, returned = (
            threading.Event(),
            threading.Event(),
            threading.Event(),
        )
        observed = []

        def holding_worker():
            with worker.lock:
                held.set()
                release.wait(3)

        def stop_owner():
            try:
                worker.cancel(session)
            except WorkerOutcomeUnknown:
                observed.append("UNKNOWN")
            finally:
                returned.set()

        holder = threading.Thread(target=holding_worker)
        holder.start()
        self.assertTrue(held.wait(1))
        stopping = threading.Thread(target=stop_owner)
        try:
            stopping.start()
            self.assertTrue(
                returned.wait(0.5),
                "STOP waited for a worker that can be waiting for this Core gate",
            )
            self.assertTrue(cancel.cancelled)
            self.assertEqual(observed, ["UNKNOWN"])
        finally:
            release.set()
            holder.join(3)
            stopping.join(3)
