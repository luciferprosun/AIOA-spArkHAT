"""Core-bound offline coding tools. Kernel acceptance is separate."""

from dataclasses import replace
import hashlib
import unittest
from unittest.mock import patch

from nz11_kernel_acceptance import fixture_core
import test_nz11_general_recipe as source_fixture

from providers.exact import ExactCallError
from runtime.core_admission import Capability
from runtime.mission.coding_tasks import CodingRun, CoreCodingTasks
from runtime.mission.patch_capsule import CorePatchCapsules
from runtime.mission.patchset import observe_source
from runtime.mission.rapid_coding import RapidCodingWorkspace
from runtime.mission.repair import SandboxedCandidateProducer
from runtime.mission.repair_validation import CoreRepositoryMaterializer, CoreSandboxValidation
from runtime.mission.worker import CandidateFile, CandidatePatch, SyntheticWorker, Task
from runtime.mobile_gateway.wire import Identity
from runtime.providers.exact import CancellationToken

from cryptography.hazmat.primitives.asymmetric import ec


def _unexpected(*_args):
    raise AssertionError("This test did not enroll sandbox preparation.")


def bound_workspace(case, fixture, root, *, prepare=_unexpected, prepare_tests=_unexpected,
                    function_profile=False, source_snapshot=None, base=None, capsules=None, tasks=None,
                    task=None):
    """Configure a trusted fixture, then bind the production TEST adapter."""
    snapshot = source_snapshot or case.source()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if base is None:
        base = root / "source"
        source = snapshot.export(base)
    else:
        source = observe_source(base, repository_id=snapshot.repository_id, workspace_id=snapshot.workspace_id,
                                source_base_sha=snapshot.source_base_sha)
    if task is None:
        task = Task(
            "rapid-task", "rapid-run", snapshot.workspace_id, snapshot.repository_id,
            snapshot.source_base_sha, "Normalize whitespace and case in the staged Python source.",
            fixture.now + 200,
        )
    profile = case.profile()
    if function_profile:
        profile = replace(profile, execution_profile="ISOLATED_PYTHON_FUNCTIONS_V1")
    fx = fixture.fx
    clock = lambda: fixture.now
    cancel = CancellationToken()
    materializer = CoreRepositoryMaterializer(
        fx.journal, prepare, profile=profile, source_snapshot=snapshot,
        source_repository=case.repo.path, base_root=base, output_root=root / "candidates", cancel=cancel,
    )
    # CodingRun carries an existing producer contract. The rapid adapter
    # consumes live draft edits via the hard-bounded mailbox.
    placeholder = CandidatePatch((CandidateFile("src/extra.py", "def new():\n    return 1\n"),))
    producer = SandboxedCandidateProducer(task, SyntheticWorker((placeholder,), clock=clock),
                                          materializer, cancel=cancel, clock=clock)
    validator = CoreSandboxValidation(
        fx.journal, lambda candidate, patchset: prepare_tests(profile, candidate, patchset),
        profile=profile, cancel=cancel,
    )
    run = CodingRun(producer, validator, base, source, "sha256:" + "1" * 64, "rapid-base", task.deadline_at)
    if capsules is None:
        capsules = CorePatchCapsules(
            fx.journal, Identity(ec.generate_private_key(ec.SECP256R1())),
            source_probe=lambda: observe_source(
                base, repository_id=task.repository_id, workspace_id=task.workspace_id,
                source_base_sha=task.source_base_sha,
            ),
        )
    if tasks is None:
        tasks = CoreCodingTasks(
            fx.journal, capsules, run_factory=lambda _task, _cancel: run,
            run_principal=fx.p(Capability.COMMIT), clock=clock,
        )
    return RapidCodingWorkspace(tasks=tasks, run=run, verification_principal=fx.p(Capability.READ))


class RapidCodingTests(unittest.TestCase):
    def setUp(self):
        case = source_fixture.GeneralRecipeTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        fixture = fixture_core()
        self.addCleanup(fixture.doCleanups)
        self.case, self.fixture = case, fixture
        self.binding = bound_workspace(case, fixture, case.root / "rapid")
        self.addCleanup(self.binding.close)

    def act(self, operation, arguments=None, result=None):
        binding = self.binding if result is None else result
        return binding.execute(operation, arguments or {}, check=lambda: None)

    def current(self):
        return self.act("read_file", {"path": "src/textutil.py"})

    def edit(self, text):
        return self.act("write_file", {
            "path": "src/textutil.py", "text": text, "expected_sha256": self.current()["sha256"],
        })

    def test_enrollment_and_inert_typed_edit_operations(self):
        available = {entry["operation"]: entry for entry in self.binding.capabilities()}
        self.assertEqual(len(available), 10)
        self.assertEqual(available["run_tests"]["execution_environment"], "PINNED_LINUX_SANDBOX")
        self.assertEqual(available["write_file"]["effect"], "DRAFT_WRITE")
        orig = self.current()
        self.assertEqual(set(available["read_file"]["output_schema"]["required"]), set(orig))
        self.assertFalse(available["read_file"]["output_schema"]["additionalProperties"])
        self.assertEqual(orig["text"], "def slug(text):\n    return text.strip()\n")
        paths = self.act("list_files")
        self.assertEqual(paths["editable_paths"], ["src/extra.py", "src/textutil.py"])
        extra_text = "def label(text):\n    return text.upper()\n"
        created = self.act("create_file", {"path": "src/extra.py", "text": extra_text})
        extra, = created["staged_files"]
        self.assertEqual(extra, {"path": "src/extra.py", "sha256": hashlib.sha256(extra_text.encode()).hexdigest()})
        self.assertEqual(set(available["create_file"]["output_schema"]["required"]), set(created))
        changes = [
            {"path": "src/extra.py", "expected_sha256": extra["sha256"],
             "text": "def label(text):\n    return text.casefold()\n"},
            {"path": "src/textutil.py", "expected_sha256": orig["sha256"],
             "text": "def slug(text):\n    return text.casefold().strip()\n"},
        ]
        staged = self.act("apply_patch", {"changes": changes})
        self.assertEqual(staged["status"], "STAGED")
        self.assertEqual(staged["scope"], "TEST")
        self.assertEqual(staged["staged_files"], [
            {"path": item["path"], "sha256": hashlib.sha256(item["text"].encode()).hexdigest()}
            for item in changes
        ])
        matched = self.act("search_files", {"path": ".", "query": "casefold"})
        self.assertEqual([item["path"] for item in matched["matches"]], ["src/extra.py", "src/textutil.py"])
        with self.assertRaisesRegex(ExactCallError, "CODING_PREIMAGE_CHANGED"):
            self.act("apply_patch", {"changes": changes})
        restored = self.act("write_file", {
            "path": orig["path"], "text": orig["text"], "expected_sha256": staged["staged_files"][1]["sha256"],
        })
        self.assertEqual(restored["staged_files"], [{"path": orig["path"], "sha256": orig["sha256"]}])
        self.assertEqual((self.binding.run.base_root / "src/textutil.py").read_text(), orig["text"])
        self.assertFalse((self.binding.run.base_root / "src/extra.py").exists())
        self.assertEqual(self.act("list_artifacts")["artifacts"], [])
        with self.assertRaisesRegex(ExactCallError, "CODING_ARTIFACT_UNAVAILABLE"):
            self.binding.artifact()

    def test_invalid_operation_argument_path_and_preimage_fail_closed(self):
        for action, args, expected in (
            ("shell", {}, "CODING_TOOL_UNSUPPORTED"),
            ("run_python", {"argv": ["python3"]}, "CODING_ARGUMENTS_INVALID"),
            ("read_file", {"path": "../source"}, "CODING_PATH_DENIED"),
            ("read_file", {"path": "tests/test_textutil.py"}, "CODING_PATH_DENIED"),
            ("create_file", {"path": "src/textutil.py", "text": "elsewhere"}, "CODING_FILE_ALREADY_EXISTS"),
            ("write_file", {"path": "src/textutil.py", "text": "other", "expected_sha256": "0"*64},
             "CODING_PREIMAGE_CHANGED"),
            ("read_file", {"path": "src/extra.py"}, "CODING_FILE_NOT_FOUND"),
        ):
            with self.subTest(action=action, expected=expected):
                with self.assertRaisesRegex(ExactCallError, expected):
                    self.act(action, args)
        self.assertNotEqual(self.current()["sha256"], "0" * 64)

    def test_atomic_patch_denies_entire_batch_if_second_preimage_changed(self):
        original = self.current()["text"]
        with self.assertRaisesRegex(ExactCallError, "CODING_PREIMAGE_CHANGED"):
            self.act("apply_patch", {"changes": [
                {"path": "src/extra.py", "expected_sha256": None, "text": "here"},
                {"path": "src/textutil.py", "expected_sha256": "0" * 64, "text": "other"},
            ]})
        self.assertEqual(self.current()["text"], original)
        self.assertFalse((self.binding.run.base_root / "src/extra.py").exists())
        self.assertEqual(len(self.act("list_files")["files"]), 1)

    def test_source_symlink_and_drift_denied_before_any_read(self):
        source_path = self.binding.run.base_root / "src/textutil.py"
        source_path.write_text("changed")
        with self.assertRaisesRegex(ExactCallError, "CODING_SOURCE_DRIFT"):
            self.current()
        source_path.unlink()
        outside = self.case.root / "outside.txt"
        outside.write_text("outside canary")
        source_path.symlink_to(outside)
        with self.assertRaisesRegex(ExactCallError, "CODING_WORKSPACE_DATA_DENIED"):
            self.current()
        self.assertEqual(outside.read_text(), "outside canary")

    def test_unknown_effect_consumes_durable_start_and_blocks_restart_replay(self):
        text = "def slug(text):\n    return text.lower().strip()\n"
        self.edit(text)
        with patch.object(CoreRepositoryMaterializer, "materialize", side_effect=ValueError("FIXTURE_LOST_ACK")) as effect:
            with self.assertRaisesRegex(ExactCallError, "CODING_OUTCOME_HELD"):
                self.act("run_python")
            with self.assertRaisesRegex(ExactCallError, "CODING_OUTCOME_HELD"):
                self.act("run_tests")
            self.assertEqual(effect.call_count, 1)
            restarted = bound_workspace(
                self.case, self.fixture, self.case.root / "rapid-restart",
                source_snapshot=self.binding.run.producer.materializer.source_snapshot,
                base=self.binding.run.base_root, task=self.binding.task, tasks=self.binding.tasks,
            )
            self.addCleanup(restarted.close)
            sha = hashlib.sha256(self.case.repo.files["src/textutil.py"]).hexdigest()
            self.act("write_file", {"path": "src/textutil.py", "expected_sha256": sha, "text": text},
                     result=restarted)
            with self.assertRaisesRegex(ExactCallError, "CODING_REPLAY_DENIED"):
                self.act("run_python", result=restarted)
            self.assertEqual(effect.call_count, 1)

    def test_stop_before_dispatch_and_repeated_stop_never_releases_work(self):
        self.edit("def slug(text):\n    return text.lower().strip()\n")
        with patch.object(CoreRepositoryMaterializer, "materialize") as effect:
            with self.assertRaisesRegex(ExactCallError, "CODING_STOPPED"):
                self.binding.execute("run_python", {}, check=self.binding.stop)
            with self.assertRaisesRegex(ExactCallError, "CODING_STOPPED"):
                self.act("run_tests")
            effect.assert_not_called()
        self.assertTrue(self.binding.cancel.cancelled)
