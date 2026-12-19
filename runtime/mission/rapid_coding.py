"""Bounded local tool and TEST evidence adapter for a host-enrolled Core task."""

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from threading import RLock

from lab.archaioa.canonical import canonical_json
from lab.archaioa.warrant import EffectWarrant
from providers.exact import ExactCallError
from runtime.core_admission import Capability
from runtime.memory_patch.persistence._guardian_native import native_producer
from runtime.memory_patch.audit import append_domain_event
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mission.coding_advice import observed_failure
from runtime.mission.coding_tasks import CodingRun, CoreCodingTasks
from runtime.mission.liability import Reconciliation
from runtime.mission.patchset import (
    BoundedPatchSetPolicy,
    _snapshot,
    _text,
    normalize_patch_relative_path,
)
from runtime.mission.repair import AttemptReceipt, RepairLoopResult, TEST_STAGES, semantic_review
from runtime.mission.repair_validation import read_materialization_evidence, read_validation_evidence
from runtime.mission.worker import CandidateFile, CandidatePatch, Task, WorkerMailbox, WorkerResult
from runtime.providers.exact import CancellationToken
from runtime.secret_redaction import contains_sensitive_material, redact_sensitive_text

CODING_OBSERVATION_BYTES = 2800
_START_SCHEMA = "aioa.rapid-coding-start.v1"
_MAX_ATTEMPTS = 2
_MAX_READ_BYTES = 1600
_MAX_SEARCH_RESULTS = 5
_HASH = r"[a-f0-9]{64}"
_PATH = {"type": "string", "maxLength": 192}
_TEXT = {"type": "string", "maxLength": 65536}
_DIGEST = {"type": "string", "pattern": "^" + _HASH + "$"}


def _object(**fields):
    return {
        "type": "object",
        "properties": fields,
        "required": list(fields),
        "additionalProperties": False,
    }


def _array(items, maximum):
    return {"type": "array", "items": items, "maxItems": maximum}


def _output(**fields):
    return _object(scope={"const": "TEST"}, revision_sha256=_DIGEST, **fields)


_CHANGE = _object(
    path=_PATH,
    text=_TEXT,
    expected_sha256={"anyOf": [_DIGEST, {"type": "null"}]},
)
_OPERATIONS = {
    "list_files": ("List enrolled source and draft files with their SHA-256 digests.", _object(), "READ"),
    "read_file": ("Read a bounded UTF-8 excerpt from an enrolled file.", _object(path=_PATH), "READ"),
    "search_files": (
        "Search enrolled files for literal text. Use path '.' to search all enrolled files.",
        _object(path=_PATH, query={"type": "string", "minLength": 1, "maxLength": 128}),
        "READ",
    ),
    "create_file": ("Stage a new enrolled source file and return its draft digest.",
                    _object(path=_PATH, text=_TEXT), "DRAFT_WRITE"),
    "write_file": (
        "Stage replacement text using the observed SHA-256. The receipt includes the new draft digest.",
        _object(path=_PATH, text=_TEXT, expected_sha256=_DIGEST),
        "DRAFT_WRITE",
    ),
    "apply_patch": (
        "Stage up to three exact replacements and return their draft digests. Null denotes an absent preimage.",
        _object(changes={"type": "array", "items": _CHANGE, "minItems": 1, "maxItems": 3}),
        "DRAFT_WRITE",
    ),
    "run_python": ("Run pinned Python function cases on the draft. Settled failure details may be inline.",
                   _object(), "SANDBOX_EXEC"),
    "run_tests": ("Run the remaining enrolled stages. A full pass includes signed TEST artifact metadata.",
                  _object(), "SANDBOX_EXEC"),
    "inspect_test_failure": ("Read settled test failure evidence for the current attempt.", _object(), "READ"),
    "list_artifacts": ("List the signed TEST candidate available after all pinned tests pass.", _object(), "READ"),
}
_EDIT_OUTPUT = _output(
    status={"const": "STAGED"}, paths=_array(_PATH, 3), candidate_sha256=_DIGEST,
    staged_files=_array(_object(path=_PATH, sha256=_DIGEST), 3),
)
_STEP_OUTPUT = _object(
    stage={"enum": list(TEST_STAGES)}, status={"enum": ["PASS", "FAIL"]},
    exit_code={"type": "integer"}, evidence_sha256=_DIGEST,
)
_FAILURE_FIELDS = {
    "status": {"const": "FAIL"}, "task_digest": _DIGEST, "profile": _DIGEST,
    "stage": {"enum": list(TEST_STAGES)},
    "failures": _array({"type": "array", "items": {"type": "string"}, "minItems": 2, "maxItems": 2}, 16),
    "evidence": _DIGEST, "warrant": {"type": "string", "pattern": "^sha256:" + _HASH + "$"},
}
_ARTIFACT_OUTPUT = _object(
    type={"const": "SIGNED_TEST_CANDIDATE"}, status={"const": "REVIEW_REQUIRED"},
    scope={"const": "TEST"}, authority={"const": "NONE"}, capsule_sha256=_DIGEST,
    patchset_sha256=_DIGEST, content_sha256=_DIGEST,
)


def _test_output(stage_count):
    return _output(
        status={"enum": ["PASS", "FAIL"]}, patchset_sha256=_DIGEST,
        steps=_array(_STEP_OUTPUT, stage_count), attempt={"type": "integer", "minimum": 1, "maximum": _MAX_ATTEMPTS},
        capsule_sha256={"anyOf": [_DIGEST, {"type": "null"}]},
        failure={"anyOf": [_object(**_FAILURE_FIELDS), {"type": "null"}]},
        artifact={"anyOf": [_ARTIFACT_OUTPUT, {"type": "null"}]},
    )


_OUTPUT_SCHEMAS = {
    "list_files": _output(
        files=_array(_object(path=_PATH, sha256=_DIGEST, bytes={"type": "integer", "minimum": 0}), 3),
        editable_paths=_array(_PATH, 3),
    ),
    "read_file": _output(path=_PATH, sha256=_DIGEST, text={"type": "string", "maxLength": _MAX_READ_BYTES},
                         truncated={"type": "boolean"}),
    "search_files": _output(
        matches=_array(_object(path=_PATH, line={"type": "integer", "minimum": 1},
                               text={"type": "string", "maxLength": 140}), _MAX_SEARCH_RESULTS),
        truncated={"type": "boolean"},
    ),
    "create_file": _EDIT_OUTPUT,
    "write_file": _EDIT_OUTPUT,
    "apply_patch": _EDIT_OUTPUT,
    "run_python": _test_output(1),
    "run_tests": _test_output(len(TEST_STAGES)),
    "inspect_test_failure": _output(**_FAILURE_FIELDS),
    "list_artifacts": _output(artifacts=_array(_ARTIFACT_OUTPUT, 1)),
}


def _require(condition, code):
    if not condition:
        raise ExactCallError(code)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _excerpt(data, limit):
    # All callers have already validated the full UTF-8 input.
    return data[:limit].decode("utf-8", errors="ignore")


@dataclass(frozen=True, slots=True, kw_only=True)
class LivePythonEnrollment:
    """Private host composition data. A mission still requires Core approval."""

    task_sha256: str
    workspace_sha256: str
    budget: object = field(repr=False)
    workspace_factory: object = field(repr=False)

    def __post_init__(self):
        from critical_loop.live_budget import LiveMissionBudget

        _require(type(self.budget) is LiveMissionBudget and callable(self.workspace_factory)
                 and all(type(value) is str and re.fullmatch(_HASH, value)
                         for value in (self.task_sha256, self.workspace_sha256)),
                 "CODING_LIVE_ENROLLMENT_INVALID")

    def check_workspace(self, workspace, *, core, scope, state):
        from runtime.mission.project_recipe import PythonRepositoryRecipe

        _require(type(workspace) is RapidCodingWorkspace and workspace.core is core and workspace.scope == scope
                 and workspace.task.digest == self.task_sha256
                 and workspace.workspace_sha256 == workspace._binding_digest() == self.workspace_sha256
                 and type(workspace.profile) is PythonRepositoryRecipe
                 and workspace.profile.execution_profile == "ISOLATED_PYTHON_FUNCTIONS_V1"
                 and workspace.tasks.native_access is None and workspace.tasks.effect_factory is None
                 and workspace.tasks._local_git is None
                 and workspace.run.validator.stage_preparer is None
                 and not workspace.run.validator.sandbox_jobs
                 and not workspace.run.producer.materializer.sandbox_jobs,
                 "CODING_LIVE_WORKSPACE_MISMATCH")
        root = state / "live-python-workspace"
        base, output = workspace.run.base_root, workspace.run.producer.materializer.output_root
        _require(root not in (base, output)
                 and all(path.is_relative_to(root) and path.resolve() == path for path in (base, output)),
                 "CODING_LIVE_WORKSPACE_ROOT_DENIED")
        _require(not workspace.cancel.cancelled and not workspace.tasks.closed and workspace.remaining_seconds() > 0,
                 "CODING_STOPPED_OR_EXPIRED")
        self.budget.require_current()
        workspace._source()

    def compose(self, core, scope, state):
        self.budget.require_current()
        workspace = self.workspace_factory(core, scope, state / "live-python-workspace")
        try:
            self.check_workspace(workspace, core=core, scope=scope, state=state)
            return workspace
        except BaseException:
            if type(workspace) is RapidCodingWorkspace and workspace.core is core and workspace.scope == scope:
                workspace.close()
            raise


@dataclass(frozen=True, slots=True, kw_only=True)
class ManagedPythonEnrollment:
    """Host-supplied, bounded enrollment for the exact Native project and model."""

    task: Task
    source_sha256: str
    recipe_sha256: str
    model: str
    not_before: int
    expires_at: int
    cpl_budget_usd: str
    provider_route_sha256: str | None = None

    def __post_init__(self):
        from critical_loop.policy import money

        _require(type(self.task) is Task
                 and all(type(value) is str and re.fullmatch(_HASH, value)
                         for value in (self.source_sha256, self.recipe_sha256))
                 and type(self.model) is str and re.fullmatch(r"[a-z0-9._-]+/[a-zA-Z0-9._-]+", self.model)
                 and type(self.not_before) is int and type(self.expires_at) is int
                 and 0 < self.not_before < self.expires_at <= self.task.deadline_at
                 and self.expires_at - self.not_before <= 1800
                 and (self.provider_route_sha256 is None or type(self.provider_route_sha256) is str
                      and re.fullmatch(_HASH, self.provider_route_sha256))
                 and type(self.cpl_budget_usd) is str and 0 < money(self.cpl_budget_usd) <= money("0.04"),
                 "CODING_MANAGED_ENROLLMENT_INVALID")

    @classmethod
    def load(cls, path):
        from runtime.meta_hackathon.native_authority import _private_bytes, codec

        value = codec.strict_json(_private_bytes(path, 16384), maximum=16384)
        _require(type(value) is dict and set(value) in (set(cls.__dataclass_fields__),
                    set(cls.__dataclass_fields__) - {"provider_route_sha256"})
                 and type(value["task"]) is dict, "CODING_MANAGED_ENROLLMENT_INVALID")
        value["task"] = Task(**value["task"])
        return cls(**value)

    @property
    def digest(self):
        return canonical_sha256({
            "task": self.task.digest, "source": self.source_sha256, "recipe": self.recipe_sha256,
            "model": self.model, "not_before": self.not_before, "expires_at": self.expires_at,
            "cpl_budget_usd": self.cpl_budget_usd,
            **({"provider_route_sha256": self.provider_route_sha256}
               if self.provider_route_sha256 is not None else {}),
        })

    def check_spec(self, spec):
        from runtime.meta_hackathon.native_authority import NativeHostCompositionConfig
        from runtime.mission.git_publish import AIOA_REPOSITORY_ID

        _require(type(spec) is NativeHostCompositionConfig and spec.openrouter_coding
                 and spec.source_snapshot.digest == self.source_sha256
                 and spec.recipe.digest == self.recipe_sha256
                 and spec.recipe.execution_profile == "ISOLATED_PYTHON_FUNCTIONS_V1"
                 and spec.recipe.wheel_lock is None
                 and spec.source_snapshot.ref == "refs/heads/main"
                 and spec.source_snapshot.publication_projection
                 and (spec.source_snapshot.selected_paths == spec.recipe.allowed_paths
                      if spec.source_snapshot.selected_paths
                      else all(path.startswith("agent-demo/") for path in spec.recipe.allowed_paths))
                 and (self.task.repository_id, self.task.workspace_id, self.task.source_base_sha)
                 == (str(AIOA_REPOSITORY_ID), spec.project_source.workspace_id, spec.project_source.source_base_sha)
                 and spec.project_source.repository_id == self.task.repository_id,
                 "CODING_MANAGED_ENROLLMENT_MISMATCH")

    def require_graph(self, host):
        from runtime.meta_hackathon.native_coding import require_native_graph
        from runtime.mission.tools import CoreToolRoute

        foundation = host.foundation
        _require(foundation is not None and host.managed_python is self,
                 "CODING_MANAGED_ENROLLMENT_MISMATCH")
        self.check_spec(foundation.spec)
        foundation.require_bindings()
        require_native_graph(host)
        route = host.sandbox_route
        _require(type(route) is CoreToolRoute, "CODING_GUARDIAN_MANAGED_REQUIRED")
        try:
            route.require_guardian_sandbox()
        except ValueError as error:
            if str(error) == "CODING_GUARDIAN_MANAGED_REQUIRED":
                raise ExactCallError(str(error)) from None
            raise

    def check_workspace(self, workspace, *, host):
        self.require_graph(host)
        _require(type(workspace) is RapidCodingWorkspace and workspace.enrollment is self
                 and workspace.core is host.core and workspace.tasks is host.coding_tasks
                 and workspace.scope == host.ledger.scope and workspace.task == self.task
                 and workspace.run is host._native_coding.runs.get(self.task.task_id)
                 and workspace.workspace_sha256 == workspace._binding_digest()
                 and not workspace.cancel.cancelled and not workspace.tasks.closed
                 and self.not_before <= workspace.tasks.clock() < self.expires_at,
                 "CODING_MANAGED_WORKSPACE_MISMATCH")
        host.foundation.lifecycle.require_execution()
        workspace._source()

    def compose(self, host):
        self.require_graph(host)
        _require(self.not_before <= host.coding_tasks.clock() < self.expires_at,
                 "CODING_MANAGED_WINDOW_EXPIRED")
        tasks = host.coding_tasks
        task = self.task
        tasks.request(host.core.local_operator(Capability.MANAGE), "create_task", {"task": task.to_dict()})
        run = host._native_coding.run_factory(task, CancellationToken())
        workspace = RapidCodingWorkspace(tasks=tasks, run=run, verification_principal=None, enrollment=self)
        try:
            self.check_workspace(workspace, host=host)
            return workspace
        except BaseException:
            workspace.close()
            raise


class EnrolledCandidateWorker:
    """Only the exact approved Rapid mailbox can supply this profile's candidate."""

    def start(self, task):
        from runtime.mission.worker import WorkerError

        raise WorkerError("CODING_OPENROUTER_MAILBOX_REQUIRED")

    def poll(self, session):
        raise ExactCallError("CODING_OPENROUTER_MAILBOX_REQUIRED")

    result = cancel = interrupt = poll

    def close(self):
        pass


@dataclass(slots=True)
class _Attempt:
    root: Path
    patch: object
    validation: object
    steps: list = field(default_factory=list)


class RapidCodingWorkspace:
    """Run one host-enrolled task with the original Core and sandbox receipts.

    Candidate edits are inert text until Core materializes them through the
    broker. Neither the model nor an HTTP caller constructs this binding.
    """

    def __init__(self, *, tasks, run, verification_principal, enrollment=None):
        _require(type(tasks) is CoreCodingTasks and type(run) is CodingRun,
                 "CODING_EXACT_RUN_REQUIRED")
        _require(enrollment is not None or (tasks.native_access is None and tasks.effect_factory is None
                 and tasks._coding_mission is None and tasks.coding_backend_registry is None
                 and tasks.run_principal is not None
                 and (tasks.cpl is None or tasks.cpl.service.scope == "TEST")),
                 "CODING_TEST_SCOPE_REQUIRED")
        materializer = run.producer.materializer
        token = run.producer.cancel_token
        _require(materializer.journal is tasks.journal and run.validator.journal is tasks.journal
                 and type(token) is CancellationToken and token is run.validator.cancel
                 and run.producer.session is None and run.producer.next_attempt == 0,
                 "CODING_EXACT_RUN_REQUIRED")
        if enrollment is not None:
            from runtime.meta_hackathon.native_coding import NativeStagePreparer

            _require(type(enrollment) is ManagedPythonEnrollment and tasks.native_access is not None,
                     "CODING_MANAGED_ENROLLMENT_MISMATCH")
            host = tasks.native_access.foundation.owner
            enrollment.require_graph(host)
            preparer = run.validator.stage_preparer
            _require(tasks is host.coding_tasks and tasks.effect_factory is None and tasks._local_git is None
                     and tasks.cpl is None and type(preparer) is NativeStagePreparer
                     and preparer.host is host._native_coding and preparer.task is enrollment.task
                     and run is preparer.host.runs.get(enrollment.task.task_id)
                     and preparer.cancel is token and run.producer.task is enrollment.task
                     and materializer.sandbox_jobs and run.validator.sandbox_jobs
                     and materializer.source_snapshot is host.foundation.spec.source_snapshot
                     and materializer.profile is run.validator.profile is host.foundation.spec.recipe,
                     "CODING_MANAGED_WORKSPACE_MISMATCH")
        self.enrollment = enrollment
        self.tasks, self.run = tasks, run
        self.task, self.cancel = run.producer.task, token
        self.core, self.scope = tasks.journal.ledger.core, tasks.scope
        self.profile = materializer.profile
        self._verification = verification_principal
        if enrollment is None:
            self.core.require(verification_principal, Capability.READ, scope=self.scope)
            self.core.require(tasks.run_principal, Capability.COMMIT, scope=self.scope)
        _require(materializer.output_root != run.base_root
                 and not materializer.output_root.is_relative_to(run.base_root)
                 and not run.base_root.is_relative_to(materializer.output_root)
                 and not materializer.output_root.is_relative_to(materializer.source_repository)
                 and not materializer.source_repository.is_relative_to(materializer.output_root),
                 "CODING_WORKSPACE_ROOT_DENIED")
        self.workspace_sha256 = self._binding_digest()
        self._lock = RLock()
        self._policy = BoundedPatchSetPolicy()
        self._draft = {}
        self._previous = set()
        self._active = None
        self._attempts = []
        self._failure = None
        self._capsule = None
        self._result = None
        self._claimed = False
        self._held = False

    def _binding_digest(self):
        binding = {"task": self.task.digest, "source": self.run.source, "profile": self.profile.digest}
        if self.enrollment is not None:
            binding["enrollment"] = self.enrollment.digest
        return canonical_sha256(binding)

    def review_candidate(self, operation, files, *, check):
        """Validate the exact Modular Coding candidate against the host enrollment."""
        _require(operation in ("run_python", "run_tests"), "CODING_TOOL_UNSUPPORTED")
        with self._lock:
            self._check(check)
            steps = self._active.steps if self._active else []
            if self._draft == files:
                required = 1 if operation == "run_python" else len(TEST_STAGES)
                _require(len(steps) < required and (not steps or steps[-1].status == "PASS"),
                         "CODING_ACTION_ALREADY_OBSERVED")
            else:
                _require(self._capsule is None, "CODING_FINAL_CANDIDATE_IMMUTABLE")
                _require(not steps or steps[-1].status == "FAIL", "CODING_FINISH_PINNED_TESTS_REQUIRED")
                _require(set(self._draft) <= set(files), "CODING_CANDIDATE_CHANGED")
            tree = self._source()
            candidate = self._candidate(files)
            for path in files:
                self._path(path)
            try:
                patch, _ = self._policy.preview(
                    self.run.base_root, source=self.run.source, task=self.task,
                    worker_session_id="rapid-preview", candidate=candidate,
                )
                self.profile.validate_patch(patch)
            except (ValueError, UnicodeError):
                raise ExactCallError("CODING_PATCH_DENIED") from None
            staged = self._files(tree)
            return {"revision": self.revision, "workspace_sha256": self.workspace_sha256,
                    "task_sha256": self.task.digest, "recipe_sha256": self.profile.digest,
                    "preimages": {path: _sha(staged[path].encode()) if path in staged else None
                                  for path in sorted(files)},
                    "stages": [step.stage for step in steps],
                    **({"managed_enrollment_sha256": self.enrollment.digest,
                        "cpl_model": self.enrollment.model, "cpl_budget_usd": self.enrollment.cpl_budget_usd,
                        "approval_expires_at": self.enrollment.expires_at}
                       if self.enrollment is not None else {})}

    def _require_approved_effect(self, effect, warrant):
        _require(warrant.operation_hash == "sha256:" + canonical_sha256(effect)
                 and warrant.operation_class == "SANDBOX_EXEC" and warrant.task_id == self.task.task_id
                 and effect["operation"] in ("run_python", "run_tests")
                 and effect["preimage"]["managed_enrollment_sha256"] == self.enrollment.digest,
                 "CODING_MANAGED_APPROVAL_REQUIRED")
        self.tasks._run(None, Capability.READ, lambda tx: self.tasks.journal.ledger.require_active_in_transaction(
            tx, warrant, consumed=True))

    def execute_approved_candidate(self, effect, warrant, files, *, check):
        from runtime.mission.modular_coding import source_view

        host = self.tasks.native_access.foundation.owner
        handle = getattr(host.foundation.lifecycle._boundary, "work_handle", None)
        _require(handle is not None and handle.kind == "OPENROUTER_CODING" and handle.cancel is self.cancel
                 and not handle.context and effect["files"] == source_view(files)
                 and effect["candidate_sha256"] == self._candidate(files).digest,
                 "CODING_MANAGED_APPROVAL_REQUIRED")
        self._require_approved_effect(effect, warrant)
        handle.context = (self, effect, warrant)
        try:
            return self.execute_candidate(effect["operation"], files, effect["preimage"], check=check)
        finally:
            handle.context = ()

    def execute_candidate(self, operation, files, reviewed, *, check):
        """Use the ordinary Rapid validation path after exact owner approval."""
        with self._lock:
            _require(self.review_candidate(operation, files, check=check) == reviewed, "CODING_PREIMAGE_CHANGED")
            already_staged = self._draft == files
            if not already_staged:
                changes = [{"path": path, "text": text, "expected_sha256": reviewed["preimages"][path]}
                           for path, text in files.items()]
                staged = self.execute("apply_patch", {"changes": changes}, check=check)
                _require(staged["candidate_sha256"] == self._candidate(files).digest,
                         "CODING_CANDIDATE_CHANGED")
            result = self.execute(operation, {}, check=check)
            results = []
            for step in result["steps"]:
                terminal = self._active.validation.observed_terminals[step["stage"]]
                _require(terminal["evidence_sha256"] == step["evidence_sha256"], "CODING_VALIDATION_READBACK")
                results.append({**step, **terminal,
                                "previously_observed": already_staged and step["stage"] in reviewed["stages"]})
            try:
                actual = _snapshot(self._active.root)
                matched = actual.digest == self._active.patch.final_tree_sha256 and all(
                    path in actual.files and actual.files[path].content == text.encode()
                    for path, text in files.items())
            except (OSError, ValueError):
                matched = False
            if not matched:
                self._held = True
                raise ExactCallError("CODING_CANDIDATE_READBACK")
            self._check(check)
            return {**result, "steps": results, "readback": {
                "tree_sha256": actual.digest,
                "files": [{"path": path, "sha256": actual.files[path].identity.sha256,
                           "bytes": len(actual.files[path].content)}
                          for path in sorted(files)],
            }}

    @staticmethod
    def capabilities():
        return tuple(
            {"operation": name, "description": description, "input_schema": deepcopy(schema),
             "output_schema": deepcopy(_OUTPUT_SCHEMAS[name]), "effect": effect, "qualification": "TEST",
             "execution_environment": (
                 "PINNED_LINUX_SANDBOX" if effect == "SANDBOX_EXEC" else "ISOLATED_CODING_WORKSPACE"
             )}
            for name, (description, schema, effect) in _OPERATIONS.items()
        )

    @property
    def revision(self):
        return canonical_sha256({"workspace": self.workspace_sha256, "draft": sorted(self._draft.items())})

    def remaining_seconds(self):
        if self.enrollment is not None:
            return max(0, min(self.task.deadline_at, self.run.expires_at, self.enrollment.expires_at)
                       - self.tasks.clock())
        return min(
            self.core.remaining_seconds(self._verification, Capability.READ, scope=self.scope),
            self.core.remaining_seconds(self.tasks.run_principal, Capability.COMMIT, scope=self.scope),
            max(0, min(self.task.deadline_at, self.run.expires_at) - self.tasks.clock()),
        )

    def _check(self, check):
        _require(callable(check), "CODING_MISSION_CHECK_REQUIRED")
        check()
        if self.enrollment is None:
            self.core.require(self._verification, Capability.READ, scope=self.scope)
        else:
            self.enrollment.check_workspace(self, host=self.tasks.native_access.foundation.owner)
        _require(not self._held, "CODING_OUTCOME_HELD")
        _require(not self.cancel.cancelled and not self.tasks.closed, "CODING_STOPPED")
        _require(self.tasks.clock() < min(self.task.deadline_at, self.run.expires_at), "CODING_DEADLINE")

    def _source(self):
        try:
            tree = _snapshot(self.run.base_root)
        except ValueError:
            raise ExactCallError("CODING_WORKSPACE_DATA_DENIED") from None
        _require(tree.digest == self.run.source.base_tree_sha256, "CODING_SOURCE_DRIFT")
        return tree

    def _path(self, value):
        try:
            path = normalize_patch_relative_path(value)
        except ValueError:
            raise ExactCallError("CODING_PATH_DENIED") from None
        _require(path in self.profile.allowed_paths, "CODING_PATH_DENIED")
        return path

    def _files(self, tree):
        files = {path: _text(tree.files[path]) for path in self.profile.allowed_paths if path in tree.files}
        return {**files, **self._draft}

    @staticmethod
    def _candidate(draft):
        try:
            return CandidatePatch(tuple(CandidateFile(path, text) for path, text in sorted(draft.items())))
        except (ValueError, UnicodeError):
            raise ExactCallError("CODING_CANDIDATE_INVALID") from None

    def _read(self, operation, arguments, tree):
        files = self._files(tree)
        if operation == "list_files":
            return {"files": [
                {"path": path, "sha256": _sha(text.encode()), "bytes": len(text.encode())}
                for path, text in sorted(files.items())
            ], "editable_paths": list(self.profile.allowed_paths)}
        if operation == "read_file":
            path = self._path(arguments["path"])
            _require(path in files, "CODING_FILE_NOT_FOUND")
            data = files[path].encode()
            return {"path": path, "sha256": _sha(data), "text": _excerpt(data, _MAX_READ_BYTES),
                    "truncated": len(data) > _MAX_READ_BYTES}
        path = arguments["path"]
        if path != ".":
            path = self._path(path)
            _require(path in files, "CODING_FILE_NOT_FOUND")
        query = arguments["query"]
        _require(type(query) is str and 0 < len(query) <= 128 and query.strip()
                 and all(ord(ch) >= 32 for ch in query)
                 and not contains_sensitive_material(query), "CODING_QUERY_INVALID")
        matches = []
        for name, text in sorted(files.items()):
            if path != "." and name != path:
                continue
            for line_number, line in enumerate(text.splitlines(), start=1):
                if query in line:
                    if len(matches) == _MAX_SEARCH_RESULTS:
                        return {"matches": matches, "truncated": True}
                    matches.append({"path": name, "line": line_number, "text": _excerpt(line.encode(), 140)})
        return {"matches": matches, "truncated": False}

    def _edit(self, operation, arguments, tree):
        _require(self._active is None or not self._active.steps
                 or self._active.steps[-1].status == "FAIL", "CODING_FINISH_PINNED_TESTS_REQUIRED")
        _require(self._capsule is None, "CODING_FINAL_CANDIDATE_IMMUTABLE")
        changes = arguments["changes"] if operation == "apply_patch" else [arguments]
        _require(type(changes) is list and 1 <= len(changes) <= 3, "CODING_ARGUMENTS_INVALID")
        previous = self._files(tree)
        draft = dict(self._draft)
        paths = []
        for change in changes:
            _require(type(change) is dict and set(change) == (
                {"path", "text"} if operation == "create_file" else {"path", "text", "expected_sha256"}
            ), "CODING_ARGUMENTS_INVALID")
            path = self._path(change["path"])
            _require(path not in paths, "CODING_DUPLICATE_PATH")
            expected = change.get("expected_sha256")
            if operation == "write_file" or expected is not None:
                _require(type(expected) is str and re.fullmatch(_HASH, expected)
                         and path in previous and _sha(previous[path].encode()) == expected,
                         "CODING_PREIMAGE_CHANGED")
            else:
                _require(path not in previous, "CODING_FILE_ALREADY_EXISTS")
            draft[path] = change["text"]
            _require(type(draft[path]) is str, "CODING_CANDIDATE_INVALID")
            paths.append(path)
        candidate = self._candidate(draft)
        try:
            patch, _ = self._policy.preview(
                self.run.base_root, source=self.run.source, task=self.task,
                worker_session_id="rapid-preview", candidate=candidate,
            )
            self.profile.validate_patch(patch)
        except (ValueError, UnicodeError):
            raise ExactCallError("CODING_PATCH_DENIED") from None
        _require(patch.final_tree_sha256 not in self._previous, "CODING_CONTENT_ALREADY_TESTED")
        changed = {item.path: item.after.sha256 for item in patch.files if item.after is not None}
        staged = [
            {"path": path, "sha256": changed[path] if path in changed else tree.files[path].identity.sha256}
            for path in paths
        ]
        self._draft = draft
        self._active = None
        return {"status": "STAGED", "paths": paths, "candidate_sha256": candidate.digest, "staged_files": staged}

    def _start_marker(self):
        key = canonical_sha256([_START_SCHEMA, self.task.run_id])
        payload = {
            "schema": _START_SCHEMA, "task_digest": self.task.digest, "workspace_sha256": self.workspace_sha256,
            "scope": "TEST", "state": "STARTED", "authority": "NONE",
        }
        return key, payload

    @native_producer
    def _claim(self):
        if self._claimed:
            return
        key, payload = self._start_marker()

        def reserve(tx):
            if tx.get(RecordKind.OPERATION, key) is not None:
                return "CODING_REPLAY_DENIED"
            if self.tasks._unresolved_intents(self.tasks._complete_history(tx)):
                return "CODING_OUTCOME_HELD"
            if self.enrollment is not None:
                _, stored, task = self.tasks._load(tx, self.task.task_id)
                _require(task == self.task and stored["receipts"][-1]["receipt"]["state"] == "QUEUED",
                         "CODING_MANAGED_TASK_CHANGED")
                self.tasks._append_transition(tx, task.task_id, ("QUEUED",), "RUNNING", idempotent=False)
            row = StoredRecord(RecordKind.OPERATION, key, self.scope, 1, payload)
            tx.insert(row)
            binding = OperationBinding.bind("rapid-coding-" + key, "RAPID_CODING_STARTED",
                                            {"record_digest": row.payload_digest})
            append_domain_event(
                tx, binding, event_id="rapid-coding-audit-" + key, proof_id="rapid-coding-proof-" + key,
                resource_id=key, before=None, after="STARTED", content_digest=row.payload_digest,
                at=self.tasks.journal.ledger.clock(),
            )

        try:
            denied = self.tasks._run(self.tasks.run_principal, Capability.COMMIT, reserve)
        except CommitOutcomeUnknown:
            self._held = True
            raise ExactCallError("CODING_OUTCOME_HELD") from None
        if denied is not None:
            self._held = denied == "CODING_OUTCOME_HELD"
            raise ExactCallError(denied)
        self._claimed = True

    def _start_attempt(self, check):
        _require(len(self._attempts) < _MAX_ATTEMPTS, "CODING_ATTEMPTS_EXHAUSTED")
        _require(self._draft, "CODING_DRAFT_REQUIRED")
        candidate = self._candidate(self._draft)
        self._check(check)
        self._claim()
        self._check(check)
        try:
            mailbox = WorkerMailbox(self.task, worker_id="rapid-coding-test", clock=self.tasks.clock)
            worker = mailbox.complete(mailbox.session, candidate)
            _require(type(worker) is WorkerResult, "CODING_CANDIDATE_NOT_ADMITTED")
            materializer = self.run.producer.materializer
            root = materializer.materialize(self.task, mailbox.session, worker.candidate)
            self._check(check)
            patch = self._policy.evaluate(
                self.run.base_root, root, source=self.run.source, task=self.task,
                worker_session_id=mailbox.session.session_id,
            )
            _require(patch.final_tree_sha256 not in self._previous, "CODING_CONTENT_ALREADY_TESTED")
            self._previous.add(patch.final_tree_sha256)
            self._active = _Attempt(root, patch, self.run.validator.open(root, patch))
            self._failure = None
        except Exception:
            self._held = True
            raise ExactCallError("CODING_OUTCOME_HELD") from None

    def _readback_step(self, step, *, qualified=False):
        def read(tx):
            warrant_digest = step.core_warrant_digest
            row = tx.get(RecordKind.OPERATION, canonical_sha256(["aioa.trusted-validation.v1", warrant_digest]))
            data = read_validation_evidence(tx, row)
            _require(all(data[key] == getattr(step, key) for key in (
                "status", "exit_code", "stage", "profile_digest", "patchset_sha256", "evidence_digest",
            )) and data["warrant_digest"] == warrant_digest, "CODING_VALIDATION_READBACK")
            _require(not qualified or data.get("qualified_worker") is True, "CODING_LINUX_WORKER_NOT_QUALIFIED")
            warrant = EffectWarrant.from_dict(data["warrant"])
            _, intent = self.tasks.journal._load(tx, warrant)
            _require(warrant.digest() == warrant_digest and intent is not None
                     and intent["resolution"] is not None, "CODING_VALIDATION_READBACK")
            self._require_job_settlement(tx, data, warrant)
            proof = Reconciliation.from_dict(intent["resolution"])
            _require(proof.outcome.to_dict()["contract_type"] == "Applied"
                     and proof.receipt.digest == "sha256:" + step.evidence_digest
                     and proof.operation_digest == data["operation_digest"], "CODING_VALIDATION_READBACK")

        self.tasks._run(self._verification, Capability.READ, read)

    def _require_job_settlement(self, tx, data, warrant):
        if self.enrollment is None:
            return
        from runtime.mission.jobs import load_job

        job = load_job(self.tasks.journal.governor, tx, warrant.task_id)
        route = self.tasks.native_access.foundation.owner.sandbox_route
        _require(data.get("guardian_managed") is True and data.get("qualified_worker") is True
                 and job is not None and job["state"] == "DONE",
                 "CODING_GUARDIAN_SETTLEMENT_REQUIRED")
        _, intent = self.tasks.journal._load(tx, warrant)
        route.target_settlement.check_history_in_transaction(tx, warrant, intent)

    @native_producer
    def _finalize(self, attempt, step, check):
        _require(attempt.validation.close() == 0, "CODING_CLEANUP_UNRESOLVED")
        self._attempts.append(AttemptReceipt(
            len(self._attempts), attempt.patch.worker_session_id, attempt.patch.patchset_sha256,
            step.status, tuple(attempt.steps), 0,
        ))
        if step.status == "FAIL":
            failure = observed_failure(
                self.task, self.profile, step.stage, attempt.validation.case_failures,
                step.evidence_digest, step.core_warrant_digest,
            )
            failure["failures"] = tuple(tuple(redact_sensitive_text(value) for value in pair)
                                        for pair in failure["failures"])
            self._failure = failure
            return
        _require(semantic_review(attempt.patch) is None, "CODING_PATCH_REVIEW_DENIED")
        result = RepairLoopResult(
            self.task.task_id, self.task.run_id, "PATCH_READY",
            ("PATCH_POLICY", *TEST_STAGES, "INDEPENDENT_REVIEW", "PATCH_READY"),
            tuple(self._attempts), attempt.patch, None,
        )
        self._check(check)
        expires_at = self.run.expires_at
        if self.enrollment is not None:
            now = int(self.tasks.journal.ledger.clock().timestamp())
            expires_at = min(expires_at, self.enrollment.expires_at, now + 300)
        with self.tasks._authority(Capability.COMMIT) as principal:
            signed = self.tasks.capsules.prepare(
                principal, task=self.task, source=self.run.source, base_root=self.run.base_root,
                final_root=attempt.root, result=result, target_fingerprint=self.run.target_fingerprint,
                target_revision=self.run.target_revision, expires_at=expires_at,
            )
        self._check(check)
        self._capsule = signed["receipt"]["capsule_digest"]
        self._result = result
        if self.enrollment is not None:
            self.tasks._transition(None, self.task.task_id, ("RUNNING",), "REVIEW_REQUIRED",
                                   capsule_digest=self._capsule, idempotent=False)

    @staticmethod
    def _step_view(step):
        return {"stage": step.stage, "status": step.status, "exit_code": step.exit_code,
                "evidence_sha256": step.evidence_digest}

    def _test(self, operation, check):
        if self._active is None:
            self._start_attempt(check)
        attempt = self._active
        limit = 1 if operation == "run_python" else len(TEST_STAGES)
        try:
            for stage in TEST_STAGES[len(attempt.steps):limit]:
                if attempt.steps and attempt.steps[-1].status == "FAIL":
                    break
                self._check(check)
                step = attempt.validation.run(stage)
                _require(step.status in ("PASS", "FAIL"), "CODING_VALIDATION_UNRESOLVED")
                self._readback_step(step, qualified=self.enrollment is not None)
                attempt.steps.append(step)
                if step.status == "FAIL" or stage == TEST_STAGES[-1]:
                    self._finalize(attempt, step, check)
                    break
            viewed = attempt.steps[:limit]
            final = viewed[-1]
            artifact = self._artifact_metadata() if final.status == "PASS" and final.stage == TEST_STAGES[-1] else None
            result = {
                "status": final.status, "patchset_sha256": attempt.patch.patchset_sha256,
                "steps": [self._step_view(step) for step in viewed],
                "attempt": len(self._attempts) if attempt.validation.closed else len(self._attempts) + 1,
                "capsule_sha256": self._capsule, "failure": None, "artifact": artifact,
            }
            if final.status == "FAIL":
                result["failure"] = dict(self._failure)
                observation = {"scope": "TEST", "revision_sha256": self.revision, **result}
                if len(canonical_json(observation).encode()) > CODING_OBSERVATION_BYTES:
                    result["failure"] = None  # The dedicated failure read is still available.
        except Exception:
            self._held = True
            raise ExactCallError("CODING_OUTCOME_HELD") from None
        self._check(check)
        return result

    def execute(self, operation, arguments, *, check):
        """One typed operation after the active mission's exact authority check."""
        _require(type(operation) is str and operation in _OPERATIONS, "CODING_TOOL_UNSUPPORTED")
        _require(type(arguments) is dict
                 and set(arguments) == set(_OPERATIONS[operation][1]["required"]), "CODING_ARGUMENTS_INVALID")
        with self._lock:
            self._check(check)
            if operation in ("run_python", "run_tests"):
                result = self._test(operation, check)
            elif operation == "inspect_test_failure":
                _require(self._failure is not None, "CODING_FAILURE_UNAVAILABLE")
                result = dict(self._failure)
            elif operation == "list_artifacts":
                result = {"artifacts": [] if self._capsule is None else [self._artifact_metadata()]}
            else:
                tree = self._source()
                try:
                    result = (self._edit(operation, arguments, tree)
                              if _OPERATIONS[operation][2] == "DRAFT_WRITE"
                              else self._read(operation, arguments, tree))
                except (ValueError, UnicodeError) as error:
                    if isinstance(error, ExactCallError):
                        raise
                    raise ExactCallError("CODING_WORKSPACE_DATA_DENIED") from None
            self._check(check)
            return {"scope": "TEST", "revision_sha256": self.revision, **result}

    def _reader(self):
        from contextlib import nullcontext

        if self.enrollment is None:
            return nullcontext(self._verification)
        return self.tasks._authority(Capability.READ)

    def _artifact_metadata(self):
        _require(self._capsule is not None and not self._held and not self.cancel.cancelled,
                 "CODING_ARTIFACT_UNAVAILABLE")
        active = self._active
        with self._reader() as principal:
            signed = self.tasks.capsules.read(principal, self._capsule)["receipt"]
        _require(signed["capsule_digest"] == self._capsule
                 and signed["capsule"]["patchset_sha256"] == active.patch.patchset_sha256
                 and signed["capsule"]["task_digest"] == self.task.digest, "CODING_ARTIFACT_BINDING")
        self._policy.recheck(
            active.patch, base_root=self.run.base_root, final_root=active.root,
            source=self.run.source, task=self.task, worker_session_id=active.patch.worker_session_id,
        )
        return {"type": "SIGNED_TEST_CANDIDATE", "status": "REVIEW_REQUIRED", "scope": "TEST",
                "authority": "NONE", "capsule_sha256": self._capsule,
                "patchset_sha256": active.patch.patchset_sha256,
                "content_sha256": _sha(active.patch.canonical_diff.encode())}

    def artifact(self):
        """Read the exact signed TEST candidate after independent selection and tests."""
        with self._lock:
            metadata = self._artifact_metadata()
            return {**metadata, "filename": "candidate.patch", "content": self._active.patch.canonical_diff}

    def publication_evidence(self, files, *, check):
        """Resolve the enrolled patch and verify its original governed test receipts."""
        with self._lock:
            self._check(check)
            metadata = self._artifact_metadata()
            attempt = self._active
            patch = attempt.patch
            source = self.run.producer.materializer.source_snapshot
            candidate = self._candidate(files)
            selected = {}
            if source.selected_paths:
                from dataclasses import asdict
                from runtime.mission.selected_publication import verified_selection

                _require(self.enrollment is not None, "GITHUB_SELECTION_ENROLLMENT_REQUIRED")
                verified_selection(source, self.profile, patch, self._capsule, files)
                record = asdict(patch)
                record["files"] = list(record["files"])
                selected = {"selected_patch": record, "selected_recipe_sha256": self.profile.digest}
            _require(self._draft == files and set(files) == {change.path for change in patch.files}
                     and all((bool(selected) or change.operation == "ADD") and change.after.mode == 0o644
                             and change.after.sha256 == _sha(files[change.path].encode()) for change in patch.files),
                     "CODING_PUBLICATION_CANDIDATE_CHANGED")
            steps = tuple(attempt.steps)
            _require(tuple(step.stage for step in steps) == TEST_STAGES
                     and all(step.status == "PASS" and step.exit_code == 0 for step in steps),
                     "CODING_PUBLICATION_TESTS_REQUIRED")
            with self._reader() as principal:
                signed = self.tasks.capsules.read(principal, self._capsule)
            capsule = signed["receipt"]["capsule"]
            _require(capsule["validation_receipts"] == [step.evidence_digest for step in steps]
                     and capsule["validation_warrants"] == [step.core_warrant_digest for step in steps]
                     and capsule["test_profile_digest"] == self.profile.digest
                     and capsule["source_base_sha"] == source.source_base_sha
                     and capsule["base_tree_sha256"] == source.export_tree_sha256
                     and capsule["final_tree_sha256"] == patch.final_tree_sha256,
                     "CODING_PUBLICATION_CAPSULE_CHANGED")
            for step in steps:
                self._readback_step(step, qualified=True)

            def read(tx):
                material, digest = read_materialization_evidence(tx, patch.patchset_sha256)
                _require(material.get("qualified_worker") is True
                         and material["task_digest"] == self.task.digest
                         and material["worker_candidate_digest"] == candidate.digest
                         and material["profile_digest"] == self.profile.digest
                         and material["source_readback_digest"] == source.digest
                         and material["final_tree_sha256"] == patch.final_tree_sha256,
                         "CODING_PUBLICATION_MATERIALIZATION_REQUIRED")
                warrant = EffectWarrant.from_dict(material["warrant"])
                self._require_job_settlement(tx, material, warrant)
                _, intent = self.tasks.journal._load(tx, warrant)
                _require(material["warrant_digest"] == warrant.digest() and intent is not None
                         and intent["resolution"] is not None, "CODING_PUBLICATION_MATERIALIZATION_REQUIRED")
                proof = Reconciliation.from_dict(intent["resolution"])
                _require(proof.outcome.to_dict()["contract_type"] == "Applied"
                         and proof.receipt.digest == "sha256:" + material["evidence_digest"]
                         and proof.operation_digest == warrant.operation_hash,
                         "CODING_PUBLICATION_MATERIALIZATION_REQUIRED")
                return {"record_sha256": digest, "receipt_sha256": material["evidence_digest"]}

            material = self.tasks._run(self._verification, Capability.READ, read)
            self._check(check)
            return {"candidate_sha256": candidate.digest, "patchset_sha256": patch.patchset_sha256,
                    "signed_candidate": signed, "source_snapshot_sha256": source.digest,
                    "base_sha": source.source_base_sha, "base_tree_sha": source.git_tree_sha,
                    "source_ref": source.ref, "repository_id": source.repository_id,
                    "materialization": material, "validation": [self._step_view(step) for step in steps],
                    "diff_sha256": metadata["content_sha256"],
                    **selected,
                    **({"managed_enrollment_sha256": self.enrollment.digest}
                       if self.enrollment is not None else {})}

    def stop(self):
        self.cancel.cancel()

    def close(self):
        self.stop()
        with self._lock:
            if self._active is not None and not self._active.validation.closed:
                self._active.validation.close()
