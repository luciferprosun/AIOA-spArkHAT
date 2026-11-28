"""Finite coding coordination under the existing Core; no executor or store.

Selective adaptation of NonZero W7A repair_loop/{contracts,coordinator}.py,
392487849eddc7444f5159994b66b72e73f15934. MIT notice:
runtime/nonzero_cloudops/LICENSE-NONZERO.txt. Host-injected test profiles are
not model input. Even a passing result remains an inert patch proposal.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Protocol

from runtime.failure_boundary import RepairBoundaryError, failure_boundary
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.contracts import bounded_int, logical_id
from runtime.mission.patchset import BoundedPatchSetPolicy, PatchSet, SourceIdentity
from runtime.mission.worker import (
    Task,
    WorkerError,
    WorkerFailure,
    WorkerOutcomeUnknown,
    WorkerResult,
    WorkerSession,
)

TEST_STAGES = ("FAST_TESTS", "TARGETED_TESTS", "FINAL_TESTS")
OUTCOMES = ("PASS", "FAIL", "TIMEOUT", "CRASH", "UNKNOWN", "DENIED", "CANCELLED")


def require(value, code):
    if not value:
        raise ValueError(code)


def digest(value):
    require(
        type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "REPAIR_DIGEST"
    )


@dataclass(frozen=True, slots=True)
class CandidateWorkspace:
    root: Path = field(repr=False)
    session: WorkerSession
    worker_result: WorkerResult

    def __post_init__(self):
        require(
            isinstance(self.root, Path) and self.root.is_absolute(), "CANDIDATE_ROOT"
        )
        require(
            type(self.session) is WorkerSession
            and type(self.worker_result) is WorkerResult,
            "WORKER_SUCCESS_REQUIRED",
        )


@dataclass(frozen=True, slots=True)
class ValidationStep:
    stage: str
    status: str
    exit_code: int | None
    patchset_sha256: str
    profile_digest: str
    evidence_digest: str
    core_warrant_digest: str | None = None

    def __post_init__(self):
        require(
            self.stage in TEST_STAGES and self.status in OUTCOMES, "VALIDATION_CONTRACT"
        )
        for value in (self.patchset_sha256, self.profile_digest, self.evidence_digest):
            digest(value)
        if self.core_warrant_digest is not None:
            require(type(self.core_warrant_digest) is str, "VALIDATION_WARRANT_DIGEST")
            digest(self.core_warrant_digest.removeprefix("sha256:"))
        require(
            self.exit_code is None or type(self.exit_code) is int,
            "VALIDATION_EXIT_CODE",
        )
        require(self.status != "PASS" or self.exit_code == 0, "FALSE_TEST_PASS")
        require(
            self.status != "FAIL"
            or (type(self.exit_code) is int and self.exit_code != 0),
            "FALSE_TEST_FAILURE",
        )


@dataclass(frozen=True, slots=True)
class AttemptReceipt:
    attempt: int
    worker_session_id: str
    patchset_sha256: str | None
    status: str
    steps: tuple[ValidationStep, ...]
    cleanup_orphans: int

    def __post_init__(self):
        bounded_int(self.attempt, 0, 2)
        logical_id(self.worker_session_id)
        require(self.status in OUTCOMES, "ATTEMPT_STATUS")
        if self.patchset_sha256 is not None:
            digest(self.patchset_sha256)
        require(
            type(self.steps) is tuple
            and len(self.steps) <= 3
            and all(type(s) is ValidationStep for s in self.steps),
            "ATTEMPT_STEPS",
        )
        require(
            tuple(step.stage for step in self.steps) == TEST_STAGES[:len(self.steps)]
            and all(step.patchset_sha256 == self.patchset_sha256 for step in self.steps)
            and len({step.profile_digest for step in self.steps}) <= 1,
            "ATTEMPT_STEP_BINDING",
        )
        bounded_int(self.cleanup_orphans, 0, 1024)
        require(all(step.status == "PASS" for step in self.steps[:-1]), "ATTEMPT_STEP_OUTCOME")
        if self.status == "FAIL":
            require(
                self.steps and self.steps[-1].status == "FAIL" and self.cleanup_orphans == 0,
                "ATTEMPT_STEP_OUTCOME",
            )


@dataclass(frozen=True, slots=True)
class RepairLoopResult:
    task_id: str
    run_id: str
    status: str
    history: tuple[str, ...]
    attempts: tuple[AttemptReceipt, ...]
    final_patchset: PatchSet | None
    failure_code: str | None
    receipt_sha256: str = field(init=False, default="")

    def __post_init__(self):
        logical_id(self.task_id)
        logical_id(self.run_id)
        require(
            self.status
            in ("PATCH_READY", "EXHAUSTED", "DENIED", "FAILED", "CANCELLED", "UNKNOWN"),
            "LOOP_STATUS",
        )
        require(
            type(self.history) is tuple
            and len(self.history) <= 32
            and type(self.attempts) is tuple
            and len(self.attempts) <= 3,
            "LOOP_BOUND",
        )
        require(
            all(type(attempt) is AttemptReceipt for attempt in self.attempts)
            and tuple(attempt.attempt for attempt in self.attempts) == tuple(range(len(self.attempts)))
            and all(attempt.status == "FAIL" for attempt in self.attempts[:-1]),
            "LOOP_ATTEMPT_HISTORY",
        )
        require(
            (self.status == "PATCH_READY") == (self.final_patchset is not None),
            "LOOP_FALSE_SUCCESS",
        )
        if self.status == "PATCH_READY":
            require(
                self.failure_code is None
                and self.attempts
                and self.attempts[-1].status == "PASS"
                and tuple(s.stage for s in self.attempts[-1].steps) == TEST_STAGES
                and all(s.status == "PASS" for s in self.attempts[-1].steps)
                and all(a.cleanup_orphans == 0 for a in self.attempts)
                and self.history[-2:] == ("INDEPENDENT_REVIEW", "PATCH_READY"),
                "LOOP_FALSE_SUCCESS",
            )
            patch = self.final_patchset
            attempt = self.attempts[-1]
            require(
                type(patch) is PatchSet
                and patch.task_id == self.task_id
                and patch.run_id == self.run_id
                and patch.worker_session_id == attempt.worker_session_id
                and patch.patchset_sha256 == attempt.patchset_sha256,
                "LOOP_PATCH_BINDING",
            )
            patch.verify_digest()
        else:
            require(
                type(self.failure_code) is str
                and re.fullmatch(r"[A-Z][A-Z0-9_]{2,95}", self.failure_code),
                "LOOP_FAILURE_CODE",
            )
        data = asdict(self)
        data.pop("receipt_sha256", None)
        object.__setattr__(self, "receipt_sha256", canonical_sha256(data))

    @classmethod
    def from_record(cls, value):
        """Decode the persisted receipt without granting authority or rerunning it."""
        require(type(value) is dict, "LOOP_RECORD_SCHEMA")
        data = dict(value)
        try:
            expected_digest = data.pop("receipt_sha256")
            require(canonical_sha256(data) == expected_digest, "LOOP_RECORD_DIGEST")
            attempts = data.pop("attempts")
            history = data.pop("history")
            patch = data.pop("final_patchset")
            require(
                type(attempts) is list and len(attempts) <= 3
                and type(history) is list and len(history) <= 32
                and all(type(state) is str for state in history),
                "LOOP_RECORD_SCHEMA",
            )
            decoded = []
            for attempt in attempts:
                require(type(attempt) is dict, "LOOP_RECORD_SCHEMA")
                item = dict(attempt)
                steps = item.pop("steps")
                require(type(steps) is list and len(steps) <= len(TEST_STAGES), "LOOP_RECORD_SCHEMA")
                decoded.append(AttemptReceipt(
                    **item, steps=tuple(ValidationStep(**step) for step in steps),
                ))
            result = cls(
                **data, history=tuple(history), attempts=tuple(decoded),
                final_patchset=None if patch is None else PatchSet.from_record(patch),
            )
        except (KeyError, TypeError, UnicodeError):
            raise ValueError("LOOP_RECORD_SCHEMA") from None
        require(result.receipt_sha256 == expected_digest, "LOOP_RECORD_DIGEST")
        return result

    @property
    def authority(self):
        return "NONE"


class CandidateProducer(Protocol):
    def produce(
        self, attempt_number: int, feedback_code: str | None
    ) -> CandidateWorkspace: ...
    def close(self) -> int: ...


class ValidationSession(Protocol):
    def run(self, stage: str) -> ValidationStep: ...
    def close(self) -> int: ...


class ValidationBackend(Protocol):
    def open(self, root: Path, patchset: PatchSet) -> ValidationSession: ...


def semantic_review(patchset):
    """Conservative independent host review, distinct from test execution."""
    patchset.verify_digest()
    for line in patchset.canonical_diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            if re.search(
                r"(?i)\b(?:monkeypatch|mock)\b|#\s*noqa|type:\s*ignore|"
                r"(?:disable|skip)[_-]?(?:test|check)|os\._exit|sys\.exit",
                line,
            ):
                return "REVIEW_TEST_BYPASS"
            if re.fullmatch(
                r"\+\s*return\s+(?:[-+]?\d+(?:\.\d+)?|True|False|None|[\"\'].*[\"\'])\s*",
                line,
            ):
                return "REVIEW_FIXTURE_BYPASS"
        if (
            line.startswith("-")
            and not line.startswith("---")
            and re.search(r"\b(?:assert|raise)\b", line)
        ):
            return "REVIEW_ASSERTION_WEAKENING"
    return None


class BoundedRepairLoopCoordinator:
    def __init__(self, *, clock=time.time):
        require(callable(clock), "LOOP_CLOCK_REQUIRED")
        self.clock = clock
        self.policy = BoundedPatchSetPolicy()

    def run(
        self,
        *,
        task,
        source,
        base_root,
        producer,
        validator,
        max_repairs=2,
        cancelled=None,
        on_state=None,
    ):
        bounded_int(max_repairs, 0, 2)
        require(type(task) is Task and type(source) is SourceIdentity, "LOOP_CONTEXT")
        require(cancelled is None or callable(cancelled), "LOOP_CANCEL_BINDING")
        require(on_state is None or callable(on_state), "LOOP_OBSERVER_BINDING")
        history, attempts, seen = [], [], set()
        final, failure, status = None, None, "FAILED"
        feedback = None

        def stop_reason():
            if cancelled is not None and cancelled():
                return "CANCELLED", "CANCELLED"
            if self.clock() >= task.deadline_at:
                return "TIMEOUT", "TASK_DEADLINE"
            return None

        try:
            for attempt in range(max_repairs + 1):
                if cancelled is not None and cancelled():
                    status, failure = "CANCELLED", "CANCELLED"
                    break
                if self.clock() >= task.deadline_at:
                    status, failure = "FAILED", "TASK_DEADLINE"
                    break
                if attempt:
                    history.append("REPAIRING")
                try:
                    with failure_boundary("WORKER_PRODUCER_FAILED"):
                        if on_state is not None:
                            on_state("REPAIRING" if attempt else "RUNNING")
                            if (stopped := stop_reason()) is not None:
                                status = "CANCELLED" if stopped[0] == "CANCELLED" else "FAILED"
                                failure = stopped[1]
                                break
                        candidate = producer.produce(attempt, feedback)
                        require(type(candidate) is CandidateWorkspace, "WORKER_CONTEXT")
                        result, session = candidate.worker_result, candidate.session
                        require(
                            session.task_digest == task.digest
                            and session.task_id == task.task_id
                            and session.run_id == task.run_id
                            and result.task_id == task.task_id
                            and result.run_id == task.run_id
                            and result.session_id == session.session_id,
                            "WORKER_CONTEXT",
                        )
                except WorkerOutcomeUnknown:
                    status, failure = "UNKNOWN", "WORKER_OUTCOME_UNKNOWN"
                    break
                except (ValueError, RepairBoundaryError):
                    status, failure = (
                        ("CANCELLED", "CANCELLED")
                        if cancelled is not None and cancelled()
                        else ("FAILED", "WORKER_PRODUCER_FAILED")
                    )
                    break
                patchset, steps, session, cleanup = None, [], None, 0
                attempt_status, attempt_failure = "CRASH", "VALIDATION_BACKEND_FAILURE"
                try:
                    with failure_boundary("VALIDATION_BACKEND_FAILURE"):
                        history.append("PATCH_POLICY")
                        patchset = self.policy.evaluate(
                            base_root,
                            candidate.root,
                            source=source,
                            task=task,
                            worker_session_id=result.session_id,
                        )
                        self.policy.recheck(
                            patchset,
                            base_root=base_root,
                            final_root=candidate.root,
                            source=source,
                            task=task,
                            worker_session_id=result.session_id,
                        )
                        if patchset.final_tree_sha256 in seen:
                            attempt_status, attempt_failure = (
                                "DENIED",
                                "REPAIR_CONTENT_NOT_NEW",
                            )
                        else:
                            seen.add(patchset.final_tree_sha256)
                            stopped = stop_reason()
                            if stopped is None and on_state is not None:
                                on_state("VALIDATING")
                                stopped = stop_reason()
                            if stopped is not None:
                                attempt_status, attempt_failure = stopped
                            else:
                                session = validator.open(candidate.root, patchset)
                                attempt_status, attempt_failure = "PASS", None
                        if attempt_status == "PASS":
                            for stage in TEST_STAGES:
                                if cancelled is not None and cancelled():
                                    attempt_status, attempt_failure = (
                                        "CANCELLED",
                                        "CANCELLED",
                                    )
                                    break
                                if self.clock() >= task.deadline_at:
                                    attempt_status, attempt_failure = (
                                        "TIMEOUT",
                                        "TASK_DEADLINE",
                                    )
                                    break
                                history.append(stage)
                                observed = session.run(stage)
                                require(
                                    type(observed) is ValidationStep
                                    and observed.stage == stage
                                    and observed.patchset_sha256
                                    == patchset.patchset_sha256,
                                    "VALIDATION_BINDING",
                                )
                                require(
                                    not steps
                                    or observed.profile_digest
                                    == steps[0].profile_digest,
                                    "VALIDATION_PROFILE_CHANGED",
                                )
                                steps.append(observed)
                                stopped = None if observed.status == "UNKNOWN" else stop_reason()
                                if stopped is not None:
                                    attempt_status, attempt_failure = stopped
                                    break
                                if observed.status == "FAIL" and type(producer) is SandboxedCandidateProducer:
                                    producer.observe_test_failure(session, observed, result)
                                if observed.status != "PASS":
                                    attempt_status, attempt_failure = (
                                        observed.status,
                                        "TEST_" + observed.status,
                                    )
                                    break
                            if attempt_status == "PASS":
                                self.policy.recheck(
                                    patchset,
                                    base_root=base_root,
                                    final_root=candidate.root,
                                    source=source,
                                    task=task,
                                    worker_session_id=result.session_id,
                                )
                                history.append("INDEPENDENT_REVIEW")
                                rejected = semantic_review(patchset)
                                if rejected:
                                    attempt_status, attempt_failure = "DENIED", rejected
                except ValueError as error:
                    attempt_status = "DENIED" if patchset is None else "CRASH"
                    attempt_failure = (
                        str(error)
                        if re.fullmatch(r"PATCHSET_[A-Z0-9_]+", str(error))
                        else "VALIDATION_BINDING_FAILED"
                    )
                except RepairBoundaryError:
                    attempt_status, attempt_failure = (
                        "CRASH",
                        "VALIDATION_BACKEND_FAILURE",
                    )
                finally:
                    if session is not None:
                        try:
                            with failure_boundary("SANDBOX_CLEANUP_FAILED"):
                                cleanup = session.close()
                                if type(cleanup) is not int or not 0 <= cleanup <= 1024:
                                    cleanup = 1
                        except (ValueError, RepairBoundaryError):
                            cleanup = 1
                if cleanup:
                    if attempt_status != "UNKNOWN":
                        attempt_status = "CRASH"
                    attempt_failure = "SANDBOX_CLEANUP_FAILED"
                elif (
                    attempt_status == "PASS" and (stopped := stop_reason()) is not None
                ):
                    attempt_status, attempt_failure = stopped
                attempts.append(
                    AttemptReceipt(
                        attempt,
                        result.session_id,
                        None if patchset is None else patchset.patchset_sha256,
                        attempt_status,
                        tuple(steps),
                        cleanup,
                    )
                )
                if attempt_status == "PASS":
                    final, status, failure = patchset, "PATCH_READY", None
                    history.append("PATCH_READY")
                    break
                failure = attempt_failure
                if attempt_status == "FAIL":
                    feedback = attempt_failure
                    if attempt < max_repairs:
                        continue
                    status = "EXHAUSTED"
                elif attempt_status == "DENIED":
                    status = "DENIED"
                elif attempt_status == "UNKNOWN":
                    status = "UNKNOWN"
                elif attempt_status == "CANCELLED":
                    status = "CANCELLED"
                else:
                    status = "FAILED"
                break
        finally:
            try:
                with failure_boundary("WORKER_CLEANUP_FAILED"):
                    cleanup = producer.close()
                    if cleanup is not None and (
                        type(cleanup) is not int or cleanup != 0
                    ):
                        final, status, failure = (
                            None, "UNKNOWN" if status == "UNKNOWN" else "FAILED",
                            "WORKER_CLEANUP_FAILED",
                        )
            except WorkerOutcomeUnknown:
                final, status, failure = None, "UNKNOWN", "WORKER_OUTCOME_UNKNOWN"
            except (ValueError, RepairBoundaryError):
                final, status, failure = (
                    None, "UNKNOWN" if status == "UNKNOWN" else "FAILED",
                    "WORKER_CLEANUP_FAILED",
                )
        if status == "PATCH_READY" and (stopped := stop_reason()) is not None:
            final, failure = None, stopped[1]
            status = "CANCELLED" if stopped[0] == "CANCELLED" else "FAILED"
            history.append(status)
        return RepairLoopResult(
            task.task_id,
            task.run_id,
            status,
            tuple(history),
            tuple(attempts),
            final,
            failure,
        )


class SandboxedCandidateProducer:
    """Neutral advice becomes files only through the existing Core sandbox.

    A worker receives the same admitted task on each bounded attempt. It never
    receives a shell, source locator, test selector, owner principal or warrant.
    Cancellation is shared with the broker, including during materialization.
    """

    def __init__(
        self,
        task,
        worker,
        materializer,
        *,
        cancel=None,
        clock=time.time,
        monotonic=time.monotonic,
    ):
        from runtime.mission.repair_validation import CoreRepositoryMaterializer
        from runtime.mission.worker import WorkerPort
        from runtime.providers.exact import CancellationToken

        require(
            type(task) is Task and isinstance(worker, WorkerPort),
            "WORKER_PORT_REQUIRED",
        )
        require(
            type(materializer) is CoreRepositoryMaterializer,
            "CORE_MATERIALIZER_REQUIRED",
        )
        require(cancel is None or type(cancel) is CancellationToken, "CANCEL_TOKEN")
        require(
            materializer.cancel is cancel and callable(clock) and callable(monotonic),
            "PRODUCER_CANCEL_BINDING",
        )
        self.task, self.worker, self.materializer = task, worker, materializer
        self.cancel_token, self.clock, self.monotonic = cancel, clock, monotonic
        self._cancel_lock = threading.Lock()
        self._cancel_sent = False
        self._cancel_pending = False
        self._cancel_unknown = False
        self._stop_requested = False
        self._starting = False
        self.session, self.last_root, self.closed, self.next_attempt = (
            None,
            None,
            False,
            0,
        )

    def _stopped(self):
        with self._cancel_lock:
            stopped = self._stop_requested
        return stopped or self.cancel_token is not None and self.cancel_token.cancelled

    def _start_worker(self):
        # Detach the completed old handle at the same boundary as admission.
        # STOP before this claim prevents start; STOP during start waits for
        # the NEW returned handle, never consumes the old handle's ACK.
        with self._cancel_lock:
            require(
                not self.closed and not self._stop_requested
                and (self.cancel_token is None or not self.cancel_token.cancelled)
                and not self._cancel_sent and not self._starting,
                "CANCELLED",
            )
            self.session, self._starting = None, True
        try:
            session = self.worker.start(self.task)
            if not (
                type(session) is WorkerSession
                and session.task_digest == self.task.digest
                and session.task_id == self.task.task_id
                and session.run_id == self.task.run_id
            ):
                raise WorkerOutcomeUnknown()
        except BaseException as error:
            # A typed, definite denial from start is distinct from an
            # unacknowledged dispatch. Neither supplies a handle to cancel.
            unknown = isinstance(error, Exception) and (
                isinstance(error, WorkerOutcomeUnknown) or not isinstance(error, WorkerError)
            )
            with self._cancel_lock:
                self._starting = False
                self._cancel_unknown = self._cancel_unknown or unknown
            if unknown:
                raise WorkerOutcomeUnknown() from None
            raise
        with self._cancel_lock:
            self.session, self._starting = session, False
            self._cancel_unknown = self._cancel_unknown or self.closed
        self._check_cancel_uncertainty()

    def _check_cancel_uncertainty(self):
        with self._cancel_lock:
            if self._starting or self._cancel_pending or self._cancel_unknown:
                self._cancel_unknown = True
                raise WorkerOutcomeUnknown() from None

    def _cancel_worker(self):
        # Claim the request once. Never hold the lifecycle lock across port I/O.
        with self._cancel_lock:
            if self._cancel_unknown or self._cancel_sent and self._cancel_pending:
                self._cancel_unknown = True
                raise WorkerOutcomeUnknown() from None
            if self.closed or self.session is None or self._cancel_sent:
                return
            session = self.session
            self._cancel_sent, self._cancel_pending = True, True
        try:
            with failure_boundary("WORKER_CANCEL_ACK_UNCERTAIN"):
                self.worker.cancel(session)
                result = self.worker.result(session)
                bound = (
                    type(result) in (WorkerFailure, WorkerResult)
                    and result.session_id == session.session_id
                    and result.task_id == self.task.task_id
                    and result.run_id == self.task.run_id
                )
                known = bound and (
                    type(result) is WorkerFailure and result.status != "UNKNOWN"
                    or type(result) is WorkerResult and result.worker_id == session.worker_id
                )
        except (ValueError, RepairBoundaryError):
            with self._cancel_lock:
                self._cancel_pending, self._cancel_unknown = False, True
            raise WorkerOutcomeUnknown() from None
        with self._cancel_lock:
            self._cancel_pending = False
            self._cancel_unknown = self._cancel_unknown or not known
        self._check_cancel_uncertainty()

    def _read_worker(self, read):
        self._check_cancel_uncertainty()
        try:
            result = read(self.session)
        except Exception as error:
            if isinstance(error, WorkerError) and not isinstance(error, WorkerOutcomeUnknown):
                raise
            # START has a bound session, but an interrupted read supplies
            # no terminal outcome. STOP or close cannot clear that uncertainty.
            with self._cancel_lock:
                self._cancel_unknown = True
            raise WorkerOutcomeUnknown() from None
        self._check_cancel_uncertainty()
        return result

    def _worker_result(self):
        result = self._read_worker(self.worker.result)
        if type(result) is WorkerFailure:
            require(
                result.session_id == self.session.session_id
                and result.task_id == self.task.task_id
                and result.run_id == self.task.run_id,
                "WORKER_CONTEXT",
            )
            if result.status == "UNKNOWN":
                raise WorkerOutcomeUnknown()
        return result

    @property
    def repair_limit(self):
        from runtime.meta_hackathon.selected_coding import SelectedCodingWorker

        return self.worker.policy["max_repairs"] if type(self.worker) is SelectedCodingWorker else 2

    def observe_test_failure(self, validation_session, step, result):
        from runtime.meta_hackathon.selected_coding import SelectedCodingWorker
        from runtime.mission.repair_validation import _CoreValidationSession

        if type(self.worker) is SelectedCodingWorker:
            require(type(validation_session) is _CoreValidationSession, "CODING_MODEL_FEEDBACK_BINDING")
            self.worker.validation_feedback(step, validation_session.case_failures, result.candidate)

    def produce(self, attempt_number, feedback_code):
        self._check_cancel_uncertainty()
        with self._cancel_lock:
            require(not self._cancel_sent, "CANCELLED")
        require(
            not self.closed
            and attempt_number == self.next_attempt
            and type(attempt_number) is int
            and 0 <= attempt_number <= 2,
            "PRODUCER_ATTEMPT_ORDER",
        )
        require(
            feedback_code is None or feedback_code == "TEST_FAIL", "PRODUCER_FEEDBACK"
        )
        self.next_attempt += 1  # A failed/uncertain worker is never replayed.
        require(
            not self._stopped() and self.clock() < self.task.deadline_at, "CANCELLED"
        )
        self._start_worker()
        from runtime.meta_hackathon.selected_coding import SelectedCodingWorker

        wait_seconds = 60 if type(self.worker) is SelectedCodingWorker else 20
        deadline = self.monotonic() + min(wait_seconds, self.task.deadline_at - self.clock())
        while True:
            if (
                self._stopped()
                or self.clock() >= self.task.deadline_at
                or self.monotonic() >= deadline
            ):
                self._cancel_worker()
                # A STOP request is not an acknowledgement that an already
                # dispatched transport had no outcome. Preserve its bound
                # uncertainty before considering cancellation or timeout.
                self._worker_result()
                raise ValueError("CANCELLED" if self._stopped() else "WORKER_TIMEOUT")
            self._read_worker(self.worker.poll)
            result = self._worker_result()
            if result is not None:
                break
            time.sleep(0.01)
        require(
            type(result) is WorkerResult
            and result.session_id == self.session.session_id
            and result.task_id == self.task.task_id
            and result.run_id == self.task.run_id
            and result.worker_id == self.session.worker_id,
            "WORKER_SUCCESS_REQUIRED",
        )
        require(not self._stopped(), "CANCELLED")
        # Poll and result may return after the deadline checked at loop entry.
        require(
            self.clock() < self.task.deadline_at and self.monotonic() < deadline,
            "WORKER_TIMEOUT",
        )
        root = self.materializer.materialize(self.task, self.session, result.candidate)
        self.last_root = root
        return CandidateWorkspace(root, self.session, result)

    def stop(self):
        with self._cancel_lock:
            self._stop_requested = True
        if self.cancel_token is not None:
            self.cancel_token.cancel()
        try:
            self._cancel_worker()
        except WorkerOutcomeUnknown:
            # The controller reads the signed result from its existing run;
            # an HTTP STOP response must not erase this sticky uncertainty.
            return

    def close(self):
        with self._cancel_lock:
            already_closed, self.closed = self.closed, True
        if not already_closed:
            try:
                self.worker.close()
            except Exception:
                self._check_cancel_uncertainty()
                raise
        self._check_cancel_uncertainty()
        return 0
