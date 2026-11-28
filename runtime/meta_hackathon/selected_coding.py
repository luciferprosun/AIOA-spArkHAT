"""One operator-reviewed Nebius call per turn of the existing coding controller."""

from dataclasses import dataclass
import os
import threading
import time
from datetime import datetime

from lab.archaioa.evidence import EvidenceRef
from lab.archaioa.outcome import Applied
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mission.coding_advice import (
    CodingAdviceContext,
    MODEL_TOOLS,
    observed_failure,
    selected_policy,
)
from runtime.mission.governor import ReservationRequest
from runtime.mission.liability import Reconciliation
from runtime.mission.qualified_worker import (
    MAX_COST_NANO,
    MODEL,
    QualifiedModelWorker,
    worker_lease_digest,
)
from runtime.mission.worker import WorkerOutcomeUnknown, WorkerResult, require
from runtime.mobile_gateway import wire
from runtime.mobile_gateway.service import plain
from .model_qualification import _billing, _warrant, one_call_gate


@dataclass(slots=True)
class _Turn:
    worker: QualifiedModelWorker
    warrant: object
    reservation: ReservationRequest
    review: dict
    approved: bool = False
    dispatched: bool = False
    settled: bool = False


class SelectedCodingWorker:
    def __init__(self, host, task, binding, cancel):
        self.host, self.task, self.binding, self.cancel_token = (
            host,
            task,
            binding,
            cancel,
        )
        self.profile, self.policy = selected_policy(task, binding, now=time.time())
        self.attempt, self.previous, self.observation = 0, None, None
        self.current = None
        self.lock = threading.RLock()
        self.closed = False

    def _active(self):
        require(
            not self.closed and not self.cancel_token.cancelled, "CODING_MODEL_STOPPED"
        )
        self.host.foundation.lifecycle.require_execution()
        now = time.time()
        require(
            self.policy["issued_at"] <= now < self.policy["expires_at"]
            and now
            < datetime.fromisoformat(
                self.profile["pricing_evidence"]["valid_until_utc"]
            ).timestamp(),
            "CODING_MODEL_POLICY_EXPIRED",
        )

    def validation_feedback(self, step, failures, candidate):
        with self.lock:
            self._active()
            require(
                self.current is not None
                and self.current.settled
                and step.status == "FAIL"
                and step.core_warrant_digest
                and step.profile_digest == self.host.profile.digest
                and candidate == self.previous,
                "CODING_MODEL_FEEDBACK_BINDING",
            )
            self.observation = observed_failure(
                self.task,
                self.host.profile,
                step.stage,
                failures,
                step.evidence_digest,
                step.core_warrant_digest,
            )

    def start(self, task):
        self._active()
        require(task == self.task, "CODING_MODEL_TASK_CHANGED")
        self.host.project_probe()
        if self.attempt == 0:
            self.observation = self.host.test_source(task, self.cancel_token)
        with self.lock:
            self._active()
            require(
                self.observation is not None
                and (self.current is None or self.current.settled),
                "CODING_MODEL_PREVIOUS_TURN_UNRESOLVED",
            )
            context = CodingAdviceContext.from_observation(
                task,
                self.binding,
                self.host.source_snapshot,
                self.host.profile,
                self.observation,
                self.previous,
                self.attempt,
            )
            instance = self.host.owner
            key = os.environ.get("NEBIUS_API_KEY")
            require(
                type(key) is str and bool(key), "WORKER_PROVIDER_HANDLE_UNAVAILABLE"
            )
            billing = _billing(instance)
            price = self.profile["pricing_evidence"]
            require(
                price["evidence_digest"] == billing["account_evidence_sha256"]
                and price["input_nano_usd_per_million"]
                == billing["input_nano_per_token"] * 1000000
                and price["output_nano_usd_per_million"]
                == billing["output_nano_per_token"] * 1000000,
                "CODING_MODEL_PRICE_CHANGED",
            )
            call_id = (
                "coding-"
                + canonical_sha256([task.digest, self.binding.digest, self.attempt])[
                    :32
                ]
            )
            gate, _, suite = one_call_gate(
                instance, call_id, "GO_CODING_MODEL_TURN", context.expires_at
            )
            with self.host.authority(Capability.READ) as reader:
                state = self.host.foundation.governor.inspect(reader)
            epoch = state["epoch"]
            require(
                epoch > 0
                and not state["kill"]
                and all(
                    x["state"] != "UNKNOWN" for x in state["reservations"].values()
                ),
                "WORKER_SCOPE_OR_BUDGET_UNAVAILABLE",
            )
            with self.host.authority(Capability.COMMIT) as principal:
                worker = QualifiedModelWorker.live(
                    task,
                    api_key=key,
                    gate=gate,
                    capsule_digest=instance.source[1],
                    lease_digest=worker_lease_digest(principal, epoch),
                    price_checked_at=billing["reviewed_at"],
                    coding_context=context,
                )
                operation = worker.operation(principal, epoch)
                warrant = _warrant(
                    instance,
                    task,
                    operation,
                    epoch,
                    {
                        "suite": suite,
                        "binding": self.binding.digest,
                        "observation": context.receipt_digest,
                        "recipe": self.host.profile.digest,
                        "workspace": self.host.source_snapshot.digest,
                        "billing": canonical_sha256(billing),
                    },
                    call_id=call_id,
                    nonce=canonical_sha256(["coding-turn", call_id])[:32],
                )
                reservation = ReservationRequest(
                    warrant.money_reservation_id,
                    task.task_id,
                    "nebius",
                    MODEL,
                    canonical_sha256(operation),
                    MAX_COST_NANO,
                    self.policy["model_risk_units"] // self.policy["max_model_calls"],
                )
                review = {
                    "task": task.to_dict(),
                    "binding": self.binding.digest,
                    "attempt": self.attempt,
                    "source_snapshot": self.host.source_snapshot.digest,
                    "composition": self.host.spec.digest,
                    "allowed_paths": self.host.profile.allowed_paths,
                    "tools": MODEL_TOOLS,
                    "test_observation": self.observation,
                    "prompt": context.prompt(),
                    "model": MODEL,
                    "billing": canonical_sha256(billing),
                    "max_cost_nano_usd": MAX_COST_NANO,
                    "expires_at": context.expires_at,
                    "proof": worker.approval_proof(principal, warrant, reservation),
                }
            self.current = _Turn(worker, warrant, reservation, review)
            self.observation = None
            self.attempt += 1
            return worker.mailbox.session

    def review(self):
        with self.lock:
            self._active()
            require(
                self.current is not None and not self.current.dispatched,
                "CODING_MODEL_REVIEW_UNAVAILABLE",
            )
            return {
                "review": plain(self.current.review),
                "review_digest": canonical_sha256(self.current.review),
            }

    def approve(self, owner, digest):
        with self.lock:
            self._active()
            turn = self.current
            require(
                turn is not None
                and not turn.approved
                and not turn.dispatched
                and digest == canonical_sha256(turn.review)
                and time.time() < turn.review["expires_at"],
                "CODING_MODEL_EXACT_REVIEW_REQUIRED",
            )
            foundation = self.host.foundation
            foundation.core.require(
                owner, Capability.OWNER_APPROVAL, scope=foundation.ledger.scope
            )
            self.host.owner._require_qualified_operator()
            require(
                canonical_sha256(_billing(self.host.owner)) == turn.review["billing"],
                "CODING_MODEL_PRICE_CHANGED",
            )
            with self.host.authority(Capability.COMMIT) as principal:
                self.host.project_probe()
                foundation.ledger.approve(owner, turn.warrant)
                turn.worker.bind(
                    foundation.intent_journal,
                    principal,
                    turn.warrant,
                    turn.reservation,
                    native_host=self.host.owner,
                    approval_signature=self.host.owner.identity.sign(
                        turn.review["proof"]
                    ),
                )
            turn.approved = True
            return {"approved_digest": digest, "automatic_retry": False}

    def require_call(self, worker, warrant, reservation):
        with self.lock:
            self._active()
            turn = self.current
            require(
                turn is not None
                and turn.worker is worker
                and turn.warrant == warrant
                and turn.reservation == reservation
                and worker.coding_context.binding_digest == self.binding.digest
                and time.time() < turn.review["expires_at"],
                "CODING_MODEL_RELEASE_BINDING",
            )
            with self.host.authority(Capability.READ) as reader:
                retained = self.host.owner.coding_tasks.read_coding_backend(
                    reader, self.task.task_id
                )
            require(retained == self.binding, "CODING_MODEL_BINDING_CHANGED")

    def poll(self, session):
        with self.lock:
            self._active()
            turn = self.current
            require(
                turn is not None and turn.worker.mailbox.session == session,
                "CODING_MODEL_SESSION_CHANGED",
            )
            require(
                time.time() < turn.review["expires_at"], "CODING_MODEL_POLICY_EXPIRED"
            )
            if not turn.approved:
                return ()
            first = not turn.dispatched
            if first:
                turn.dispatched = True
        if first:
            try:
                turn.worker.start(self.task)
            except BaseException:
                raise WorkerOutcomeUnknown() from None
        events = turn.worker.poll(session)
        result = turn.worker.result(session)
        if result is not None and not turn.settled:
            try:
                self._settle(turn, result)
            except (ValueError, OSError, RuntimeError):
                raise WorkerOutcomeUnknown() from None
        return events

    def _settle(self, turn, result):
        journal, identity = (
            self.host.foundation.intent_journal,
            self.host.owner.identity,
        )
        ref = canonical_sha256(turn.warrant.digest())
        expected = result.candidate.digest if type(result) is WorkerResult else None

        def settle(tx):
            original = tx.get(RecordKind.RECEIPT, "worker-" + ref)
            release = tx.get(RecordKind.RECEIPT, "worker-release-" + ref)
            require(
                original is not None and release is not None,
                "CODING_MODEL_RECEIPT_REQUIRED",
            )
            packet, signed = plain(original.payload), plain(release.payload)
            receipt = packet["receipt"]
            wire.verify(identity.spki, packet["signature"], receipt)
            wire.verify(identity.spki, signed["signature"], signed["proof"])
            _, intent = journal._load(tx, turn.warrant)
            require(
                intent is not None
                and intent["resolution"] is None
                and signed["proof"] == turn.review["proof"]
                and signed["proof"]["operation"] == intent["operation"]
                and signed["proof"]["reservation_digest"] == intent["reservation"]
                and receipt["scope"] == "LIVE"
                and receipt["task_digest"] == self.task.digest
                and receipt["model"] == MODEL
                and receipt["worker_session_id"]
                == turn.worker.mailbox.session.session_id
                and receipt["operation_hash"] == turn.warrant.operation_hash
                and receipt["warrant_digest"] == turn.warrant.digest()
                and receipt["reservation_digest"] == intent["reservation"]
                and receipt["permit_digest"] == turn.worker.gate.permit.permit_digest
                and receipt["candidate_digest"] == expected,
                "CODING_MODEL_INDEPENDENT_READBACK",
            )
            usage = receipt["usage"]
            price = self.profile["pricing_evidence"]
            cost = (
                usage["prompt_tokens"] * price["input_nano_usd_per_million"]
                + usage["completion_tokens"] * price["output_nano_usd_per_million"]
            ) // 1000000
            require(0 < cost <= turn.reservation.money_nano, "WORKER_CHARGE_BOUND")
            proof = {
                "schema": "aioa.coding-model-readback.v1",
                "task_digest": self.task.digest,
                "binding_digest": self.binding.digest,
                "attempt": turn.review["attempt"],
                "test_observation": turn.worker.coding_context.receipt_digest,
                "warrant": turn.warrant.digest(),
                "receipt": canonical_sha256(receipt),
                "candidate": expected,
                "usage": usage,
                "estimated_nano_usd": cost,
                "automatic_retry": False,
            }
            provider_ref = EvidenceRef(
                "coding-provider",
                "receipt",
                "sha256:" + canonical_sha256(receipt),
                "v1",
            )
            readback = EvidenceRef(
                "coding-readback",
                "independent-readback",
                "sha256:" + canonical_sha256(proof),
                "v1",
            )
            resolution = Reconciliation(
                turn.warrant.operation_hash,
                Applied(provider_ref.evidence_id),
                provider_ref,
                readback,
            )
            journal.apply_resolution_in_transaction(
                tx, turn.warrant, turn.warrant.lease_epoch, resolution
            )
            tx.insert(
                StoredRecord(
                    RecordKind.RECEIPT,
                    "coding-turn-" + ref,
                    journal.ledger.scope,
                    1,
                    {"proof": proof, "signature": identity.sign(proof)},
                )
            )

        with self.host.authority(Capability.COMMIT) as principal:
            journal._run(principal, Capability.COMMIT, settle)
        with self.lock:
            turn.settled = True
            if type(result) is WorkerResult:
                self.previous = result.candidate

    def result(self, session):
        with self.lock:
            turn = self.current
            require(
                turn is not None and turn.worker.mailbox.session == session,
                "CODING_MODEL_SESSION_CHANGED",
            )
            result = turn.worker.result(session)
            if result is not None and not turn.settled and turn.dispatched:
                raise WorkerOutcomeUnknown()
            return (
                result
                if turn.settled or (self.closed and not turn.dispatched)
                else None
            )

    def cancel(self, session):
        with self.lock:
            require(
                self.current is not None
                and self.current.worker.mailbox.session == session,
                "CODING_MODEL_SESSION_CHANGED",
            )
        self.close()

    interrupt = cancel

    def close(self):
        with self.lock:
            self.closed = True
            worker = self.current.worker if self.current is not None else None
        if worker is not None:
            worker.close()
