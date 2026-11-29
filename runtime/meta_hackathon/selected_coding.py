"""One operator-reviewed Nebius call per turn of the existing coding controller."""

import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime

from lab.archaioa.evidence import EvidenceRef
from lab.archaioa.outcome import Applied, NotApplied
from lab.archaioa.warrant import EffectWarrant
from runtime.core_admission import AdmissionError, Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown, MemoryPatchError
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mission.coding_advice import (
    MODEL_TOOLS,
    CodingAdviceContext,
    observed_failure,
    selected_policy,
)
from runtime.mission.governor import ReservationRequest
from runtime.mission.intent import WORKER_KIND
from runtime.mission.liability import Reconciliation
from runtime.mission.qualified_worker import (
    BASE_URL,
    MAX_COST_NANO,
    MODEL,
    OP_CLASS,
    QualifiedModelWorker,
    worker_lease_digest,
)
from runtime.mission.worker import WorkerError, WorkerOutcomeUnknown, WorkerResult, require
from runtime.mobile_gateway import wire
from runtime.mobile_gateway.service import plain
from runtime.providers.config import read_nebius_api_key
from runtime.providers.exact import ExactCallError
from runtime.providers.live_gate import LiveCallBlocked

from .model_qualification import _billing, _warrant, one_call_gate


def _call_id(task, binding, attempt):
    return "coding-" + canonical_sha256([task.digest, binding.digest, attempt])[:32]


def _signed_row(tx, identity, key, field, *, kind=RecordKind.RECEIPT):
    row = tx.get(kind, key)
    if row is None:
        return None
    row.verify()
    packet = plain(row.payload)
    wire.verify(identity.spki, packet["signature"], packet[field])
    return packet


def _terminal_readback(task, binding, attempt, approval, warrant, intent, receipt):
    operation = intent["operation"]
    payload = operation["payload"]
    profile = binding.to_dict()["selection"]
    usage = receipt["usage"]
    require(
        intent["schema"] == WORKER_KIND
        and intent["reservation"] == approval["release"]["reservation_digest"]
        and operation == approval["release"]["operation"]
        and payload["scope"] == receipt["scope"] == "LIVE"
        and payload["endpoint"] == profile["endpoint"] == BASE_URL + "/chat/completions"
        and payload["provider"] == profile["provider_id"] == "nebius"
        and payload["model"] == profile["model_id"] == receipt["model"] == MODEL
        and receipt["schema"] == "aioa.qualified-worker-observation.v1"
        and receipt["authority"] == "NONE"
        and receipt["warrant_digest"] == warrant.digest()
        and receipt["task_digest"] == payload["task_digest"] == task.digest
        and receipt["operation_hash"] == warrant.operation_hash
        and receipt["reservation_digest"] == intent["reservation"]
        and receipt["worker_session_id"] == payload["worker_session_id"]
        and receipt["permit_digest"] == payload["permit_digest"]
        and type(receipt["request_id_sha256"]) is str
        and wire.HEX64.fullmatch(receipt["request_id_sha256"])
        and (
            (
                receipt["mailbox_status"] == "SUCCEEDED"
                and receipt["finish_reason"] == "stop"
                and type(receipt["candidate_digest"]) is str
                and wire.HEX64.fullmatch(receipt["candidate_digest"])
            )
            or (
                receipt["mailbox_status"] in ("FAILED", "CANCELLED")
                and receipt["finish_reason"] in ("length", "stop")
                and receipt["candidate_digest"] is None
            )
        ),
        "CODING_MODEL_INDEPENDENT_READBACK",
    )
    require(
        type(usage) is dict
        and set(usage) == {"prompt_tokens", "completion_tokens", "total_tokens"}
        and all(type(value) is int for value in usage.values())
        and 0
        < usage["prompt_tokens"]
        <= min(2048, profile["limits"]["max_input_units"])
        and 0 < usage["completion_tokens"] <= min(256, task.max_output_tokens)
        and usage["total_tokens"]
        == usage["prompt_tokens"] + usage["completion_tokens"],
        "WORKER_USAGE_UNVERIFIED",
    )
    price = profile["pricing_evidence"]
    cost = (
        usage["prompt_tokens"] * price["input_nano_usd_per_million"]
        + usage["completion_tokens"] * price["output_nano_usd_per_million"]
    ) // 1000000
    require(
        price["fixed_nano_usd"] == 0
        and 0 < cost <= payload["max_cost_nano"] == MAX_COST_NANO,
        "WORKER_CHARGE_BOUND",
    )
    proof = {
        "schema": "aioa.coding-model-readback.v1",
        "task_digest": task.digest,
        "binding_digest": binding.digest,
        "attempt": attempt,
        "owner_review_digest": approval["review_digest"],
        "test_observation": approval["test_observation"],
        "warrant": warrant.digest(),
        "provider": "nebius",
        "model": MODEL,
        "request_id_sha256": receipt["request_id_sha256"],
        "receipt": canonical_sha256(receipt),
        "candidate": receipt["candidate_digest"],
        "mailbox_status": receipt["mailbox_status"],
        "finish_reason": receipt["finish_reason"],
        "usage": usage,
        "estimated_nano_usd": cost,
        "reserved_nano_usd": MAX_COST_NANO,
        "automatic_retry": False,
    }
    provider = EvidenceRef(
        "coding-provider", "receipt", "sha256:" + proof["receipt"], "v1"
    )
    readback = EvidenceRef(
        "coding-readback",
        "independent-readback",
        "sha256:" + canonical_sha256(proof),
        "v1",
    )
    return proof, Reconciliation(
        warrant.operation_hash, Applied(provider.evidence_id), provider, readback
    )


def retained_model_turn(tx, journal, identity, task, binding, attempt, *, settle=False):
    """Join signed transport evidence with the original approval and START."""
    call_id = _call_id(task, binding, attempt)
    row = _signed_row(
        tx, identity, "coding-approval-" + call_id, "approval", kind=RecordKind.APPROVAL
    )
    if row is None:
        return None
    approval = row["approval"]
    warrant = EffectWarrant.from_dict(approval["warrant"])
    _, original, active = journal.ledger._load(tx, warrant)
    witness = tx.get(RecordKind.APPROVAL, journal.ledger._key(warrant))
    release = approval["release"]
    refs = {
        r.evidence_id: r.digest for r in warrant.decision_dependency_root.evidence_refs
    }
    payload = release["operation"]["payload"]
    require(witness is not None, "CODING_MODEL_OWNER_WITNESS_REQUIRED")
    witness.verify()
    session = witness.payload["session_id"]
    lease = canonical_sha256(
        {
            "scope": canonical_sha256(journal.ledger.scope),
            "epoch": warrant.lease_epoch,
            "assignment_revision": witness.payload["assignment_revision"],
            "session_id": session,
        }
    )
    require(
        witness.payload["schema"] == "aioa.warrant-owner-witness.v1"
        and payload["lease_digest"] == lease
        and payload["epoch"] == warrant.lease_epoch
        and release["schema"] == "aioa.worker-owner-release.v1"
        and release["operation"]["operation_class"]
        == warrant.operation_class
        == OP_CLASS
        and payload["repository_id"] == task.repository_id
        and payload["workspace_id"] == task.workspace_id
        and payload["task_id"] == task.task_id
        and payload["source_sha"] == task.source_base_sha
        and set(refs)
        == {"suite", "binding", "observation", "recipe", "workspace", "billing"}
        and refs["billing"] == "sha256:" + approval["billing"]
        and refs["workspace"] == "sha256:" + approval["source_snapshot"]
        and original["root"] == warrant.to_dict()
        and active == warrant
        and approval["schema"] == "aioa.coding-model-approval.v1"
        and warrant.nonce == canonical_sha256(["coding-turn", call_id])[:32]
        and warrant.warrant_id == "warrant-" + call_id
        and warrant.task_id == task.task_id
        and approval["attempt"] == attempt
        and approval["task_digest"] == task.digest
        and approval["binding_digest"] == binding.digest
        and refs.get("binding") == "sha256:" + binding.digest
        and refs.get("observation") == "sha256:" + approval["test_observation"]
        and witness.payload["warrant_digest"]
        == warrant.digest()
        == release["warrant_digest"]
        and witness.payload["session_id"]
        == release["operation"]["payload"]["session_id"]
        and binding.to_dict()["selected_by_session_digest"]
        == canonical_sha256(witness.payload["session_id"])
        and warrant.operation_hash == "sha256:" + canonical_sha256(release["operation"])
        and wire.HEX64.fullmatch(approval["review_digest"]),
        "CODING_MODEL_APPROVAL_BINDING",
    )
    view = {
        "attempt": attempt,
        "warrant_digest": warrant.digest(),
        "review_digest": approval["review_digest"],
        "state": "OWNER_APPROVED",
        "readback": None,
        "automatic_retry": False,
        "owner_approval": row,
        "warrant_witness": {
            "record_id": witness.record_id,
            "revision": witness.revision,
            "payload_digest": witness.payload_digest,
            "payload": plain(witness.payload),
        },
        "signed_release": None,
    }
    _, intent = journal._load(tx, warrant)
    if intent is None:
        if witness.payload["revoked"]:
            view["state"] = "APPROVAL_REVOKED"
        require(original["consumption"] is None, "CODING_MODEL_INTENT_INTEGRITY")
        return view
    view["state"] = "STARTED_OUTCOME_UNKNOWN"
    ref = canonical_sha256(warrant.digest())
    signed_release = _signed_row(tx, identity, "worker-release-" + ref, "proof")
    if signed_release is not None:
        require(
            signed_release["proof"] == release
            and release["operation"] == intent["operation"]
            and release["reservation_digest"] == intent["reservation"],
            "CODING_MODEL_RELEASE_BINDING",
        )
        view["signed_release"] = signed_release
    packet = _signed_row(tx, identity, "worker-" + ref, "receipt") if signed_release is not None else None
    no_post = _signed_row(tx, identity, "worker-no-post-" + ref, "proof")
    if no_post is not None:
        require(tx.get(RecordKind.RECEIPT, "worker-" + ref) is None
                and intent["schema"] == WORKER_KIND
                and payload["scope"] == "LIVE"
                and release["operation"] == intent["operation"]
                and release["reservation_digest"] == intent["reservation"]
                and no_post["proof"] == {
                    "schema": "aioa.coding-model-no-post.v1",
                    "warrant_digest": warrant.digest(),
                    "operation_hash": warrant.operation_hash,
                    "reservation_digest": intent["reservation"],
                    "worker_session_id": payload["worker_session_id"],
                }, "WORKER_NO_POST_UNPROVEN")
        observation = {"no_post": no_post}
        certificate = EvidenceRef(
            "coding-no-post", "no-effect-certificate",
            "sha256:" + canonical_sha256(no_post["proof"]), "v1",
        )
        proof = {
            "schema": "aioa.coding-model-no-post-readback.v1",
            "warrant": warrant.digest(),
            "binding_digest": binding.digest,
            "owner_review_digest": approval["review_digest"],
            "certificate": certificate.digest,
            "automatic_retry": False,
        }
        readback = EvidenceRef(
            "coding-readback", "independent-readback", "sha256:" + canonical_sha256(proof), "v1",
        )
        resolution = Reconciliation(warrant.operation_hash, NotApplied(), certificate, readback)
    elif packet is not None:
        observation = packet
        proof, resolution = _terminal_readback(
            task, binding, attempt, approval, warrant, intent, packet["receipt"]
        )
    else:
        require(intent["resolution"] is None, "CODING_MODEL_READBACK_REQUIRED")
        return view
    key = "coding-turn-" + ref
    if intent["resolution"] is None:
        require(
            tx.get(RecordKind.RECEIPT, key) is None, "CODING_MODEL_INDEPENDENT_READBACK"
        )
        if not settle:
            return {
                **view,
                "state": "RECEIPT_AWAITING_RECONCILIATION",
                "observation": observation,
            }
        epoch = journal.governor._load(tx)["epoch"]
        journal.apply_resolution_in_transaction(tx, warrant, epoch, resolution)
        signed = {"proof": proof, "signature": identity.sign(proof)}
        tx.insert(
            StoredRecord(RecordKind.RECEIPT, key, journal.ledger.scope, 1, signed)
        )
    else:
        signed = _signed_row(tx, identity, key, "proof")
        require(
            signed is not None
            and signed["proof"] == proof
            and intent["resolution"] == resolution.to_dict(),
            "CODING_MODEL_SETTLEMENT_INTEGRITY",
        )
    return {
        **view,
        "state": "SETTLED",
        "readback": signed,
        "observation": observation,
        "resolution": resolution.to_dict(),
    }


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
            try:
                context = CodingAdviceContext.from_observation(
                    task,
                    self.binding,
                    self.host.source_snapshot,
                    self.host.profile,
                    self.observation,
                    self.previous,
                    self.attempt,
                )
            except WorkerError:
                raise
            except (OSError, ValueError):
                raise WorkerError("CODING_MODEL_CONTEXT_DENIED") from None
            instance = self.host.owner
            key = read_nebius_api_key()
            require(
                type(key) is str and bool(key), "WORKER_PROVIDER_HANDLE_UNAVAILABLE"
            )
            try:
                billing = _billing(instance)
            except (OSError, ValueError):
                # No model turn or dispatch exists while reviewing account evidence.
                raise WorkerError("WORKER_ACCOUNT_REVIEW_REQUIRED") from None
            price = self.profile["pricing_evidence"]
            require(
                price["evidence_digest"] == billing["account_evidence_sha256"]
                and price["input_nano_usd_per_million"]
                == billing["input_nano_per_token"] * 1000000
                and price["output_nano_usd_per_million"]
                == billing["output_nano_per_token"] * 1000000,
                "CODING_MODEL_PRICE_CHANGED",
            )
            call_id = _call_id(task, self.binding, self.attempt)
            try:
                gate, _, suite = one_call_gate(
                    instance, call_id, "GO_CODING_MODEL_TURN", context.expires_at
                )
            except (LiveCallBlocked, OSError, ValueError, sqlite3.Error):
                raise WorkerError("CODING_MODEL_LOCAL_EVIDENCE_REQUIRED") from None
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
                try:
                    worker = QualifiedModelWorker.live(
                        task,
                        api_key=key,
                        gate=gate,
                        capsule_digest=instance.source[1],
                        lease_digest=worker_lease_digest(principal, epoch),
                        price_checked_at=billing["reviewed_at"],
                        coding_context=context,
                    )
                except (ExactCallError, LiveCallBlocked):
                    raise WorkerError("CODING_MODEL_REQUEST_DENIED") from None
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
                    "local_git_port": "UNBOUND",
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
                identity = self.host.owner.identity
                require(
                    self.binding.to_dict()["selected_by_session_digest"]
                    == canonical_sha256(owner.actor_session_id),
                    "CODING_MODEL_OWNER_BINDING",
                )
                approval = {
                    "schema": "aioa.coding-model-approval.v1",
                    "task_digest": self.task.digest,
                    "binding_digest": self.binding.digest,
                    "attempt": turn.review["attempt"],
                    "review_digest": digest,
                    "warrant": turn.warrant.to_dict(),
                    "release": turn.review["proof"],
                    "test_observation": turn.worker.coding_context.receipt_digest,
                    "source_snapshot": turn.review["source_snapshot"],
                    "billing": turn.review["billing"],
                    "composition": turn.review["composition"],
                    "git_port": turn.review["local_git_port"],
                }
                call_id = _call_id(self.task, self.binding, approval["attempt"])
                signed = {"approval": approval, "signature": identity.sign(approval)}

                def record_approval(tx):
                    # STOP and session invalidation publish under this same
                    # Core serializer. Repeat admission inside the transaction.
                    self._active()
                    require(time.time() < turn.review["expires_at"], "CODING_MODEL_POLICY_EXPIRED")
                    capacity = foundation.governor._load(tx)
                    foundation.governor._epoch(capacity, turn.warrant.lease_epoch)
                    require(not capacity["kill"], "CODING_MODEL_STOPPED")
                    foundation.ledger.approve_in_transaction(tx, turn.warrant)
                    tx.insert(
                        StoredRecord(
                            RecordKind.APPROVAL,
                            "coding-approval-" + call_id,
                            foundation.ledger.scope,
                            1,
                            signed,
                        )
                    )

                foundation.ledger._run(
                    owner, Capability.OWNER_APPROVAL, record_approval
                )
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
            if not turn.dispatched:
                turn.dispatched = True
                try:
                    turn.worker.start(self.task)
                except (CommitOutcomeUnknown, WorkerOutcomeUnknown):
                    raise WorkerOutcomeUnknown() from None
                except (AdmissionError, LiveCallBlocked, MemoryPatchError, WorkerError):
                    turn.dispatched = False
                    self.closed = True
                    raise WorkerError("CODING_MODEL_START_DENIED") from None
                except (ValueError, OSError, RuntimeError):
                    raise WorkerOutcomeUnknown() from None
        events = turn.worker.poll(session)
        result = turn.worker.result(session)
        if result is not None and not turn.settled:
            try:
                self._settle(turn, result)
            except (ValueError, OSError, RuntimeError):
                raise WorkerOutcomeUnknown() from None
        return () if self.cancel_token.cancelled else events

    def _settle(self, turn, result):
        journal, identity = (
            self.host.foundation.intent_journal,
            self.host.owner.identity,
        )
        expected = result.candidate.digest if type(result) is WorkerResult else None

        def settle(tx):
            view = retained_model_turn(
                tx,
                journal,
                identity,
                self.task,
                self.binding,
                turn.review["attempt"],
                settle=True,
            )
            require(
                view is not None
                and view["state"] == "SETTLED"
                and view["warrant_digest"] == turn.warrant.digest(),
                "CODING_MODEL_INDEPENDENT_READBACK",
            )
            if view["resolution"]["outcome"]["contract_type"] == "NotApplied":
                require(type(result) is not WorkerResult
                        and view["observation"]["no_post"]["proof"]["worker_session_id"]
                        == turn.worker.mailbox.session.session_id, "CODING_MODEL_INDEPENDENT_READBACK")
            else:
                require(view["observation"]["receipt"]["worker_session_id"]
                        == turn.worker.mailbox.session.session_id
                        and view["readback"]["proof"]["candidate"] == expected
                        and view["readback"]["proof"]["mailbox_status"] == result.status,
                        "CODING_MODEL_INDEPENDENT_READBACK")

        with self.host.authority(Capability.COMMIT, settlement=True) as principal:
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
        # STOP may already own the sequencer. A worker may hold either its
        # state lock or the underlying adapter lock while waiting on that gate.
        turn = self.current
        require(
            turn is not None and turn.worker.mailbox.session == session,
            "CODING_MODEL_SESSION_CHANGED",
        )
        self.cancel_token.cancel()
        if not self.lock.acquire(blocking=False):
            raise WorkerOutcomeUnknown()
        try:
            require(self.current is turn, "CODING_MODEL_SESSION_CHANGED")
            self.closed = True
            if turn.dispatched and not turn.settled:
                # The registered token interrupts any socket. The owner of the
                # worker retires it; no synchronous wait can prove non-delivery.
                raise WorkerOutcomeUnknown()
            turn.worker.close()
        finally:
            self.lock.release()

    interrupt = cancel

    def close(self):
        with self.lock:
            self.closed = True
            worker = self.current.worker if self.current is not None else None
        if worker is not None:
            worker.close()
