"""Host-created, bounded WorkerPort for one Nebius advice request.

Preparing a mailbox and operation does no I/O to the provider. Only a fresh
paid Core START and matching one-use transport permit release one request.
Transport uncertainty leaves the original paid reservation held for independent
reconciliation. A candidate is inert and belongs to the existing validator.
"""

import hashlib
import json
import re
import threading
import time
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path

from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory,
    RecordKind,
    StoredRecord,
    transaction_active,
)
from runtime.mission.warrant import require as core_require
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.worker import (
    Task,
    WorkerError,
    WorkerFailure,
    WorkerResult,
    WorkerMailbox,
    WorkerOutcomeUnknown,
    require,
)
from runtime.providers.exact import (
    CancellationToken,
    ExactCallError,
    ExactRequest,
    exact_request_body,
    generate_http_exact,
)
from runtime.providers.live_gate import LiveCallGate, require_transport_authorization
from runtime.providers.messages import ChatMessage
from runtime.providers.coding_contracts import NEBIUS_CODING_MODEL

MODEL = NEBIUS_CODING_MODEL
BASE_URL = "https://api.tokenfactory.nebius.com/v1"
OP_CLASS = "MODEL_WORKER_ADVICE_V1"
# USD per million tokens: input 0.06, output (including reasoning) 0.24.
# These are maximum accepted rates. The host must recheck its billing terms.
MAX_COST_NANO = 2048 * 60 + 256 * 240
_HEX = re.compile(r"[a-f0-9]{64}\Z")


@dataclass(frozen=True, slots=True)
class _Connection:
    base_url: str
    api_key: str = field(repr=False)
    provider: str = "nebius"
    model: str = MODEL


def _check_candidate_key(candidate, key):
    require(all(key not in (item.text or "") and key not in item.path for item in candidate.files),
            "WORKER_CREDENTIAL_IN_RESPONSE")


def worker_lease_digest(principal, epoch):
    return canonical_sha256(
        {
            "scope": canonical_sha256(principal.scope),
            "epoch": epoch,
            "assignment_revision": principal.assignment_revision,
            "session_id": principal.actor_session_id,
        }
    )


def verify_worker_operation(operation, warrant, reservation, principal):
    """Check cost and scope again inside the existing durable START transaction."""
    p = operation["payload"]
    required = {
        "schema",
        "session_id",
        "epoch",
        "task_id",
        "task_digest",
        "worker_session_id",
        "workspace_id",
        "repository_id",
        "source_sha",
        "capsule_digest",
        "lease_digest",
        "permit_digest",
        "adapter_digest",
        "wire_sha256",
        "endpoint",
        "scope",
        "price_checked_at",
        "provider",
        "model",
        "max_cost_nano",
        "deadline_at",
    }
    core_require(
        type(p) is dict
        and set(p) == required
        and p["schema"] == "aioa.worker-model-call.v1"
        and operation["operation_class"] == OP_CLASS
        and p["task_id"] == warrant.task_id
        and p["epoch"] == warrant.lease_epoch
        and p["session_id"] == principal.actor_session_id
        and p["scope"] in ("TEST", "LIVE")
        and p["provider"] == reservation.provider_id == "nebius"
        and p["model"] == reservation.model_id == MODEL
        and all(
            type(p[k]) is str and _HEX.fullmatch(p[k])
            for k in (
                "task_digest",
                "capsule_digest",
                "lease_digest",
                "permit_digest",
                "adapter_digest",
                "wire_sha256",
            )
        )
        and p["lease_digest"] == worker_lease_digest(principal, warrant.lease_epoch)
        and p["source_sha"]
        and re.fullmatch(r"[0-9a-f]{40}", p["source_sha"])
        and (
            p["endpoint"] == BASE_URL + "/chat/completions"
            if p["scope"] == "LIVE"
            else bool(
                re.fullmatch(
                    r"http://127[.]0[.]0[.]1:[0-9]{1,5}/v1/chat/completions",
                    p["endpoint"],
                )
            )
        )
        and type(p["deadline_at"]) is int
        and type(p["price_checked_at"]) is int
        and operation["target_fingerprint"] == "sha256:" + canonical_sha256(p)
        and p["max_cost_nano"] == reservation.money_nano == MAX_COST_NANO
        and warrant.authority_scope.monetary_ceiling.currency == "USD"
        and MAX_COST_NANO
        <= warrant.authority_scope.monetary_ceiling.amount * 10**9
        <= 10_000_000,
        "WORKER_START_BINDING",
    )


class QualifiedModelWorker:
    def __init__(
        self,
        task,
        *,
        gate,
        capsule_digest,
        lease_digest,
        price_checked_at,
        connection,
        scope,
        coding_context=None,
    ):
        require(
            type(task) is Task
            and task.max_output_tokens <= 256
            and type(gate) is LiveCallGate
            and gate.permit is not None
            and gate.permit.max_live_calls == 1
            and gate.permit.transport_scope == scope,
            "WORKER_PERMIT_BINDING",
        )
        require(
            all(
                type(d) is str and _HEX.fullmatch(d)
                for d in (capsule_digest, lease_digest)
            )
            and type(price_checked_at) is int
            and type(connection) is _Connection
            and type(connection.api_key) is str
            and 1 <= len(connection.api_key) <= 2048
            and all(32 < ord(char) < 127 for char in connection.api_key)
            and (
                (
                    scope == "LIVE"
                    and connection.base_url == BASE_URL
                    and connection.api_key
                )
                or (
                    scope == "TEST"
                    and re.fullmatch(
                        r"http://127[.]0[.]0[.]1:[0-9]{1,5}/v1", connection.base_url
                    )
                    and connection.api_key == "fixture"
                )
            ),
            "WORKER_HOST_BINDING",
        )
        self.coding_context = coding_context
        self.mailbox = WorkerMailbox(task, worker_id="nebius-worker")
        self.connection, self.scope, self.gate = connection, scope, gate
        self.pins = {
            "capsule_digest": capsule_digest,
            "lease_digest": lease_digest,
            "price_checked_at": price_checked_at,
        }
        s = self.mailbox.session
        envelope = {
            "schema": "aioa.worker-candidate.v1",
            "task_id": s.task_id,
            "run_id": s.run_id,
            "session_id": s.session_id,
            "task_digest": s.task_digest,
            "files": [{"path": "...", "text": "..."}],
        }
        prompt = task.instruction
        timeout, input_limit, response_limit = 20, 2048, 16384
        if coding_context is not None:
            from runtime.mission.coding_advice import CodingAdviceContext
            require(type(coding_context) is CodingAdviceContext and coding_context.task == task,
                    'WORKER_CONTEXT_BINDING')
            prompt = coding_context.prompt()
            require(scope != "LIVE" or connection.api_key not in prompt, "WORKER_CREDENTIAL_IN_CONTEXT")
            timeout, input_limit, response_limit = coding_context.request_limits
        self.request = ExactRequest(
            "nebius",
            MODEL,
            (
                ChatMessage(
                    "system",
                    "Return only a JSON candidate with these exact bindings and proposed files: "
                    + json.dumps(envelope, separators=(",", ":")),
                ),
                ChatMessage("user", prompt),
            ),
            task.max_output_tokens,
            max_input_tokens=input_limit,
            max_response_bytes=response_limit,
            timeout_seconds=timeout,
            transport_scope=scope,
            bound_reasoning_tokens=True,
        )
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import ModelEntrypoint

        self.request = ModelEntrypoint.prepare(self.request, InvocationRole.CODING_WORKER,
                                              turn_id=s.run_id, session=s.session_id)
        self._bound = None
        self._started = self._released = self._sending = self._closed = False
        self._live_host = self._signature = None
        self._lock = threading.Lock()
        self._token = CancellationToken()
        self.provider_receipt = None
        self._receipt_failure = None
        self._finished = False
        self._post_begun = False

    @classmethod
    def live(cls, task, *, api_key, **pins):
        return cls(
            task, connection=_Connection(BASE_URL, api_key), scope="LIVE", **pins
        )

    @classmethod
    def loopback(cls, task, *, port, **pins):
        require(type(port) is int and 0 < port <= 65535, "WORKER_LOOPBACK_PORT")
        return cls(
            task,
            connection=_Connection(f"http://127.0.0.1:{port}/v1", "fixture"),
            scope="TEST",
            **pins,
        )

    def operation(self, principal, epoch):
        task = self.mailbox.task
        payload = {
            **self.pins,
            "schema": "aioa.worker-model-call.v1",
            "session_id": principal.actor_session_id,
            "epoch": epoch,
            "task_id": task.task_id,
            "task_digest": task.digest,
            "worker_session_id": self.mailbox.session.session_id,
            "workspace_id": task.workspace_id,
            "repository_id": task.repository_id,
            "source_sha": task.source_base_sha,
            "permit_digest": self.gate.permit.permit_digest,
            "adapter_digest": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "wire_sha256": hashlib.sha256(exact_request_body(self.request)).hexdigest(),
            "endpoint": self.connection.base_url + "/chat/completions",
            "scope": self.scope,
            "provider": "nebius",
            "model": MODEL,
            "max_cost_nano": MAX_COST_NANO,
            "deadline_at": self.coding_context.expires_at if self.coding_context is not None else task.deadline_at,
        }
        return {
            "operation_class": OP_CLASS,
            "target_fingerprint": "sha256:" + canonical_sha256(payload),
            "expected_target_revision": self.gate.permit.git_sha,
            "payload": payload,
        }

    def approval_proof(self, principal, warrant, reservation):
        """Canonical unsigned payload for the qualified operator's Core signer."""
        return {
            "schema": "aioa.worker-owner-release.v1",
            "warrant_digest": warrant.digest(),
            "operation": self.operation(principal, warrant.lease_epoch),
            "reservation_digest": canonical_sha256(reservation),
        }

    def _qualified_host(self, journal, principal, warrant, reservation):
        from runtime.meta_hackathon.runtime_adapter import NativeMobileComposition
        from runtime.mobile_gateway.wire import verify

        host = self._live_host
        require(
            type(host) is NativeMobileComposition
            and host.foundation is not None
            and journal is host.intent_journal is host.foundation.intent_journal
            and journal.ledger is host.ledger
            and journal.governor is host.foundation.governor
            and host.core is journal.ledger.core
            and host.missions.runner is journal.ledger.runner
            and host.missions.scope == journal.ledger.scope
            and (host.foundation.spec.selected_coding if self.coding_context is not None else
                 host.foundation.spec.to_dict()["profile"] == "OWNED_WORKER_MODEL_B_V1"),
            "QUALIFIED_WORKER_HOST_REQUIRED",
        )
        host.foundation.require_bindings()
        host.missions._native_execution_gate()
        host._require_qualified_operator()
        if self.coding_context is not None:
            host._native_coding.require_model_call(self, warrant, reservation)
        require(
            host.source == (self.gate.permit.git_sha, self.pins["capsule_digest"])
            and host.operator_principal().actor_session_id
            == principal.actor_session_id,
            "WORKER_SOURCE_OR_SESSION_CHANGED",
        )
        verify(
            host.identity.spki,
            self._signature,
            self.approval_proof(principal, warrant, reservation),
        )

    def bind(
        self,
        journal,
        principal,
        warrant,
        reservation,
        *,
        native_host=None,
        approval_signature=None,
    ):
        require(type(journal) is CoreIntentJournal, "WORKER_CORE_REQUIRED")
        with self._lock:
            require(self._bound is None and not self._started, "WORKER_ALREADY_BOUND")
            if self.scope == "LIVE":
                self._live_host, self._signature = native_host, approval_signature
                self._qualified_host(journal, principal, warrant, reservation)
            self._bound = (journal, principal, warrant, reservation)

    def _check_time(self):
        now = time.time()
        require(
            0 < (self.coding_context.expires_at if self.coding_context is not None else self.mailbox.task.deadline_at) - now <= 60
            and 0 <= now - self.pins["price_checked_at"] <= 86400,
            "WORKER_WINDOW",
        )

    @contextmanager
    def _start_scope(self, task):
        if self.scope != "LIVE" or self.coding_context is None:
            yield
            return
        controller = self._live_host.coding_tasks
        journal = self._bound[0]
        factory = journal.ledger.runner._factory
        with self._call_scope(self.mailbox.session) as handle, controller._active_lock:
            with factory.lock:
                slot = controller._active.get(task.task_id)
                require(slot is not None and not controller.closed
                        and slot["native_handle"] is handle and slot["cancel"] is handle.cancel
                        and slot["thread"] is threading.current_thread() and not handle.cancel.cancelled,
                        "CODING_MODEL_START_FENCED")
                self._live_host.foundation.lifecycle.require_execution()
                self._check_time()
                self._token = handle.cancel
                yield

    def start(self, task):
        with self._lock:
            require(
                not self._started
                and not self._closed
                and self._bound is not None
                and type(task) is Task
                and task == self.mailbox.task,
                "WORKER_START_DENIED",
            )
            self._started = True
        self._check_time()
        self.gate.require("nebius", MODEL, self.scope)
        journal, principal, warrant, reservation = self._bound
        if self.scope == "LIVE":
            self._qualified_host(journal, principal, warrant, reservation)
        operation = self.operation(principal, warrant.lease_epoch)
        # Use the controller's existing STOP lock through the durable START ACK.
        with self._start_scope(task):
            released = journal.start_paid_worker(principal, warrant, operation, reservation)
        if released["worker_step_now"] is not True:
            raise WorkerOutcomeUnknown()
        with self._lock:
            if self._closed:
                raise WorkerOutcomeUnknown()
            self._released = True
        return self.mailbox.session

    def _release(self, body):
        self._check_time()
        journal, principal, warrant, reservation = self._bound
        if self.scope == "LIVE":
            self._qualified_host(journal, principal, warrant, reservation)

        operation = self.operation(principal, warrant.lease_epoch)
        release = {
            "proof": self.approval_proof(principal, warrant, reservation),
            "signature": self._signature,
        }

        def check(tx):
            _, intent = journal._load(tx, warrant)
            journal.ledger.require_active_in_transaction(tx, warrant, consumed=True)
            state = journal.governor._load(tx)
            journal.governor._epoch(state, warrant.lease_epoch)
            require(
                not state["kill"]
                and intent is not None
                and intent["resolution"] is None
                and intent["reservation"] == canonical_sha256(reservation)
                and intent["operation"] == operation
                and intent["operation"]["payload"]["wire_sha256"]
                == hashlib.sha256(body).hexdigest(),
                "WORKER_RELEASE_DENIED",
            )
        def record_release(tx):
            check(tx)
            if self.scope == "LIVE":
                tx.insert(
                    StoredRecord(
                        RecordKind.RECEIPT,
                        "worker-release-" + canonical_sha256(warrant.digest()),
                        journal.ledger.scope,
                        1,
                        release,
                    )
                )

        selected_live = self.scope == "LIVE" and self.coding_context is not None
        journal._run(principal, Capability.COMMIT, check if selected_live else record_release)
        params = dict(
            transport=self.connection,
            payload=body,
            timeout=self.request.timeout_seconds,
            max_bytes=self.request.max_response_bytes,
        )
        auth = self.gate.authorize("nebius", MODEL, self.scope, **params)
        require_transport_authorization(
            auth, self.scope, provider_id="nebius", model_id=MODEL, **params
        )
        if selected_live:
            return self._post_scope(journal, principal, record_release)

    @contextmanager
    def _post_scope(self, journal, principal, record_release):
        factory = journal.ledger.runner._factory
        require(type(factory) is LocalCoreRecordFactory and factory.core is journal.ledger.core
                and not transaction_active(), "CODING_MODEL_CORE_DISPATCH_REQUIRED")
        # This is the existing serializer for kill/revoke transactions. Hold it
        # through the bounded request write. The SQL transaction ends first.
        with factory.lock:
            self._check_time()
            require(not self._token.cancelled, "CODING_MODEL_STOPPED")
            self._live_host.foundation.lifecycle.require_execution()
            journal._run(principal, Capability.COMMIT, record_release)
            yield

    def _begin_post(self):
        # Called inside the Core serializer, after the release ACK and the
        # transport's final cancellation/monotonic deadline check.
        journal, principal, warrant, _ = self._bound
        journal.ledger.core.require(principal, Capability.COMMIT, scope=journal.ledger.scope)
        journal.ledger._check(warrant)
        require(time.monotonic() < self._live_host._auth_deadline
                and time.time() < self._live_host._tls_expires, "WORKER_SESSION_EXPIRED")
        self._check_time()
        require(not self._token.cancelled, "CODING_MODEL_STOPPED")
        self._post_begun = True

    def _call_scope(self, session):
        if self.scope != "LIVE":
            return nullcontext(None)
        if self.coding_context is None:
            return self._live_host.missions._native_synchronous(session.session_id, "WORKER_MODEL_CALL")
        from runtime.meta_hackathon.native_authority import NativeOwnedWorkHandle

        lifecycle = self._live_host.foundation.lifecycle
        with lifecycle.lock:
            lifecycle.require_execution()
            handle = getattr(lifecycle._boundary, "work_handle", None)
            require(type(handle) is NativeOwnedWorkHandle
                    and lifecycle._handles.get(session.task_id) is handle
                    and handle.role == "CODING_WORKER" and handle.started and not handle.quarantined
                    and handle.producer is self._live_host.coding_tasks and handle.foundation is lifecycle.foundation
                    and handle.thread is threading.current_thread() and not handle.cancel.cancelled,
                    "NATIVE_WORKER_HANDLE_REQUIRED")
        return nullcontext(handle)

    def poll(self, session):
        self.mailbox._check(session)
        with self._lock:
            require(self._released, "WORKER_NOT_RELEASED")
            send = not self._sending and not self._closed
            self._sending = True
        if send:
            selected_live = self.scope == "LIVE" and self.coding_context is not None
            try:
                self._check_time()
                deadline = (
                    time.monotonic() + (self.coding_context.expires_at if self.coding_context is not None
                                        else self.mailbox.task.deadline_at) - time.time()
                )
                with self._call_scope(session) as handle:
                    with self._lock:
                        require(not self._closed, "WORKER_CLOSED")
                        if self.scope == "LIVE":
                            require(handle is not None, "NATIVE_WORKER_HANDLE_REQUIRED")
                            self._token = handle.cancel
                    try:
                        post_guard = {"begin_post": self._begin_post} if selected_live else {}
                        result = generate_http_exact(
                            self.connection, self.request, self._token, deadline,
                            fixture=self.scope == "TEST", before_send=self._release,
                            **post_guard,
                        )
                    except ExactCallError as error:
                        with self._lock:
                            if not selected_live:
                                require(not self._closed and not self._token.cancelled, "WORKER_CLOSED")
                            self._accept_incomplete(session, error)
                    else:
                        with self._lock:
                            if not selected_live:
                                require(not self._closed and not self._token.cancelled, "WORKER_CLOSED")
                            self._accept_result(session, result)
            except Exception:
                with self._lock:
                    if selected_live and not self._post_begun:
                        try:
                            self._record_no_post()
                        except (ValueError, RuntimeError, OSError):
                            self._fail_with(session, "OUTCOME_UNKNOWN")
                        else:
                            self._fail_with(session, "CANCELLED" if self._token.cancelled else "TIMEOUT")
                    else:
                        self._fail_with(session, "OUTCOME_UNKNOWN")
            finally:
                with self._lock:
                    self._finished = True
        with self._lock:
            if self._sending and not self._finished and not self._closed:
                return ()
            events = self.mailbox.drain(session)
            if self._receipt_failure or (self.coding_context is not None and self._token.cancelled):
                return tuple(
                    event
                    for event in events
                    if event.kind not in ("CANDIDATE", "COMPLETED")
                )
            return events

    def _fail_with(self, session, code):
        self._receipt_failure = WorkerFailure(session.session_id, session.task_id, session.run_id, code)
        self.mailbox.fail(session, code)

    def _accept_incomplete(self, session, error):
        metadata = error.safe_metadata
        require(self.coding_context is not None and error.code == "INCOMPLETE_COMPLETION"
                and metadata.get("http_status") == 200 and metadata.get("provider") == "nebius"
                and metadata.get("requested_model") == metadata.get("reported_model") == MODEL
                and metadata.get("finish_reason") == "length", "WORKER_TERMINAL_UNVERIFIED")
        request_id, usage = metadata.get("request_id"), metadata.get("usage")
        self._check_usage(request_id, usage)
        self.mailbox.fail(session, "CANCELLED" if self._token.cancelled else "PROTOCOL")
        self._store_observation(session, self.mailbox.result(session), MODEL, request_id, usage, "length")

    def _check_usage(self, request_id, usage):
        require(
            type(request_id) is str and 0 < len(request_id) <= 256
            and type(usage) is dict
            and set(usage) == {"prompt_tokens", "completion_tokens", "total_tokens"}
            and all(type(value) is int for value in usage.values())
            and usage["prompt_tokens"] > 0
            and usage["completion_tokens"] > 0
            and usage["total_tokens"]
            == usage["prompt_tokens"] + usage["completion_tokens"],
            "WORKER_USAGE_UNVERIFIED",
        )
        if self.coding_context is not None:
            require(usage['prompt_tokens'] <= self.request.max_input_tokens
                    and usage['completion_tokens'] <= self.request.max_output_tokens, 'WORKER_USAGE_BOUND')

    def _accept_result(self, session, result):
        usage = result.usage
        self._check_usage(result.request_id, usage)
        selected_live = self.coding_context is not None and self.scope == "LIVE"
        if selected_live and (self._closed or self._token.cancelled):
            self._fail_with(session, "CANCELLED")
        elif selected_live and self.connection.api_key in result.content:
            self._fail_with(session, "PROTOCOL")
        else:
            self.mailbox.complete_json(
                session,
                result.content.encode("utf-8"),
                completion_tokens=usage["completion_tokens"],
            )
            candidate = self.mailbox.result(session)
            if selected_live and type(candidate) is WorkerResult:
                try:
                    _check_candidate_key(candidate.candidate, self.connection.api_key)
                except WorkerError:
                    self._fail_with(session, "PROTOCOL")
        candidate = self._receipt_failure or self.mailbox.result(session)
        self._store_observation(session, candidate, result.reported_model, result.request_id, usage, "stop")

    def _store_observation(self, session, candidate, model, request_id, usage, finish_reason):
        receipt = {
            "schema": "aioa.qualified-worker-observation.v1",
            "authority": "NONE",
            "scope": self.scope,
            "task_digest": session.task_digest,
            "worker_session_id": session.session_id,
            "model": model,
            "request_id_sha256": hashlib.sha256(request_id.encode()).hexdigest(),
            "usage": usage,
            "candidate_digest": candidate.candidate.digest
            if type(candidate) is WorkerResult
            else None,
            "mailbox_status": candidate.status,
            "permit_digest": self.gate.permit.permit_digest,
        }
        _, _, warrant, reservation = self._bound
        if self.coding_context is not None:
            receipt["finish_reason"] = finish_reason
        receipt.update(
            warrant_digest=warrant.digest(),
            operation_hash=warrant.operation_hash,
            reservation_digest=canonical_sha256(reservation),
        )
        packet = {
            "receipt": receipt,
            "signature": self._live_host.identity.sign(receipt)
            if self.scope == "LIVE"
            else None,
        }
        self._store_transport_record("worker-", packet)
        self.provider_receipt = packet

    def _record_no_post(self):
        require(self._released and not self._post_begun, "WORKER_NO_POST_UNPROVEN")
        _, _, warrant, reservation = self._bound
        proof = {
            "schema": "aioa.coding-model-no-post.v1",
            "warrant_digest": warrant.digest(),
            "operation_hash": warrant.operation_hash,
            "reservation_digest": canonical_sha256(reservation),
            "worker_session_id": self.mailbox.session.session_id,
        }
        self._store_transport_record(
            "worker-no-post-", {"proof": proof, "signature": self._live_host.identity.sign(proof)}
        )

    def _store_transport_record(self, prefix, packet):
        journal, principal, warrant, reservation = self._bound
        row = StoredRecord(
            RecordKind.RECEIPT, prefix + canonical_sha256(warrant.digest()),
            journal.ledger.scope, 1, packet,
        )
        def retain(tx):
            if self.scope == "LIVE" and self.coding_context is not None:
                _, intent = journal._load(tx, warrant)
                require(intent is not None and intent["resolution"] is None
                        and intent["reservation"] == canonical_sha256(reservation)
                        and intent["operation"]["payload"]["worker_session_id"] == self.mailbox.session.session_id,
                        "WORKER_OBSERVATION_BINDING")
            tx.insert(row)

        # The original Core COMMIT principal may append evidence for its
        # existing START even after execution is fenced. Fresh settlement
        # authority independently verifies the receipt before changing budget.
        journal._run(principal, Capability.COMMIT, retain)

    def result(self, session):
        with self._lock:
            self.mailbox._check(session)
            if self._sending and not self._finished and not self._closed:
                return None
            return self._receipt_failure or self.mailbox.result(session)

    def cancel(self, session):
        self.mailbox._check(session)
        self.close()

    interrupt = cancel

    def close(self):
        with self._lock:
            self._closed = True
            # The selected call borrows the controller's STOP token. A finished
            # transport has nothing to interrupt; validation and Git still use it.
            if self.coding_context is not None and self._finished:
                return
            started = self._started
            awaiting_evidence = (
                self.scope == "LIVE" and self.coding_context is not None
                and self._sending and not self._finished
            )
            if started and not self._finished and not awaiting_evidence:
                s = self.mailbox.session
                self._receipt_failure = WorkerFailure(
                    s.session_id, s.task_id, s.run_id, "OUTCOME_UNKNOWN"
                )
        self._token.cancel()
        if awaiting_evidence:
            return
        self.mailbox.fail(
            self.mailbox.session, "OUTCOME_UNKNOWN" if started else "CLOSED"
        )
