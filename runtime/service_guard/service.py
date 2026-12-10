"""Service effects inside the existing Core, scoped transaction runner and scheduler.

All database callbacks are pure durable bookkeeping. External effects never run
inside a retryable transaction. An acknowledged intent is consumed once; every
later delivery takes the read-only target reconciliation route.
"""

from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import threading
import time
import uuid

from runtime.core_admission import Capability, CoreAdmission
from runtime.memory_patch.persistence._guardian_native import native_producer
from runtime.memory_patch.audit import append_domain_event
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown, MemoryPatchError
from runtime.memory_patch.persistence.idempotency import OperationBinding, execute_once
from runtime.memory_patch.persistence.ports import (
    RecordKind, StoredRecord, TransactionContext, TransactionRunner,
)
from runtime.mission.contracts import MissionError, logical_id
from runtime.providers.nvidia import ProviderError, ProviderRequest, ProviderResponse
from runtime.service_guard.contracts import (
    EFFECT, OUTPUT_SCHEMA, GuardError, ServicePolicy, actor_contract,
    check_observation, parse_proposal,
)
from runtime.service_guard.target import TargetUnknown, _issue_effect


def plain(value):
    return json.loads(canonical_json_bytes(value))


class CoreServiceGuard:
    """Admitted domain service; does not create a Core, credential source or loop."""
    @staticmethod
    @native_producer
    def dispatch_registered_remote_git(route,principal,warrant,operation,reservation,*,cancel):
        """Same-Core, USD0 remote START; no credential/effect before its ACK."""
        from runtime.mission.git_publish import CoreRemoteGitRoute, PdfArtifactPlan, SelectedGitPlan
        from runtime.mission.warrant import WarrantError, require
        require(type(route) is CoreRemoteGitRoute,'GITHUB_REGISTERED_ROUTE_REQUIRED')
        route.core.require(principal,Capability.COMMIT,scope=route.scope)
        if type(route.plan) in (SelectedGitPlan, PdfArtifactPlan):
            from runtime.mission.github_qualification import require_owner_actuator_authority

            require_owner_actuator_authority()
        local_patch=route.mode=='LOCAL_PATCH_FIXTURE'
        publication=getattr(route,'publication',None)
        local_coding=getattr(route,'local_coding',None)
        if not local_patch:
            from runtime.mcp_bridge.github_remote import require_workflow_policy

        with route.target_guard():
            route.check();require(not cancel.cancelled,'GITHUB_STOPPED')
            prepared_plan = route.plan if local_patch and getattr(route, 'native_access', None) is not None else None
            prepared_digest = prepared_plan.digest if prepared_plan is not None else None
            def start(tx):
                _,existing=route.journal._load(tx,warrant)
                # Delivery of an already acknowledged intent is read-only,
                # including after a consumed warrant or expired owner session.
                if existing is None:
                    if publication is not None:
                        publication._require_dispatch_in_transaction(tx, route.plan, cancel)
                    if prepared_plan is None:route.validate(tx,warrant,operation)
                    else:route.validate(tx,warrant,operation,
                        _prepared_plan=prepared_plan,_prepared_plan_digest=prepared_digest)
                    if not local_patch:
                        # These checks use only the pinned plan and tree. A local
                        # policy refusal needs no effect intent or credential.
                        try:
                            route.plan.require_public_content()
                            require_workflow_policy(route.plan,route.base,route.tree)
                        except ValueError as denial:
                            raise WarrantError(str(denial)) from None
                require(reservation.money_nano==0 and reservation.risk_units==1,'GITHUB_RESOURCE_BINDING')
                return route.journal._start_in_transaction(tx,warrant,operation,reservation,
                    local_zero=local_patch,remote_zero=not local_patch)
            start_gate = (publication._serialized() if publication is not None else
                          local_coding.hold() if local_coding is not None else nullcontext())
            with start_gate:
                if local_coding is not None:
                    local_coding.require_owned(route, cancel)
                marker=route._run(principal,Capability.COMMIT,start)
            if prepared_plan is not None:
                route._require_native_local_source(prepared_plan,prepared_digest)
            if not marker['local_step_now' if local_patch else 'remote_step_now']:return marker
            def release():
                if local_coding is not None:
                    with local_coding.hold():
                        local_coding.require_owned(route, cancel)
                route.check();require(not cancel.cancelled,'GITHUB_STOPPED')
                if local_patch and getattr(route, 'native_access', None) is not None:
                    release_plan=route.plan
                    release_digest=release_plan.digest
                    route._run(principal,Capability.COMMIT,lambda tx:
                        route.validate(tx,warrant,operation,consumed=True,
                            _prepared_plan=release_plan,_prepared_plan_digest=release_digest))
                    route._require_native_local_source(release_plan,release_digest)
                else:
                    route._run(principal,Capability.COMMIT,lambda tx:
                        route.validate(tx,warrant,operation,consumed=True))
            release()
            if local_patch:
                return route._dispatch_local_patch(principal,warrant,operation,release,cancel)
            api=route.bind_api(release,cancel)
            route.record_credential_scope(principal,warrant,operation,api)
            options=({'reader':publication._readback_api(route.plan,route.base,route.request_budget)}
                     if publication is not None else {})
            observation=api.execute(check=release,cancel=cancel,
                begin_step=lambda step,digest:route.begin_step(principal,warrant,operation,step,digest),**options)
            release()
            if publication is not None:
                return route._complete_remote(principal,warrant,observation)
            return route.complete(principal,warrant,observation)

    @staticmethod
    def dispatch_registered_local(route, principal, warrant, operation, reservation, *, check, cancel):
        """Local-zero slice over the SAME journal and Core session registry.

        Callbacks are native registered ports, never supplied by HTTP/model/MCP.
        Only an acknowledged START grants the immediate bounded attempt.
        """
        from runtime.mission.tools import CoreToolRoute
        from runtime.mission.warrant import require
        from runtime.mission.liability import Reconciliation
        require(type(route) is CoreToolRoute and callable(check) and route.verifier is not None,
                'LOCAL_ROUTE_REQUIRED')
        route.core.require(principal, Capability.COMMIT, scope=route.scope)
        with route.target_guard():
            check()
            require(not cancel.cancelled, 'LOCAL_STOPPED')
            def start(tx):
                grant=route.validate_registered_local(tx, warrant, operation)
                require(reservation.risk_units<=grant.risk_units and reservation.money_nano==0,
                        'LOCAL_RESOURCE_GRANT_MISMATCH')
                return route.journal._start_in_transaction(tx, warrant, operation, reservation, local_zero=True)
            marker = route._run(principal, Capability.COMMIT, start)
            if not marker['local_step_now']: return marker
            def release():
                check()
                require(not cancel.cancelled, 'LOCAL_STOPPED')
                route._run(principal, Capability.COMMIT, lambda tx:
                    route.validate_registered_local(tx, warrant, operation, consumed=True))
            release()
            route.executor(operation, warrant, release, cancel)
            require(not cancel.cancelled, 'LOCAL_STOPPED_READBACK_REQUIRED')
            resolution = route.verifier(operation, warrant)
            require(type(resolution) is Reconciliation and resolution.operation_digest == warrant.operation_hash,
                    'LOCAL_READBACK_REQUIRED')
            return route._run(principal, Capability.COMMIT, lambda tx:
                route.journal.apply_resolution_in_transaction(tx, warrant, warrant.lease_epoch, resolution))

    def __init__(self, core, runner, policy, target, *, clock=time.time, governor_binding=None,
                 decision_context_reader=None):
        target_port = (
            type(getattr(target, "scope", None)) is type(policy.scope)
            and type(getattr(target, "target_id", None)) is str
            and all(callable(getattr(target, name, None)) for name in ("read", "receipt", "dispatch"))
        ) if type(policy) is ServicePolicy else False
        if (type(core) is not CoreAdmission or type(runner) is not TransactionRunner
                or type(policy) is not ServicePolicy or not target_port
                or target.scope != policy.scope or target.target_id != policy.target_id
                or not callable(clock)):
            raise GuardError("INVALID_SERVICE_BINDINGS")
        self.core, self.runner, self.policy, self.target = core, runner, policy, target
        self.clock = clock
        self._effect_lock = threading.RLock()
        if governor_binding is not None:
            from runtime.mission.governor import GovernorBinding
            if (type(governor_binding) is not GovernorBinding
                    or governor_binding.governor.core is not core
                    or governor_binding.governor.runner is not runner
                    or governor_binding.governor.policy.scope != policy.scope):
                raise GuardError('INVALID_GOVERNOR_BINDINGS')
        self._governor_binding=governor_binding
        if decision_context_reader is not None:
            from runtime.memory_patch.retrieval.dependencies import CoreSelectedContextReader
            from runtime.service_guard.target import LoopbackTargetClient
            if (type(decision_context_reader) is not CoreSelectedContextReader
                    or decision_context_reader.core is not core
                    or decision_context_reader.request.scope != policy.scope
                    or type(target) is not LoopbackTargetClient):
                raise GuardError('INVALID_FIXTURE_DECISION_CONTEXT_BINDINGS')
        self._decision_context_reader=decision_context_reader

    def _decision_context(self):
        if self._decision_context_reader is None:
            raise GuardError('DECISION_CONTEXT_RESOLVER_REQUIRED')
        try:
            return self._decision_context_reader.current(self.core.local_operator(Capability.READ))
        except Exception:
            raise GuardError('DECISION_CONTEXT_ADMISSION_FAILED') from None

    def _now(self):
        value = self.clock()
        if type(value) not in (int, float) or not 0 <= value <= 2**53:
            raise GuardError("INVALID_GUARD_CLOCK")
        return int(value)

    def _require(self, principal, purpose):
        self.core.require(principal, purpose, scope=self.policy.scope)

    def _key(self, operation_id, phase):
        logical_id(operation_id)
        return canonical_sha256(("nv09-service", self.policy.scope, operation_id, phase))

    def _get(self, operation_id, phase):
        principal = self.core.local_operator(Capability.READ)
        key = self._key(operation_id, phase)
        record = self.runner.run(TransactionContext(principal, Capability.READ),
                                 lambda tx: tx.get(RecordKind.OPERATION, key))
        if record is None:
            return None
        payload = record.payload
        if (set(payload) != {"operation_kind", "payload_digest", "outcome"}
                or payload["operation_kind"] != "nv09-" + phase
                or canonical_sha256(payload["outcome"]) != payload["payload_digest"]):
            raise GuardError("GUARD_RECORD_INTEGRITY")
        return plain(payload["outcome"])

    def _put(self, principal, purpose, operation_id, phase, outcome):
        self._require(principal, purpose)
        key = self._key(operation_id, phase)
        binding = OperationBinding.bind(key, "nv09-" + phase, outcome)
        # Local journal metadata only. Prepare outside retryable callbacks;
        # never feed this timestamp back into consent/dispatch authority.
        recorded_at = datetime.now(timezone.utc)

        def write(tx):
            def record():
                audits=tx.scan(RecordKind.AUDIT,limit=1024)
                if len(audits) >= 1024:
                    raise GuardError('GUARD_AUDIT_QUOTA')
                legacy=any(row.payload.get('state') == 'SERVICE_GUARD' for row in audits)
                if legacy:
                    # Continue an existing legacy namespace exactly; never
                    # rewrite/adopt these rows as a native memory audit chain.
                    # Governor adoption of this namespace remains fail closed.
                    for row in audits:
                        a=row.payload
                        fields={'state','phase','operation_id','outcome_digest'}
                        if (set(a) not in (fields,fields|{'recorded_at'})
                                or a['state'] != 'SERVICE_GUARD'
                                or a['phase'] not in ('approval','revocation','proposal','intent','receipt','verified','blocked')
                                or row.record_id != 'nv09-'+self._key(a['operation_id'],a['phase'])):
                            raise GuardError('LEGACY_GUARD_AUDIT_INTEGRITY')
                        original=tx.get(RecordKind.OPERATION,row.record_id[5:])
                        if (original is None or original.payload.get('operation_kind') != 'nv09-'+a['phase']
                                or canonical_sha256(original.payload.get('outcome')) != a['outcome_digest']
                                or original.payload.get('payload_digest') != a['outcome_digest']
                                or ('recorded_at' in a and (type(a['recorded_at']) is not int or not 0 <= a['recorded_at'] <= 2**53))):
                            raise GuardError('LEGACY_GUARD_AUDIT_INTEGRITY')
                    tx.insert(StoredRecord(RecordKind.AUDIT,'nv09-'+key,self.policy.scope,1,
                        {'state':'SERVICE_GUARD','phase':phase,'operation_id':operation_id,
                         'outcome_digest':binding.payload_digest,'recorded_at':int(recorded_at.timestamp())}))
                else:
                    append_domain_event(tx, binding, event_id="nv09-" + key,
                        proof_id="nv09-outbox-" + key, resource_id=key,
                        before=None, after=phase, content_digest=binding.payload_digest,
                        at=recorded_at)
                return outcome
            return execute_once(tx, binding, record)

        return self.runner.run(TransactionContext(principal, purpose), write)

    def approve(self, principal, operation_id, *, validity_seconds=300):
        self._require(principal, Capability.OWNER_APPROVAL)
        if type(validity_seconds) is not int or not 1 <= validity_seconds <= self.policy.max_validity_seconds:
            raise GuardError("CONSENT_VALIDITY_DENIED")
        with self._effect_lock:
            if self._get(operation_id, "approval") is not None:
                raise GuardError("CONSENT_ALREADY_BOUND")
            observed = check_observation(self.target.read(), self.policy)
            if observed["mode"] != "NORMAL":
                raise GuardError("EFFECT_POLICY_DENIED")
            now = self._now()
            approval = {"operation_id": operation_id, "scope": list(self.policy.scope.binding()),
                        "target_id": self.policy.target_id,
                        "approved_revision": observed["revision"],
                        "before_effect_count": observed["effect_count"],
                        "effect_class": EFFECT, "max_effects": 1,
                        "policy_digest": self.policy.digest, "policy_decision": "ALLOW",
                        "consent_id": uuid.uuid4().hex, "approved_at": now,
                        "expires_at": now + validity_seconds}
            if self._decision_context_reader is not None:
                approval['decision_context_root']=self._decision_context().dependency_digest
            self._put(principal, Capability.OWNER_APPROVAL, operation_id, "approval", approval)
            return approval

    def revoke(self, principal, operation_id):
        self._require(principal, Capability.OWNER_APPROVAL)
        with self._effect_lock:
            approval = self._get(operation_id, "approval")
            if approval is None:
                raise GuardError("CONSENT_REQUIRED")
            previous = self._get(operation_id, "revocation")
            if previous is not None:
                return previous
            value = {"operation_id": operation_id, "approval_digest": canonical_sha256(approval),
                     "revoked_at": self._now()}
            self._put(principal, Capability.OWNER_APPROVAL, operation_id, "revocation", value)
            return value

    def inspect(self, principal, operation_id):
        self._require(principal, Capability.READ)
        return {name: self._get(operation_id, name) for name in
                ("approval", "revocation", "proposal", "intent", "receipt", "verified", "blocked")}

    def receipt_graph(self, principal, operation_id):
        """One bounded, Core-scoped READ snapshot; no target call or mutation."""
        from runtime.service_guard.receipt_graph import PHASES, project_receipt_graph
        self._require(principal, Capability.READ)

        def project(tx):
            records, audits = {}, {}
            for phase in PHASES:
                key = self._key(operation_id, phase)
                record = tx.get(RecordKind.OPERATION, key)
                audit = tx.get(RecordKind.AUDIT, "nv09-" + key)
                if record is not None:
                    records[phase] = record
                if audit is not None:
                    audits[phase] = audit
            return project_receipt_graph(records, audits, policy=self.policy, operation_id=operation_id)

        return self.runner.run(TransactionContext(principal, Capability.READ), project)

    def shadow_delta(self,principal,operation_id):
        """Existing fixture READ path; no target effect or authority issued."""
        from runtime.service_guard.target import LoopbackTargetClient
        from runtime.service_guard.receipt_graph import PHASES
        from runtime.service_guard.shadow_delta import project_shadow_delta
        from runtime.memory_patch.audit import domain_chain,decode_audit
        self._require(principal,Capability.READ)
        if type(self.target) is not LoopbackTargetClient:
            raise GuardError('SHADOW_DELTA_REQUIRES_EXISTING_FIXTURE_TARGET')
        logical_id(operation_id)
        try:observed=self.target.read()
        except Exception:observed=None
        try:context=self._decision_context();context_error=False
        except GuardError:context=None;context_error=True
        def project(tx):
            records,audits={},{}
            try:
                domain_chain(tx)
                for phase in PHASES:
                    key=self._key(operation_id,phase)
                    record=tx.get(RecordKind.OPERATION,key);audit=tx.get(RecordKind.AUDIT,'nv09-'+key)
                    if record is not None:
                        if (set(record.payload)!={'operation_kind','payload_digest','outcome'}
                                or record.payload['operation_kind']!='nv09-'+phase
                                or record.payload['payload_digest']!=canonical_sha256(record.payload['outcome'])):
                            raise GuardError('MALFORMED_NATIVE_CAUSAL_OPERATION')
                        if audit is None:raise GuardError('MISSING_NATIVE_CAUSAL_AUDIT')
                        event=decode_audit(audit)
                        outbox=tx.get(RecordKind.OUTBOX,'nv09-outbox-'+key)
                        binding=OperationBinding(key,'nv09-'+phase,record.payload['payload_digest'])
                        if (outbox is None or set(outbox.payload)!={'state','event_id','event_digest',
                                'operation_digest','proof_id','core_entry_hash'}
                                or outbox.payload['state'] not in ('PENDING','PUBLISHED')
                                or outbox.payload['event_id']!='nv09-'+key
                                or outbox.payload['proof_id']!='nv09-outbox-'+key
                                or outbox.payload['event_digest']!=event.event_hash
                                or outbox.payload['operation_digest']!=canonical_sha256(
                                    {'scope':principal.scope.binding(),'operation':binding})):
                            raise GuardError('MISSING_NATIVE_CAUSAL_OUTBOX')
                        records[phase]=record
                    if audit is not None:audits[phase]=audit
            except (MemoryPatchError,ValueError,TypeError,KeyError):
                records,audits={},{}
            return project_shadow_delta(records,audits,policy=self.policy,operation_id=operation_id,
                readback=observed,current_dependency=context,context_error=context_error)
        return self.runner.run(TransactionContext(principal,Capability.READ),project)

    def _expired_approval(self, operation_id):
        # An observed expiry/policy denial is terminal for this immutable
        # approval, including before intent creation and after clock rollback.
        self._put(self.core.local_operator(Capability.COMMIT), Capability.COMMIT,
                  operation_id, "blocked", {"reason": "CONSENT_EXPIRED_OR_POLICY_CHANGED"})
        raise GuardError("CONSENT_EXPIRED_OR_POLICY_CHANGED")

    def _allowed(self, operation_id, proposal, observed):
        approval = self._get(operation_id, "approval")
        if approval is None:
            raise GuardError("CONSENT_REQUIRED")
        if self._get(operation_id, "revocation") is not None:
            raise GuardError("CONSENT_REVOKED")
        if self._decision_context_reader is not None or 'decision_context_root' in approval:
            if approval.get('decision_context_root') != self._decision_context().dependency_digest:
                raise GuardError('STALE_DECISION_CONTEXT')
        if (approval["scope"] != list(self.policy.scope.binding())
                or approval["target_id"] != self.policy.target_id
                or approval["policy_digest"] != self.policy.digest
                or approval["policy_decision"] != "ALLOW" or approval["max_effects"] != 1
                or approval["effect_class"] != EFFECT
                or not approval["approved_at"] <= self._now() < approval["expires_at"]):
            self._expired_approval(operation_id)
        check_observation(observed, self.policy)
        if (observed["revision"] != approval["approved_revision"]
                or observed["effect_count"] != approval["before_effect_count"]
                or observed["mode"] != "NORMAL"):
            raise GuardError("STALE_TARGET")
        if (proposal["target_id"] != self.policy.target_id
                or proposal["expected_target_revision"] != observed["revision"]
                or proposal["observed_mode"] != observed["mode"]
                or proposal["proposed_effect"] != EFFECT):
            raise GuardError("STALE_OR_DISALLOWED_PROPOSAL")
        return approval

    def _command(self, operation_id, approval, proposal):
        value = {"operation_id": operation_id, "scope": list(self.policy.scope.binding()),
                 "target_id": self.policy.target_id, "expected_revision": approval["approved_revision"],
                 "before_effect_count": approval["before_effect_count"], "effect_class": EFFECT,
                 "approval_digest": canonical_sha256(approval), "policy_digest": self.policy.digest,
                 "proposal_digest": canonical_sha256(proposal), "expires_at": approval["expires_at"],
                 "idempotency_key": self._key(operation_id, "effect")}
        return {**value, "request_digest": canonical_sha256(value)}

    def _boundary_check(self, principal, operation_id, proposal, command, scheduler):
        self._require(principal, Capability.COMMIT)
        if (scheduler.bindings.service_guard.guard is not self
                or scheduler.profile.owner_scope != self.policy.scope
                or scheduler.bindings.service_guard.operation_id != operation_id):
            raise GuardError("SCHEDULER_GUARD_BINDING_MISMATCH")
        if scheduler._stop.is_set() or scheduler._closed:
            raise GuardError("SCHEDULER_STOPPED_BEFORE_EFFECT")
        # Read target first, then current consent/revocation/time. No model data
        # or cached receipt substitutes for this independent boundary GET.
        observed = self.target.read()
        approval = self._allowed(operation_id, proposal, observed)
        if (self._command(operation_id, approval, proposal) != command
                or self._get(operation_id, "intent") != command
                or self._get(operation_id, "receipt") is not None
                or self._get(operation_id, "blocked") is not None):
            raise GuardError("EFFECT_BINDING_CHANGED")
        self._require(principal, Capability.COMMIT)
        if self._now() >= approval["expires_at"]:
            self._expired_approval(operation_id)
        if self._governor_binding is not None:
            from runtime.mission.governor import GovernorError
            binding=self._governor_binding
            try:
                marker=binding.governor.dispatch_commit(principal,self._key(operation_id,'effect-risk'),binding.epoch)
            except GovernorError as error:
                raise GuardError(error.reason.value) from None
            if not marker['dispatch_now']:
                raise GuardError('GOVERNOR_EFFECT_RECONCILE_REQUIRED')

    def _reserve_effect_risk(self, principal, operation_id, command, model_id):
        if self._governor_binding is None:return
        from runtime.mission.governor import GovernorError,ReservationRequest
        binding=self._governor_binding
        try:
            binding.governor.reserve(principal,ReservationRequest(self._key(operation_id,'effect-risk'),
                binding.task_id,'service-target',model_id,canonical_sha256(command),0,
                binding.advisory_risk_units),binding.epoch)
        except GovernorError as error:
            raise GuardError(error.reason.value) from None

    def _settle_effect_risk(self, principal, operation_id, event):
        if self._governor_binding is not None:
            binding=self._governor_binding
            binding.governor.settle(principal,self._key(operation_id,'effect-risk'),binding.epoch,
                canonical_sha256(event))

    def _proposal(self, scheduler, operation_id, observation, advisory_context=None):
        old = self._get(operation_id, "proposal")
        if old is not None:
            return parse_proposal(old)
        s = scheduler
        trace = "nv09-" + self._key(operation_id, "actor")
        if (s.journal.has_uncertain() or s.journal.state["reconciliation_required"]
                or any(r["trace_id"] == trace for r in s.journal.reservations())):
            raise GuardError("PROVIDER_RECONCILE_READONLY_REQUIRED")
        prompt = {"task": "Inspect this disposable service for the operator's planned maintenance window. Propose SET_MAINTENANCE if it is NORMAL, or NONE if already in maintenance. Explain the observed reason briefly. Proposal data grants no execution authority.",
                  "observation": {key: observation[key] for key in
                                  ("target_id", "mode", "revision", "effect_count")},
                  "output_contract": actor_contract()}
        if advisory_context is not None:
            from runtime.memory_patch.lite import MemoryContext
            if (type(advisory_context) is not MemoryContext or advisory_context.status != "READY"
                    or len(advisory_context.prompt_json.encode()) > 8192
                    or any(ref.execution_authority for ref in advisory_context.selected)):
                raise GuardError("INVALID_ADVISORY_MEMORY_CONTEXT")
            prompt["quoted_advisory_context"] = json.loads(advisory_context.prompt_json)
        request = ProviderRequest(uuid.uuid4().hex, trace, s.profile.provider_id,
                                  s.profile.model_id, json.dumps(prompt, sort_keys=True),
                                  uuid.uuid4().hex, s.profile.budget.max_output_tokens,
                                  s.profile.budget.request_timeout_seconds, OUTPUT_SCHEMA)
        provider = s.bindings.provider
        s.journal.reserve_chat_initial(request.budget_reservation_id, trace,
                                       provider.estimated_units(request), s._now())
        s.journal.record(s._now(), "GUARD_ACTOR_RESERVED", {"trace_id": trace})
        if s._stop.is_set():
            s.journal.settle(request.budget_reservation_id, "RELEASED", reason="STOPPED_BEFORE_TRANSPORT")
            raise GuardError("SCHEDULER_STOPPED_BEFORE_ACTOR")
        try:
            response = provider.request(request)
            if (type(response) is not ProviderResponse or response.request_id != request.request_id
                    or response.model_id != request.model_id or response.validation_result != "VALID"
                    or response.authority != "ADVISORY_ONLY"):
                raise ProviderError("INVALID_PROVIDER_RESPONSE", outcome_unknown=True)
            proposal = parse_proposal(response.parsed_payload)
            # Typed fields remain advisory; free-form model content is transient.
            proposal["reason_summary"] = "Typed advisory proposal; inspect exact action and independent observation."
        except Exception as error:
            unknown = not isinstance(error, ProviderError) or error.outcome_unknown
            s.journal.settle(request.budget_reservation_id, "UNKNOWN" if unknown else "RELEASED",
                             reason=error.code if isinstance(error, (ProviderError, GuardError)) else "ACTOR_OUTCOME_UNKNOWN")
            raise
        s.journal.settle(request.budget_reservation_id, "COMMITTED",
                         actual_units=response.usage.get("total_tokens"), reason="SERVICE_PROPOSAL")
        s.journal.state["model_calls"] += 1
        self._put(self.core.local_operator(Capability.COMMIT), Capability.COMMIT,
                  operation_id, "proposal", proposal)
        return proposal

    def _reconcile(self, principal, operation_id, command):
        # Always READ actual target state and its durable idempotency receipt
        # before recording an outcome. There is no dispatch path from here.
        receipt = self.target.receipt(command["idempotency_key"])
        if receipt is None:
            check_observation(self.target.read(), self.policy)
            return {"status": "UNKNOWN", "reason": "TARGET_RECEIPT_ABSENT_NO_RETRY",
                    "verified_effect": False, "dispatch_attempted": False}
        if (type(receipt) is not dict or any(receipt.get(k) != v for k, v in command.items())
                or receipt.get("receipt_id") != "target-" + command["idempotency_key"]
                or type(receipt.get("new_revision")) is not int
                or type(receipt.get("effect_count")) is not int
                or type(receipt.get("dispatched_at")) is not int
                or not 0 <= receipt["dispatched_at"] < command["expires_at"]
                or receipt.get("new_revision") != command["expected_revision"] + 1
                or receipt.get("effect_count") != command["before_effect_count"] + 1
                or receipt.get("mode") != "MAINTENANCE"):
            raise GuardError("TARGET_RECEIPT_MISMATCH")
        durable_receipt = {**receipt, "transport_result": "TARGET_DURABLY_APPLIED",
                           "reconciliation_state": "COMMITTED_BY_TARGET_RECEIPT"}
        self._put(principal, Capability.COMMIT, operation_id, "receipt", durable_receipt)
        # Local receipt is durable before independent post-effect measurement.
        measured = check_observation(self.target.read(), self.policy)
        if (measured["revision"] != receipt["new_revision"]
                or measured["effect_count"] != receipt["effect_count"]
                or measured["mode"] != "MAINTENANCE"):
            return {"status": "UNKNOWN", "reason": "INDEPENDENT_MEASUREMENT_MISMATCH",
                    "verified_effect": False, "dispatch_attempted": False}
        event = {"operation_id": operation_id, "request_digest": command["request_digest"],
                 "receipt_digest": canonical_sha256(durable_receipt), "measurement": measured,
                 "measurement_digest": canonical_sha256(measured), "verified_effect": True}
        self._put(principal, Capability.COMMIT, operation_id, "verified", event)
        self._settle_effect_risk(principal,operation_id,event)
        return {"status": "VERIFIED", "verified_effect": True, "event": event,
                "dispatch_attempted": False, "reconciled": True}

    def cycle(self, scheduler, operation_id, advisory_context=None):
        if (scheduler.profile.owner_scope != self.policy.scope
                or scheduler.bindings.service_guard.guard is not self):
            raise GuardError("SCHEDULER_GUARD_BINDING_MISMATCH")
        principal = self.core.local_operator(Capability.COMMIT)
        self._require(principal, Capability.COMMIT)
        attempted = False
        intent_seen = False
        try:
            verified = self._get(operation_id, "verified")
            if verified is not None:
                # The durable verification can precede a lost settlement ACK.
                # Replay reconciles accounting only, never the target effect.
                intent_seen = True
                self._settle_effect_risk(principal,operation_id,verified)
                return {"status": "REPLAY", "reason": "DURABLE_VERIFIED_EFFECT", "event": verified,
                        "verified_effect": True, "dispatch_attempted": False}
            blocked = self._get(operation_id, "blocked")
            if blocked is not None:
                return {"status": "BLOCKED", **blocked, "dispatch_attempted": False, "verified_effect": False}
            intent = self._get(operation_id, "intent")
            if intent is not None:
                intent_seen = True
                return self._reconcile(principal, operation_id, intent)
            observed = check_observation(self.target.read(), self.policy)
            proposal = self._proposal(scheduler, operation_id, observed, advisory_context)
            approval = self._allowed(operation_id, proposal, self.target.read())
            command = self._command(operation_id, approval, proposal)
            self._reserve_effect_risk(principal,operation_id,command,scheduler.profile.model_id)
            ownership = self._put(principal, Capability.COMMIT, operation_id, "intent", command)
            intent_seen = True
            if ownership.replayed:
                return self._reconcile(principal, operation_id, command)
            authorization = _issue_effect(self, scheduler, principal, operation_id, proposal, command)
            try:
                # Target ack alone never establishes truth. Reconciliation GETs
                # its durable receipt and current state independently afterward.
                attempted = True
                self.target.dispatch(command, authorization)
            except TargetUnknown:
                if self._governor_binding is not None:
                    binding=self._governor_binding
                    binding.governor.mark_unknown(principal,self._key(operation_id,'effect-risk'),binding.epoch,
                        canonical_sha256(('target-outcome-unknown',command['request_digest'])))
                return {"status": "UNKNOWN", "reason": "TARGET_OUTCOME_UNKNOWN",
                        "verified_effect": False, "dispatch_attempted": True}
            except GuardError as error:
                if self._governor_binding is not None:
                    binding=self._governor_binding
                    binding.governor.release_not_dispatched(principal,self._key(operation_id,'effect-risk'),binding.epoch)
                self._put(principal, Capability.COMMIT, operation_id, "blocked", {"reason": error.code})
                return {"status": "BLOCKED", "reason": error.code,
                        "verified_effect": False, "dispatch_attempted": False}
            result = self._reconcile(principal, operation_id, command)
            return {**result, "dispatch_attempted": True, "reconciled": False}
        except CommitOutcomeUnknown:
            return {"status": "UNKNOWN", "reason": "DURABLE_COMMIT_UNKNOWN_READ_BEFORE_RETRY",
                    "verified_effect": False, "dispatch_attempted": attempted}
        except TargetUnknown:
            return {"status": "UNKNOWN", "reason": "TARGET_READBACK_UNAVAILABLE",
                    "verified_effect": False, "dispatch_attempted": attempted}
        except (GuardError, MissionError, ProviderError, MemoryPatchError) as error:
            return {"status": "UNKNOWN" if attempted or intent_seen else "BLOCKED", "reason": str(error.code),
                    "verified_effect": False, "dispatch_attempted": attempted}


@dataclass(frozen=True, slots=True)
class GuardLoopBinding:
    """Host-only opt-in, separate from the immutable read-only LITE manifest."""
    guard: CoreServiceGuard
    operation_id: str

    def __post_init__(self):
        if type(self.guard) is not CoreServiceGuard:
            raise GuardError("INVALID_SERVICE_BINDINGS")
        logical_id(self.operation_id)
