"""Exact coding mission decisions on the existing Core and Memory HAT."""

import json
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime

from lab.archaioa.warrant import EffectWarrant
from runtime.core_admission import Capability, CoreActor
from runtime.memory_patch.audit import append_domain_event, require_record_audit
from runtime.memory_patch.contracts.enums import ActorType
from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
)
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory,
    LocalCoreTransaction,
    RecordKind,
    StoredRecord,
    TransactionView,
    transaction_active,
)
from runtime.mission.contracts import logical_id
from runtime.mission.mission_intake import (
    CodingMissionProposal,
    CodingMissionRegistration,
)
from runtime.mission.warrant import WarrantError, require
from runtime.mobile_gateway.wire import HEX64, verify

RECORD = "aioa.coding-mission-admission.v1"
PLAN = "aioa.coding-mission-plan.v1"
APPROVAL = "aioa.coding-mission-owner-approval.v1"
CLAIM = "aioa.coding-mission-stage-claim.v1"
STOP = "aioa.coding-mission-stop.v1"

INTAKE = "aioa.coding-mission-intake.v1"
INSPECTION = "aioa.coding-mission-source-inspection.v1"
PUBLICATION_PREVIEW = "aioa.coding-mission-publication-preview.v1"
REPORT_PREVIEW = "aioa.coding-mission-report-preview.v1"
TASK = "aioa.coding-task.v1"
CAPSULE = "aioa.patch-review-receipt.v1"
LOOP = "aioa.coding-loop.v1"
CPL = "aioa.coding-cpl-receipt.v1"
GITHUB_APPROVAL = "aioa.github-artifact-approval.v1"
GITHUB_RESULT = "aioa.github-result.v1"
CI = "aioa.coding-ci-evidence.v1"
REPORT_APPROVAL = "aioa.github-collaboration-approval.v1"

_STAGES = (
    ("CODING", "REPOSITORY_INSPECTION", Capability.MANAGE, (INTAKE,)),
    ("CODING", "CODING", Capability.COMMIT, (INSPECTION, TASK)),
    ("CPL_REVIEW", "CPL_REVIEW", Capability.OWNER_APPROVAL, (CAPSULE, LOOP)),
    ("GITHUB_PUBLICATION", "PUBLICATION_APPROVAL", Capability.OWNER_APPROVAL, (PUBLICATION_PREVIEW, CPL)),
    ("GITHUB_PUBLICATION", "PUBLICATION", Capability.COMMIT, (GITHUB_APPROVAL,)),
    ("GITHUB_CI", "CI_OBSERVATION", Capability.MANAGE, (GITHUB_RESULT,)),
    ("GITHUB_COLLABORATION", "COLLABORATION_REPORT", Capability.MANAGE, (CI,)),
    ("GITHUB_COLLABORATION", "REPORT_APPROVAL", Capability.OWNER_APPROVAL, (REPORT_PREVIEW,)),
    ("GITHUB_COLLABORATION", "REPORT_PUBLICATION", Capability.COMMIT, (REPORT_APPROVAL,)),
)
_PURPOSE = {stage: purpose for _, stage, purpose, _ in _STAGES}
_EVIDENCE = {stage: evidence for _, stage, _, evidence in _STAGES}
_MISSION_EVIDENCE = frozenset({INTAKE, INSPECTION, PUBLICATION_PREVIEW, REPORT_PREVIEW})
_CONTEXT_PURPOSES = frozenset({Capability.READ, Capability.MANAGE, Capability.COMMIT,
                               Capability.OWNER_APPROVAL})


def _plain(value):
    return json.loads(canonical_json_bytes(value))


def _digest(value, reason):
    require(type(value) is str and HEX64.fullmatch(value) is not None, reason)


@dataclass(frozen=True, slots=True)
class MissionStageAction:
    stage: str
    resource_digest: str

    def __post_init__(self):
        require(type(self.stage) is str and self.stage in _PURPOSE, "CODING_MISSION_STAGE")
        _digest(self.resource_digest, "CODING_MISSION_RESOURCE")

    def to_dict(self):
        return {"stage": self.stage, "resource_digest": self.resource_digest}


@dataclass(frozen=True, slots=True)
class MissionEvidenceRef:
    kind: RecordKind
    record_id: str
    record_digest: str

    def __post_init__(self):
        require(self.kind is RecordKind.OPERATION or self.kind is RecordKind.RECEIPT,
                "CODING_MISSION_EVIDENCE_KIND")
        logical_id(self.record_id)
        _digest(self.record_digest, "CODING_MISSION_EVIDENCE_DIGEST")

    def to_dict(self):
        return {"kind": self.kind.value, "record_id": self.record_id,
                "record_digest": self.record_digest}


class CodingMissionAuthority:
    """Registers owner decisions and one-use admissions. The controller dispatches."""

    def __init__(self, tasks, registration):
        from runtime.mission.coding_tasks import CoreCodingTasks

        require(type(tasks) is CoreCodingTasks and type(registration) is CodingMissionRegistration
                and tasks.native_access is None and tasks.coding_access is None
                and (tasks.cpl is None or (tasks.cpl.service.scope == "TEST"
                     and tasks.cpl.binding.source == registration.source
                     and tasks.cpl.binding.recipe == registration.recipe)),
                "CODING_MISSION_FIXTURE_BINDING")
        self.tasks, self.registration = tasks, registration
        self.ledger = tasks.journal.ledger
        self.core, self.runner, self.scope = self.ledger.core, self.ledger.runner, self.ledger.scope
        self.factory = self.runner._factory
        require(type(self.factory) is LocalCoreRecordFactory and self.factory.core is self.core,
                "CODING_MISSION_SAME_CORE_REQUIRED")
        self.signer = tasks.capsules.identity
        self._scope_digest = canonical_sha256(self.scope)

    @staticmethod
    def _key(mission_id):
        logical_id(mission_id)
        return "coding-mission-" + canonical_sha256([RECORD, mission_id])

    def _run(self, principal, purpose, callback, *, mutate=False):
        if not mutate:
            return self.tasks._run(principal, purpose, callback)
        gate = getattr(self.runner, "execution_gate", None)
        with (gate.hold() if gate is not None else nullcontext()), self.tasks._active_lock:
            return self.tasks._run(principal, purpose, callback)

    def _principal(self, tx, purpose=None):
        require(transaction_active() and type(tx) is TransactionView
                and type(tx._adapter) is LocalCoreTransaction
                and tx._adapter.factory is self.factory
                and tx.context is tx._adapter.context
                and tx.context.purpose in _CONTEXT_PURPOSES,
                "CODING_MISSION_SAME_CORE_REQUIRED")
        actual = tx.context.purpose
        require(purpose is None or actual is purpose, "CODING_MISSION_STAGE_PURPOSE")
        principal = tx.context.principal
        self.core.require(principal, actual, scope=self.scope)
        return principal

    @staticmethod
    def _actor(principal):
        return {"core_session_sha256": canonical_sha256(principal.actor_session_id),
                "assignment_revision": principal.assignment_revision}

    def _now(self):
        stamp = self.ledger.clock()
        require(isinstance(stamp, datetime) and stamp.tzinfo is not None
                and stamp.utcoffset() is not None, "CODING_MISSION_CLOCK")
        return stamp, int(stamp.timestamp())

    def _sign(self, proof):
        return {"receipt": proof, "digest": canonical_sha256(proof), "signature": self.signer.sign(proof)}

    def _signed_proof(self, packet, schema):
        reason = "CODING_MISSION_RECORD_INTEGRITY"
        require(type(packet) is dict and set(packet) == {"receipt", "digest", "signature"}, reason)
        proof = packet["receipt"]
        require(type(proof) is dict and proof.get("schema") == schema
                and proof.get("scope_sha256") == self._scope_digest
                and canonical_sha256(proof) == packet["digest"], reason)
        try:
            verify(self.signer.spki, packet["signature"], proof)
        except ValueError:
            raise WarrantError(reason) from None
        return proof

    @staticmethod
    def _actions(proposal, actions):
        expected = tuple(stage for capability, stage, _, _ in _STAGES
                         if capability in proposal.requested_capabilities)
        require(type(actions) is tuple and all(type(action) is MissionStageAction for action in actions)
                and tuple(action.stage for action in actions) == expected and expected[:2] == (
                    "REPOSITORY_INSPECTION", "CODING"), "CODING_MISSION_ACTIONS")
        return actions

    def _audit(self, tx, row, event, state, at):
        identity = canonical_sha256((row.record_id, row.revision, row.kind.value))
        operation = OperationBinding.bind("mission-" + identity, event, {"record_digest": row.payload_digest})
        append_domain_event(tx, operation, event_id="mission-audit-" + identity,
                            proof_id="mission-proof-" + identity, resource_id=row.record_id,
                            before=None, after=state, content_digest=row.payload_digest, at=at)

    @staticmethod
    def _view(data):
        signed = data["plan"]
        return {"plan": {**signed["receipt"], "digest": signed["digest"], "signature": signed["signature"]},
                "approval": data["approval"], "claims": data["claims"], "stop": data["stop"],
                "authority": "NONE"}

    def propose(self, principal, proposal, *, actions):
        return self._run(principal, Capability.MANAGE,
                         lambda tx: self.propose_in_transaction(tx, proposal, actions=actions), mutate=True)

    def propose_in_transaction(self, tx, proposal, *, actions):
        principal = self._principal(tx, Capability.MANAGE)
        require(not self.tasks.closed and type(proposal) is CodingMissionProposal,
                "CODING_MISSION_PROPOSAL_REQUIRED")
        self._require_registration(proposal)
        actions = self._actions(proposal, actions)
        at, now = self._now()
        require(now < proposal.deadline_at <= now + proposal.budget.max_wall_seconds
                and proposal.budget.max_cost_nano_usd == 0, "CODING_MISSION_BUDGET")
        key = self._key(proposal.mission_id)
        require(tx.get(RecordKind.OPERATION, key) is None, "CODING_MISSION_ALREADY_PROPOSED")
        proof = {"schema": PLAN, "scope_sha256": self._scope_digest, **self._actor(principal),
                 "mission_id": proposal.mission_id, "task_digest": proposal.to_task().digest,
                 "proposal_digest": proposal.digest, "proposal": proposal.to_dict(),
                 "actions": [action.to_dict() for action in actions],
                 "issued_at": now, "expires_at": proposal.deadline_at}
        data = {"schema": RECORD, "plan": self._sign(proof), "claims": [], "stop": None}
        row = StoredRecord(RecordKind.OPERATION, key, self.scope, 1, data)
        tx.insert(row)
        self._audit(tx, row, "CODING_MISSION_PROPOSE", "PROPOSED", at)
        return self._view({**data, "approval": None})

    def _load(self, tx, mission_id):
        key = self._key(mission_id)
        row = tx.get(RecordKind.OPERATION, key)
        require(row is not None, "CODING_MISSION_REQUIRED")
        audit = require_record_audit(tx, row)
        data = _plain(row.payload)
        reason = "CODING_MISSION_RECORD_INTEGRITY"
        try:
            require(set(data) == {"schema", "plan", "claims", "stop"} and data["schema"] == RECORD, reason)
            plan = self._signed_proof(data["plan"], PLAN)
            proposal = CodingMissionProposal.from_payload(plan["proposal"])
            actions = self._actions(proposal, tuple(MissionStageAction(**item) for item in plan["actions"]))
            require(proposal.mission_id == plan["mission_id"] == mission_id
                    and proposal.digest == plan["proposal_digest"]
                    and proposal.to_task().digest == plan["task_digest"]
                    and proposal.deadline_at == plan["expires_at"]
                    and plan["issued_at"] < plan["expires_at"] <= plan["issued_at"] + proposal.budget.max_wall_seconds,
                    reason)
            identity = self._binding(data["plan"], plan)
            approval_row = tx.get(RecordKind.APPROVAL, key + "-approval")
            data["approval"] = None
            if approval_row is not None:
                require(approval_row.revision == 1, reason)
                approval_audit = require_record_audit(tx, approval_row)
                data["approval"] = _plain(approval_row.payload)
                approval = self._signed_proof(data["approval"], APPROVAL)
                require(all(approval.get(name) == value for name, value in identity.items())
                        and approval["actor"] == CoreActor.OWNER_HUMAN.value
                        and approval_audit.actor_type is ActorType.USER
                        and approval_audit.event_type == "CODING_MISSION_OWNER_APPROVAL"
                        and approval["core_session_sha256"] == canonical_sha256(approval_audit.actor_id)
                        and approval["core_session_sha256"] == plan["core_session_sha256"]
                        and approval["assignment_revision"] == plan["assignment_revision"]
                        and plan["issued_at"] <= approval["approved_at"] < approval["expires_at"] <= plan["expires_at"],
                        reason)
            claims = data["claims"]
            require(type(claims) is list and len(claims) <= len(actions)
                    and row.revision == 1 + len(claims) + (data["stop"] is not None)
                    and (not claims or data["approval"] is not None), reason)
            previous, last_at = data["plan"]["digest"], plan["issued_at"]
            for action, packet in zip(actions[:len(claims)], claims, strict=True):
                claim = self._signed_proof(packet, CLAIM)
                require(all(claim.get(name) == value for name, value in identity.items())
                        and claim["approval_digest"] == data["approval"]["digest"]
                        and claim["core_session_sha256"] == plan["core_session_sha256"]
                        and claim["assignment_revision"] == plan["assignment_revision"]
                        and claim["action"] == action.to_dict()
                        and claim["previous_digest"] == previous
                        and claim["grants_replay"] is False and claim["effect_verified"] is False
                        and max(approval["approved_at"], last_at) <= claim["claimed_at"] < approval["expires_at"],
                        reason)
                previous, last_at = packet["digest"], claim["claimed_at"]
            if data["stop"] is not None:
                stop = self._signed_proof(data["stop"], STOP)
                require(all(stop.get(name) == value for name, value in identity.items())
                        and stop["previous_digest"] == previous and stop["actor"] == CoreActor.OWNER_HUMAN.value
                        and audit.actor_type is ActorType.USER and audit.event_type == "CODING_MISSION_STOP"
                        and stop["core_session_sha256"] == canonical_sha256(audit.actor_id),
                        reason)
            return row, data, plan, proposal, actions
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
            raise WarrantError(reason) from None

    @staticmethod
    def _binding(signed_plan, plan):
        return {"scope_sha256": plan["scope_sha256"], "mission_id": plan["mission_id"],
                "task_digest": plan["task_digest"], "plan_digest": signed_plan["digest"]}

    def _require_registration(self, proposal):
        try:
            require(CodingMissionProposal.from_payload(proposal.to_dict()) == proposal,
                    "CODING_MISSION_PROPOSAL_REQUIRED")
            proposal.require_registration(self.registration)
        except ValueError:
            raise WarrantError("CODING_MISSION_SOURCE_BINDING") from None

    def _fence(self, tx, principal, plan, proposal, data, now):
        require(not self.tasks.closed and data["stop"] is None, "CODING_MISSION_STOPPED")
        require(all(plan[name] == value for name, value in self._actor(principal).items()),
                "CODING_MISSION_CORE_SESSION_CHANGED")
        self._require_registration(proposal)
        require(plan["issued_at"] <= now < plan["expires_at"], "CODING_MISSION_EXPIRED")
        governor = self.tasks.journal.governor._load(tx)
        require(governor["epoch"] > 0 and not governor["kill"], "CODING_MISSION_CORE_FENCED")
        return governor["epoch"]

    def approve(self, principal, mission_id, *, reviewed_digest):
        return self._run(principal, Capability.OWNER_APPROVAL,
                         lambda tx: self.approve_in_transaction(tx, mission_id, reviewed_digest=reviewed_digest),
                         mutate=True)

    def approve_in_transaction(self, tx, mission_id, *, reviewed_digest):
        principal = self._principal(tx, Capability.OWNER_APPROVAL)
        require(principal.actor is CoreActor.OWNER_HUMAN, "CODING_MISSION_OWNER_APPROVAL_REQUIRED")
        _digest(reviewed_digest, "CODING_MISSION_EXACT_REVIEW_REQUIRED")
        row, data, plan, proposal, actions = self._load(tx, mission_id)
        at, now = self._now()
        epoch = self._fence(tx, principal, plan, proposal, data, now)
        require(reviewed_digest == data["plan"]["digest"], "CODING_MISSION_EXACT_REVIEW_REQUIRED")
        require(data["approval"] is None, "CODING_MISSION_ALREADY_APPROVED")
        mission = self.tasks._coding_mission
        if mission is not None and mission.authority is self:
            require(actions == mission._actions(proposal), "GITHUB_ADAPTER_AUTHORIZATION_STALE")
        expires = min(plan["expires_at"], int(principal.expires_at.timestamp()))
        require(now < expires, "CODING_MISSION_EXPIRED")
        proof = {"schema": APPROVAL, **self._binding(data["plan"], plan), **self._actor(principal),
                 "actor": principal.actor.value, "governor_epoch": epoch,
                 "approved_at": now, "expires_at": expires}
        data["approval"] = self._sign(proof)
        approval = StoredRecord(RecordKind.APPROVAL, row.record_id + "-approval", self.scope, 1, data["approval"])
        tx.insert(approval)
        self._audit(tx, approval, "CODING_MISSION_OWNER_APPROVAL", "APPROVED", at)
        return self._view(data)

    def _active(self, tx, principal, plan, proposal, data, now):
        epoch = self._fence(tx, principal, plan, proposal, data, now)
        require(data["approval"] is not None, "CODING_MISSION_OWNER_APPROVAL_REQUIRED")
        approval = data["approval"]["receipt"]
        require(approval["approved_at"] <= now < approval["expires_at"], "CODING_MISSION_EXPIRED")
        require(epoch == approval["governor_epoch"], "CODING_MISSION_CORE_FENCED")
        if data["claims"]:
            require(now >= data["claims"][-1]["receipt"]["claimed_at"], "CODING_MISSION_CLOCK")

    def _retained_evidence(self, tx, proposal, action, evidence):
        reason = "CODING_MISSION_EVIDENCE_REQUIRED"
        require(type(evidence) is tuple and len(evidence) == len(_EVIDENCE[action.stage])
                and all(type(ref) is MissionEvidenceRef for ref in evidence), reason)
        task = proposal.to_task()
        retained = {}
        for ref in evidence:
            row = tx.get(ref.kind, ref.record_id)
            require(row is not None and row.payload_digest == ref.record_digest, reason)
            try:
                schema, proof = self._verify_evidence(tx, row, proposal, task)
            except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
                raise WarrantError(reason) from None
            require(schema in _EVIDENCE[action.stage] and schema not in retained, reason)
            retained[schema] = proof
        return retained

    def _verify_evidence(self, tx, row, proposal, task):
        from runtime.mission.coding_tasks import _read_loop_result

        reason = "CODING_MISSION_EVIDENCE_BINDING"
        packet = _plain(row.payload)
        schema = packet.get("schema")
        if schema == TASK:
            current, _, retained = self.tasks._load(tx, task.task_id)
            require(current == row and retained == task, reason)
            return schema, retained
        elif schema == LOOP:
            require(row.record_id == canonical_sha256([LOOP, task.digest]), reason)
            return schema, _read_loop_result(tx, row, task)
        elif schema in _MISSION_EVIDENCE:
            proof = packet["proof"]
            verify(self.signer.spki, packet["signature"], proof)
            require(row.kind is RecordKind.OPERATION and row.revision == 1
                    and row.record_id == canonical_sha256([schema, proposal.mission_id])
                    and proof["schema"] == schema and proof["identity"] == proof["mission_id"] == proposal.mission_id
                    and proof["task_digest"] == task.digest, reason)
            require_record_audit(tx, row)
            return schema, proof
        elif schema == CI:
            signature = packet["signature"]
            verify(self.signer.spki, signature, {key: item for key, item in packet.items() if key != "signature"})
            require(row.kind is RecordKind.OPERATION and packet["task_digest"] == task.digest
                    and packet["scope"] == "TEST" and packet["authority"] == "NONE"
                    and packet["acceptance_granted"] is False, reason)
            return schema, packet
        elif schema in (GITHUB_APPROVAL, REPORT_APPROVAL):
            proof = packet["approval" if schema == GITHUB_APPROVAL else "proof"]
            verify(self.signer.spki, packet["signature"], proof)
            require(row.kind is RecordKind.OPERATION and row.revision == 1 and proof["schema"] == schema, reason)
            return schema, proof
        elif schema == GITHUB_RESULT:
            from runtime.mission.git_publish import verify_retained_github_result

            receipt = packet["result"]["receipt"]
            result = verify_retained_github_result(packet, operation_id=receipt["operation_id"],
                plan_digest=receipt["plan_digest"], mode="OFFLINE_FIXTURE", signer_spki=self.signer.spki)
            require(row.kind is RecordKind.OPERATION and row.record_id == "github-result-" + receipt["operation_id"]
                    and receipt["scope"] == "TEST" and result["observation"]["remote_effect_verified"] is True, reason)
            return schema, result
        elif schema is None:
            receipt = packet["receipt"]
            schema = receipt["schema"]
            if schema == CAPSULE:
                capsule = self.tasks.capsules._decode(row)
                source = self.registration.source
                require(row.kind is RecordKind.OPERATION and row.revision == 1
                        and (capsule.task_id, capsule.run_id, capsule.task_digest) == (task.task_id, task.run_id, task.digest)
                        and (capsule.repository_id, capsule.workspace_id) == (source.repository_id, source.workspace_id)
                        and capsule.source_base_sha == source.source_base_sha
                        and capsule.base_tree_sha256 == source.export_tree_sha256
                        and capsule.test_profile_digest == self.registration.recipe.digest, reason)
                return schema, capsule
            elif schema == CPL:
                verify(self.signer.spki, packet["signature"], receipt)
                require(row.kind is RecordKind.RECEIPT and row.revision == 1
                        and receipt["candidate"]["task_digest"] == task.digest and receipt["scope"] == "TEST"
                        and receipt["status"] == "COMPLETED" and receipt["verdict"] == "ACCEPTED"
                        and receipt["budget"]["settlement"] == "SETTLED", reason)
                return schema, receipt
        raise WarrantError(reason)

    def _require_operation(self, tx, proposal, action, retained, claims, operation_digest):
        reason = "CODING_MISSION_OPERATION_BINDING"
        preceding = claims[-1]["receipt"]["operation_digest"] if claims else None
        stage = action.stage
        if stage == "REPOSITORY_INSPECTION":
            proof = retained[INTAKE]
            require(proof["proposal"] == proposal.to_dict() and proof["proposal_digest"] == proposal.digest
                    and operation_digest == action.resource_digest, reason)
        elif stage == "CODING":
            proof = retained[INSPECTION]
            require(all(proof[name] == value for name, value in self.registration.to_dict().items())
                    and operation_digest == action.resource_digest, reason)
        elif stage == "CPL_REVIEW":
            capsule, loop = retained[CAPSULE], retained[LOOP]
            require(loop["status"] == "PATCH_READY" and capsule.loop_receipt_sha256 == loop["receipt_sha256"], reason)
        elif stage == "PUBLICATION_APPROVAL":
            preview, cpl = retained[PUBLICATION_PREVIEW], retained[CPL]
            require(preview["plan_digest"] == operation_digest and cpl["plan_hash"] == preceding
                    and preview["capsule_digest"] == cpl["candidate"]["capsule_digest"], reason)
        elif stage in ("PUBLICATION", "REPORT_PUBLICATION"):
            self._require_effect_operation(tx, proposal, retained, stage, operation_digest, preceding)
        elif stage == "CI_OBSERVATION":
            from runtime.mcp_bridge.github_ci import GitHubCITarget

            result = retained[GITHUB_RESULT]
            receipt = result["receipt"]
            target = GitHubCITarget(receipt["repository_id"], receipt["credential_scope"]["repository"],
                                    result["observation"]["pr_number"], receipt["commit_sha"], receipt["tree_sha"], "main")
            require(str(target.repository_id) == proposal.repository_id and target.repository == proposal.repository_slug
                    and receipt["source_sha"] == proposal.source_base_sha and receipt["base_tree_sha"] == proposal.git_tree_sha
                    and receipt["operation_hash"] == "sha256:" + preceding
                    and canonical_sha256(target) == operation_digest, reason)
        elif stage == "COLLABORATION_REPORT":
            ci = retained[CI]
            publication = self._previous_evidence(tx, claims[-1])["result"]
            require(ci["observation"]["status"] in ("PASS", "FAIL")
                    and ci["publication_receipt_sha256"] == publication["receipt_sha256"]
                    and canonical_sha256(ci["observation"]["target"]) == preceding, reason)
        elif stage == "REPORT_APPROVAL":
            from runtime.mcp_bridge.github_collaboration import CollaborationPlan

            preview = retained[REPORT_PREVIEW]
            plan = CollaborationPlan.from_payload(preview["plan"])
            require(preview["plan_digest"] == plan.digest == operation_digest == preceding
                    and preview["ci_evidence_digest"] == canonical_sha256(self._previous_evidence(tx, claims[-1]))
                    and preview["operation_id"] == plan.operation_id, reason)

    @staticmethod
    def _previous_evidence(tx, claim):
        ref, = claim["receipt"]["evidence"]
        row = tx.get(RecordKind(ref["kind"]), ref["record_id"])
        require(row is not None and row.payload_digest == ref["record_digest"], "CODING_MISSION_EVIDENCE_CHANGED")
        return row.payload

    def _require_effect_operation(self, tx, proposal, retained, stage, operation_digest, reviewed_digest):
        reason = "CODING_MISSION_OPERATION_BINDING"
        proof = retained[GITHUB_APPROVAL if stage == "PUBLICATION" else REPORT_APPROVAL]
        operation = proof["operation"]
        payload, warrant = operation["payload"], EffectWarrant.from_dict(proof["warrant"])
        require(proof["reviewed_digest"] == payload["plan_digest"] == reviewed_digest
                and canonical_sha256(operation) == operation_digest
                and warrant.operation_hash == "sha256:" + operation_digest
                and str(payload["repository_id"]) == proposal.repository_id
                and warrant.authority_scope.monetary_ceiling.amount == 0
                and payload["mode"] == "OFFLINE_FIXTURE", reason)
        if stage == "PUBLICATION":
            require(proof["patchset"]["task_digest"] == proposal.to_task().digest
                    and payload["plan"]["source_snapshot_digest"] == proposal.source_snapshot_digest, reason)
        else:
            require(proof["state"] == "APPROVED" and payload["plan"]["kind"] == "pr_comment"
                    and payload["plan"]["repository"] == proposal.repository_slug, reason)
        self.ledger.require_active_in_transaction(tx, warrant)

    def claim(self, principal, mission_id, *, action, evidence=(), operation_digest=None):
        require(type(action) is MissionStageAction, "CODING_MISSION_STAGE")
        return self._run(principal, _PURPOSE[action.stage], lambda tx: self.claim_in_transaction(
            tx, mission_id, action=action, evidence=evidence, operation_digest=operation_digest), mutate=True)

    def claim_in_transaction(self, tx, mission_id, *, action, evidence=(), operation_digest=None):
        require(type(action) is MissionStageAction, "CODING_MISSION_STAGE")
        principal = self._principal(tx, _PURPOSE[action.stage])
        row, data, plan, proposal, actions = self._load(tx, mission_id)
        at, now = self._now()
        self._active(tx, principal, plan, proposal, data, now)
        require(action in actions, "CODING_MISSION_ACTION_NOT_REVIEWED")
        claims = data["claims"]
        require(not any(item["receipt"]["action"]["stage"] == action.stage for item in claims),
                "CODING_MISSION_STAGE_ALREADY_CLAIMED")
        require(len(claims) < len(actions) and actions[len(claims)] == action,
                "CODING_MISSION_STAGE_OUT_OF_ORDER")
        retained = self._retained_evidence(tx, proposal, action, evidence)
        if operation_digest is None and action.stage in ("REPOSITORY_INSPECTION", "CODING"):
            operation_digest = action.resource_digest
        _digest(operation_digest, "CODING_MISSION_OPERATION_DIGEST")
        try:
            self._require_operation(tx, proposal, action, retained, claims, operation_digest)
        except WarrantError:
            raise
        except (KeyError, TypeError, ValueError):
            raise WarrantError("CODING_MISSION_OPERATION_BINDING") from None
        previous = claims[-1]["digest"] if claims else data["plan"]["digest"]
        proof = {"schema": CLAIM, **self._binding(data["plan"], plan), **self._actor(principal),
                 "approval_digest": data["approval"]["digest"], "previous_digest": previous,
                 "action": action.to_dict(), "operation_digest": operation_digest,
                 "evidence": [ref.to_dict() for ref in evidence], "claimed_at": now,
                 "grants_replay": False, "effect_verified": False}
        packet = self._sign(proof)
        claims.append(packet)
        self._replace(tx, row, data, "CODING_MISSION_STAGE_CLAIM", action.stage, at)
        return packet

    def _replace(self, tx, row, data, event, state, at):
        payload = {name: data[name] for name in ("schema", "plan", "claims", "stop")}
        changed = StoredRecord(row.kind, row.record_id, row.scope, row.revision + 1, payload)
        tx.replace(changed, expected_revision=row.revision)
        self._audit(tx, changed, event, state, at)

    def require_active_in_transaction(self, tx, mission_id, stage=None, *, claim_digest=None):
        """Check continuation under the controller's dispatch and cancellation gate."""
        principal = self._principal(tx)
        _, data, plan, proposal, actions = self._load(tx, mission_id)
        self._active(tx, principal, plan, proposal, data, self._now()[1])
        if stage is not None:
            require(any(action.stage == stage for action in actions), "CODING_MISSION_ACTION_NOT_REVIEWED")
            require(any(packet["receipt"]["action"]["stage"] == stage
                    and (claim_digest is None or packet["digest"] == claim_digest) for packet in data["claims"]),
                    "CODING_MISSION_STAGE_CLAIM_REQUIRED")
        else:
            require(claim_digest is None, "CODING_MISSION_STAGE_CLAIM_REQUIRED")
        return self._view(data)

    def stop(self, principal, mission_id):
        return self._run(principal, Capability.OWNER_APPROVAL,
                         lambda tx: self.stop_in_transaction(tx, mission_id), mutate=True)

    def stop_in_transaction(self, tx, mission_id):
        principal = self._principal(tx, Capability.OWNER_APPROVAL)
        require(principal.actor is CoreActor.OWNER_HUMAN, "CODING_MISSION_OWNER_APPROVAL_REQUIRED")
        row, data, plan, _, _ = self._load(tx, mission_id)
        if data["stop"] is None:
            at, now = self._now()
            previous = data["claims"][-1]["digest"] if data["claims"] else data["plan"]["digest"]
            proof = {"schema": STOP, **self._binding(data["plan"], plan), **self._actor(principal),
                     "actor": principal.actor.value, "previous_digest": previous, "stopped_at": now}
            data["stop"] = self._sign(proof)
            self._replace(tx, row, data, "CODING_MISSION_STOP", "STOPPED", at)
        return self._view(data)

    def read(self, principal, mission_id):
        return self._run(principal, Capability.READ, lambda tx: self.read_in_transaction(tx, mission_id))

    def read_in_transaction(self, tx, mission_id):
        self._principal(tx)
        return self._view(self._load(tx, mission_id)[1])
