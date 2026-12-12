"""Operator-driven fixture missions on the existing coding controller and Core."""

import json
import re
from contextlib import contextmanager, nullcontext
from types import MappingProxyType

from lab.archaioa.warrant import EffectWarrant
from runtime.core_admission import Capability
from runtime.mcp_bridge.github_ci import GitHubCITarget, GitHubRequiredCheck
from runtime.mcp_bridge.github_collaboration import CollaborationPlan
from runtime.memory_patch.audit import append_domain_event, require_record_audit
from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
)
from runtime.memory_patch.errors import MemoryPatchError
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mission import mission_capabilities
from runtime.mission.coding_ci import CoreCodingCI, CoreCodingCIBinding
from runtime.mission.coding_publication import CoreCodingPublication
from runtime.mission.git_publish import (
    ARTIFACT_FIXTURE_REPOSITORY,
    ARTIFACT_FIXTURE_REPOSITORY_ID,
)
from runtime.mission.mission_intake import (
    MISSION_ID_PREFIX,
    MISSION_TASK_PREFIX,
    CodingMissionProposal,
    CodingMissionRegistration,
)
from runtime.mission.patch_capsule import KIND as CAPSULE_KIND
from runtime.mission.patchset import SourceIdentity
from runtime.mission.git_selection import edit_context, review_selection
from runtime.mission.warrant import WarrantError, require
from runtime.mobile_gateway.wire import RESPONSE_LIMIT, strict_json, verify
from runtime.providers.exact import CancellationToken, ExactCallError

INTAKE_SCHEMA = "aioa.coding-mission-intake.v1"
INSPECTION_SCHEMA = "aioa.coding-mission-source-inspection.v1"
PUBLICATION_PREVIEW = "aioa.coding-mission-publication-preview.v1"
REPORT_PREVIEW = "aioa.coding-mission-report-preview.v1"
REPORT_LINK = "aioa.coding-mission-report-link.v1"
MISSION_ACTION_CAPABILITIES = MappingProxyType({
    "coding_mission_intake": Capability.MANAGE,
    "coding_mission_capabilities": Capability.READ,
    "coding_mission_status": Capability.READ,
    "coding_mission_plan": Capability.MANAGE,
    "coding_mission_authorize": Capability.OWNER_APPROVAL,
    "coding_mission_inspect": Capability.MANAGE,
    "coding_mission_start": Capability.MANAGE,
    "coding_mission_plan_cpl": Capability.MANAGE,
    "coding_mission_approve_cpl": Capability.OWNER_APPROVAL,
    "coding_mission_prepare_publication": Capability.MANAGE,
    "coding_mission_approve_publication": Capability.OWNER_APPROVAL,
    "coding_mission_dispatch_publication": Capability.COMMIT,
    "coding_mission_reconcile_publication": Capability.COMMIT,
    "coding_mission_observe_ci": Capability.MANAGE,
    "coding_mission_prepare_report": Capability.MANAGE,
    "coding_mission_approve_report": Capability.OWNER_APPROVAL,
    "coding_mission_dispatch_report": Capability.COMMIT,
    "coding_mission_reconcile_report": Capability.COMMIT,
    "coding_mission_stop": Capability.OWNER_APPROVAL,
})
_APPROVED_STAGES = {
    "CODING": ("REPOSITORY_INSPECTION", "CODING"),
    "CPL_REVIEW": ("CPL_REVIEW",),
    "GITHUB_PUBLICATION": ("PUBLICATION_APPROVAL", "PUBLICATION"),
    "GITHUB_CI": ("CI_OBSERVATION",),
    "GITHUB_COLLABORATION": ("COLLABORATION_REPORT", "REPORT_APPROVAL", "REPORT_PUBLICATION"),
}
_ADAPTER_BY_STAGE = {
    "REPOSITORY_INSPECTION": mission_capabilities.GITHUB_REPOSITORY_ADAPTER,
    "CODING": mission_capabilities.CODING_WORKER_ADAPTER,
    "CPL_REVIEW": mission_capabilities.OPENROUTER_ADAPTER,
    "PUBLICATION_APPROVAL": mission_capabilities.GITHUB_PUBLICATION_ADAPTER,
    "PUBLICATION": mission_capabilities.GITHUB_PUBLICATION_ADAPTER,
    "CI_OBSERVATION": mission_capabilities.GITHUB_CI_ADAPTER,
    "COLLABORATION_REPORT": mission_capabilities.GITHUB_COLLABORATION_ADAPTER,
    "REPORT_APPROVAL": mission_capabilities.GITHUB_COLLABORATION_ADAPTER,
    "REPORT_PUBLICATION": mission_capabilities.GITHUB_COLLABORATION_ADAPTER,
}
_EXTRA_FIELDS = {
    "coding_mission_authorize": {"reviewed_digest"},
    "coding_mission_approve_cpl": {"run_id", "plan_hash", "nonce"},
    "coding_mission_approve_publication": {"reviewed_digest"},
    "coding_mission_approve_report": {"reviewed_digest"},
}


def _plain(value):
    return json.loads(canonical_json_bytes(value))


def _key(schema, identity):
    return canonical_sha256((schema, identity))


def reserved_report(tx, operation_id):
    return tx.get(RecordKind.OPERATION, _key(REPORT_LINK, operation_id)) is not None


class CoreCodingMission:
    """Project the mission from signed intake, coding, and original effect evidence."""

    def __init__(self, tasks, registration, *, publication, ci_required_checks,
                 ci_transport, report_target_id, reader):
        from runtime.mission.mission_authority import CodingMissionAuthority

        require(type(registration) is CodingMissionRegistration and tasks.native_access is None
                and tasks.cpl is not None and tasks.cpl.service.scope == "TEST"
                and tasks.cpl.binding.source == registration.source
                and tasks.cpl.binding.recipe == registration.recipe
                and tasks.run_factory is not None and tasks.run_principal is not None,
                "CODING_MISSION_FIXTURE_BINDING")
        require(publication is None or (type(publication) is CoreCodingPublication
                and publication.cpl is tasks.cpl and reader is not None
                and registration.repository_slug == ARTIFACT_FIXTURE_REPOSITORY
                and registration.source.repository_id == str(ARTIFACT_FIXTURE_REPOSITORY_ID)),
                "CODING_MISSION_PUBLICATION_BINDING")
        require(type(ci_required_checks) is tuple and ((not ci_required_checks and ci_transport is None) or
                (publication is not None and 1 <= len(ci_required_checks) <= 8 and callable(ci_transport)
                 and ci_transport != publication._write_transport
                 and all(type(check) is GitHubRequiredCheck for check in ci_required_checks)
                 and len({check.name for check in ci_required_checks}) == len(ci_required_checks))),
                "CODING_MISSION_CI_BINDING")
        collaboration = tasks.github_collaboration
        require(report_target_id is None or (type(report_target_id) is int and 1 <= report_target_id < 2**53
                and ci_transport is not None and collaboration is not None
                and collaboration.service.installation_id == publication.installation_id),
                "CODING_MISSION_REPORT_BINDING")
        if reader is not None:
            tasks._require_principal(reader, Capability.READ)
        self.tasks, self.registration, self.reader = tasks, registration, reader
        self.publication, self.ci_required_checks, self.ci_transport = publication, ci_required_checks, ci_transport
        self.report_target_id, self.collaboration = report_target_id, collaboration
        self.signer, self.cpl = tasks.capsules.identity, tasks.cpl
        self.journal, self.ledger = tasks.journal, tasks.journal.ledger
        self.authority = CodingMissionAuthority(tasks, registration)

    def capabilities(self):
        return {"CODING": True, "CPL_REVIEW": True, "GITHUB_PUBLICATION": self.publication is not None,
                "GITHUB_CI": self.ci_transport is not None,
                "GITHUB_COLLABORATION": self.report_target_id is not None}

    @staticmethod
    def owns(task_id):
        return type(task_id) is str and task_id.startswith(MISSION_TASK_PREFIX)

    @staticmethod
    def mission_id(task_id):
        require(CoreCodingMission.owns(task_id), "CODING_MISSION_TASK_BINDING")
        return MISSION_ID_PREFIX + task_id.removeprefix(MISSION_TASK_PREFIX)

    def _now(self):
        return int(self.ledger.clock().timestamp())

    @contextmanager
    def _serialized(self):
        gate = getattr(self.ledger.runner, "execution_gate", None)
        with (gate.hold() if gate is not None else nullcontext()), self.tasks._active_lock:
            yield

    def _record(self, tx, schema, identity, *, required=True):
        row = tx.get(RecordKind.OPERATION, _key(schema, identity))
        require(row is not None or not required, "CODING_MISSION_EVIDENCE_REQUIRED")
        if row is None:
            return None, None
        require_record_audit(tx, row)
        packet = _plain(row.payload)
        proof = packet["proof"]
        require(set(packet) == {"schema", "proof", "signature"} and row.revision == 1
                and packet["schema"] == proof["schema"] == schema and proof["identity"] == identity,
                "CODING_MISSION_EVIDENCE_BINDING")
        verify(self.signer.spki, packet["signature"], proof)
        return row, proof

    def _retain(self, tx, schema, identity, **evidence):
        key = _key(schema, identity)
        proof = {"schema": schema, "identity": identity, **evidence}
        packet = {"schema": schema, "proof": proof, "signature": self.signer.sign(proof)}
        row = StoredRecord(RecordKind.OPERATION, key, self.tasks.scope, 1, packet)
        tx.insert(row)
        binding = OperationBinding.bind("mission-" + key, "CODING_MISSION_EVIDENCE",
                                        {"record_digest": row.payload_digest})
        append_domain_event(tx, binding, event_id="mission-audit-" + key, proof_id="mission-proof-" + key,
                            resource_id=key, before=None, after=schema, content_digest=row.payload_digest,
                            at=self.ledger.clock())
        return row

    def _load(self, tx, mission_id):
        row, intake = self._record(tx, INTAKE_SCHEMA, mission_id)
        proposal = CodingMissionProposal.from_payload(intake["proposal"])
        task_row, data, task = self.tasks._load(tx, proposal.task_id)
        require(proposal.mission_id == mission_id and proposal.digest == intake["proposal_digest"]
                and task == proposal.to_task() and task.digest == intake["task_digest"],
                "CODING_MISSION_INTAKE_BINDING")
        return proposal, row, task_row, data, task

    def _intake(self, principal, payload):
        proposal = CodingMissionProposal.from_request(payload, registration=self.registration, now=self._now())
        task = proposal.to_task()
        require(all(self.capabilities()[item] for item in proposal.requested_capabilities),
                "CODING_MISSION_CAPABILITY_UNBOUND")

        def save(tx):
            row, _ = self._record(tx, INTAKE_SCHEMA, proposal.mission_id, required=False)
            if row is not None:
                require(self._load(tx, proposal.mission_id)[0] == proposal, "CODING_MISSION_INTAKE_BINDING")
                return
            require(tx.get(RecordKind.OPERATION, self.tasks._key(task.task_id)) is None,
                    "CODING_MISSION_TASK_RESERVED")
            self.tasks._create_in_transaction(tx, task)
            self._retain(tx, INTAKE_SCHEMA, proposal.mission_id, mission_id=proposal.mission_id, proposal=proposal.to_dict(),
                         proposal_digest=proposal.digest, task_digest=task.digest, received_at=self._now())

        self.tasks._run(principal, Capability.MANAGE, save)
        return self._read_status(principal, Capability.MANAGE, proposal.mission_id)

    def _action(self, proposal, stage):
        from runtime.mission.mission_authority import MissionStageAction

        scope = {"stage": stage, "task_digest": proposal.to_task().digest,
                 "source_snapshot_digest": proposal.source_snapshot_digest, "recipe_digest": proposal.recipe_digest}
        adapter = _ADAPTER_BY_STAGE.get(stage)
        if adapter is not None:
            scope["mission_id"] = proposal.mission_id
            scope["adapter_binding"] = mission_capabilities.checked_adapter_binding(adapter, scope="TEST")
        if stage in {"PUBLICATION_APPROVAL", "PUBLICATION", "CI_OBSERVATION", "COLLABORATION_REPORT",
                     "REPORT_APPROVAL", "REPORT_PUBLICATION"}:
            scope["installation_id"] = self.publication.installation_id
        if stage in {"CI_OBSERVATION", "COLLABORATION_REPORT", "REPORT_APPROVAL", "REPORT_PUBLICATION"}:
            scope["required_checks"] = self.ci_required_checks
        if stage in {"COLLABORATION_REPORT", "REPORT_APPROVAL", "REPORT_PUBLICATION"}:
            scope["report_target_id"] = self.report_target_id
        return MissionStageAction(stage, canonical_sha256(scope))

    def _actions(self, proposal):
        return tuple(self._action(proposal, stage) for capability, stages in _APPROVED_STAGES.items()
                     if capability in proposal.requested_capabilities for stage in stages)

    def _plan(self, principal, mission_id):
        def propose(tx):
            proposal, _, _, data, _ = self._load(tx, mission_id)
            require(self.tasks._view(data)["state"] == "QUEUED", "CODING_MISSION_TASK_INACTIVE")
            return self.authority.propose_in_transaction(tx, proposal, actions=self._actions(proposal))

        return {"mission_id": mission_id, "stage": "PLAN_PROPOSED", "authority": "NONE",
                **self.tasks._run(principal, Capability.MANAGE, propose)}

    def _authorize(self, principal, mission_id, reviewed_digest):
        self.authority.approve(principal, mission_id, reviewed_digest=reviewed_digest)
        return self._read_status(principal, Capability.OWNER_APPROVAL, mission_id)

    def _check_source(self):
        source = self.registration.source
        try:
            with self.tasks.capsules.target_guard():
                observed = self.tasks.capsules.source_probe()
                require(type(observed) is SourceIdentity and observed == SourceIdentity(
                    source.repository_id, source.workspace_id, source.source_base_sha, source.export_tree_sha256,
                ), "CODING_MISSION_SOURCE_DRIFT")
                source.verify_export(self.cpl.binding.base_root)
        except (ValueError, OSError, MemoryPatchError):
            raise WarrantError("CODING_MISSION_SOURCE_DRIFT") from None

    def _claim(self, tx, proposal, stage, *rows, operation_digest=None):
        from runtime.mission.mission_authority import MissionEvidenceRef

        require(all(row is not None for row in rows), "CODING_MISSION_EVIDENCE_REQUIRED")
        return self.authority.claim_in_transaction(tx, proposal.mission_id, action=self._action(proposal, stage),
            evidence=tuple(MissionEvidenceRef(row.kind, row.record_id, row.payload_digest) for row in rows),
            operation_digest=operation_digest)

    def _inspect(self, principal, mission_id):
        def preflight(tx):
            view = self.authority.require_active_in_transaction(tx, mission_id)
            proposal = CodingMissionProposal.from_payload(view["plan"]["proposal"])
            require(self._action(proposal, "REPOSITORY_INSPECTION").to_dict() in view["plan"]["actions"],
                    "GITHUB_ADAPTER_AUTHORIZATION_STALE")

        self.tasks._run(principal, Capability.MANAGE, preflight)
        self._check_source()

        def save(tx):
            proposal, intake, _, _, task = self._load(tx, mission_id)
            self._claim(tx, proposal, "REPOSITORY_INSPECTION", intake)
            self._retain(tx, INSPECTION_SCHEMA, mission_id, mission_id=mission_id, task_digest=task.digest,
                         **self.registration.to_dict(), inspected_at=self._now())

        self.tasks._run(principal, Capability.MANAGE, save)
        return self._read_status(principal, Capability.MANAGE, mission_id)

    def require_start(self, tx, mission_id, task_id):
        proposal, _, task_row, _, task = self._load(tx, mission_id)
        view = self.require_stage(tx, mission_id, "REPOSITORY_INSPECTION")
        require(self._action(proposal, "CODING").to_dict() in view["plan"]["actions"],
                "GITHUB_ADAPTER_AUTHORIZATION_STALE")
        inspection, proof = self._record(tx, INSPECTION_SCHEMA, mission_id)
        require(task_id == task.task_id and proof["task_digest"] == task.digest
                and all(proof[key] == value for key, value in self.registration.to_dict().items()),
                "CODING_MISSION_SOURCE_BINDING")
        return proposal, inspection, task_row

    def claim_coding(self, tx, mission_id, task_id):
        proposal, inspection, task_row = self.require_start(tx, mission_id, task_id)
        self._claim(tx, proposal, "CODING", inspection, task_row)

    def require_stage(self, tx, mission_id, stage):
        require(not self.tasks.closed, "CODING_CONTROLLER_CLOSED")
        view = self.authority.require_active_in_transaction(tx, mission_id, stage)
        proposal = CodingMissionProposal.from_payload(view["plan"]["proposal"])
        action = self._action(proposal, stage).to_dict()
        require(action in view["plan"]["actions"], "GITHUB_ADAPTER_AUTHORIZATION_STALE")
        require(any(claim["receipt"]["action"] == action for claim in view["claims"]),
                "CODING_MISSION_STAGE_CLAIM_REQUIRED")
        return view

    def require_run_binding(self, run):
        from runtime.mission.worker import SyntheticWorker

        materializer = run.producer.materializer
        require(type(run.producer.worker) is SyntheticWorker
                and materializer.source_snapshot == self.registration.source
                and materializer.profile == self.registration.recipe == run.validator.profile
                and materializer.output_root == self.cpl.binding.candidate_root
                and run.base_root == self.cpl.binding.base_root,
                "CODING_MISSION_OFFLINE_WORKER_BINDING")
        self._check_source()

    def _start(self, principal, mission_id):
        task_id = self.tasks._run(principal, Capability.MANAGE, lambda tx: self._load(tx, mission_id)[4].task_id)
        self.tasks._run(principal, Capability.MANAGE, lambda tx: self.require_start(tx, mission_id, task_id))
        self._check_source()
        self.tasks._start(principal, task_id, mission_id=mission_id)
        return self._read_status(principal, Capability.MANAGE, mission_id)

    def _candidate(self, tx, mission_id):
        _, _, _, data, task = self._load(tx, mission_id)
        capsule_digest = self.tasks._view(data)["capsule_digest"]
        require(capsule_digest is not None, "CODING_MISSION_VALIDATION_REQUIRED")
        return self.cpl._candidate(tx, task.task_id, capsule_digest)

    def _cpl_target(self, tx, mission_id):
        self.require_stage(tx, mission_id, "CODING")
        proposal = self._load(tx, mission_id)[0]
        require("CPL_REVIEW" in proposal.requested_capabilities, "CODING_MISSION_STAGE_NOT_APPROVED")
        return self._candidate(tx, mission_id)

    def _plan_cpl(self, principal, mission_id):
        candidate = self.tasks._run(principal, Capability.MANAGE, lambda tx: self._cpl_target(tx, mission_id))
        return self.cpl.plan(principal, candidate.task.task_id, candidate.capsule.digest)

    def claim_cpl(self, tx, mission_id, candidate, plan_hash):
        from runtime.mission.coding_tasks import LOOP_KIND

        require(self._cpl_target(tx, mission_id) == candidate, "CODING_MISSION_CANDIDATE_CHANGED")
        proposal = self._load(tx, mission_id)[0]
        capsule = tx.get(RecordKind.OPERATION, _key(CAPSULE_KIND, candidate.capsule.digest))
        loop = tx.get(RecordKind.OPERATION, _key(LOOP_KIND, candidate.task.digest))
        self._claim(tx, proposal, "CPL_REVIEW", capsule, loop, operation_digest=plan_hash)

    def _approve_cpl(self, principal, mission_id, run_id, plan_hash, nonce):
        candidate = self.tasks._run(principal, Capability.OWNER_APPROVAL, lambda tx: self._cpl_target(tx, mission_id))
        return self.cpl.approve(principal, candidate.task.task_id, candidate.capsule.digest,
                                run_id, plan_hash, nonce, mission_id=mission_id)

    def _require_capability(self, proposal, capability):
        require(capability in proposal.requested_capabilities and self.capabilities()[capability],
                "CODING_MISSION_STAGE_NOT_APPROVED")

    @staticmethod
    def _publication_text(task):
        return {"title": "Verified coding mission change", "body": f"Validated TEST patch for task `{task.task_id}`."}

    def _publication_candidate(self, tx, mission_id):
        proposal = self._load(tx, mission_id)[0]
        self._require_capability(proposal, "GITHUB_PUBLICATION")
        self.require_stage(tx, mission_id, "CPL_REVIEW")
        candidate = self._candidate(tx, mission_id)
        return self.cpl._artifact_records(tx, candidate.task.task_id, candidate.capsule.digest)

    def _prepare_publication(self, principal, mission_id, selection=None):
        def read(tx):
            return (self._publication_candidate(tx, mission_id),
                    self._record(tx, PUBLICATION_PREVIEW, mission_id, required=False)[1])

        records, prior = self.tasks._run(principal, Capability.MANAGE, read)
        candidate = records[0]
        if prior is not None:
            artifact = self.cpl._observe_artifact(*records)
            plan = self.publication._make_plan(artifact, issued_at=prior["issued_at"], **self._publication_text(candidate.task))
            require(plan.digest == prior["plan_digest"], "CODING_MISSION_ARTIFACT_INVALIDATED")
        else:
            plan = self.publication.prepare(self.reader, candidate.task.task_id, candidate.capsule.digest,
                                            **self._publication_text(candidate.task))
        preview = plan.preview()
        if selection is not None:
            preview["selection"] = review_selection(self.registration.source, self.registration.recipe,
                                                    plan.patch, selection)
        if prior is not None:
            return preview

        def save(tx):
            require(self._publication_candidate(tx, mission_id) == records, "CODING_MISSION_CANDIDATE_CHANGED")
            self._retain(tx, PUBLICATION_PREVIEW, mission_id, mission_id=mission_id, task_digest=candidate.task.digest,
                         plan_digest=plan.digest, operation_id=plan.operation_id, capsule_digest=plan.capsule_digest,
                         artifact_digest=plan.source_reply_sha256, issued_at=plan.issued_at)

        self.tasks._run(principal, Capability.MANAGE, save)
        return preview

    def _approve_publication(self, principal, mission_id, reviewed_digest):
        def read(tx):
            records = self._publication_candidate(tx, mission_id)
            return records, self._record(tx, PUBLICATION_PREVIEW, mission_id)[1]

        records, preview = self.tasks._run(principal, Capability.OWNER_APPROVAL, read)
        require(reviewed_digest == preview["plan_digest"], "CODING_MISSION_EXACT_PUBLICATION_REVIEW_REQUIRED")
        artifact = self.cpl._observe_artifact(*records)
        plan = self.publication._make_plan(artifact, issued_at=preview["issued_at"], **self._publication_text(artifact.task))
        warrant = self.publication.approve(principal, self.reader, plan, reviewed_digest=reviewed_digest,
                                           mission_id=mission_id)
        return {"operation_id": plan.operation_id, "warrant_digest": warrant, "authority": "NONE"}

    def claim_publication_approval(self, tx, mission_id, artifact, plan):
        proposal = self._load(tx, mission_id)[0]
        candidate, receipt, _ = self._publication_candidate(tx, mission_id)
        preview, proof = self._record(tx, PUBLICATION_PREVIEW, mission_id)
        require(candidate.task == artifact.task and candidate.capsule == artifact.capsule
                and proof["task_digest"] == candidate.task.digest and proof["mission_id"] == mission_id
                and proof["plan_digest"] == plan.digest and proof["operation_id"] == plan.operation_id
                and proof["capsule_digest"] == plan.capsule_digest and proof["artifact_digest"] == artifact.digest,
                "CODING_MISSION_PUBLICATION_BINDING")
        self._claim(tx, proposal, "PUBLICATION_APPROVAL", preview, receipt, operation_digest=plan.digest)

    def _publication_records(self, tx, mission_id, task):
        _, preview = self._record(tx, PUBLICATION_PREVIEW, mission_id, required=False)
        if preview is None:
            return None, None, None, None
        operation_id = preview["operation_id"]
        require(preview["mission_id"] == mission_id and preview["task_digest"] == task.digest
                and self.publication is not None, "CODING_MISSION_PUBLICATION_BINDING")
        row = tx.get(RecordKind.OPERATION, self.publication._key(operation_id))
        if row is None:
            return preview, None, None, None
        proof = self.publication._approval(tx, operation_id)
        require(proof["reviewed_digest"] == preview["plan_digest"] and proof["patchset"]["task_digest"] == task.digest,
                "CODING_MISSION_PUBLICATION_BINDING")
        warrant = EffectWarrant.from_dict(proof["warrant"])
        _, intent = self.journal._load(tx, warrant)
        result = None
        if intent is not None and intent["outcome"]["contract_type"] == "Applied":
            result = self.publication.retained_ci_publication(tx, task, operation_id)
        return preview, (row, proof, warrant), intent, result

    def require_publication_dispatch(self, tx, task_id, operation_id, cancel):
        mission_id = self.mission_id(task_id)
        self.require_stage(tx, mission_id, "PUBLICATION")
        require(self.tasks._effects.get(task_id) is cancel and not cancel.cancelled,
                "CODING_MISSION_EFFECT_NOT_OWNED")
        _, preview = self._record(tx, PUBLICATION_PREVIEW, mission_id)
        require(operation_id == preview["operation_id"], "CODING_MISSION_PUBLICATION_BINDING")

    def ci_port(self, tx, task):
        if self.ci_transport is None:
            return None
        mission_id = self.mission_id(task.task_id)
        proposal = self._load(tx, mission_id)[0]
        if "GITHUB_CI" not in proposal.requested_capabilities:
            return None
        preview, _, _, packet = self._publication_records(tx, mission_id, task)
        return None if packet is None else self._ci_for_publication(preview, packet)

    def _ci_for_publication(self, preview, packet):
        receipt, observation = packet["receipt"], packet["observation"]
        target = GitHubCITarget(receipt["repository_id"], receipt["credential_scope"]["repository"],
                               observation["pr_number"], receipt["commit_sha"], receipt["tree_sha"], "main")
        return CoreCodingCI(self.tasks, CoreCodingCIBinding(
            target, self.ci_required_checks, self.ci_transport, self.publication, preview["operation_id"],
        ))

    def read_ci(self, principal, task_id):
        def read(tx):
            _, _, task = self.tasks._load(tx, task_id)
            port = self.ci_port(tx, task)
            return None if port is None else port._retained(tx, task)

        return self.tasks._run(principal, Capability.READ, read)

    def _observe_ci(self, principal, mission_id):
        cancel = CancellationToken()

        def claim(tx):
            proposal, _, _, _, task = self._load(tx, mission_id)
            self._require_capability(proposal, "GITHUB_CI")
            require(task.task_id not in self.tasks._effects, "CODING_MISSION_EFFECT_BUSY")
            preview, _, _, packet = self._publication_records(tx, mission_id, task)
            require(packet is not None, "CODING_MISSION_PUBLICATION_UNVERIFIED")
            port = self._ci_for_publication(preview, packet)
            result = tx.get(RecordKind.OPERATION, "github-result-" + preview["operation_id"])
            self._claim(tx, proposal, "CI_OBSERVATION", result, operation_digest=canonical_sha256(port.binding.target))
            return task.task_id, port

        with self._serialized():
            task_id, port = self.tasks._run(principal, Capability.MANAGE, claim)
            self.tasks._effects[task_id] = cancel
        try:
            return port.observe(principal, task_id,
                guard=lambda tx: self.require_stage(tx, mission_id, "CI_OBSERVATION"), cancel=cancel)
        finally:
            with self.tasks._active_lock:
                del self.tasks._effects[task_id]

    def _report_evidence(self, tx, mission_id):
        proposal, _, _, _, task = self._load(tx, mission_id)
        self._require_capability(proposal, "GITHUB_COLLABORATION")
        self.require_stage(tx, mission_id, "CI_OBSERVATION")
        port = self.ci_port(tx, task)
        ci = None if port is None else port._retained(tx, task)
        require(ci is not None and ci["observation"]["status"] in {"PASS", "FAIL"},
                "CODING_MISSION_CI_UNVERIFIED")
        return proposal, task, ci, tx.get(RecordKind.OPERATION, port._key(tx, task))

    def _prepare_report(self, principal, mission_id):
        def read(tx):
            return (self._report_evidence(tx, mission_id), self._record(tx, REPORT_PREVIEW, mission_id, required=False)[1])

        (_, task, ci, _), prior = self.tasks._run(principal, Capability.MANAGE, read)
        if prior is not None:
            plan = CollaborationPlan.from_payload(prior["plan"])
            require(plan.digest == prior["plan_digest"] and prior["ci_evidence_digest"] == canonical_sha256(ci),
                    "CODING_MISSION_CI_EVIDENCE_CHANGED")
            return self.collaboration.service.prepare(self.reader, plan)
        observation = ci["observation"]
        kind = "CODING_COMPLETION" if observation["status"] == "PASS" else "CI_FAILURE_SUMMARY"
        plan = self.collaboration._report(principal, Capability.MANAGE, {
            "task_id": task.task_id, "report_kind": kind, "kind": "pr_comment",
            "number": observation["target"]["pr_number"], "target_id": self.report_target_id,
        })
        result = self.collaboration.service.prepare(self.reader, plan)

        def save(tx):
            proposal, _, observed, row = self._report_evidence(tx, mission_id)
            require(ci == observed, "CODING_MISSION_CI_EVIDENCE_CHANGED")
            self._claim(tx, proposal, "COLLABORATION_REPORT", row, operation_digest=plan.digest)
            self._retain(tx, REPORT_PREVIEW, mission_id, mission_id=mission_id, task_digest=task.digest,
                         plan_digest=plan.digest, operation_id=plan.operation_id, plan=plan.payload(),
                         ci_evidence_digest=canonical_sha256(ci))
            self._retain(tx, REPORT_LINK, plan.operation_id, mission_id=mission_id, task_digest=task.digest,
                         plan_digest=plan.digest)

        self.tasks._run(principal, Capability.MANAGE, save)
        return result

    def _approve_report(self, principal, mission_id, reviewed_digest):
        def read(tx):
            self._report_evidence(tx, mission_id)
            _, preview = self._record(tx, REPORT_PREVIEW, mission_id)
            return CollaborationPlan.from_payload(preview["plan"])

        plan = self.tasks._run(principal, Capability.OWNER_APPROVAL, read)
        warrant = self.collaboration.service.approve(principal, plan, reviewed_digest=reviewed_digest,
                                                     mission_id=mission_id)
        return {"operation_id": plan.operation_id, "warrant_digest": warrant, "authority": "NONE"}

    def claim_report_approval(self, tx, mission_id, plan, reviewed_digest):
        proposal, task, ci, _ = self._report_evidence(tx, mission_id)
        row, preview = self._record(tx, REPORT_PREVIEW, mission_id)
        require(preview["plan_digest"] == reviewed_digest == plan.digest and preview["plan"] == plan.payload()
                and preview["ci_evidence_digest"] == canonical_sha256(ci)
                and preview["task_digest"] == task.digest, "CODING_MISSION_EXACT_REPORT_REVIEW_REQUIRED")
        self._claim(tx, proposal, "REPORT_APPROVAL", row, operation_digest=plan.digest)

    def require_report_dispatch(self, tx, plan, cancel):
        _, link = self._record(tx, REPORT_LINK, plan.operation_id)
        mission_id = link["mission_id"]
        self.require_stage(tx, mission_id, "REPORT_PUBLICATION")
        _, task, ci, _ = self._report_evidence(tx, mission_id)
        _, preview = self._record(tx, REPORT_PREVIEW, mission_id)
        require(type(cancel) is CancellationToken and self.tasks._effects.get(task.task_id) is cancel
                and not cancel.cancelled and plan.digest == preview["plan_digest"] == link["plan_digest"]
                and plan.payload() == preview["plan"] and preview["ci_evidence_digest"] == canonical_sha256(ci),
                "CODING_MISSION_EFFECT_NOT_OWNED")
        return GitHubCITarget(**ci["observation"]["target"])

    def require_report_head(self, target, raw):
        from runtime.mcp_bridge.github_ci import _open_pull, _ReadDenied

        value = strict_json(raw, limit=RESPONSE_LIMIT)
        try:
            pull = _open_pull(value, target)
        except _ReadDenied:
            raise WarrantError("CODING_MISSION_REPORT_HEAD_CHANGED") from None
        require(pull.id == self.report_target_id and pull.base_sha == self.registration.source.source_base_sha,
                "CODING_MISSION_REPORT_HEAD_CHANGED")

    def _report_records(self, tx, mission_id, task):
        _, preview = self._record(tx, REPORT_PREVIEW, mission_id, required=False)
        if preview is None:
            return None, None, None, None
        operation_id = preview["operation_id"]
        _, link = self._record(tx, REPORT_LINK, operation_id)
        require(link["mission_id"] == preview["mission_id"] == mission_id
                and link["task_digest"] == preview["task_digest"] == task.digest
                and link["plan_digest"] == preview["plan_digest"], "CODING_MISSION_REPORT_BINDING")
        service = self.collaboration.service
        row = tx.get(RecordKind.OPERATION, service._key("approval", operation_id))
        if row is None:
            return preview, None, None, None
        approved = service._restore(tx, operation_id)
        require(approved.plan.digest == preview["plan_digest"] and approved.plan.payload() == preview["plan"],
                "CODING_MISSION_REPORT_BINDING")
        _, intent = service._intent(tx, approved)
        return preview, (row, approved.operation, approved.warrant), intent, service._retained_result(tx, approved, intent)

    @contextmanager
    def _effect(self, principal, mission_id, *, report, reconcile):
        cancel = CancellationToken()
        stage = "REPORT_PUBLICATION" if report else "PUBLICATION"
        records = self._report_records if report else self._publication_records

        def claim(tx):
            proposal, _, _, _, task = self._load(tx, mission_id)
            capability = "GITHUB_COLLABORATION" if report else "GITHUB_PUBLICATION"
            self._require_capability(proposal, capability)
            require(not self.tasks.closed and task.task_id not in self.tasks._effects, "CODING_MISSION_EFFECT_BUSY")
            preview, approval, intent, _ = records(tx, mission_id, task)
            require(approval is not None, "CODING_MISSION_EFFECT_APPROVAL_REQUIRED")
            if reconcile:
                require(intent is not None, "CODING_MISSION_EFFECT_INTENT_REQUIRED")
            else:
                require(intent is None, "CODING_MISSION_EFFECT_ALREADY_STARTED")
                operation = approval[1] if report else approval[1]["operation"]
                self._claim(tx, proposal, stage, approval[0], operation_digest=canonical_sha256(operation))
            return task.task_id, preview["operation_id"]

        with self._serialized():
            task_id, operation_id = self.tasks._run(principal, Capability.COMMIT, claim)
            self.tasks._effects[task_id] = cancel
        try:
            yield operation_id, cancel
        finally:
            with self.tasks._active_lock:
                del self.tasks._effects[task_id]

    def _dispatch_publication(self, principal, mission_id):
        with self._effect(principal, mission_id, report=False, reconcile=False) as (operation_id, cancel):
            return self.publication.dispatch(principal, self.reader, operation_id, cancel=cancel)

    def _reconcile_publication(self, principal, mission_id):
        with self._effect(principal, mission_id, report=False, reconcile=True) as (operation_id, cancel):
            return self.publication.reconcile(principal, operation_id, cancel=cancel)

    def _dispatch_report(self, principal, mission_id):
        with self._effect(principal, mission_id, report=True, reconcile=False) as (operation_id, cancel):
            return self.collaboration.service.dispatch(principal, operation_id, cancel=cancel)

    def _reconcile_report(self, principal, mission_id):
        with self._effect(principal, mission_id, report=True, reconcile=True) as (operation_id, cancel):
            return self.collaboration.service.reconcile(principal, operation_id, cancel=cancel)

    def _stop(self, principal, mission_id):
        def stop(tx):
            _, _, _, data, task = self._load(tx, mission_id)
            if tx.get(RecordKind.OPERATION, self.authority._key(mission_id)) is not None:
                self.authority.stop_in_transaction(tx, mission_id)
            state = self.tasks._view(data)["state"]
            if state == "QUEUED":
                self.tasks._append_transition(tx, task.task_id, ("QUEUED",), "CANCELLED")
            return task

        def warrants(tx, task):
            approved = [records(tx, mission_id, task)[1] for records in (self._publication_records, self._report_records)]
            _, data, _ = self.tasks._load(tx, task.task_id)
            capsule = self.tasks._view(data)["capsule_digest"]
            cpl_approval = None if capsule is None else tx.get(RecordKind.APPROVAL, self.cpl._key(task.task_id, capsule))
            result = [item[2] for item in approved if item is not None]
            if cpl_approval is not None:
                packet = _plain(cpl_approval.payload)
                proof = packet["approval"]
                verify(self.signer.spki, packet["signature"], proof)
                require(proof["candidate"]["task_digest"] == task.digest, "CODING_MISSION_CPL_BINDING")
                result.append(EffectWarrant.from_dict(proof["warrant"]))
            return result

        task_id = MISSION_TASK_PREFIX + mission_id.removeprefix(MISSION_ID_PREFIX)
        active = None
        try:
            with self._serialized():
                active = self.tasks._active.get(task_id)
                effect = self.tasks._effects.get(task_id)
                if active is not None:
                    active["cancel"].cancel()
                if effect is not None:
                    effect.cancel()
                task = self.tasks._run(principal, Capability.OWNER_APPROVAL, stop)
                for warrant in self.tasks._run(principal, Capability.OWNER_APPROVAL, lambda tx: warrants(tx, task)):
                    self.ledger.revoke(principal, warrant)
        finally:
            producer = None if active is None or active.get("completed") else active["producer"]
            if producer is not None:
                producer.stop()
        return self._read_status(principal, Capability.OWNER_APPROVAL, mission_id)

    def _facts(self, tx, mission_id):
        from runtime.mission.coding_tasks import LOOP_KIND, _read_loop_result

        proposal, intake, task_row, data, task = self._load(tx, mission_id)
        coding = self.tasks._view(data)
        authority_row = tx.get(RecordKind.OPERATION, self.authority._key(mission_id))
        authority = None if authority_row is None else self.authority.read_in_transaction(tx, mission_id)
        if authority is not None:
            require(authority["plan"]["proposal"] == proposal.to_dict(), "CODING_MISSION_PLAN_BINDING")
        inspection_row, inspection = self._record(tx, INSPECTION_SCHEMA, mission_id, required=False)
        loop = tx.get(RecordKind.OPERATION, _key(LOOP_KIND, task.digest))
        loop_result = None if loop is None else _read_loop_result(tx, loop, task)
        refs = [intake, task_row, authority_row, inspection_row, loop]
        if authority is not None and authority["approval"] is not None:
            refs.append(tx.get(RecordKind.APPROVAL, authority_row.record_id + "-approval"))

        validation, review, artifact_records, candidate_blocked = None, None, None, False
        cpl_intent = None
        capsule = coding["capsule_digest"]
        if capsule is not None:
            refs.append(tx.get(RecordKind.OPERATION, _key(CAPSULE_KIND, capsule)))
            row, review = self.cpl._review_proof(tx, task.task_id, capsule)
            refs.append(row)
            if review is not None and "approval" in review:
                _, cpl_intent = self.journal._load(tx, EffectWarrant.from_dict(review["approval"]["warrant"]))
            if coding["state"] == "REVIEW_REQUIRED":
                try:
                    candidate = self.cpl._candidate(tx, task.task_id, capsule)
                    validation = candidate.evidence["validation"]
                    refs.extend(tx.get(RecordKind.OPERATION, item["record"]) for item in validation)
                    if review is not None and review.get("receipt", {}).get("verdict") == "ACCEPTED":
                        artifact_records = self.cpl._artifact_records(tx, task.task_id, capsule)
                except (ValueError, MemoryPatchError):
                    candidate_blocked = True

        pub_preview, pub_approval, pub_intent, publication = self._publication_records(tx, mission_id, task)
        if pub_preview is not None:
            refs.extend((tx.get(RecordKind.OPERATION, _key(PUBLICATION_PREVIEW, mission_id)),
                         tx.get(RecordKind.OPERATION, "github-result-" + pub_preview["operation_id"])))
        report_preview, report_approval, report_intent, collaboration = self._report_records(tx, mission_id, task)
        if report_preview is not None:
            service = self.collaboration.service
            refs.extend((tx.get(RecordKind.OPERATION, _key(REPORT_PREVIEW, mission_id)),
                         tx.get(RecordKind.OPERATION, service._key("receipt", report_preview["operation_id"]))))
        refs.extend(item[0] for item in (pub_approval, report_approval) if item is not None)
        ci_port = self.ci_port(tx, task)
        ci = None if ci_port is None else ci_port._retained(tx, task)
        if ci is not None:
            refs.append(tx.get(RecordKind.OPERATION, ci_port._key(tx, task)))
        auth = None if authority is None else authority["approval"]
        blockers = []
        if auth is not None:
            receipt = auth["receipt"]
            if (receipt["core_session_sha256"] != canonical_sha256(tx.context.principal.actor_session_id)
                    or receipt["assignment_revision"] != tx.context.principal.assignment_revision):
                blockers.append("CODING_MISSION_CORE_SESSION_CHANGED")
            governor = self.journal.governor._load(tx)
            if governor["kill"] or governor["epoch"] != receipt["governor_epoch"]:
                blockers.append("CODING_MISSION_CORE_FENCED")
            if self._now() >= receipt["expires_at"]:
                blockers.append("CODING_MISSION_EXPIRED")
        if self._now() >= proposal.deadline_at and "CODING_MISSION_EXPIRED" not in blockers:
            blockers.append("CODING_MISSION_EXPIRED")
        if candidate_blocked:
            blockers.append("CODING_MISSION_CANDIDATE_UNVERIFIED")

        result = {
            "schema": "aioa.coding-mission-status.v1", "mission_id": mission_id, "task_id": task.task_id,
            "proposal": proposal.to_dict(), "plan": None if authority is None else authority["plan"],
            "authorization": auth, "inspection": inspection, "coding": coding, "validation": validation,
            "cpl": None if review is None else {
                "status": review.get("receipt", {}).get("status", "PENDING_OR_HELD"),
                "verdict": review.get("receipt", {}).get("verdict"),
                "run_id": (review.get("receipt") or review["approval"])["run_id"],
            },
            "verified_artifact": None, "publication_preview": pub_preview,
            "publication_approval": None if pub_approval is None else pub_approval[2].digest(),
            "publication": publication, "ci": ci, "report_preview": report_preview,
            "report_approval": None if report_approval is None else report_approval[2].digest(),
            "collaboration": collaboration, "stop_requested": bool(authority and authority["stop"]) or coding["state"] == "CANCELLED",
            "memory_hat": [{"kind": ref.kind.value, "record_id": ref.record_id, "record_digest": ref.payload_digest}
                           for ref in refs if ref is not None],
            "blockers": blockers, "scope": "TEST", "mode": "OFFLINE_FIXTURE", "authority": "NONE",
            "acceptance_granted": False, "automatic_retry": False,
        }
        claims = set() if authority is None else {claim["receipt"]["action"]["stage"] for claim in authority["claims"]}
        held_review = review is not None and review.get("receipt", {}).get("budget", {}).get("settlement") == "HELD"
        unknown = held_review or any(intent is not None and intent["resolution"] is None
                                     for intent in (cpl_intent, pub_intent, report_intent))
        return result, claims, loop_result, unknown, artifact_records

    def _read_status(self, principal, purpose, mission_id):
        from runtime.mission.mission_capabilities import project

        with self.tasks._active_lock:
            view, claims, loop, unknown, artifact = self.tasks._run(
                principal, purpose, lambda tx: self._facts(tx, mission_id),
            )
            active = self.tasks._active.get(view["task_id"])
            running = active is not None and not active["done"].is_set()
            effect = view["task_id"] in self.tasks._effects
        if view["inspection"] is not None:
            view["selection_context"] = edit_context(self.registration.source, self.registration.recipe, view["task_id"])
        preview = view["publication_preview"]
        if preview is not None and view["publication"] is not None:
            view["verified_artifact"] = {"digest": preview["artifact_digest"], "capsule_digest": preview["capsule_digest"]}
        elif artifact is not None and not view["stop_requested"]:
            try:
                observed = self.cpl._observe_artifact(*artifact)
                require(preview is None or observed.digest == preview["artifact_digest"],
                        "CODING_MISSION_ARTIFACT_INVALIDATED")
                view["verified_artifact"] = {"digest": observed.digest, "capsule_digest": observed.capsule.digest}
            except (ValueError, OSError, ExactCallError, MemoryPatchError):
                view["blockers"].append("CODING_MISSION_ARTIFACT_INVALIDATED")
        stage, blocker = self._stage(view, claims, loop, running, effect, unknown)
        if blocker:
            view["blockers"].append(blocker)
        view["stage"] = stage
        view["stop_available"] = not view["stop_requested"] and stage not in ("COMPLETED", "REJECTED", "FAILED", "STOPPED")
        view["completed_operations"] = self._completed_operations(view, loop)
        view["capabilities"] = project(self, status=view)["capabilities"]
        return view

    @staticmethod
    def _stage(view, claims, loop, running, effect, unknown):
        state = view["coding"]["state"]
        if view["stop_requested"]:
            held = unknown or state == "UNKNOWN"
            return ("UNKNOWN_HELD", "CODING_MISSION_STOPPED_WITH_UNRESOLVED_EFFECT") if held else ("STOPPED", None)
        if state == "UNKNOWN" or (unknown and not (running or effect)):
            return "UNKNOWN_HELD", "CODING_MISSION_UNRESOLVED_EFFECT"
        if state in {"DENIED", "FAILED"}:
            return ("REJECTED" if state == "DENIED" else "FAILED",
                    "CODING_MISSION_CODING_FAILED" if loop is None else loop["failure_code"])
        capabilities = view["proposal"]["requested_capabilities"]
        ci = None if view["ci"] is None else view["ci"]["observation"]["status"]
        if view["collaboration"] is not None:
            return ("COMPLETED", None) if ci == "PASS" else ("FAILED", "CODING_MISSION_CI_NOT_PASSING")
        if view["publication"] is not None and ("GITHUB_CI" not in capabilities
                or (ci == "PASS" and "GITHUB_COLLABORATION" not in capabilities)):
            return "COMPLETED", None
        if view["validation"] is not None and ("CPL_REVIEW" not in capabilities
                or (view["verified_artifact"] is not None and "GITHUB_PUBLICATION" not in capabilities)):
            return "COMPLETED", None
        if view["blockers"]:
            return "BLOCKED", None
        if view["plan"] is None:
            return "TASK_RECEIVED", None
        if view["authorization"] is None:
            return "WAITING_FOR_AUTHORIZATION", None
        if state == "QUEUED":
            return "REPOSITORY_INSPECTION", None
        if state in {"RUNNING", "VALIDATING", "REPAIRING"}:
            return (("CODING" if state in {"RUNNING", "REPAIRING"} else "TRUSTED_VALIDATION"), None) if running else (
                "UNKNOWN_HELD", "CODING_MISSION_WORKER_OUTCOME_UNKNOWN")
        if view["verified_artifact"] is None:
            review = view["cpl"]
            if review is not None and review["status"] == "COMPLETED" and review["verdict"] != "ACCEPTED":
                return "REJECTED", "CODING_MISSION_CPL_REJECTED"
            if review is not None and review["status"] == "FAILED":
                return "FAILED", "CODING_MISSION_CPL_FAILED"
            if "CPL_REVIEW" in claims and not running:
                return "UNKNOWN_HELD", "CODING_MISSION_CPL_OUTCOME_UNKNOWN"
            return "CPL_REVIEW", None
        if view["publication_preview"] is None:
            return "VERIFIED_ARTIFACT", None
        if view["publication_approval"] is None:
            return "WAITING_FOR_PUBLICATION_APPROVAL", None
        if view["publication"] is None:
            return (("BLOCKED", "CODING_MISSION_PUBLICATION_UNVERIFIED") if "PUBLICATION" in claims and not effect
                    else ("PUBLICATION", None))
        if ci is None:
            return (("BLOCKED", "CODING_MISSION_CI_UNVERIFIED") if "CI_OBSERVATION" in claims and not effect
                    else ("CI_OBSERVATION", None))
        if ci != "PASS" and (ci != "FAIL" or "GITHUB_COLLABORATION" not in capabilities):
            stage = {"FAIL": "FAILED", "UNKNOWN": "UNKNOWN_HELD"}.get(ci, "BLOCKED")
            return stage, "CODING_MISSION_CI_NOT_PASSING"
        if (("REPORT_APPROVAL" in claims and view["report_approval"] is None)
                or ("REPORT_PUBLICATION" in claims and not effect)):
            return "BLOCKED", "CODING_MISSION_REPORT_UNVERIFIED"
        return "COLLABORATION_REPORT", None

    @staticmethod
    def _completed_operations(view, loop):
        completed = {
            "TASK_RECEIVED": True,
            "PLAN_PROPOSED": view["plan"] is not None,
            "WAITING_FOR_AUTHORIZATION": view["authorization"] is not None,
            "REPOSITORY_INSPECTION": view["inspection"] is not None,
            "CODING": loop is not None and loop["status"] == "PATCH_READY",
            "TRUSTED_VALIDATION": view["validation"] is not None,
            "CPL_REVIEW": view["cpl"] is not None and view["cpl"]["status"] == "COMPLETED",
            "VERIFIED_ARTIFACT": view["verified_artifact"] is not None,
            "WAITING_FOR_PUBLICATION_APPROVAL": view["publication_approval"] is not None,
            "PUBLICATION": view["publication"] is not None,
            "CI_OBSERVATION": view["ci"] is not None,
            "COLLABORATION_REPORT": view["collaboration"] is not None,
            "COMPLETED": view["stage"] == "COMPLETED",
        }
        return [stage for stage, retained in completed.items() if retained]

    def request(self, principal, action, payload):
        purpose = MISSION_ACTION_CAPABILITIES.get(action)
        require(purpose is not None and type(payload) is dict, "CODING_MISSION_REQUEST_SCHEMA")
        self.tasks._require_principal(principal, purpose)
        if action != "coding_mission_status":
            require(not self.tasks.closed, "CODING_CONTROLLER_CLOSED")
        if action == "coding_mission_intake":
            return self._intake(principal, payload)
        fields = {"mission_id"} | _EXTRA_FIELDS.get(action, set())
        if action == "coding_mission_prepare_publication" and "selection" in payload:
            require(type(payload["selection"]) is dict, "GIT_SELECTED_SOURCE_CHANGED")
            fields.add("selection")
        require(set(payload) == fields
                and type(payload["mission_id"]) is str and re.fullmatch("mission-[0-9a-f]{64}", payload["mission_id"]),
                "CODING_MISSION_REQUEST_SCHEMA")
        mission_id = payload["mission_id"]
        if action == "coding_mission_status":
            return self._read_status(principal, purpose, mission_id)
        handler = getattr(self, "_" + action.removeprefix("coding_mission_"))
        return handler(principal, **payload)
