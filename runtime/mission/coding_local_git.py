"""Host enrollment of accepted coding CPL evidence in the existing local Git route."""

from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
import json
from pathlib import Path
import threading
import time

from lab.archaioa.authority import AuthorityScope, Money, RiskLevel
from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
from runtime.core_admission import Capability
from runtime.memory_patch.audit import append_domain_event
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mission.coding_cpl import FIXTURE_MODEL, CoreCodingCPL
from runtime.mission.git_publish import (
    CoreRemoteGitRoute, GitSourceSnapshot, VerifiedPatchSet, _git_target_identity,
    local_patch_target_fingerprint,
)
from runtime.mission.governor import ReservationRequest
from runtime.mission.mission_intake import MISSION_TASK_PREFIX
from runtime.mission.patch_capsule import KIND as CAPSULE_KIND
from runtime.mission.warrant import approval_digest, require
from runtime.mobile_gateway.wire import verify

APPROVAL = "aioa.coding-local-git-approval.v1"
RAPID_REVIEW = "aioa.rapid-coding-review-link.v1"
CURRENT_STATES = ("REVIEW_REQUIRED", "APPROVED", "APPLYING")
HISTORICAL_STATES = ("APPLYING", "UNKNOWN", "VERIFIED")


class CoreCodingLocalGit:
    """A TEST-only bridge on an existing coding controller, CPL and intent journal."""

    def __init__(self, tasks, source_repository, target_repository):
        require(type(tasks.cpl) is CoreCodingCPL and tasks.cpl.tasks is tasks
                and tasks.cpl.service.scope == "TEST" and tasks.native_access is None
                and tasks.effect_factory is None, "GIT_LOCAL_CPL_BINDING")
        self.tasks, self.cpl, self.journal = tasks, tasks.cpl, tasks.journal
        self.source, self.recipe = self.cpl.binding.source, self.cpl.binding.recipe
        self.source_repository, self.target_repository = Path(source_repository), Path(target_repository)
        require(self.source_repository.is_absolute() and self.target_repository.is_absolute()
                and self.source_repository.resolve() != self.target_repository.resolve(strict=True),
                "GIT_LOCAL_DISTINCT_REPOSITORIES_REQUIRED")
        self.target_identity = _git_target_identity(self.target_repository)

    @property
    def target_fingerprint(self):
        return local_patch_target_fingerprint(self.source.repository_id, self.target_identity, coding_cpl=True)

    @property
    def target_revision(self):
        return "git-" + self.source.source_base_sha

    def hold(self):
        """Serialize START and the final Git ref link with the controller's STOP."""
        return self.tasks._active_lock

    def require_owned(self, route, cancel):
        require(not self.tasks.closed and not cancel.cancelled
                and self.tasks._effects.get(route.capsule.task_id) is cancel, "GIT_LOCAL_EFFECT_NOT_OWNED")

    def require_run(self, run):
        materializer = run.producer.materializer
        require(materializer.source_snapshot == self.source and materializer.profile.digest == self.recipe.digest
                and materializer.source_repository == self.source_repository
                and run.base_root == self.cpl.binding.base_root
                and materializer.output_root == self.cpl.binding.candidate_root
                and run.target_fingerprint == self.target_fingerprint and run.target_revision == self.target_revision,
                "GIT_LOCAL_CPL_RUN_BINDING")
        require(GitSourceSnapshot.capture(
            self.target_repository, repository_id=self.source.repository_id,
            workspace_id=self.source.workspace_id, expected_sha=self.source.source_base_sha,
            expected_target_identity=self.target_identity,
        ) == self.source, "GIT_TARGET_SOURCE_BINDING")

    def retain_rapid_result(self, agent, run):
        """Join a Core-owned, completed pre-edit CPL mission to canonical review."""
        from runtime.mission.coding_tasks import LOOP_KIND, _read_loop_result
        from runtime.mission.read_agent import CoreReadAgent

        require(type(agent) is CoreReadAgent and agent.core is self.journal.ledger.core
                and agent.loop is self.cpl.service and agent._thread is threading.current_thread()
                and agent._sessions.get(run.view["run_id"]) is run and run.coding is agent._coding
                and run.coding.tasks is self.tasks and self.tasks._local_git is self,
                "GIT_LOCAL_RAPID_CORE_BINDING")
        workspace = run.coding
        task, result = workspace.task, workspace._result
        require(not task.task_id.startswith(MISSION_TASK_PREFIX), "CODING_MISSION_TASK_RESERVED")
        durable = run.trace.reopen(run.view["run_id"], run.manifest)
        require(durable["status"] == "COMPLETED" and durable["approved"] is True
                and durable["review_digest"] == canonical_sha256(durable["plan"])
                and durable["plan"]["coding_task_sha256"] == task.digest
                and durable["plan"]["workspace_sha256"] == workspace.workspace_sha256
                and durable["plan"]["mode"] == "TEST" and durable["turns"], "GIT_LOCAL_RAPID_CPL_REQUIRED")
        first = durable["turns"][0]
        first_review = self.cpl.service.trace.reopen(first["run_id"])
        require(first["mode"] == "TEST" and first["reviews"] == 3 and first["provider_calls"] == 5
                and first_review["evidence_chain"]["terminal_hash"] == first["receipt"]
                and first_review["execution_status"] == "COMPLETED"
                and first_review["plan"]["read_turn"]["mission_digest"] == durable["review_digest"]
                and first_review["approval"]["source"] == "CORE_READ_MISSION", "GIT_LOCAL_RAPID_CPL_REQUIRED")
        self.require_run(workspace.run)
        candidate = workspace.artifact()
        require(durable["verified_candidate"] == {name: data for name, data in candidate.items() if name != "content"},
                "GIT_LOCAL_RAPID_ARTIFACT_REQUIRED")
        capsule_digest = candidate["capsule_sha256"]
        start_key, start_payload = workspace._start_marker()
        key = canonical_sha256([RAPID_REVIEW, task.digest])
        proof = {"schema": RAPID_REVIEW, "task_digest": task.digest, "capsule_digest": capsule_digest,
                 "mission_run_id": durable["run_id"], "mission_review_digest": durable["review_digest"],
                 "mission_trace_digest": durable["evidence_chain"]["terminal_hash"], "first_cpl": first}

        def persist(tx):
            require(not self.tasks.closed and not workspace.cancel.cancelled and not run.stopped,
                    "GIT_LOCAL_RAPID_STOPPED")
            require(time.monotonic() < run.deadline, "GIT_LOCAL_RAPID_EXPIRED")
            start = tx.get(RecordKind.OPERATION, start_key)
            require(start is not None and json.loads(canonical_json_bytes(start.payload)) == start_payload,
                    "GIT_LOCAL_RAPID_START_REQUIRED")
            cap = tx.get(RecordKind.OPERATION, canonical_sha256([CAPSULE_KIND, capsule_digest]))
            require(cap is not None and result is not None and result.status == "PATCH_READY",
                    "GIT_LOCAL_RAPID_ARTIFACT_REQUIRED")
            capsule = self.tasks.capsules._decode(cap)
            require(capsule.digest == capsule_digest and capsule.task_digest == task.digest
                    and capsule.loop_receipt_sha256 == result.receipt_sha256
                    and capsule.target_fingerprint == self.target_fingerprint
                    and capsule.target_revision == self.target_revision
                    and self.tasks.clock() < capsule.expires_at, "GIT_LOCAL_RAPID_ARTIFACT_REQUIRED")
            require(tx.get(RecordKind.OPERATION, self.tasks._key(task.task_id)) is None,
                    "CODING_TASK_CONFLICT")
            self.cpl._budget(tx)
            self.tasks._create_in_transaction(tx, task)
            self.tasks._record_loop_in_transaction(tx, task, result)
            row = StoredRecord(RecordKind.OPERATION, key, self.tasks.scope, 1,
                               {"proof": proof, "signature": self.cpl.signer.sign(proof)})
            tx.insert(row)
            audit = OperationBinding.bind("coding-rapid-review-" + key, "RAPID_CODING_REVIEW_LINK",
                                          {"record_digest": row.payload_digest})
            append_domain_event(tx, audit, event_id="coding-rapid-audit-" + key, proof_id="coding-rapid-proof-" + key,
                                resource_id=key, before=None, after="REVIEW_REQUIRED",
                                content_digest=row.payload_digest, at=self.journal.ledger.clock())
            self.tasks._append_transition(tx, task.task_id, ("QUEUED",), "REVIEW_REQUIRED",
                                          capsule_digest=capsule_digest)

        def readback(tx):
            _, data, retained_task = self.tasks._load(tx, task.task_id)
            last = data["receipts"][-1]["receipt"]
            link = tx.get(RecordKind.OPERATION, key)
            loop = tx.get(RecordKind.OPERATION, canonical_sha256([LOOP_KIND, task.digest]))
            require(retained_task == task and last["state"] == "REVIEW_REQUIRED"
                    and last["capsule_digest"] == capsule_digest
                    and self.rapid_proof(tx, task, capsule_digest) is not None
                    and json.loads(canonical_json_bytes(link.payload["proof"])) == proof
                    and _read_loop_result(tx, loop, task)["receipt_sha256"] == result.receipt_sha256,
                    "GIT_LOCAL_RAPID_READBACK_REQUIRED")

        with self.hold():
            agent.guard()
            try:
                self.tasks._run(self.tasks.run_principal, Capability.COMMIT, persist)
            except CommitOutcomeUnknown:
                # The exact original link may have committed. Observe it once.
                pass
            self.tasks._run(workspace._verification, Capability.READ, readback)

    def rapid_proof(self, tx, task, capsule_digest):
        row = tx.get(RecordKind.OPERATION, canonical_sha256([RAPID_REVIEW, task.digest]))
        if row is None:
            return None
        row.verify()
        data = json.loads(canonical_json_bytes(row.payload))
        proof = data["proof"]
        verify(self.cpl.signer.spki, data["signature"], proof)
        require(row.scope == self.tasks.scope and row.revision == 1 and proof["schema"] == RAPID_REVIEW
                and proof["task_digest"] == task.digest and proof["capsule_digest"] == capsule_digest,
                "GIT_LOCAL_RAPID_CPL_REQUIRED")
        return row.payload_digest

    def _records(self, tx, task_id, capsule_digest, *, historical):
        return self.cpl._artifact_records(tx, task_id, capsule_digest,
            states=HISTORICAL_STATES if historical else CURRENT_STATES)

    def require_proof(self, tx, route):
        # The route independently rechecks source, capsule, loop and broker
        # proofs. Pin the already validated signed CPL receipt on each release.
        artifact = route.coding_artifact
        row, receipt = self.cpl._accepted_receipt(tx, route.capsule.task_id, route.capsule.digest)
        require(row.record_id == artifact.review_receipt_id and receipt["evidence"]["task_digest"] == artifact.task.digest
                and row.payload_digest == artifact.review_receipt_digest
                and receipt["evidence"].get("pre_generation_cpl") == self.rapid_proof(tx, artifact.task, route.capsule.digest)
                and artifact.digest == route.plan.coding_artifact_digest, "GIT_LOCAL_CPL_ARTIFACT_CHANGED")

    def _key(self, capsule_digest):
        return canonical_sha256([APPROVAL, self.tasks.scope, capsule_digest])

    def _approval(self, tx, capsule_digest):
        row = tx.get(RecordKind.OPERATION, self._key(capsule_digest))
        if row is None:
            return None
        row.verify()
        data = json.loads(canonical_json_bytes(row.payload))
        proof = data["approval"]
        verify(self.cpl.signer.spki, data["signature"], proof)
        require(row.revision == 1 and row.scope == self.tasks.scope
                and data["schema"] == proof["schema"] == APPROVAL
                and proof["capsule_digest"] == capsule_digest, "GIT_LOCAL_CPL_APPROVAL_BINDING")
        return proof

    def retain_approval(self, tx, route, warrant):
        require(self.cpl._budget(tx)["epoch"] == warrant.lease_epoch, "GIT_LOCAL_POLICY_EPOCH_CHANGED")
        plan = route.plan
        proof = {
            "schema": APPROVAL, "capsule_digest": route.capsule.digest,
            "artifact_digest": plan.coding_artifact_digest, "plan_digest": plan.digest,
            "operation": route.operation(tx.context.principal.actor_session_id, warrant.lease_epoch),
            "postimages": [[path, data.decode() if data is not None else None]
                           for path, data in plan.preparation.postimages],
            "warrant": warrant.to_dict(),
        }
        retained = self._approval(tx, route.capsule.digest)
        if retained is None:
            route._save(tx, self._key(route.capsule.digest), {"schema": APPROVAL, "state": "APPROVED",
                        "approval": proof, "signature": self.cpl.signer.sign(proof)})
        else:
            require(retained == proof, "GIT_LOCAL_CPL_APPROVAL_BINDING")

    def retained_operation(self, tx, route):
        proof = self._approval(tx, route.capsule.digest)
        require(proof is not None and proof["plan_digest"] == route.plan.digest
                and proof["artifact_digest"] == route.plan.coding_artifact_digest,
                "GIT_LOCAL_CPL_APPROVAL_BINDING")
        warrant = EffectWarrant.from_dict(proof["warrant"])
        operation = proof["operation"]
        require(operation == route.operation(operation["payload"]["principal_session_id"], warrant.lease_epoch),
                "GIT_LOCAL_CPL_APPROVAL_BINDING")
        route._local_warrant(warrant, operation)
        _, _, active = self.journal.ledger._load(tx, warrant)
        _, intent = self.journal._load(tx, warrant)
        require(active == warrant and (intent is None or intent["operation"] == operation),
                "GIT_LOCAL_CPL_APPROVAL_BINDING")
        marker = tx.get(RecordKind.OPERATION, "github-step-" + route.plan.operation_id + "-local_patch")
        if marker is not None:
            require(route._local_history(tx) == operation, "GIT_LOCAL_CPL_APPROVAL_BINDING")
        # A hold can predate START or the step marker. The signed decision
        # still identifies it. Settlement independently requires both records.
        return operation

    def prepare_effect(self, principal, purpose, task_id, capsule_digest, *, action, historical):
        def records(tx):
            evidence = self._records(tx, task_id, capsule_digest, historical=historical)
            approval = self._approval(tx, capsule_digest)
            epoch = None if historical else self.cpl._budget(tx)["epoch"]
            return evidence, approval, epoch

        evidence, approval, epoch = self.tasks._run(principal, purpose, records)
        require(approval is not None or not historical and action != "apply", "HUMAN_APPROVAL_REQUIRED")
        candidate, row, receipt = evidence
        if historical:
            files = dict(self.source.files)
            postimages = tuple((path, data.encode() if data is not None else None)
                               for path, data in approval["postimages"])
            preimages = tuple((change.path, files.get(change.path)) for change in candidate.patch.files)
            patch = VerifiedPatchSet(candidate.patch, postimages, capsule_digest, preimages)
            artifact = self.cpl._verified_artifact(candidate, row, patch)
        else:
            artifact = self.cpl._observe_artifact(*evidence)

        def check():
            if not historical:
                require(not self.tasks.closed, "CODING_CONTROLLER_CLOSED")
                require(self.cpl.service.verify(receipt["run_id"], receipt["trace_manifest"])["ok"],
                        "CODING_CPL_TRACE_CHANGED")
                self.cpl._fresh(candidate)

        route = CoreRemoteGitRoute.for_local_patch(
            principal, self.journal, capsules=self.tasks.capsules, preparation=artifact.patch,
            profile=self.recipe, source_snapshot=self.source, source_repository=self.source_repository,
            target_repository=self.target_repository, check=check, target_guard=nullcontext,
            local_coding=self, coding_artifact=artifact, purpose=purpose,
        )
        require(route.plan.target_identity == self.target_identity, "GIT_TARGET_MOVED")
        if approval is None:
            operation = route.operation(principal.actor_session_id, epoch)
            warrant = self._proposed_warrant(route, operation)
        else:
            warrant = EffectWarrant.from_dict(approval["warrant"])
            operation = route.historical_operation or route.operation(principal.actor_session_id, epoch)
            require(approval["plan_digest"] == route.plan.digest and approval["artifact_digest"] == artifact.digest
                    and approval["operation"] == operation,
                    "GIT_LOCAL_CPL_APPROVAL_BINDING")
        route._local_warrant(warrant, operation)
        reservation = ReservationRequest(warrant.risk_reservation_id, task_id, "local-git", FIXTURE_MODEL,
                                         canonical_sha256(operation), 0, 1)
        return route, warrant, reservation

    def _proposed_warrant(self, route, operation):
        capsule = route.capsule
        issued = datetime.fromtimestamp(capsule.issued_at, UTC)
        expires = datetime.fromtimestamp(capsule.expires_at, UTC)
        target = operation["target_fingerprint"]
        owner = canonical_sha256(self.tasks.scope)
        nonce = "coding-local-git-" + capsule.digest
        scope = AuthorityScope(operation_classes=("GIT_COMMIT",), target_scope=target,
            risk_ceiling=RiskLevel.MODERATE, monetary_ceiling=Money(Decimal(0), "USD"),
            not_before=issued, expires_at=expires, owner_scope=owner, task_scope=capsule.task_id)
        warrant = EffectWarrant(warrant_id=nonce, task_id=capsule.task_id, owner_scope=owner,
            operation_class="GIT_COMMIT", operation_hash="sha256:" + canonical_sha256(operation),
            target_fingerprint=target, expected_target_revision=operation["expected_target_revision"],
            revision_policy=RevisionPolicy.REQUIRE, decision_dependency_root=route.dependency_root,
            lease_epoch=operation["payload"]["policy_epoch"], authority_scope=scope,
            approval_digest="sha256:" + "0" * 64, money_reservation_id="NONE",
            risk_reservation_id=canonical_sha256([APPROVAL, self.tasks.scope, nonce]),
            nonce=nonce, issued_at=issued, expires_at=expires)
        return replace(warrant, approval_digest=approval_digest(warrant))
