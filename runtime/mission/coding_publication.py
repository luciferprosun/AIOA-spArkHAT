"""Host binding for the existing Core GitHub route using accepted TEST artifacts."""

from contextlib import contextmanager, nullcontext
from dataclasses import asdict
from datetime import UTC, datetime
import json
import re
import time

from lab.archaioa.warrant import EffectWarrant
from runtime.core_admission import Capability
from runtime.mcp_bridge.github_remote import PERMISSIONS, GitHubAppCredentialSource, GitHubCreateOnly, GitHubRequestBudget
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256
from runtime.memory_patch.persistence.ports import RecordKind
from runtime.meta_hackathon.github_write import reviewed_remote_warrant
from runtime.mission import mission_capabilities
from runtime.mission.coding_cpl import FIXTURE_MODEL, CoreCodingCPL
from runtime.mission.git_publish import (
    ArtifactGitPlan, CoreRemoteGitRoute, GitTreeSnapshot, VerifiedPatchSet, git_object,
    verify_retained_github_result,
)
from runtime.mission.governor import ReservationRequest
from runtime.mission.git_selection import review_selection
from runtime.mission.intent import INTENT_KINDS
from runtime.mission.liability import CoreLiabilityLedger
from runtime.mission.mission_intake import MISSION_TASK_PREFIX
from runtime.mission.patchset import PatchSet
from runtime.mission.warrant import require
from runtime.mobile_gateway.wire import verify
from runtime.providers.exact import CancellationToken

APPROVAL_SCHEMA = "aioa.github-artifact-approval.v1"
FIXTURE_MODE = "OFFLINE_FIXTURE"


class CoreCodingPublication:
    """An explicit, same-Core composition for the registered artifact fixture."""

    def __init__(self, cpl, liability, credential_source, *, installation_id, readback_transport):
        require(type(cpl) is CoreCodingCPL and cpl.tasks.cpl is cpl and cpl.tasks.native_access is None
                and cpl.service.scope == "TEST" and type(liability) is CoreLiabilityLedger
                and liability.core is cpl.ledger.core and liability.runner is cpl.ledger.runner
                and liability.scope == cpl.tasks.scope and type(credential_source) is GitHubAppCredentialSource
                and credential_source.mode == FIXTURE_MODE and callable(credential_source._transport)
                and callable(readback_transport) and readback_transport != credential_source._transport
                and type(installation_id) is int and 1 <= installation_id < 2**53,
                "GITHUB_ARTIFACT_FIXTURE_REQUIRED")
        self.cpl, self.journal, self.liability = cpl, cpl.journal, liability
        self.source, self.installation_id = credential_source, installation_id
        self._write_transport, self._read_transport = credential_source._transport, readback_transport

    @contextmanager
    def _serialized(self):
        gate = getattr(self.cpl.ledger.runner, "execution_gate", None)
        with (gate.hold() if gate is not None else nullcontext()), self.cpl.tasks._active_lock, self.cpl.factory.lock:
            yield

    def _check(self):
        require(not self.cpl.tasks.closed, "GITHUB_ARTIFACT_CORE_CLOSED")

    @staticmethod
    def _key(operation_id):
        require(type(operation_id) is str and re.fullmatch("[a-f0-9]{32}", operation_id), "GITHUB_OPERATION_ID")
        return "github-artifact-approval-" + operation_id

    def _require_clear(self, tx, *, current=None):
        rows = self.cpl.tasks._complete_history(tx)
        governor = self.journal.governor._load(tx)
        require(governor["epoch"] > 0 and not governor["kill"], "GITHUB_GOVERNOR_FENCED")
        reservation_id = intent_id = None
        if current is not None:
            row, intent = self.journal._load(tx, current)
            require(intent is not None and intent["resolution"] is None, "GITHUB_INTENT_REQUIRED")
            reservation_id, intent_id = current.risk_reservation_id, row.record_id
        require(not any(entry["state"] == "UNKNOWN" and key != reservation_id
                        for key, entry in governor["reservations"].items())
                and not any(row.record_id != intent_id and row.payload.get("schema") in INTENT_KINDS
                            and row.payload.get("resolution") is None for row in rows),
                "UNRESOLVED_INTENT")
        self.liability.require_clear_in_transaction(tx, rows)
        return governor["epoch"]

    def _make_plan(self, artifact, *, issued_at, title, body):
        return ArtifactGitPlan(
            operation_id=canonical_sha256((APPROVAL_SCHEMA, self.cpl.tasks.scope, artifact.capsule.digest))[:32],
            patch=artifact.patch, title=title, body=body, issued_at=issued_at,
            base_sha=artifact.task.source_base_sha, base_tree_sha=artifact.source_git_tree,
            source_sha=artifact.task.source_base_sha, capsule_digest=artifact.capsule.digest,
            source_reply_sha256=artifact.digest, source_receipt_sha256=artifact.review_receipt_digest,
            review_receipt_id=artifact.review_receipt_id, source_snapshot_digest=artifact.source_snapshot_digest,
            installation_id=self.installation_id,
        )

    def _base(self, plan):
        source = self.cpl.binding.source
        base = GitTreeSnapshot.from_regular_blobs({path: git_object("blob", data) for path, data in source.files})
        require(source.ref == "refs/heads/main" and source.git_tree_sha == base.sha == plan.base_tree_sha
                and source.repository_id == str(plan.repository_id) and source.digest == plan.source_snapshot_digest,
                "GITHUB_ARTIFACT_SOURCE_BINDING")
        return base

    def prepare(self, reader, task_id, capsule_digest, *, title, body, mode=FIXTURE_MODE, selection=None):
        """Prepare an exact review. The returned plan is inert."""
        require(mode == FIXTURE_MODE, "GITHUB_ARTIFACT_FIXTURE_REQUIRED")
        self._check()
        artifact = self.cpl.verified_artifact(reader, task_id, capsule_digest)
        plan = self._make_plan(artifact, issued_at=int(self.cpl.ledger.clock().timestamp()), title=title, body=body)
        if selection is not None:
            review_selection(self.cpl.binding.source, self.cpl.binding.recipe, plan.patch, selection)
        plan.tree_for(self._base(plan))
        return plan

    def prepare_review(self, reader, task_id, capsule_digest, *, title, body, mode=FIXTURE_MODE, selection=None):
        """Present a standalone review of the exact plan and registered adapter."""
        plan = self.prepare(reader, task_id, capsule_digest, title=title, body=body, mode=mode)
        require(not plan.patch.patchset.task_id.startswith(MISSION_TASK_PREFIX), "CODING_MISSION_TASK_RESERVED")
        preview = plan.preview()
        if selection is not None:
            preview["selection"] = review_selection(self.cpl.binding.source, self.cpl.binding.recipe, plan.patch, selection)
        binding = mission_capabilities.checked_adapter_binding(
            mission_capabilities.GITHUB_PUBLICATION_ADAPTER, scope="TEST",
        )
        return plan, {**preview, "adapter_binding": binding,
                      "adapter_review_digest": mission_capabilities.adapter_review_digest(plan.digest, binding)}

    def _require_current(self, reader, plan):
        def read(tx):
            return self.cpl._artifact_records(tx, plan.patch.patchset.task_id, plan.capsule_digest)

        with self.cpl.tasks._active_lock:
            artifact = self.cpl._observe_artifact(*self.journal._run(reader, Capability.READ, read))
            rebuilt = self._make_plan(artifact, issued_at=plan.issued_at, title=plan.title, body=plan.body)
            require(plan.digest == rebuilt.digest and plan.patch == artifact.patch,
                    "GITHUB_ARTIFACT_CHANGED")
            return artifact

    @staticmethod
    def _budget():
        deadline = time.monotonic() + 120
        used = 0

        def consume(_method, _path):
            nonlocal used
            require(used < 48, "GITHUB_SESSION_REQUEST_LIMIT")
            used += 1

        return GitHubRequestBudget(remaining=lambda: deadline - time.monotonic(), consume=consume)

    def _readback_api(self, plan, base, budget):
        return GitHubCreateOnly(plan, base, None, mode=FIXTURE_MODE, transport=self._read_transport,
                                request_budget=budget)

    def _route(self, plan, base, reader=None):
        budget = self._budget()

        def factory(check, token):
            require(reader is not None, "GITHUB_ARTIFACT_READ_REQUIRED")
            credential = None
            posts = dict(plan.steps(base, plan.tree_for(base)).values())
            posts[f"/app/installations/{plan.installation_id}/access_tokens"] = {
                "repository_ids": [plan.repository_id], "permissions": dict(PERMISSIONS),
            }

            def transport(method, path, payload, bearer, cancel, timeout):
                if method == "GET":
                    return self._write_transport(method, path, payload, bearer, cancel, timeout)
                deadline = time.monotonic() + timeout
                with self._serialized():
                    check()
                    if plan.patch.patchset.task_id.startswith(MISSION_TASK_PREFIX):
                        self._require_mission_dispatch(reader, Capability.READ, plan, token)
                    self._require_current(reader, plan)
                    require(method == "POST" and path in posts and payload == posts[path], "GITHUB_STEP_BINDING_MISMATCH")
                    require(credential is None or int(self.source.clock()) < credential.expires_at,
                            "GITHUB_CREDENTIAL_EXPIRED")
                    token.check(deadline)
                    return self._write_transport(method, path, payload, bearer, token, deadline - time.monotonic())

            credential = self.source.mint(cancel=token, check=check, request_budget=budget,
                                          artifact_plan=plan, fixture_transport=transport)
            return GitHubCreateOnly(plan, base, credential, mode=FIXTURE_MODE, transport=transport,
                                    request_budget=budget, clock=self.source.clock)

        return CoreRemoteGitRoute(self.journal, plan=plan, base=base, identity=self.cpl.signer,
                                  api_factory=factory, check=self._check, target_guard=nullcontext,
                                  mode=FIXTURE_MODE, request_budget=budget, publication=self)

    def approve(self, owner, reader, plan, *, reviewed_digest, mission_id=None):
        """Record the human's exact publication decision and separate warrant."""
        require(type(plan) is ArtifactGitPlan and type(reviewed_digest) is str, "GITHUB_EXACT_REVIEW_REQUIRED")
        task_id = plan.patch.patchset.task_id
        mission = self.cpl.tasks._coding_mission
        require(task_id.startswith(MISSION_TASK_PREFIX) == (mission_id is not None)
                and (mission_id is None or mission is not None and mission.mission_id(task_id) == mission_id),
                "CODING_MISSION_TASK_RESERVED")
        ledger = self.cpl.ledger
        ledger.core.require(owner, Capability.OWNER_APPROVAL, scope=ledger.scope)
        with self._serialized():
            self._check()
            adapter = mission_capabilities.GITHUB_PUBLICATION_ADAPTER
            adapter_binding = mission_capabilities.checked_adapter_binding(adapter, scope="TEST")
            plan_digest = plan.digest
            expected_review = (plan_digest if mission_id is not None else
                               mission_capabilities.adapter_review_digest(plan_digest, adapter_binding))
            require(reviewed_digest == expected_review, "GITHUB_EXACT_REVIEW_REQUIRED")
            artifact = self._require_current(reader, plan)
            route = self._route(plan, self._base(plan))
            epoch = self.journal._run(owner, Capability.OWNER_APPROVAL, self._require_clear)
            now = ledger.clock()
            expiry = min(owner.expires_at, datetime.fromtimestamp(
                min(plan.issued_at + 300, artifact.capsule.expires_at), UTC))
            require(plan.issued_at <= now.timestamp() < expiry.timestamp(), "GITHUB_REVIEW_EXPIRED")
            operation = route.operation(owner.actor_session_id, epoch)
            require(len(canonical_json_bytes(operation)) <= 65536, "GITHUB_ARTIFACT_OPERATION_LIMIT")
            warrant = reviewed_remote_warrant(ledger, route, operation, now=now, expiry=expiry)
            proof = json.loads(canonical_json_bytes({
                "schema": APPROVAL_SCHEMA, "reviewed_digest": plan_digest, "adapter_binding": adapter_binding,
                "operation": operation, "warrant": warrant.to_dict(), "base_entries": dict(route.base.entries),
                "patchset": asdict(plan.patch.patchset),
                "preimages": [(path, data.decode() if data is not None else None) for path, data in plan.patch.preimages],
            }))
            packet = {"schema": APPROVAL_SCHEMA, "state": "GITHUB_ARTIFACT_APPROVED", "approval": proof,
                      "signature": self.cpl.signer.sign(proof)}
            key = self._key(plan.operation_id)

            def save(tx):
                require(tx.get(RecordKind.OPERATION, key) is None, "GITHUB_ARTIFACT_APPROVAL_ALREADY_RECORDED")
                require(self._require_clear(tx) == epoch, "GITHUB_POLICY_EPOCH_CHANGED")
                mission_capabilities.require_current_adapter_binding(adapter, adapter_binding, scope="TEST")
                if mission_id is not None:
                    mission.claim_publication_approval(tx, mission_id, artifact, plan)
                ledger.approve_in_transaction(tx, warrant)
                route._save(tx, key, packet)

            self.journal._run(owner, Capability.OWNER_APPROVAL, save)
        return warrant.digest()

    def _approval(self, tx, operation_id):
        row = tx.get(RecordKind.OPERATION, self._key(operation_id))
        require(row is not None and row.revision == 1 and row.scope == self.cpl.tasks.scope,
                "GITHUB_ARTIFACT_APPROVAL_REQUIRED")
        row.verify()
        packet = json.loads(canonical_json_bytes(row.payload))
        proof = packet["approval"]
        verify(self.cpl.signer.spki, packet["signature"], proof)
        payload = proof["operation"]["payload"]
        require(proof["schema"] == packet["schema"] == APPROVAL_SCHEMA
                and packet["state"] == "GITHUB_ARTIFACT_APPROVED"
                and payload["plan"]["operation_id"] == operation_id
                and payload["plan_digest"] == proof["reviewed_digest"], "GITHUB_ARTIFACT_APPROVAL_BINDING")
        return proof

    def _require_approval(self, tx, plan, warrant, operation):
        proof = self._approval(tx, plan.operation_id)
        require(proof["reviewed_digest"] == plan.digest and proof["warrant"] == warrant.to_dict()
                and proof["operation"] == operation, "GITHUB_ARTIFACT_APPROVAL_BINDING")
        mission_capabilities.require_current_adapter_binding(
            mission_capabilities.GITHUB_PUBLICATION_ADAPTER, proof.get("adapter_binding"), scope="TEST",
        )

    def retained_ci_publication(self, tx, task, operation_id):
        """Project a settled exact artifact in the caller's existing transaction."""
        proof = self._approval(tx, operation_id)
        operation = proof["operation"]
        plan = operation["payload"]["plan"]
        _, current, current_task = self.cpl.tasks._load(tx, task.task_id)
        require(current_task == task and proof["patchset"]["task_digest"] == task.digest
                and current["receipts"][-1]["receipt"]["capsule_digest"] == plan["capsule_digest"],
                "CODING_CI_PUBLICATION_BINDING")
        row = tx.get(RecordKind.OPERATION, "github-result-" + operation_id)
        require(row is not None and row.scope == self.cpl.tasks.scope, "CODING_CI_PUBLICATION_UNVERIFIED")
        row.verify()
        result = verify_retained_github_result(row.payload, operation_id=operation_id,
            plan_digest=proof["reviewed_digest"], mode=FIXTURE_MODE, signer_spki=self.cpl.signer.spki)
        warrant = EffectWarrant.from_dict(proof["warrant"])
        _, intent = self.journal._load(tx, warrant)
        receipt = result["receipt"]
        require(result["observation"]["remote_effect_verified"] is True and receipt["scope"] == "TEST"
                and receipt["warrant_digest"] == warrant.digest()
                and receipt["operation_hash"] == warrant.operation_hash == "sha256:" + canonical_sha256(operation)
                and intent is not None and intent["outcome"]["contract_type"] == "Applied"
                and intent["resolution"]["receipt"]["digest"] == "sha256:" + canonical_sha256(result),
                "CODING_CI_PUBLICATION_UNVERIFIED")
        return result

    def _restore(self, principal, purpose, operation_id, *, reader=None):
        proof = self.journal._run(principal, purpose, lambda tx: self._approval(tx, operation_id))
        operation = proof["operation"]
        payload = operation["payload"]
        p = payload["plan"]
        patchset = PatchSet.from_record(proof["patchset"])
        postimages = tuple((change.path, p["files"][change.path].encode() if change.after is not None else None)
                           for change in patchset.files)
        preimages = tuple((path, None if data is None else data.encode()) for path, data in proof["preimages"])
        plan = ArtifactGitPlan(patch=VerifiedPatchSet(patchset, postimages, p["capsule_digest"], preimages),
                               title=p["pr_title"], body=p["pr_body"],
                               **{field: p[field] for field in (
                                   "operation_id", "issued_at", "base_sha", "base_tree_sha", "source_sha",
                                   "capsule_digest", "source_reply_sha256", "source_receipt_sha256", "installation_id",
                                   "review_receipt_id", "source_snapshot_digest")})
        base = GitTreeSnapshot(plan.base_tree_sha, {path: tuple(entry) for path, entry in proof["base_entries"].items()})
        route = self._route(plan, base, reader)
        warrant = EffectWarrant.from_dict(proof["warrant"])
        require(plan.payload() == p and plan.digest == proof["reviewed_digest"]
                and operation == route.operation(payload["principal_session_id"], warrant.lease_epoch)
                and warrant.operation_hash == "sha256:" + canonical_sha256(operation)
                and warrant.decision_dependency_root == route.dependency_root, "GITHUB_ARTIFACT_APPROVAL_BINDING")
        return route, warrant, operation

    def dispatch(self, commit, reader, operation_id, *, cancel):
        self._check()
        require(type(cancel) is CancellationToken and not cancel.cancelled, "GITHUB_STOPPED")
        route, warrant, operation = self._restore(commit, Capability.COMMIT, operation_id, reader=reader)
        require(route.plan.installation_id == self.installation_id, "GITHUB_INSTALLATION_BINDING")
        if route.plan.patch.patchset.task_id.startswith(MISSION_TASK_PREFIX):
            self._require_mission_dispatch(commit, Capability.COMMIT, route.plan, cancel)

        def check(tx):
            _, intent = self.journal._load(tx, warrant)
            if intent is None:
                route.validate(tx, warrant, operation)
            return intent

        existing = self.journal._run(commit, Capability.COMMIT, check)
        if existing is not None:
            return {"remote_step_now": False, **self.journal._public(existing)}
        self._require_current(reader, route.plan)
        self._readback_api(route.plan, route.base, route.request_budget).preflight(
            check=self._check, cancel=cancel)
        reserve = ReservationRequest(warrant.risk_reservation_id, warrant.task_id, "github", FIXTURE_MODEL,
                                     canonical_sha256(operation), 0, 1)
        return route.dispatch(commit, warrant, operation, reserve, cancel=cancel)

    def _require_mission_dispatch(self, principal, purpose, plan, cancel):
        self.journal._run(principal, purpose, lambda tx: self._require_dispatch_in_transaction(tx, plan, cancel))

    def _require_dispatch_in_transaction(self, tx, plan, cancel):
        self._check()
        require(not cancel.cancelled, "GITHUB_STOPPED")
        task_id = plan.patch.patchset.task_id
        if task_id.startswith(MISSION_TASK_PREFIX):
            mission = self.cpl.tasks._coding_mission
            require(mission is not None and mission.publication is self, "CODING_MISSION_TASK_RESERVED")
            mission.require_publication_dispatch(tx, task_id, plan.operation_id, cancel)

    def stop(self, owner, operation_id):
        with self._serialized():
            _, warrant, _ = self._restore(owner, Capability.OWNER_APPROVAL, operation_id)
            self.cpl.ledger.revoke(owner, warrant)

    def reconcile(self, commit, operation_id, *, cancel):
        require(type(cancel) is CancellationToken, "GITHUB_READBACK_TOKEN_REQUIRED")
        route, warrant, _ = self._restore(commit, Capability.COMMIT, operation_id)
        return route.reconcile(commit, warrant, cancel=cancel)

    def result(self, reader, operation_id):
        route, warrant, _ = self._restore(reader, Capability.READ, operation_id)
        packet = route.result(reader)
        if packet is not None:
            receipt = packet["receipt"]
            require(receipt["warrant_digest"] == warrant.digest() and receipt["operation_hash"] == warrant.operation_hash
                    and receipt["scope"] == "TEST" and receipt["installation_id"] == route.plan.installation_id
                    and receipt["artifact_digest"] == route.plan.source_reply_sha256
                    and receipt["cpl_receipt_digest"] == route.plan.source_receipt_sha256,
                    "GITHUB_RESULT_INTEGRITY")
            _, intent = self.journal._run(reader, Capability.READ, lambda tx: self.journal._load(tx, warrant))
            require(intent is not None, "GITHUB_INTENT_REQUIRED")
            if packet["observation"]["remote_effect_verified"]:
                resolution = intent["resolution"]
                require(resolution is not None and resolution["receipt"]["digest"] == "sha256:" + canonical_sha256(packet),
                        "GITHUB_RESULT_INTEGRITY")
        return packet
