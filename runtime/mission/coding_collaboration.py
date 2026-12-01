"""Expose GitHub collaboration through the existing coding Core and its receipts."""

import time

from runtime.core_admission import Capability
from runtime.mcp_bridge.github_collaboration import (
    REPORT_KINDS,
    CollaborationPlan,
    CollaborationRead,
    GitHubCollaborationReader,
)
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import mission_capabilities
from runtime.mission.contracts import logical_id
from runtime.mission.git_publish import (
    ARTIFACT_FIXTURE_REPOSITORY,
    ARTIFACT_FIXTURE_REPOSITORY_ID,
)
from runtime.mission.github_collaboration import CoreGitHubCollaboration
from runtime.mission.warrant import require
from runtime.providers.exact import CancellationToken

COLLABORATION_CAPABILITIES = {
    "read_github_collaboration": Capability.READ,
    "prepare_github_collaboration": Capability.READ,
    "prepare_github_report": Capability.READ,
    "get_github_collaboration": Capability.READ,
    "approve_github_collaboration": Capability.OWNER_APPROVAL,
    "stop_github_collaboration": Capability.OWNER_APPROVAL,
    "dispatch_github_collaboration": Capability.COMMIT,
    "reconcile_github_collaboration": Capability.COMMIT,
}

_CODING_STAGES = {
    "QUEUED": "TASK_RECEIVED", "RUNNING": "MODEL_CODING", "REPAIRING": "MODEL_CODING",
    "VALIDATING": "TRUSTED_TESTS", "TESTING": "TRUSTED_TESTS", "PATCH_READY": "TRUSTED_TESTS",
    "REVIEW_REQUIRED": "CPL_REVIEW", "APPROVED": "CORE_AUTHORIZATION", "APPLYING": "PUBLICATION",
    "VERIFIED": "COMPLETED",
}


def github_mission_status(tasks, reader, task_id):
    """Project retained stages without granting acceptance or scheduling work."""
    def read(tx):
        _, data, task = tasks._load(tx, task_id)
        view = tasks._view(data)
        ci_port = tasks._github_ci_for(tx, task)
        ci = None if ci_port is None else ci_port._retained(tx, task)
        observed = None if ci is None else ci["observation"]
        publication = None if ci is None else ci["publication_receipt_sha256"]
        source_tree = None
        retained_review = None
        if tasks.cpl is not None:
            source = tasks.cpl.binding.source
            if (source.repository_id, source.workspace_id, source.source_base_sha) == (
                    task.repository_id, task.workspace_id, task.source_base_sha):
                source_tree = source.git_tree_sha
            capsule = view["capsule_digest"]
            if capsule is not None:
                row, proof = tasks.cpl._review_proof(tx, task_id, capsule)
                if proof is not None and "receipt" in proof:
                    receipt = proof["receipt"]
                    retained_review = {"status": receipt["status"], "verdict": receipt["verdict"],
                                       "scope": receipt["scope"], "record_sha256": row.payload_digest,
                                       "candidate_sha256": receipt["candidate"]["patchset_sha256"]}
        stage = _CODING_STAGES.get(view["state"], "HELD")
        if stage == "TASK_RECEIVED" and source_tree is not None:
            stage = "REPOSITORY_INSPECTED"
        if publication is not None and stage != "HELD":
            stage = "COLLABORATION_REPORT" if observed["status"] == "PASS" else "CI_OBSERVATION"
        if observed is None:
            ci_qualification = "BLOCKED" if tasks.github_ci is None else "IMPLEMENTED"
        else:
            ci_qualification = ("HELD" if observed["status"] in {"UNKNOWN", "STALE", "BLOCKED"}
                                else "OFFLINE_VERIFIED")
        return {"schema": "aioa.coding-github-mission.v1", "task": view, "stage": stage,
                "repository_id": task.repository_id, "source_commit": task.source_base_sha,
                "source_tree": source_tree, "retained_cpl_review": retained_review,
                "publication_receipt_sha256": publication,
                "ci": None if observed is None else {"target": observed["target"], "status": observed["status"],
                                                     "evidence_sha256": canonical_sha256(ci)},
                "capabilities": {"ci": ci_qualification,
                                 "collaboration": "BLOCKED" if tasks.github_collaboration is None else "IMPLEMENTED",
                                 "native_git_writer": "NOT_QUALIFIED", "live_github_effects": "HELD"},
                "authority": "NONE", "acceptance_granted": False, "automatic_retry": False}

    return tasks._run(reader, Capability.READ, read)


class CodingGitHubCollaboration:
    """Task report preparation and admission on the registered GitHub route."""

    def __init__(self, tasks, service):
        require(type(service) is CoreGitHubCollaboration and service.journal is tasks.journal
                and service.identity is tasks.capsules.identity and tasks.native_access is None,
                "CODING_COLLABORATION_SAME_CORE_REQUIRED")
        service.bind_controller(tasks)
        self.tasks, self.service = tasks, service

    def _read(self, principal, payload):
        fields = set(CollaborationRead.__dataclass_fields__)
        require("kind" in payload and set(payload) <= fields, "CODING_REQUEST_SCHEMA")
        query = CollaborationRead(**payload)
        adapter = mission_capabilities.checked_adapter_binding(
            mission_capabilities.GITHUB_COLLABORATION_ADAPTER, scope="TEST",
        )

        def check():
            require(not self.tasks.closed, "CODING_CONTROLLER_CLOSED")
            self.tasks._require_principal(principal, Capability.READ)
            mission_capabilities.require_current_adapter_binding(
                mission_capabilities.GITHUB_COLLABORATION_ADAPTER, adapter, scope="TEST",
            )

        port = GitHubCollaborationReader(ARTIFACT_FIXTURE_REPOSITORY_ID, ARTIFACT_FIXTURE_REPOSITORY,
                                         transport=self.service._read_transport)
        return port.read(query, check=check, cancel=CancellationToken(), deadline=time.monotonic() + 20)

    def _report(self, principal, purpose, payload):
        require(set(payload) == {"task_id", "report_kind", "kind", "number", "target_id"}
                and payload["kind"] in ("issue_comment", "pr_comment")
                and type(payload["report_kind"]) is str and payload["report_kind"] in REPORT_KINDS,
                "CODING_REQUEST_SCHEMA")
        kind = payload["report_kind"]
        task_id = logical_id(payload["task_id"])

        def read(tx):
            _, data, task = self.tasks._load(tx, task_id)
            require(task.repository_id == str(ARTIFACT_FIXTURE_REPOSITORY_ID), "GITHUB_REPORT_REPOSITORY_BINDING")
            view = self.tasks._view(data)
            lines = [f"AIOA {kind} (TEST)", f"Task `{task_id}` at `{task.digest}`",
                     f"Coding state `{view['state']}`", f"Source commit `{task.source_base_sha}`"]
            if kind == "TASK_PROGRESS":
                return "\n\n".join(lines)
            ci_port = self.tasks._github_ci_for(tx, task)
            ci = None if ci_port is None else ci_port._retained(tx, task)
            require(ci is not None, "GITHUB_REPORT_CI_EVIDENCE_REQUIRED")
            report = ci["observation"]
            target = report["target"]
            require(payload["kind"] == "issue_comment" or payload["number"] == target["pr_number"],
                    "GITHUB_REPORT_PULL_BINDING")
            if kind == "CI_FAILURE_SUMMARY":
                require(report["status"] == "FAIL", "GITHUB_REPORT_CI_FAILURE_REQUIRED")
            else:
                require(report["status"] == "PASS" and ci["publication_receipt_sha256"] is not None,
                        "GITHUB_REPORT_COMPLETION_EVIDENCE_REQUIRED")
                lines.append(f"Publication receipt `{ci['publication_receipt_sha256']}`")
            lines.extend((f"PR #{target['pr_number']} head `{target['head_sha']}` tree `{target['tree_sha']}`",
                          f"CI `{report['status']}` evidence `{canonical_sha256(ci)}`"))
            for check in report["required_checks"]:
                if check["state"] == "FAIL":
                    lines.append(f"Workflow `{check['workflow_id']}` run `{check['run_id']}` "
                                 f"attempt `{check['run_attempt']}` check `{check['check_id']}` failed")
            return "\n\n".join(lines)

        body = self.tasks._run(principal, purpose, read)
        return CollaborationPlan(ARTIFACT_FIXTURE_REPOSITORY_ID, ARTIFACT_FIXTURE_REPOSITORY,
                                 self.service.installation_id, payload["kind"], body,
                                 number=payload["number"], target_id=payload["target_id"], report_kind=kind)

    def request(self, principal, action, payload):
        purpose = COLLABORATION_CAPABILITIES[action]
        self.tasks._require_principal(principal, purpose)
        require(not self.tasks.closed and type(payload) is dict, "CODING_REQUEST_SCHEMA")
        if action == "read_github_collaboration":
            return self._read(principal, payload)
        if action == "prepare_github_report":
            return self.service.prepare(principal, self._report(principal, purpose, payload))
        if action == "prepare_github_collaboration":
            require(set(payload) == {"plan"}, "CODING_REQUEST_SCHEMA")
            plan = CollaborationPlan.from_payload(payload["plan"])
            require(plan.report_kind is None, "GITHUB_REPORT_PREPARATION_REQUIRED")
            return self.service.prepare(principal, plan)
        if action == "approve_github_collaboration":
            require(set(payload) in ({"plan", "reviewed_digest"}, {"plan", "reviewed_digest", "task_id"}),
                    "CODING_REQUEST_SCHEMA")
            plan = CollaborationPlan.from_payload(payload["plan"])
            require(("task_id" in payload) == (plan.report_kind is not None), "CODING_REQUEST_SCHEMA")
            if plan.report_kind is not None:
                expected = self._report(principal, purpose, {"task_id": payload["task_id"],
                    "report_kind": plan.report_kind, "kind": plan.kind, "number": plan.number,
                    "target_id": plan.target_id})
                require(plan == expected, "GITHUB_REPORT_EVIDENCE_CHANGED")
            digest = self.service.approve(principal, plan, reviewed_digest=payload["reviewed_digest"])
            return {"operation_id": plan.operation_id, "warrant_digest": digest, "authority": "NONE"}
        require(set(payload) == {"operation_id"}, "CODING_REQUEST_SCHEMA")
        operation_id = payload["operation_id"]
        if action == "get_github_collaboration":
            view = self.service.inspect(principal, operation_id)
            receipt = self.service.result(principal, operation_id)
            qualification = ("OFFLINE_VERIFIED" if receipt is not None else
                             "HELD" if view["status"] in {"UNKNOWN", "STOPPED"} else "IMPLEMENTED")
            return {**view, "qualification": qualification, "receipt": receipt}
        from runtime.mission.coding_mission import reserved_report

        self.tasks._run(principal, purpose, lambda tx: require(
            not reserved_report(tx, operation_id), "CODING_MISSION_REPORT_RESERVED",
        ))
        if action == "stop_github_collaboration":
            return self.service.stop(principal, operation_id)
        cancel = CancellationToken()
        if action == "dispatch_github_collaboration":
            return self.service.dispatch(principal, operation_id, cancel=cancel)
        return self.service.reconcile(principal, operation_id, cancel=cancel)
