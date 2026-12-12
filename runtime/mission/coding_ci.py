"""Retain exact GitHub CI observations in the existing coding Core's Memory HAT."""

import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass

from runtime.core_admission import Capability
from runtime.mcp_bridge.github_ci import (
    RECOMMENDATIONS,
    GitHubCITarget,
    GitHubRequiredCheck,
    observe_github_ci,
)
from runtime.mcp_bridge.github_remote import GitHubRequestBudget, _bounded_send
from runtime.memory_patch.audit import append_domain_event
from runtime.memory_patch.contracts.serialization import (
    canonical_json_bytes,
    canonical_sha256,
)
from runtime.memory_patch.persistence.idempotency import OperationBinding
from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
from runtime.mission.coding_publication import CoreCodingPublication
from runtime.mission import mission_capabilities
from runtime.mission.warrant import require
from runtime.mobile_gateway.wire import HEX32, RESPONSE_LIMIT, strict_json, verify
from runtime.providers.exact import CancellationToken

SCHEMA = "aioa.coding-ci-evidence.v1"
STATES = frozenset({"NOT_STARTED", "PENDING", "RUNNING", "PASS", "FAIL", "CANCELLED",
                    "STALE", "UNKNOWN", "BLOCKED"})


@dataclass(frozen=True, slots=True)
class CoreCodingCIBinding:
    """One host-enrolled PR and check policy, with an explicit fixture transport."""

    target: GitHubCITarget
    required_checks: tuple[GitHubRequiredCheck, ...]
    transport: Callable
    publication: CoreCodingPublication | None = None
    publication_id: str | None = None
    mode: str = "OFFLINE_FIXTURE"

    def __post_init__(self):
        require(self.mode == "OFFLINE_FIXTURE" and type(self.target) is GitHubCITarget
                and type(self.required_checks) is tuple and 1 <= len(self.required_checks) <= 8
                and all(type(check) is GitHubRequiredCheck for check in self.required_checks)
                and callable(self.transport), "CODING_CI_FIXTURE_BINDING")
        require((self.publication is None and self.publication_id is None) or
                (type(self.publication) is CoreCodingPublication and type(self.publication_id) is str
                 and HEX32.fullmatch(self.publication_id)), "CODING_CI_PUBLICATION_BINDING")


class CoreCodingCI:
    def __init__(self, tasks, binding):
        require(type(binding) is CoreCodingCIBinding and tasks.native_access is None
                and tasks.cpl is not None and tasks.cpl.service.scope == "TEST"
                and (binding.publication is None or binding.publication.cpl is tasks.cpl),
                "CODING_CI_FIXTURE_BINDING")
        self.tasks, self.binding = tasks, binding

    def _identity(self, tx, task):
        target, publication = self.binding.target, self.binding.publication
        source = self.tasks.cpl.binding.source
        require(task.repository_id == source.repository_id == str(target.repository_id)
                and task.source_base_sha == source.source_base_sha
                and task.workspace_id == source.workspace_id, "CODING_CI_TASK_BINDING")
        if publication is None:
            require((target.head_sha, target.tree_sha) == (source.source_base_sha, source.git_tree_sha),
                    "CODING_CI_SOURCE_BINDING")
            return None
        packet = publication.retained_ci_publication(tx, task, self.binding.publication_id)
        receipt, observation = packet["receipt"], packet["observation"]
        require((target.repository_id, target.repository, target.pr_number, target.head_sha,
                 target.tree_sha, target.base_ref) ==
                (receipt["repository_id"], receipt["credential_scope"]["repository"],
                 observation["pr_number"], receipt["commit_sha"], receipt["tree_sha"], "main"),
                "CODING_CI_PUBLICATION_BINDING")
        return packet["receipt_sha256"]

    def _key(self, tx, task):
        capsule = None
        if self.binding.publication_id is not None:
            _, data, _ = self.tasks._load(tx, task.task_id)
            capsule = data["receipts"][-1]["receipt"]["capsule_digest"]
        return "coding-ci-" + canonical_sha256([SCHEMA, self.tasks.scope, task.digest,
                                                self.binding.target, self.binding.required_checks,
                                                self.binding.publication_id, capsule])

    def _check(self, principal):
        require(not self.tasks.closed, "CODING_CONTROLLER_CLOSED")
        self.tasks._require_principal(principal, Capability.MANAGE)

    def _observe(self, principal, adapter, *, guard=None, cancel=None):
        deadline = time.monotonic() + 45
        used = 0
        if cancel is None:
            cancel = CancellationToken()
        prefix = "/repos/" + self.binding.target.repository

        def consume(_method, _path):
            nonlocal used
            require(used < 32, "CODING_CI_REQUEST_LIMIT")
            used += 1

        budget = GitHubRequestBudget(remaining=lambda: deadline - time.monotonic(), consume=consume)

        def get(path):
            self._check(principal)
            if guard is not None:
                self.tasks._run(principal, Capability.MANAGE, guard)
            mission_capabilities.require_current_adapter_binding(
                mission_capabilities.GITHUB_CI_ADAPTER, adapter, scope="TEST",
            )
            require(path == prefix or path.startswith(prefix + "/"), "CODING_CI_REPOSITORY_BOUNDARY")
            cancel.check(deadline)
            status, raw = _bounded_send(budget, self.binding.transport, "GET", path, None, None, cancel, 15)
            if status in (401, 403, 404, 429):
                raise PermissionError("CODING_CI_READ_BLOCKED")
            require(status == 200 and type(raw) is bytes and len(raw) <= RESPONSE_LIMIT,
                    "CODING_CI_READ_UNVERIFIED")
            if raw.lstrip().startswith(b"["):
                return strict_json(b'{"items":' + raw + b'}', limit=RESPONSE_LIMIT)["items"]
            return strict_json(raw, limit=RESPONSE_LIMIT)

        report = observe_github_ci(self.binding.target, self.binding.required_checks, get)
        self._check(principal)
        require(type(report) is dict and report.get("schema") == "aioa.github-ci-observation.v1"
                and report.get("target") == asdict(self.binding.target) and report.get("status") in STATES
                and type(report.get("recommendations")) is list
                and all(type(code) is str and code in RECOMMENDATIONS for code in report["recommendations"])
                and len(canonical_json_bytes(report)) <= 32768, "CODING_CI_OBSERVATION_BINDING")
        return report

    def observe(self, principal, task_id, *, guard=None, cancel=None):
        self._check(principal)
        adapter = mission_capabilities.checked_adapter_binding(mission_capabilities.GITHUB_CI_ADAPTER, scope="TEST")

        def snapshot(tx):
            if guard is not None:
                guard(tx)
            task_row, _, task = self.tasks._load(tx, task_id)
            prior = tx.get(RecordKind.OPERATION, self._key(tx, task))
            return task_row, task, self._identity(tx, task), prior

        task_row, task, publication, prior = self.tasks._run(principal, Capability.MANAGE, snapshot)
        report = self._observe(principal, adapter, guard=guard, cancel=cancel)
        evidence = {"schema": SCHEMA, "task_id": task_id, "task_digest": task.digest,
                    "publication_receipt_sha256": publication, "observation": report,
                    "observed_at": int(self.tasks.journal.ledger.clock().timestamp()),
                    "scope": "TEST", "authority": "NONE", "acceptance_granted": False, "adapter_binding": adapter}
        signed = {**evidence, "signature": self.tasks.capsules.identity.sign(evidence)}

        def save(tx):
            if guard is not None:
                guard(tx)
            mission_capabilities.require_current_adapter_binding(
                mission_capabilities.GITHUB_CI_ADAPTER, adapter, scope="TEST",
            )
            current, _, current_task = self.tasks._load(tx, task_id)
            key = self._key(tx, task)
            previous = tx.get(RecordKind.OPERATION, key)
            require(current.payload_digest == task_row.payload_digest and current_task == task
                    and self._identity(tx, current_task) == publication and previous == prior,
                    "CODING_CI_CONCURRENT_CHANGE")
            if prior is not None:
                self._decode(prior, task, publication, key)
            record = StoredRecord(RecordKind.OPERATION, key, self.tasks.scope,
                                  1 if prior is None else prior.revision + 1, signed)
            if prior is None:
                tx.insert(record)
            else:
                tx.replace(record, expected_revision=prior.revision)
            audit_id = canonical_sha256((key, record.revision))
            operation = OperationBinding.bind("github-ci-" + audit_id, "GITHUB_CI_OBSERVATION",
                                              {"record_digest": record.payload_digest})
            append_domain_event(tx, operation, event_id="ci-audit-" + audit_id, proof_id="ci-proof-" + audit_id,
                                resource_id=key, before=None if prior is None else prior.payload["observation"]["status"],
                                after=report["status"], content_digest=record.payload_digest,
                                at=self.tasks.journal.ledger.clock())

        with self.tasks._active_lock:
            self._check(principal)
            self.tasks._run(principal, Capability.MANAGE, save)
        return signed

    def _decode(self, row, task, publication, key):
        row.verify()
        evidence = json.loads(canonical_json_bytes(row.payload))
        signature = evidence.pop("signature")
        verify(self.tasks.capsules.identity.spki, signature, evidence)
        require(row.scope == self.tasks.scope and row.record_id == key
                and evidence["schema"] == SCHEMA and evidence["task_id"] == task.task_id
                and evidence["task_digest"] == task.digest and evidence["publication_receipt_sha256"] == publication
                and evidence["scope"] == "TEST" and evidence["authority"] == "NONE"
                and evidence["acceptance_granted"] is False
                and evidence["observation"]["target"] == asdict(self.binding.target), "CODING_CI_MEMORY_BINDING")
        return {**evidence, "signature": signature}

    def _retained(self, tx, task):
        key = self._key(tx, task)
        row = tx.get(RecordKind.OPERATION, key)
        return None if row is None else self._decode(row, task, self._identity(tx, task), key)

    def read(self, principal, task_id):
        return self.tasks._run(principal, Capability.READ,
                               lambda tx: self._retained(tx, self.tasks._load(tx, task_id)[2]))

    def advisory(self, tx, task):
        """Only fixed codes and an evidence digest cross the model boundary."""
        evidence = self._retained(tx, task)
        if evidence is None:
            return None
        report = evidence["observation"]
        return {"scope": "TEST", "authority": "NONE", "status": report["status"],
                "recommendations": report["recommendations"], "evidence_sha256": canonical_sha256(evidence)}
