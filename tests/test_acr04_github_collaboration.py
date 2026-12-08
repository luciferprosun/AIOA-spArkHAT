"""One-use collaboration writes and restart recovery on a disposable Core."""

import json
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import test_github_remote_credential as app_fixture
from cryptography.hazmat.primitives.asymmetric import ec

from lab.archaioa.faults import FaultKind, FaultTrace, classify_fault
from lab.archaioa.taint import DependencyGraph, DependencyNode, NodeKind
from runtime.core_admission import (
    AdmissionError,
    Capability,
    CoreAdmission,
    LocalOwnerAssignment,
    OwnerScope,
)
from runtime.main import create_runtime
from runtime.mcp_bridge.github_collaboration import (
    CollaborationPlan,
    GitHubCollaboration,
)
from runtime.mcp_bridge.github_remote import GitHubAppCredentialSource
from runtime.memory_patch.errors import CommitOutcomeUnknown
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory,
    LocalCoreTransaction,
    RecordKind,
    TransactionContext,
    TransactionRunner,
)
from runtime.mission.coding_cpl import FIXTURE_MODEL
from runtime.mission.coding_tasks import CoreCodingTasks
from runtime.mission.git_publish import (
    ARTIFACT_FIXTURE_REPOSITORY,
    ARTIFACT_FIXTURE_REPOSITORY_ID,
)
from runtime.mission.github_collaboration import ATTEMPT_SCHEMA, CoreGitHubCollaboration
from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits
from runtime.mission.intent import REMOTE_ZERO_KIND, CoreIntentJournal
from runtime.mission.liability import CoreLiabilityLedger
from runtime.mission.patch_capsule import CorePatchCapsules
from runtime.mission.warrant import CoreWarrantLedger
from runtime.mobile_gateway.wire import Identity, verify
from runtime.providers.exact import CancellationToken

REPOSITORY = ARTIFACT_FIXTURE_REPOSITORY
REPOSITORY_ID = ARTIFACT_FIXTURE_REPOSITORY_ID
PREFIX = "/repos/" + REPOSITORY
API = "https://api.github.com" + PREFIX


class CoreGitHubCollaborationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "core.sqlite3"
        self.now = datetime(2026, 11, 30, tzinfo=UTC)
        self.scope = OwnerScope("fixture-tenant", "fixture-owner", "fixture-space", "fixture-slot")
        self.identity = Identity(ec.generate_private_key(ec.SECP256R1()))
        self.app = app_fixture.GitHubCredentialTests()
        self.app.setUp()
        self.addCleanup(self.app.doCleanups)
        self.repo = {"id": REPOSITORY_ID, "full_name": REPOSITORY}
        self.app.repositories = [self.repo]
        self.source = GitHubAppCredentialSource(self.app.root, mode="OFFLINE_FIXTURE",
                                                transport=self.app_transport, clock=lambda: self.app.now)
        self.calls = []
        self.issue = {"id": 35, "number": 8, "url": API + "/issues/8", "repository_url": API}
        self.mutation = None
        self.expected = None
        self.reply_lost = self.hide_readback = self.change_readback = False
        self.after_post = lambda: None
        self._open_core()

    def _open_core(self):
        assignment = LocalOwnerAssignment(self.scope, frozenset(Capability), frozenset({"fixture"}),
                                          frozenset({FIXTURE_MODEL}), operator_approved=True)
        self.core = CoreAdmission(assignment, clock=lambda: self.now)
        self.addCleanup(self.core.close)
        self.runner = TransactionRunner(self.core, LocalCoreRecordFactory(self.path, self.core))
        self.addCleanup(self.runner.close)
        self.ledger = CoreWarrantLedger(self.core, self.runner, self.scope, clock=lambda: self.now)
        limits = Limits(0, 16)
        self.governor = CoreDualGovernor(self.core, self.runner,
                                         GovernorPolicy(self.scope, "collaboration-fixture", limits, limits, limits),
                                         clock=lambda: self.now.timestamp())
        self.governor.start_epoch(self.p(Capability.MANAGE))
        self.journal = CoreIntentJournal(self.ledger, self.governor)
        self.liability = CoreLiabilityLedger(self.core, self.runner, self.scope)
        self.route = CoreGitHubCollaboration(self.journal, self.liability, self.source, identity=self.identity,
                                             installation_id=73, readback_transport=self.read_transport)

    def restart(self):
        self.runner.close()
        self.core.close()
        self.now += timedelta(minutes=10)
        self._open_core()

    def p(self, purpose=Capability.COMMIT):
        return self.core.local_operator(purpose)

    def plan(self, body="Reviewed fixture report", **updates):
        fields = {"repository_id": REPOSITORY_ID, "repository": REPOSITORY,
                  "kind": "issue_comment", "installation_id": 73, "number": 8, "target_id": 35, "body": body}
        return CollaborationPlan(**(fields | updates))

    def prepare(self, plan):
        return self.route.prepare(self.p(Capability.READ), plan)

    def approve(self, plan, *, reviewed_digest=None):
        if reviewed_digest is None:
            reviewed_digest = self.prepare(plan)["adapter_review_digest"]
        return self.route.approve(self.p(Capability.OWNER_APPROVAL), plan, reviewed_digest=reviewed_digest)

    def dispatch(self, plan):
        self.expected = plan
        self.app.now = int(self.now.timestamp())
        self.app.permissions = plan.permissions
        return self.route.dispatch(self.p(), plan.operation_id, cancel=CancellationToken())

    def reconcile(self, plan):
        return self.route.reconcile(self.p(), plan.operation_id, cancel=CancellationToken())

    def result(self, plan):
        return self.route.result(self.p(Capability.READ), plan.operation_id)

    def inspect(self, plan):
        return self.route.inspect(self.p(Capability.READ), plan.operation_id)

    def retained(self, plan, *, attempted):
        reader = self.p(Capability.READ)

        def read(tx):
            approved = self.route._restore(tx, plan.operation_id)
            row, intent = self.journal._load(tx, approved.warrant)
            self.assertEqual(REMOTE_ZERO_KIND, intent["schema"])
            self.assertIsNone(intent["resolution"])
            self.assertTrue(CoreCodingTasks._unresolved_intents(tx.scan(RecordKind.OPERATION, limit=1024)))
            self.assertEqual("HELD", tx.get(RecordKind.OUTBOX, row.record_id).payload["state"])
            reservation = self.governor._load(tx)["reservations"][approved.warrant.risk_reservation_id]
            self.assertEqual(("UNKNOWN", 0, 1), (reservation["state"], reservation["money_nano"], reservation["risk_units"]))
            proof = self.route._attempt(tx, approved)
            self.assertEqual(attempted, proof is not None)
            if proof is not None:
                self.assertEqual((ATTEMPT_SCHEMA, plan.request_digest), (proof["schema"], proof["request_digest"]))
            return approved

        return self.runner.run(TransactionContext(reader, Capability.READ), read)

    def read_transport(self, method, path, payload, bearer, _cancel, _timeout):
        self.assertEqual((method, payload, bearer), ("GET", None, None))
        self.calls.append(("independent", method, path, payload))
        if path == PREFIX:
            result = self.repo
        elif path == self.issue["url"].removeprefix("https://api.github.com"):
            result = self.issue
        elif self.mutation is not None and path == self.mutation["url"].removeprefix("https://api.github.com"):
            if self.hide_readback:
                return 404, b""
            result = dict(self.mutation, body="Changed remote content") if self.change_readback else self.mutation
        else:
            self.fail(f"Unexpected fixture GET {path}")
        return 200, json.dumps(result).encode()

    def app_transport(self, method, path, payload, bearer, cancel, timeout):
        self.calls.append(("app", method, path, payload))
        if path.startswith(("/app/installations/", "/installation/")):
            return self.app.transport(method, path, payload, bearer, cancel, timeout)
        self.assertEqual(self.app.token, bearer)
        self.assertEqual(self.expected.request(), {"method": method, "path": path, "payload": payload})
        self.retained(self.expected, attempted=True)
        if self.expected.kind == "create_issue":
            self.mutation = {"id": 56, "number": 9, "url": API + "/issues/9", "repository_url": API, **payload}
        else:
            self.mutation = {"id": 55, "url": API + "/issues/comments/55", "issue_url": API + "/issues/8", **payload}
        self.after_post()
        if self.reply_lost:
            raise TimeoutError("Fixture response lost after application")
        return 201, json.dumps(self.mutation).encode()

    def resource_posts(self):
        return [call for call in self.calls if call[1] == "POST" and call[2].startswith(PREFIX)]

    def test_exact_owner_warrant_scopes_token_and_independent_receipt_is_retained_once(self):
        plan = self.plan(report_kind="TASK_PROGRESS")
        preview = self.route.prepare(self.p(Capability.READ), plan)
        self.assertEqual(("NONE", "TEST", plan.request_digest),
                         (preview["authority"], preview["scope"], preview["request_digest"]))
        reviewed = preview["adapter_review_digest"]
        with self.assertRaises(AdmissionError):
            self.route.approve(self.core.critic_candidate(), plan, reviewed_digest=reviewed)
        with self.assertRaisesRegex(ValueError, "EXACT_REVIEW_REQUIRED"):
            self.route.approve(self.p(Capability.OWNER_APPROVAL), replace(plan, body="Changed"), reviewed_digest=reviewed)
        warrant_digest = self.approve(plan, reviewed_digest=reviewed)
        with self.assertRaises(AdmissionError):
            self.route.dispatch(self.p(Capability.OWNER_APPROVAL), plan.operation_id, cancel=CancellationToken())
        self.assertEqual([], self.calls)
        self.assertEqual("Applied", self.dispatch(plan)["outcome"]["contract_type"])
        packet = self.result(plan)
        receipt, proof = packet["receipt"], packet["observation"]
        verify(self.identity.spki, packet["signature"], receipt)
        self.assertEqual((warrant_digest, "OFFLINE_PROTOCOL_VERIFIED", "TEST", False),
                         (receipt["warrant_digest"], receipt["state"], receipt["scope"], receipt["live_verified"]))
        self.assertEqual((plan.body_sha256, plan.target_id, 55), (proof["body_sha256"], proof["target_id"], proof["mutation_id"]))
        self.assertEqual({"repository_ids": [REPOSITORY_ID], "permissions": {"issues": "write"}}, self.app.calls[0][2])
        self.assertNotIn(self.app.token, json.dumps(packet))
        self.assertEqual(1, len(self.resource_posts()))
        self.assertEqual("APPLIED", self.inspect(plan)["status"])
        before = list(self.calls)
        self.assertEqual("Applied", self.dispatch(plan)["outcome"]["contract_type"])
        self.assertEqual(before, self.calls)

    def test_wrong_repository_and_immutable_target_deny_before_credential_or_intent(self):
        plan = self.plan()
        self.approve(plan)
        self.repo = {**self.repo, "id": REPOSITORY_ID - 1}
        with self.assertRaisesRegex(ValueError, "REPOSITORY_MISMATCH"):
            self.dispatch(plan)
        self.repo = self.app.repositories[0]
        self.issue["id"] += 1
        with self.assertRaisesRegex(ValueError, "TARGET_MISMATCH"):
            self.dispatch(plan)
        self.assertTrue(all(kind == "independent" for kind, *_ in self.calls))
        self.assertEqual("APPROVED", self.inspect(plan)["status"])

    def test_disabled_mode_and_revocation_before_start_deny_without_io(self):
        plan = self.plan()
        self.approve(plan)
        self.source.mode = "DISABLED"
        with self.assertRaisesRegex(ValueError, "FIXTURE_REQUIRED"):
            self.dispatch(plan)
        self.source.mode = "OFFLINE_FIXTURE"
        with self.assertRaisesRegex(ValueError, "FIXTURE_REQUIRED"):
            CoreGitHubCollaboration(self.journal, self.liability, self.source, identity=self.identity, installation_id=73,
                                    readback_transport=self.read_transport, mode="LIVE")
        self.route.stop(self.p(Capability.OWNER_APPROVAL), plan.operation_id)
        self.assertEqual("STOPPED", self.inspect(plan)["status"])
        with self.assertRaisesRegex(ValueError, "WARRANT_REVOKED"):
            self.dispatch(plan)
        self.assertEqual([], self.calls)

    def test_overbroad_installation_response_never_releases_collaboration_post(self):
        plan = self.plan()
        self.approve(plan)
        self.expected = plan
        self.app.now = int(self.now.timestamp())
        self.app.permissions = {**plan.permissions, "contents": "write"}
        self.assertEqual("Unknown", self.route.dispatch(self.p(), plan.operation_id,
                                                         cancel=CancellationToken())["outcome"]["contract_type"])
        self.retained(plan, attempted=False)
        self.assertEqual([], self.resource_posts())
        self.assertEqual(1, len(self.app.calls))

    def test_stop_after_attempt_marker_prevents_last_boundary_send(self):
        plan = self.plan()
        self.approve(plan)
        original = GitHubCollaboration.dispatch

        def stop_between_marker_and_send(port, *, begin_attempt, **kwargs):
            def begin(digest):
                accepted = begin_attempt(digest)
                self.route.stop(self.p(Capability.OWNER_APPROVAL), plan.operation_id)
                return accepted

            return original(port, begin_attempt=begin, **kwargs)

        with patch.object(GitHubCollaboration, "dispatch", stop_between_marker_and_send):
            self.assertEqual("Unknown", self.dispatch(plan)["outcome"]["contract_type"])
        self.assertTrue(self.inspect(plan)["stop_requested"])
        self.retained(plan, attempted=True)
        self.assertEqual([], self.resource_posts())

    def test_bound_controller_close_fences_post_after_attempt_marker(self):
        tasks = CoreCodingTasks(self.journal, CorePatchCapsules(self.journal, self.identity, source_probe=lambda: None))
        self.route.bind_controller(tasks)
        with self.assertRaisesRegex(ValueError, "CONTROLLER_BINDING"):
            self.route.bind_controller(tasks)
        plan = self.plan()
        self.approve(plan)
        original = GitHubCollaboration.dispatch

        def close_between_marker_and_send(port, *, begin_attempt, **kwargs):
            def begin(digest):
                accepted = begin_attempt(digest)
                tasks.close()
                return accepted

            return original(port, begin_attempt=begin, **kwargs)

        with patch.object(GitHubCollaboration, "dispatch", close_between_marker_and_send):
            self.assertEqual("Unknown", self.dispatch(plan)["outcome"]["contract_type"])
        self.retained(plan, attempted=True)
        self.assertEqual([], self.resource_posts())

    def test_attempt_commit_ack_loss_never_releases_the_post(self):
        plan = self.plan()
        self.approve(plan)
        key = self.route._key("attempt", plan.request_digest)
        original = LocalCoreTransaction.commit

        def lose_attempt_ack(tx):
            marked = tx.get(RecordKind.OPERATION, key) is not None
            original(tx)
            if marked:
                raise CommitOutcomeUnknown()

        with patch.object(LocalCoreTransaction, "commit", lose_attempt_ack):
            self.assertEqual("Unknown", self.dispatch(plan)["outcome"]["contract_type"])
        self.retained(plan, attempted=True)
        stopped_at = list(self.calls)
        self.assertEqual("Unknown", self.dispatch(plan)["outcome"]["contract_type"])
        self.assertEqual("Unknown", self.reconcile(plan)["outcome"]["contract_type"])
        self.assertEqual(stopped_at, self.calls)
        self.assertEqual([], self.resource_posts())

    def test_lost_provider_ack_stays_held_and_blocks_another_owner_effect(self):
        plan = self.plan(kind="create_issue", title="Reviewed issue", number=None, target_id=None)
        self.approve(plan)
        self.reply_lost = True
        self.assertEqual("Unknown", self.dispatch(plan)["outcome"]["contract_type"])
        self.assertEqual(1, len(self.resource_posts()))
        self.assertIsNotNone(self.mutation)
        self.restart()
        self.retained(plan, attempted=True)
        before = list(self.calls)
        self.assertEqual("Unknown", self.reconcile(plan)["outcome"]["contract_type"])
        self.assertEqual("Unknown", self.dispatch(plan)["outcome"]["contract_type"])
        with self.assertRaisesRegex(ValueError, "UNRESOLVED_INTENT"):
            self.approve(self.plan("Another reviewed comment"))
        self.assertEqual(before, self.calls)
        self.assertIsNone(self.result(plan))

    def test_coding_request_stop_and_lost_ack_keep_original_operation_held(self):
        tasks = CoreCodingTasks(self.journal, CorePatchCapsules(self.journal, self.identity, source_probe=lambda: None))
        runtime = create_runtime(inspection_only=True, coding_tasks=tasks)
        self.addCleanup(runtime.close)
        tasks.bind_github_collaboration(self.route)
        plan = self.plan()
        operation = {"operation_id": plan.operation_id}

        def request(action, payload, capability=Capability.READ):
            return runtime.coding_request(action, payload, principal=self.p(capability))

        preview = request("prepare_github_collaboration", {"plan": plan.payload()})
        approved = request("approve_github_collaboration", {
            "plan": plan.payload(), "reviewed_digest": preview["adapter_review_digest"],
        }, Capability.OWNER_APPROVAL)
        self.assertEqual(approved["operation_id"], plan.operation_id)
        self.assertEqual(self.resource_posts(), [])

        self.expected = plan
        self.app.now = int(self.now.timestamp())
        self.app.permissions = plan.permissions
        self.after_post = lambda: request("stop_github_collaboration", operation, Capability.OWNER_APPROVAL)
        self.reply_lost = True
        outcome = request("dispatch_github_collaboration", operation, Capability.COMMIT)
        self.assertEqual(outcome["outcome"]["contract_type"], "Unknown")
        wire = plan.request()
        self.assertEqual(self.resource_posts(), [("app", "POST", wire["path"], wire["payload"])])

        before = list(self.calls)
        for action in ("dispatch_github_collaboration", "reconcile_github_collaboration"):
            self.assertEqual(request(action, operation, Capability.COMMIT), outcome)
        view = request("get_github_collaboration", operation)
        self.assertEqual((view["operation_id"], view["qualification"]), (plan.operation_id, "HELD"))
        self.assertTrue(view["stop_requested"])
        self.assertFalse(view["automatic_retry"])
        self.assertIsNone(view["receipt"])
        self.assertEqual(self.calls, before)

    def test_retained_ack_recovers_after_stop_and_restart_using_only_exact_gets(self):
        plan = self.plan(kind="create_issue", title="Reviewed issue", number=None, target_id=None)
        self.approve(plan)
        self.after_post = lambda: self.route.stop(self.p(Capability.OWNER_APPROVAL), plan.operation_id)
        self.assertEqual("Unknown", self.dispatch(plan)["outcome"]["contract_type"])
        self.retained(plan, attempted=True)
        self.assertTrue(self.inspect(plan)["stop_requested"])
        self.assertIsNone(self.result(plan))
        before = len(self.calls)
        self.restart()
        self.change_readback = True
        self.assertEqual("Unknown", self.reconcile(plan)["outcome"]["contract_type"])
        self.change_readback = False
        self.assertEqual("Applied", self.reconcile(plan)["outcome"]["contract_type"])
        self.assertTrue(all(channel == "independent" and method == "GET" for channel, method, _, _ in self.calls[before:]))
        self.assertEqual(56, self.result(plan)["observation"]["mutation_id"])
        self.assertEqual(1, len(self.resource_posts()))

    def test_existing_owner_liability_blocks_an_already_approved_collaboration(self):
        plan = self.plan()
        self.approve(plan)
        trace = FaultTrace(FaultKind.LOST_ACK, "earlier-effect", "earlier-request", "sha256:" + "e" * 64)
        node = DependencyNode("effect", NodeKind.OPERATION, liability_ids=(classify_fault(trace).liability_id,))
        self.liability.record_unknown(self.p(), trace, DependencyGraph("earlier-effect", (node,)), self.now)
        with self.assertRaisesRegex(ValueError, "BLOCKED_OWNER_LIABILITY_UNKNOWN"):
            self.dispatch(plan)
        self.assertEqual([], self.calls)

    def test_second_approval_cannot_repeat_the_same_wire_request(self):
        first = self.plan(report_kind="TASK_PROGRESS")
        second = replace(first, report_kind="CODING_COMPLETION")
        self.assertEqual(first.request_digest, second.request_digest)
        self.approve(first)
        self.approve(second)
        self.assertEqual("Applied", self.dispatch(first)["outcome"]["contract_type"])
        before = list(self.calls)
        with self.assertRaisesRegex(ValueError, "GITHUB_COLLABORATION_DUPLICATE"):
            self.dispatch(second)
        self.assertEqual(before, self.calls)


if __name__ == "__main__":
    unittest.main()
