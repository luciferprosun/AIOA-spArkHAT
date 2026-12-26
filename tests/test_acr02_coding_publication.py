"""Offline ACR-to-Core publication through the real GitHub adapter and journal."""

import base64
from dataclasses import replace
from datetime import datetime, timedelta
import json
import unittest
from unittest.mock import patch

from critical_loop.service import CriticalPromptLoopService
from lab.archaioa.faults import FaultKind, FaultTrace, classify_fault
from lab.archaioa.taint import DependencyGraph, DependencyNode, NodeKind
from runtime.core_admission import Capability, CoreAdmission
from runtime.mcp_bridge.github_remote import GitHubAppCredentialSource, GitHubCreateOnly, GitHubRequestBudget
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionRunner
from runtime.mission.coding_publication import CoreCodingPublication
from runtime.mission.coding_tasks import CoreCodingTasks
from runtime.mission.git_publish import ARTIFACT_FIXTURE_REPOSITORY, ARTIFACT_FIXTURE_REPOSITORY_ID
from runtime.mission.governor import CoreDualGovernor, ReservationRequest
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.liability import CoreLiabilityLedger
from runtime.mission.patch_capsule import CorePatchCapsules
from runtime.mission.warrant import CoreWarrantLedger
from runtime.mobile_gateway.wire import verify
from runtime.providers.exact import CancellationToken

import test_acr01_coding_cpl as coding_fixture
import test_github_remote_credential as app_fixture


class PublicationTests(unittest.TestCase):
    prefix = "/repos/" + ARTIFACT_FIXTURE_REPOSITORY

    def setUp(self):
        self.case = coding_fixture.CodingCPLTests()
        self.case.repository_id = str(ARTIFACT_FIXTURE_REPOSITORY_ID)
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.repo = self.case.repo_case.repo
        self.app = app_fixture.GitHubCredentialTests()
        self.app.setUp()
        self.addCleanup(self.app.doCleanups)
        self.app.now = int(self.case.now.timestamp())
        self.repository = {"id": ARTIFACT_FIXTURE_REPOSITORY_ID, "full_name": ARTIFACT_FIXTURE_REPOSITORY}
        self.app.repositories = [self.repository]
        self.source = GitHubAppCredentialSource(self.app.root, mode="OFFLINE_FIXTURE",
                                                transport=self.write_transport, clock=lambda: self.app.now)
        self.core = self.case.core
        self.journal = self.case.journal
        self.tasks = self.case.tasks
        self._bind()
        self.calls = []
        self.commits = {}
        self.created_pull = None
        self.lost_after = self.corrupt = None
        self.remote_base = self.repo.base
        self.remote_repository = self.repository

    def _bind(self):
        self.liability = CoreLiabilityLedger(self.core, self.journal.ledger.runner, self.journal.ledger.scope)
        self.publication = CoreCodingPublication(self.tasks.cpl, self.liability, self.source,
                                                installation_id=73, readback_transport=self.read_transport)

    def p(self, purpose=Capability.COMMIT):
        return self.core.local_operator(purpose)

    def prepare(self):
        plan = self.case.plan()
        self.case.approve(plan)
        self.case.result()
        plan, self.publication_review = self.publication.prepare_review(
            self.p(Capability.READ), **self.case.payload,
            title="Normalize slugs", body="Verified fixture change.",
        )
        return plan

    def approve(self, plan, *, reviewed_digest=None):
        if reviewed_digest is None:
            reviewed_digest = self.publication_review["adapter_review_digest"]
        return self.publication.approve(self.p(Capability.OWNER_APPROVAL), self.p(Capability.READ),
                                        plan, reviewed_digest=reviewed_digest)

    def dispatch(self, plan, *, cancel=None):
        return self.publication.dispatch(self.p(), self.p(Capability.READ), plan.operation_id,
                                         cancel=cancel if cancel is not None else CancellationToken())

    def reconcile(self, plan):
        return self.publication.reconcile(self.p(), plan.operation_id, cancel=CancellationToken())

    def packet(self, plan):
        return self.publication.result(self.p(Capability.READ), plan.operation_id)

    def held(self, plan):
        _, warrant, _ = self.publication._restore(self.p(Capability.READ), Capability.READ, plan.operation_id)
        self.assertEqual(self.journal.inspect(self.p(Capability.READ), warrant)["outcome"]["contract_type"], "Unknown")
        state = self.journal.governor.inspect(self.p(Capability.READ))
        self.assertEqual(state["reservations"][warrant.risk_reservation_id]["state"], "UNKNOWN")

    def posts(self):
        return [(path, body) for _, method, path, body in self.calls if method == "POST"]

    def read_transport(self, method, path, payload, bearer, _cancel, _timeout):
        self.assertEqual((method, payload, bearer), ("GET", None, None))
        self.calls.append(("independent", method, path, payload))
        return self.get(path)

    def write_transport(self, method, path, payload, bearer, cancel, timeout):
        self.calls.append(("app", method, path, payload))
        if path.startswith(("/app/installations/", "/installation/")):
            return self.app.transport(method, path, payload, bearer, cancel, timeout)
        self.assertEqual(bearer, self.app.token)
        if method == "GET":
            return self.get(path)
        name = path.removeprefix(self.prefix + "/")
        if name == "git/trees":
            self.assertEqual(payload["base_tree"], self.case.snapshot.git_tree_sha)
            files = dict(self.repo.files)
            for row in payload["tree"]:
                self.assertEqual((row["mode"], row["type"]), ("100644", "blob"))
                if "content" in row:
                    files[row["path"]] = row["content"].encode()
                else:
                    self.assertIsNone(row["sha"])
                    del files[row["path"]]
            commit = self.repo.commit(files)
            result = {"sha": self.repo.git("rev-parse", commit + "^{tree}").decode().strip()}
        elif name == "git/commits":
            raw = f'tree {payload["tree"]}\n'
            raw += "".join(f"parent {parent}\n" for parent in payload["parents"])
            for role in ("author", "committer"):
                identity = payload[role]
                stamp = int(datetime.fromisoformat(identity["date"]).timestamp())
                raw += f'{role} {identity["name"]} <{identity["email"]}> {stamp} +0000\n'
            raw += "\n" + payload["message"]
            commit = self.repo.git("hash-object", "-w", "-t", "commit", "--stdin", data=raw.encode()).decode().strip()
            self.commits[commit] = payload
            result = {"sha": commit}
        elif name == "git/refs":
            self.assertTrue(payload["ref"].startswith("refs/heads/aioa/acr-"))
            self.repo.git("update-ref", payload["ref"], payload["sha"], "0" * 40)
            result = self.ref(payload["ref"].removeprefix("refs/"), payload["sha"])
        elif name == "pulls":
            self.assertIsNone(self.created_pull)
            self.assertEqual((payload["base"], payload["draft"], payload["maintainer_can_modify"]), ("main", True, False))
            head = self.repo.git("rev-parse", "refs/heads/" + payload["head"]).decode().strip()
            self.created_pull = {"number": 7, "html_url": "https://github.com/" + ARTIFACT_FIXTURE_REPOSITORY + "/pull/7",
                                 "state": "open", "merged": False,
                                 **{key: payload[key] for key in ("title", "body", "draft", "maintainer_can_modify")},
                                 "head": {"ref": payload["head"], "sha": head, "repo": self.repository},
                                 "base": {"ref": payload["base"], "sha": self.remote_base, "repo": self.repository}}
            result = {"number": 7}
        else:
            self.fail(f"Unexpected fixture mutation {name}")
        if self.lost_after == name:
            raise TimeoutError("Synthetic lost acknowledgement")
        return 201, json.dumps(result).encode()

    @staticmethod
    def ref(name, sha):
        return {"ref": "refs/" + name, "object": {"type": "commit", "sha": sha}}

    def get(self, path):
        name = path.removeprefix(self.prefix)
        tamper = self.corrupt if self.created_pull is not None else None
        if not name:
            result = {**self.remote_repository, "default_branch": "main",
                      "private": False, "archived": False, "disabled": False}
        elif name.startswith("/git/ref/"):
            ref = name.removeprefix("/git/ref/")
            if ref == "heads/main":
                result = self.ref(ref, self.remote_base)
            else:
                try:
                    oid = self.repo.git("rev-parse", "refs/" + ref).decode().strip()
                except RuntimeError:
                    return 404, b""
                result = self.ref(ref, "a" * 40 if tamper == "ref" else oid)
        elif name.startswith("/git/commits/"):
            oid = name.rsplit("/", 1)[1]
            try:
                tree = self.repo.git("rev-parse", oid + "^{tree}").decode().strip()
            except RuntimeError:
                return 404, b""
            result = {"sha": oid, "tree": {"sha": tree}}
            if oid in self.commits:
                commit = self.commits[oid]
                parent = self.repo.git("rev-parse", oid + "^").decode().strip()
                result.update(author=commit["author"], committer=commit["committer"], message=commit["message"],
                              parents=[{"sha": "a" * 40 if tamper == "parent" else parent}])
        elif name.startswith("/git/trees/"):
            oid = name.rsplit("/", 1)[1].split("?", 1)[0]
            entries = []
            for record in self.repo.git("ls-tree", "-rtz", oid).split(b"\0"):
                if record:
                    metadata, filename = record.decode().split("\t", 1)
                    mode, kind, sha = metadata.split()
                    entries.append({"path": filename, "mode": mode, "type": kind, "sha": sha})
            result = {"sha": oid, "truncated": tamper == "tree", "tree": entries}
        elif name.startswith("/git/blobs/"):
            oid = name.rsplit("/", 1)[1]
            blob = self.repo.git("cat-file", "blob", oid)
            result = {"sha": oid, "size": len(blob), "encoding": "base64", "content": base64.b64encode(blob).decode()}
        elif name.startswith("/pulls?"):
            result = [] if self.created_pull is None else [{"number": 7}]
        elif name == "/pulls/7":
            result = dict(self.created_pull)
            if tamper == "draft":
                result["draft"] = False
        else:
            self.fail(f"Unexpected fixture read {path}")
        return 200, json.dumps(result).encode()

    def restart(self):
        case = self.case
        assignment = self.core._assignment
        case.runtime.close()
        case.service.close()
        case.runner.close()
        case.core.close()
        self.core = CoreAdmission(assignment)
        self.addCleanup(self.core.close)
        runner = TransactionRunner(self.core, LocalCoreRecordFactory(case.root / "core.sqlite3", self.core))
        self.addCleanup(runner.close)
        ledger = CoreWarrantLedger(self.core, runner, case.scope, clock=case.ledger.clock)
        self.journal = CoreIntentJournal(ledger, CoreDualGovernor(self.core, runner, case.governor.policy))
        self.journal.governor.start_epoch(self.p(Capability.MANAGE))
        service = CriticalPromptLoopService(case.manager, case.root / "trace")
        self.addCleanup(service.close)
        capsules = CorePatchCapsules(self.journal, case.identity, source_probe=case.probe)
        self.tasks = CoreCodingTasks(self.journal, capsules, cpl_binding=replace(case.binding, service=service))
        self.addCleanup(self.tasks.close)
        self._bind()

    def test_verified_artifact_warrant_and_exact_git_and_draft_pr(self):
        plan = self.prepare()
        artifact = self.tasks.cpl.verified_artifact(self.p(Capability.READ), **self.case.payload)
        self.assertEqual((artifact.authority, artifact.scope), ("NONE", "TEST"))
        self.assertEqual(plan.preview()["artifact_digest"], artifact.digest)
        self.assertEqual(self.calls, [])
        warrant_digest = self.approve(plan)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.dispatch(plan)["outcome"]["contract_type"], "Applied")
        receipt = self.packet(plan)["receipt"]
        packet = self.packet(plan)
        verify(self.case.identity.spki, packet["signature"], receipt)
        self.assertEqual((receipt["warrant_digest"], receipt["artifact_digest"]), (warrant_digest, artifact.digest))
        self.assertEqual((receipt["installation_id"], receipt["repository_id"], receipt["scope"], receipt["live_verified"]),
                         (73, ARTIFACT_FIXTURE_REPOSITORY_ID, "TEST", False))
        self.assertEqual(packet["observation"]["tree_sha"], receipt["tree_sha"])
        self.assertEqual(self.repo.git("rev-parse", receipt["ref"]).decode().strip(), receipt["commit_sha"])
        self.assertEqual(self.repo.git("rev-parse", "refs/heads/main").decode().strip(), self.repo.base)
        self.assertEqual(len(self.app.calls), 2)
        self.assertEqual(self.app.calls[0][2]["repository_ids"], [ARTIFACT_FIXTURE_REPOSITORY_ID])
        self.assertEqual(len(self.posts()), 5)
        self.assertTrue(any(channel == "independent" and path.endswith("/pulls/7") for channel, _, path, _ in self.calls))
        self.assertNotIn(self.app.token, json.dumps(packet))
        before = list(self.calls)
        self.assertFalse(self.dispatch(plan)["remote_step_now"])
        self.assertEqual(self.calls, before)

    def test_wrong_repository_and_stale_base_fail_before_token_or_git_mutation(self):
        plan = self.prepare()
        self.approve(plan)
        self.remote_repository = {**self.repository, "id": ARTIFACT_FIXTURE_REPOSITORY_ID - 1}
        with self.assertRaisesRegex(ValueError, "REPOSITORY_READBACK_MISMATCH"):
            self.dispatch(plan)
        self.remote_repository = self.repository
        self.remote_base = "2" * 40
        with self.assertRaisesRegex(ValueError, "BASE_CHANGED"):
            self.dispatch(plan)
        self.assertEqual(self.posts(), [])

    def test_changed_candidate_requires_fresh_validation_and_cpl(self):
        plan = self.prepare()
        self.approve(plan)
        (self.case.path / "src/textutil.py").write_text("def slug(text):\n    return text\n")
        with self.assertRaises(ValueError):
            self.dispatch(plan)
        self.assertEqual(self.calls, [])

    def test_rejected_signed_cpl_verdict_cannot_form_an_artifact_plan(self):
        self.case.arbiter = "REJECT"
        with self.assertRaisesRegex(ValueError, "ACCEPTED_REVIEW_REQUIRED"):
            self.prepare()
        self.assertEqual(self.calls, [])

    def test_test_artifact_cannot_enable_live_transport(self):
        plan = self.prepare()
        with self.assertRaisesRegex(ValueError, "FIXTURE_REQUIRED"):
            self.publication.prepare(self.p(Capability.READ), **self.case.payload, title=plan.title, body=plan.body, mode="LIVE")
        with self.assertRaisesRegex(ValueError, "FIXTURE_REQUIRED"):
            GitHubCreateOnly(plan, self.publication._base(plan), None, mode="PUBLIC_READ_ONLY")
        with self.assertRaisesRegex(ValueError, "FIXTURE_REQUIRED"):
            GitHubAppCredentialSource(self.app.root, mode="LIVE").mint(
                cancel=CancellationToken(), check=lambda: None, artifact_plan=plan, fixture_transport=self.write_transport)
        self.assertEqual(self.calls, [])

    def test_missing_wrong_and_expired_owner_approval(self):
        plan = self.prepare()
        with self.assertRaisesRegex(ValueError, "APPROVAL_REQUIRED"):
            self.dispatch(plan)
        with self.assertRaisesRegex(ValueError, "EXACT_REVIEW_REQUIRED"):
            self.publication.approve(self.p(Capability.OWNER_APPROVAL), self.p(Capability.READ),
                                     plan, reviewed_digest="0" * 64)
        self.approve(plan)
        with self.assertRaisesRegex(ValueError, "ALREADY_RECORDED"):
            self.approve(plan)
        self.case.now += timedelta(minutes=6)
        with self.assertRaises(ValueError):
            self.dispatch(plan)
        self.assertEqual(self.calls, [])

    def test_overscoped_credential_never_releases_repository_post(self):
        plan = self.prepare()
        self.approve(plan)
        self.app.permissions["workflows"] = "write"
        with self.assertRaisesRegex(ValueError, "CREDENTIAL_SCOPE_DENIED"):
            self.dispatch(plan)
        self.assertEqual([path for path, _ in self.posts()], ["/app/installations/73/access_tokens"])
        self.held(plan)

    def test_installation_drift_fails_before_app_mint(self):
        plan = self.prepare()
        self.approve(plan)
        config = self.app.root / "app.json"
        config.write_text(json.dumps({**json.loads(config.read_text()), "installation_id": 74}))
        with self.assertRaisesRegex(ValueError, "INSTALLATION_BINDING"):
            self.dispatch(plan)
        self.assertEqual(self.posts(), [])

    def test_unverified_artifact_digest_cannot_obtain_an_owner_warrant(self):
        from runtime.mission.mission_capabilities import adapter_review_digest

        plan = replace(self.prepare(), source_reply_sha256="0" * 64)
        reviewed = adapter_review_digest(plan.digest, self.publication_review["adapter_binding"])
        with self.assertRaisesRegex(ValueError, "ARTIFACT_CHANGED"):
            self.approve(plan, reviewed_digest=reviewed)
        self.assertEqual(self.calls, [])

    def test_existing_unknown_reservation_blocks_existing_approval(self):
        from runtime.mission.coding_cpl import FIXTURE_MODEL

        plan = self.prepare()
        self.approve(plan)
        reserve = ReservationRequest("old-risk", "other-task", "fixture", FIXTURE_MODEL, "c" * 64, 0, 1)
        gov = self.journal.governor
        gov.reserve(self.p(), reserve, 1)
        gov.dispatch_commit(self.p(), reserve.request_id, 1)
        gov.mark_unknown(self.p(), reserve.request_id, 1, "d" * 64)
        with self.assertRaisesRegex(ValueError, "UNRESOLVED_INTENT"):
            self.dispatch(plan)
        self.assertEqual(self.calls, [])

    def test_existing_graph_liability_blocks_without_a_governor_reservation(self):
        plan = self.prepare()
        self.approve(plan)
        trace = FaultTrace(FaultKind.LOST_ACK, "old-task", "old-effect", "sha256:" + "e" * 64)
        graph = DependencyGraph("old-task", (DependencyNode("effect", NodeKind.OPERATION,
                                liability_ids=(classify_fault(trace).liability_id,)),))
        self.liability.record_unknown(self.p(), trace, graph, self.case.now)
        with self.assertRaisesRegex(ValueError, "OWNER_LIABILITY_UNKNOWN"):
            self.dispatch(plan)
        self.assertEqual(self.calls, [])

    def test_stop_before_start_denies_all_mutation(self):
        plan = self.prepare()
        self.approve(plan)
        self.publication.stop(self.p(Capability.OWNER_APPROVAL), plan.operation_id)
        with self.assertRaises(ValueError):
            self.dispatch(plan)
        self.assertEqual(self.calls, [])

    def test_stop_after_step_marker_and_before_transport_preserves_original_hold(self):
        plan = self.prepare()
        self.approve(plan)
        send = GitHubRequestBudget.send

        def interpose(budget, transport, method, path, payload, bearer, cancel, timeout):
            if method == "POST" and path.endswith("/git/refs"):
                self.publication.stop(self.p(Capability.OWNER_APPROVAL), plan.operation_id)
            return send(budget, transport, method, path, payload, bearer, cancel, timeout)

        with patch.object(GitHubRequestBudget, "send", interpose), self.assertRaisesRegex(ValueError, "UNKNOWN_NO_RETRY"):
            self.dispatch(plan)
        self.assertEqual([path for path, _ in self.posts() if path.startswith(self.prefix)],
                         [self.prefix + "/git/trees", self.prefix + "/git/commits"])
        self.held(plan)

    def test_partial_branch_creation_remains_held_and_readback_does_not_create_pr(self):
        plan = self.prepare()
        self.approve(plan)
        self.lost_after = "git/refs"
        with self.assertRaisesRegex(ValueError, "UNKNOWN_NO_RETRY"):
            self.dispatch(plan)
        self.held(plan)
        posts = self.posts()
        self.assertEqual(self.reconcile(plan)["outcome"]["contract_type"], "Unknown")
        self.assertEqual(self.packet(plan)["observation"]["state"], "COMMIT_VERIFIED_PR_MISSING")
        self.assertFalse(self.dispatch(plan)["remote_step_now"])
        self.assertEqual(self.posts(), posts)

    def test_lost_pr_ack_restart_reconciles_with_exact_gets_only(self):
        plan = self.prepare()
        self.approve(plan)
        self.lost_after = "pulls"
        with self.assertRaisesRegex(ValueError, "UNKNOWN_NO_RETRY"):
            self.dispatch(plan)
        self.held(plan)
        before = len(self.calls)
        self.restart()
        (self.case.path / "src/textutil.py").write_text("# Expired worktree evidence.\n")
        for field in ("ref", "parent", "tree", "draft"):
            self.corrupt = field
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.reconcile(plan)
            self.held(plan)
        self.corrupt = None
        self.assertEqual(self.reconcile(plan)["outcome"]["contract_type"], "Applied")
        packet = self.packet(plan)
        self.assertEqual(self.reconcile(plan)["outcome"]["contract_type"], "Applied")
        self.assertEqual(self.packet(plan), packet)
        self.assertFalse(self.dispatch(plan)["remote_step_now"])
        self.assertTrue(all(channel == "independent" and method == "GET" for channel, method, _, _ in self.calls[before:]))
