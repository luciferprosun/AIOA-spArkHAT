"""Selected-patch and PDF plan harness with synthetic GitHub transport.

The fixture executes the planned Git Data steps and verifies them through
an independent fixture reader. The LIVE credential, warrant and transport
boundaries refuse legacy scope metadata before any external operation.
"""

import base64
import json
import time
from datetime import UTC, datetime
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.evidence import EvidenceRef
from runtime.mcp_bridge.github_remote import (
    PERMISSIONS,
    GitHubAppCredentialSource,
    GitHubCreateOnly,
    InstallationCredential,
)
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.meta_hackathon.github_write import _warrant
from runtime.mission.github_pdf_binary_path import (
    pdf_artifact_plan,
    ZENODO_PDF_PATH,
)
from runtime.mission.github_qualification import (
    QUALIFICATION_REQUIRED,
    issue_qualification,
    qualification_scope_matches,
)
from runtime.mission.git_publish import (
    AIOA_GITHUB_INSTALLATION_ID,
    AIOA_REPOSITORY_ID,
    DEMO_REPOSITORY,
    DEMO_REPOSITORY_ID,
    REPOSITORY,
    GitTreeSnapshot,
    PdfArtifactPlan,
    SelectedGitPlan,
    VerifiedPatchSet,
    git_object,
)
from runtime.mission.git_recipe import canonical, sha256
from runtime.mission.patchset import (
    FileChange,
    FileIdentity,
    PatchSet,
    _TreeFile,
    _diff,
)
from runtime.mission.selected_publication import (
    OPERATION_CLASS,
    OPERATION_SCHEMA,
    require_review_operation,
)
from runtime.providers.exact import CancellationToken

# Fixed epoch fixtures (same shape as test_recovery13_github_v1.py).
ISSUED_AT = 1765200000
QUAL_ISSUED = 1765190000
QUAL_EXPIRES = 1765203600
OLD = b"VALUE = 1\n"
NEW = b"VALUE = 2\n"
NOTE = b"Hello\n"
OPERATION_ID = "a" * 32
RECEIPT = "4" * 64


def _identity(data):
    return FileIdentity(sha256=sha256(data), size=len(data), mode=0o644)


def _verified_patchset():
    """ADD docs/note.md + MODIFY src/textutil.py, with exact canonical diff."""
    changes = (
        FileChange(
            path="docs/note.md",
            operation="ADD",
            before=None,
            after=_identity(NOTE),
            lines_added=1,
            lines_deleted=0,
        ),
        FileChange(
            path="src/textutil.py",
            operation="MODIFY",
            before=_identity(OLD),
            after=_identity(NEW),
            lines_added=1,
            lines_deleted=1,
        ),
    )
    diff = _diff("docs/note.md", None, _TreeFile(_identity(NOTE), NOTE), "", "Hello\n")
    diff += _diff(
        "src/textutil.py",
        _TreeFile(_identity(OLD), OLD),
        _TreeFile(_identity(NEW), NEW),
        "VALUE = 1\n",
        "VALUE = 2\n",
    )
    patch = PatchSet(
        task_id="task-1",
        run_id="run-1",
        workspace_id="workspace-1",
        repository_id=str(AIOA_REPOSITORY_ID),
        task_digest="a" * 64,
        worker_session_id="session-1",
        source_base_sha="1" * 40,
        base_tree_sha256=sha256(b"base-tree"),
        final_tree_sha256=sha256(b"final-tree"),
        files=changes,
        canonical_diff=diff,
    )
    return VerifiedPatchSet(
        patch,
        (("docs/note.md", NOTE), ("src/textutil.py", NEW)),
        "0" * 64,
        (("docs/note.md", None), ("src/textutil.py", OLD)),
    )


def _base_snapshot():
    return GitTreeSnapshot.from_regular_blobs(
        {"src/textutil.py": git_object("blob", OLD)}
    )


def _selected_plan():
    verified = _verified_patchset()
    base = _base_snapshot()
    return SelectedGitPlan(
        title="Update labels",
        body="Reviewed edit and add.",
        operation_id=OPERATION_ID,
        issued_at=ISSUED_AT,
        base_tree_sha=base.sha,
        source_reply_sha256="2" * 64,
        source_receipt_sha256="3" * 64,
        source_snapshot_digest="4" * 64,
        recipe_digest="5" * 64,
        openrouter_read_context_sha256="6" * 64,
        source_sha=verified.patchset.source_base_sha,
        base_sha=verified.patchset.source_base_sha,
        capsule_digest=verified.capsule_digest,
        patch=verified,
    )


def _qualification(**overrides):
    """Consistent legacy scope metadata for this fixture plan."""
    values = {
        "repository": REPOSITORY,
        "repository_id": AIOA_REPOSITORY_ID,
        "branches": ("aioa/change-",),
        "paths": ("src/", "docs/", "examples/"),
        "operations": ("ADD", "MODIFY"),
        "owner_grant_id": "owner-grant-1",
        "issued_at": QUAL_ISSUED,
        "expires_at": QUAL_EXPIRES,
    }
    values.update(overrides)
    return issue_qualification(**values)


def _live_qualification():
    """Valid qualification covering wall-clock now (for time-based gates)."""
    now = int(time.time())
    return issue_qualification(
        repository=REPOSITORY,
        repository_id=AIOA_REPOSITORY_ID,
        branches=("aioa/change-",),
        paths=("src/", "docs/", "examples/"),
        operations=("ADD", "MODIFY"),
        owner_grant_id="owner-grant-1",
        issued_at=now - 60,
        expires_at=now + 3600,
    )


def _live_pdf_qualification():
    """Valid qualification covering wall-clock now, for the PDF plan."""
    now = int(time.time())
    return issue_qualification(
        repository=DEMO_REPOSITORY,
        repository_id=DEMO_REPOSITORY_ID,
        branches=("aioa/pdf-",),
        paths=("agent-demo/",),
        operations=("ADD",),
        owner_grant_id="owner-grant-pdf-1",
        issued_at=now - 60,
        expires_at=now + 3600,
    )


def _pdf(size=8042):
    header, trailer = b"%PDF-1.4\n", b"\n%%EOF\n"
    assert size > len(header) + len(trailer)
    return header + b"a" * (size - len(header) - len(trailer)) + trailer


def _pdf_plan(**overrides):
    values = {
        "pdf_bytes": _pdf(),
        "path": ZENODO_PDF_PATH,
        "title": "Add Zenodo PDF",
        "body": "Standalone PDF artifact.",
        "operation_id": OPERATION_ID,
        "issued_at": ISSUED_AT,
        "base": _base_snapshot(),
        "base_sha": "1" * 40,
        "source_sha": "1" * 40,
        "capsule_digest": "0" * 64,
        "source_reply_sha256": "2" * 64,
        "source_receipt_sha256": "3" * 64,
        "receipt_sha256": RECEIPT,
    }
    values.update(overrides)
    return pdf_artifact_plan(**values)


def _credential(plan, mode):
    return InstallationCredential(
        bearer="x" * 16,
        installation_id=AIOA_GITHUB_INSTALLATION_ID,
        expires_at=int(time.time()) + 600,
        proof_digest="7" * 64,
        mode=mode,
        repository_id=plan.repository_id,
        repository=plan.repository,
        permission_scope=tuple(PERMISSIONS.items()),
        plan_digest=plan.digest if plan.aioa_repository else None,
    )


def _warrant_fakes(plan, operation_class):
    now = datetime.now(UTC)
    ledger = SimpleNamespace(clock=lambda: now, scope="test-owner-scope")
    root = DecisionDependencyRoot(
        (EvidenceRef("github-plan", "task", "sha256:" + "0" * 64, "v1"),)
    )
    route = SimpleNamespace(
        plan=plan, journal=SimpleNamespace(ledger=ledger), dependency_root=root
    )
    host = SimpleNamespace(ledger=ledger, _auth_deadline=time.monotonic() + 300)
    operation = {
        "operation_class": operation_class,
        "target_fingerprint": "sha256:" + "0" * 64,
        "expected_target_revision": "git-" + "1" * 40,
        "payload": {"policy_epoch": 7},
    }
    data = {"operation": operation, "expires_at": time.time() + 300}
    return host, data, route


# --- Fixture transport ------------------------------------------------------


class FakeGitHub:
    """Stateful local fake for the exact Git Data API contract.

    Answers only the requests ``GitHubCreateOnly`` may make for the plan
    (``plan.steps()`` POSTs with SHA ACKs, plus the independent GET
    readback). Any other request raises AssertionError, so the harness
    proves no network is attempted and no unexpected endpoint is hit.
    The writer role must present the credential bearer; the independent
    reader role must present none.
    """

    def __init__(self, plan, base):
        self.plan = plan
        self.base = base
        self.tree = plan.tree_for(base)
        self.commit_sha = plan.commit_sha_for_tree(self.tree.sha)
        self.prefix = "/repos/" + plan.repository
        self.calls = []  # (role, method, path)
        self.created = set()  # steps completed: tree/commit/branch/draft_pr
        raws = (
            {plan.pdf.path: plan.pdf.raw}
            if type(plan) is PdfArtifactPlan
            else dict(plan.files)
        )
        self.blobs = {git_object("blob", raw): raw for raw in raws.values()}
        self.pull_query = (
            self.prefix
            + "/pulls?head="
            + quote(plan.repository.split("/")[0] + ":" + plan.branch, safe="")
            + "&base=main&state=all&per_page=2"
        )

    def _tree_value(self, tree):
        return {
            "sha": tree.sha,
            "truncated": False,
            "tree": [
                {"path": p, "mode": m, "type": t, "sha": s}
                for p, (m, t, s) in tree.entries.items()
            ],
        }

    def _pull(self):
        return {
            "number": 1,
            "id": 7001,
            "user": {"id": 601},
            "html_url": "https://github.com/" + self.plan.repository + "/pull/1",
            "state": "open",
            "draft": True,
            "merged": False,
            "maintainer_can_modify": False,
            "title": self.plan.title,
            "body": self.plan.body,
            "head": {
                "ref": self.plan.branch,
                "sha": self.commit_sha,
                "repo": {
                    "id": self.plan.repository_id,
                    "full_name": self.plan.repository,
                },
            },
            "base": {
                "ref": "main",
                "sha": self.plan.base_sha,
                "repo": {
                    "id": self.plan.repository_id,
                    "full_name": self.plan.repository,
                },
            },
        }

    def transport(self, role, expected_bearer):
        def call(method, path, payload, bearer, cancel, timeout):
            assert bearer == expected_bearer, (role, method, path, bearer)
            assert method in ("GET", "POST"), (role, method, path)
            self.calls.append((role, method, path))
            prefix = self.prefix
            plan = self.plan
            if method == "POST":
                assert payload is not None, (role, method, path)
                if path == prefix + "/git/blobs":
                    raw = base64.b64decode(payload["content"], validate=True)
                    return 201, json.dumps({"sha": git_object("blob", raw)}).encode()
                if path == prefix + "/git/trees":
                    self.created.add("tree")
                    return 201, json.dumps({"sha": self.tree.sha}).encode()
                if path == prefix + "/git/commits":
                    self.created.add("commit")
                    return 201, json.dumps({"sha": self.commit_sha}).encode()
                if path == prefix + "/git/refs":
                    self.created.add("branch")
                    return 201, json.dumps(
                        {
                            "ref": "refs/heads/" + plan.branch,
                            "object": {"type": "commit", "sha": self.commit_sha},
                        }
                    ).encode()
                if path == prefix + "/pulls":
                    self.created.add("draft_pr")
                    return 201, json.dumps(self._pull()).encode()
                raise AssertionError("unexpected POST %s" % path)
            assert payload is None, (role, method, path)
            if path == prefix:
                result = {
                    "id": plan.repository_id,
                    "full_name": plan.repository,
                    "default_branch": "main",
                    "private": False,
                    "archived": False,
                    "disabled": False,
                }
                return 200, json.dumps(result).encode()
            if path == prefix + "/branches/main":
                return 200, json.dumps(
                    {
                        "name": "main",
                        "protected": True,
                        "commit": {"sha": plan.base_sha},
                    }
                ).encode()
            if path == prefix + "/git/ref/heads/main":
                return 200, json.dumps(
                    {
                        "ref": "refs/heads/main",
                        "object": {"type": "commit", "sha": plan.base_sha},
                    }
                ).encode()
            if path == prefix + "/git/commits/" + plan.base_sha:
                return 200, json.dumps(
                    {"sha": plan.base_sha, "tree": {"sha": self.base.sha}}
                ).encode()
            if path == prefix + "/git/trees/" + self.base.sha + "?recursive=1":
                return 200, json.dumps(self._tree_value(self.base)).encode()
            if path == prefix + "/git/ref/heads/" + plan.branch:
                if "branch" not in self.created:
                    return 404, b""
                return 200, json.dumps(
                    {
                        "ref": "refs/heads/" + plan.branch,
                        "object": {"type": "commit", "sha": self.commit_sha},
                    }
                ).encode()
            if path == prefix + "/git/commits/" + self.commit_sha:
                if "commit" not in self.created:
                    return 404, b""
                value = plan.commit_payload(self.tree.sha)
                value.update(
                    {
                        "sha": self.commit_sha,
                        "tree": {"sha": self.tree.sha},
                        "parents": [{"sha": plan.base_sha}],
                    }
                )
                return 200, json.dumps(value).encode()
            if path == prefix + "/git/trees/" + self.tree.sha + "?recursive=1":
                return 200, json.dumps(self._tree_value(self.tree)).encode()
            if path.startswith(prefix + "/git/blobs/"):
                oid = path.rsplit("/", 1)[1]
                assert oid in self.blobs, "unknown blob %s" % oid
                raw = self.blobs[oid]
                return 200, json.dumps(
                    {
                        "sha": oid,
                        "size": len(raw),
                        "encoding": "base64",
                        "content": base64.b64encode(raw).decode(),
                    }
                ).encode()
            if path == self.pull_query:
                pulls = [self._pull()] if "draft_pr" in self.created else []
                return 200, json.dumps(pulls).encode()
            if path == prefix + "/pulls/1":
                assert "draft_pr" in self.created, "PR read before creation"
                return 200, json.dumps(self._pull()).encode()
            raise AssertionError("unexpected GET %s" % path)

        return call


def _ports(plan, base, fake):
    """Writer (credentialed) + independent reader (credential-less) ports."""
    credential = _credential(plan, "OFFLINE_FIXTURE")
    writer = GitHubCreateOnly(
        plan,
        base,
        credential,
        mode="OFFLINE_FIXTURE",
        transport=fake.transport("writer", credential.bearer),
    )
    reader = GitHubCreateOnly(
        plan,
        base,
        None,
        mode="OFFLINE_FIXTURE",
        transport=fake.transport("reader", None),
    )
    return writer, reader


def _begin_step_recorder():
    steps = []

    def begin_step(step, digest):
        assert len(digest) == 64 and step not in steps
        steps.append(step)
        return True

    return steps, begin_step


# --- V1 harness -------------------------------------------------------------


@pytest.mark.parametrize("lost_ack", [False, True])
def test_model_reconciliation_uses_exact_credential_free_gets_and_never_retries(lost_ack):
    from runtime.mission import github_model_tools as model

    plan, base = _selected_plan(), _base_snapshot()
    fake = FakeGitHub(plan, base)
    writer, reader = _ports(plan, base, fake)
    cancel = CancellationToken()
    steps, begin = _begin_step_recorder()
    send = writer._transport

    def writer_transport(method, path, *remaining):
        response = send(method, path, *remaining)
        if lost_ack and method == "POST" and path.endswith("/pulls"):
            raise TimeoutError
        return response

    writer._transport = writer_transport
    arguments = dict(check=lambda: None, cancel=cancel, begin_step=begin, reader=reader)
    publication_ack = None
    if lost_ack:
        with pytest.raises(ValueError, match="GITHUB_WRITE_UNKNOWN_NO_RETRY"):
            writer.execute(**arguments)
    else:
        publication_ack = writer.execute(**arguments)["publication_ack"]
    assert steps[-1] == "draft_pr"
    prior = len(fake.calls)
    binding = dict(attempted_plan_digest=plan.digest, check=lambda: None, cancel=cancel,
                   deadline=time.monotonic() + 10, publication_ack=publication_ack)
    with pytest.raises(ValueError, match="GITHUB_READBACK_BINDING_MISMATCH"):
        model.FixtureReconciliationReadback(writer, **binding)
    session = model.ModelToolSession(
        chain=model.V1Chain(readback=model.FixtureReconciliationReadback(reader, **binding),
                            guardian_check=lambda: True), unknown_operation_ids={plan.operation_id})
    request = dict(operation_id=plan.operation_id, plan_digest=plan.digest,
                   expected_commit_sha=reader.commit_sha, expected_branch=plan.branch)
    wrong = model.dispatch(session, "github_readback", {**request, "expected_commit_sha": "f" * 40})
    assert wrong.status == "HELD" and len(fake.calls) == prior
    observed = model.dispatch(session, "github_readback", request)
    if lost_ack:
        assert observed.status == "UNKNOWN" and observed.data["exact_objects_observed"] is True
    else:
        assert observed.status == "ok" and observed.data["live_verified"] is False
    assert fake.calls[prior:] and all((role, verb) == ("reader", "GET") for role, verb, _ in fake.calls[prior:])
    request = dict(operation_id=plan.operation_id, plan_digest=plan.digest, warrant_id="fixture-warrant")
    assert model.dispatch(session, "github_commit_push_pr", request).reason == "UNKNOWN_NOT_RETRIED"
    fresh_id = "e" * 32
    session.register_warrant(model.Warrant("fixture-warrant", fresh_id, plan.digest, session.now() + 10))
    assert model.dispatch(session, "github_commit_push_pr", {**request, "operation_id": fresh_id}).reason == (
        "QUALIFICATION_REQUIRED")
    assert all(verb == "GET" for _, verb, _ in fake.calls[prior:])


def test_harness_v1_full_chain_offline_fixture():
    plan = _selected_plan()
    base = _base_snapshot()

    # 1. READ (fixture base): commit + tree SHAs the plan is bound to.
    assert base.sha == plan.base_tree_sha
    assert plan.base_sha == "1" * 40

    # 2. EDIT: construct the plan directly in the offline harness.
    assert type(plan) is SelectedGitPlan
    assert dict(plan.files) == {"docs/note.md": NOTE, "src/textutil.py": NEW}
    assert plan.digest == sha256(canonical(plan.payload()))

    # 3. REVIEW: closed envelope passes; digest binds the operation.
    tree = plan.tree_for(base)
    commit_sha = plan.commit_sha_for_tree(tree.sha)
    operation = {
        "operation_class": OPERATION_CLASS,
        "target_fingerprint": "sha256:"
        + canonical_sha256(
            {"repository": REPOSITORY, "repository_id": AIOA_REPOSITORY_ID}
        ),
        "expected_target_revision": "git-" + plan.base_sha,
        "payload": {
            "schema": OPERATION_SCHEMA,
            "repository_id": AIOA_REPOSITORY_ID,
            "principal_session_id": "harness-session-1",
            "policy_epoch": 7,
            "mode": "REVIEW_ONLY",
            "plan": plan.payload(),
            "plan_digest": plan.digest,
            "tree_sha": tree.sha,
            "commit_sha": commit_sha,
        },
    }
    require_review_operation(operation, session_id="harness-session-1", epoch=7)
    review_digest = canonical_sha256(operation)
    assert len(review_digest) == 64

    # The production warrant and LIVE transport remain held.
    host, data, route = _warrant_fakes(plan, OPERATION_CLASS)
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        _warrant(host, data, route, qualification=_live_qualification())
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        GitHubCreateOnly(plan, base, _credential(plan, "LIVE"), mode="LIVE",
                         qualification=_live_qualification())

    source = GitHubAppCredentialSource(
        "/definitely/missing/app-root", mode="LIVE", clock=lambda: ISSUED_AT
    )
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        source.mint(cancel=CancellationToken(), check=lambda: None,
                    publication_plan=plan, qualification=_qualification())

    # 6. COMMIT / PUSH / DRAFT PR (fixture transport, no network) +
    #    independent readback by the credential-less reader.
    fake = FakeGitHub(plan, base)
    writer, reader = _ports(plan, base, fake)
    args = {"check": lambda: None, "cancel": CancellationToken()}
    before = reader.readback(**args)
    assert before["state"] == "UNRESOLVED" and not before["remote_effect_verified"]
    steps, begin_step = _begin_step_recorder()
    observed = writer.execute(
        check=args["check"], cancel=args["cancel"], begin_step=begin_step, reader=reader
    )
    assert steps == ["tree", "commit", "branch", "draft_pr"]
    assert observed["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED"
    assert observed["remote_effect_verified"] is True
    assert observed["live_verified"] is False
    assert observed["pr_number"] == 1
    assert observed["commit_sha"] == commit_sha
    assert observed["reviewed_changes"] == {
        "diff_sha256": sha256(plan.diff_bytes()),
        "git_blobs": {
            "docs/note.md": {"before": None, "after": git_object("blob", NOTE)},
            "src/textutil.py": {
                "before": git_object("blob", OLD),
                "after": git_object("blob", NEW),
            },
        },
    }
    assert observed["draft_identity"] == {"number": 1, "id": 7001, "creator_id": 601}

    # 7. READBACK (independent, fixture reader): re-reads branch, commit,
    #    tree, blobs and PR and compares them with the plan.
    after = reader.readback(**args)
    assert after["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED"
    assert after["remote_effect_verified"] is True
    assert after["live_verified"] is False
    assert after["commit_sha"] == commit_sha
    assert after["draft_identity"] == {"number": 1, "id": 7001, "creator_id": 601}

    # 8. NO NETWORK: every request was served by the local fixture. The
    #    48-request budget is per port (each GitHubCreateOnly enforces its
    #    own request_count), not across the chain: the dry run makes 54
    #    fixture calls in total (writer preflight + 4 POSTs + two reader
    #    readbacks), each port inside its own budget, and no step ran twice.
    assert fake.calls
    assert all(
        path.startswith("/repos/" + REPOSITORY) for _, _, path in fake.calls
    )
    assert all(method in ("GET", "POST") for _, method, _ in fake.calls)
    assert writer.request_count <= 48 and reader.request_count <= 48
    assert len([c for c in fake.calls if c[1] == "POST"]) == 4


def test_harness_execute_without_independent_reader_refused():
    plan = _selected_plan()
    base = _base_snapshot()
    fake = FakeGitHub(plan, base)
    credential = _credential(plan, "OFFLINE_FIXTURE")
    writer = GitHubCreateOnly(
        plan,
        base,
        credential,
        mode="OFFLINE_FIXTURE",
        transport=fake.transport("writer", credential.bearer),
    )
    with pytest.raises(ValueError, match="GITHUB_INDEPENDENT_READER_REQUIRED"):
        writer.execute(
            check=lambda: None,
            cancel=CancellationToken(),
            begin_step=lambda *args: True,
        )


# --- PDF harness ------------------------------------------------------------


def test_harness_pdf_full_chain_offline_fixture():
    plan = _pdf_plan()
    base = _base_snapshot()
    raw_pdf = _pdf()

    # 1. READ (fixture base) + 2. EDIT (standalone plan, no text files).
    assert base.sha == plan.base_tree_sha
    assert type(plan) is PdfArtifactPlan
    assert dict(plan.files) == {}
    assert plan.pdf.path == ZENODO_PDF_PATH
    assert plan.payload()["schema"] == "aioa.github-pdf-artifact-plan.v1"
    assert "spark_report" not in plan.payload()

    # 3. REVIEW: a PDF has no V1 review envelope by design (outside the
    #    reviewed-patch contract); the plan's own validation is the check.
    assert qualification_scope_matches(
        _live_pdf_qualification(),
        repository=DEMO_REPOSITORY,
        repository_id=DEMO_REPOSITORY_ID,
        branch=plan.branch,
        paths=(plan.pdf.path,),
        operations=("ADD",),
    )

    # The production warrant and LIVE transport remain held.
    host, data, route = _warrant_fakes(plan, "GITHUB_PDF_ARTIFACT_COMMIT_PR_V1")
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        _warrant(host, data, route, qualification=_live_pdf_qualification())
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        GitHubCreateOnly(plan, base, _credential(plan, "LIVE"), mode="LIVE",
                         qualification=_live_pdf_qualification())

    # 6. COMMIT / PUSH / DRAFT PR (fixture transport, no network) +
    #    independent readback by the credential-less reader.
    fake = FakeGitHub(plan, base)
    writer, reader = _ports(plan, base, fake)
    args = {"check": lambda: None, "cancel": CancellationToken()}
    steps, begin_step = _begin_step_recorder()
    observed = writer.execute(
        check=args["check"], cancel=args["cancel"], begin_step=begin_step, reader=reader
    )
    assert steps == ["report_blob", "tree", "commit", "branch", "draft_pr"]
    assert observed["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED"
    assert observed["remote_effect_verified"] is True
    assert observed["live_verified"] is False
    assert observed["pr_number"] == 1
    assert observed["pdf_artifact"] == {
        "path": ZENODO_PDF_PATH,
        "sha256": sha256(raw_pdf),
        "git_blob_sha": git_object("blob", raw_pdf),
        "bytes": len(raw_pdf),
        "receipt_sha256": RECEIPT,
    }

    # 7. READBACK (independent, fixture reader).
    after = reader.readback(**args)
    assert after["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED"
    assert after["remote_effect_verified"] is True
    assert after["pdf_artifact"]["git_blob_sha"] == git_object("blob", raw_pdf)

    # 8. NO NETWORK: every request was served by the local fixture. The
    #    48-request budget is per port (each GitHubCreateOnly enforces its
    #    own request_count), not across the chain; each port stayed inside
    #    its own budget, and no step ran twice.
    assert fake.calls
    assert all(
        path.startswith("/repos/" + DEMO_REPOSITORY) for _, _, path in fake.calls
    )
    assert writer.request_count <= 48 and reader.request_count <= 48
    assert len([c for c in fake.calls if c[1] == "POST"]) == 5


def test_harness_pdf_execute_without_independent_reader_refused():
    plan = _pdf_plan()
    base = _base_snapshot()
    fake = FakeGitHub(plan, base)
    credential = _credential(plan, "OFFLINE_FIXTURE")
    writer = GitHubCreateOnly(
        plan,
        base,
        credential,
        mode="OFFLINE_FIXTURE",
        transport=fake.transport("writer", credential.bearer),
    )
    with pytest.raises(ValueError, match="GITHUB_INDEPENDENT_READER_REQUIRED"):
        writer.execute(
            check=lambda: None,
            cancel=CancellationToken(),
            begin_step=lambda *args: True,
        )
