"""RECOVERY-13: qualified V1 GitHub path — join + four HELD gates.

Tests are self-contained: every fixture (patchset, verified patchset,
selected plan, base tree, qualification) is built in this file from the
modules under test. No network, no keys, no live GitHub, no existing test
modules. A separate worker runs these dynamically; this file only pins the
contract:

- without a qualification every gate behaves exactly as before (HELD);
- with a valid owner-issued qualification each gate opens for the exact
  plan scope it was issued for;
- expired, wrong-version, wrong-scope, tampered or revoked records open
  nothing.
"""

from dataclasses import replace
import time
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from lab.archaioa.decision_root import DecisionDependencyRoot
from lab.archaioa.evidence import EvidenceRef
from runtime.mcp_bridge.github_remote import (
    PERMISSIONS,
    GitHubAppCredentialSource,
    GitHubCreateOnly,
    InstallationCredential,
)
from runtime.meta_hackathon.github_write import _warrant
from runtime.mission.github_qualification import (
    QUALIFICATION_REQUIRED,
    GitHubActuatorQualification,
    issue_qualification,
    revoke_qualification,
    validate_qualification,
)
from runtime.mission.git_publish import (
    AIOA_GITHUB_INSTALLATION_ID,
    AIOA_REPOSITORY_ID,
    REPOSITORY,
    CoreRemoteGitRoute,
    GitTreeSnapshot,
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
from runtime.providers.exact import CancellationToken

# Fixed epoch fixtures. The join validates the qualification as of the
# plan's issued_at, so these stay deterministic; gates that validate
# against wall-clock time use _live_qualification() instead.
ISSUED_AT = 1765200000
QUAL_ISSUED = 1765190000
QUAL_EXPIRES = 1765203600
OLD = b"VALUE = 1\n"
NEW = b"VALUE = 2\n"
NOTE = b"Hello\n"
OPERATION_ID = "a" * 32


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


def _delete_patchset():
    """DELETE src/textutil.py — V1 admits ADD/MODIFY only."""
    before = _identity(OLD)
    change = FileChange(
        path="src/textutil.py",
        operation="DELETE",
        before=before,
        after=None,
        lines_added=0,
        lines_deleted=1,
    )
    diff = _diff("src/textutil.py", _TreeFile(before, OLD), None, "VALUE = 1\n", "")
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
        files=(change,),
        canonical_diff=diff,
    )
    return VerifiedPatchSet(
        patch,
        (("src/textutil.py", None),),
        "0" * 64,
        (("src/textutil.py", OLD),),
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
        base_sha="1" * 40,
        base_tree_sha=base.sha,
        source_sha="1" * 40,
        capsule_digest="0" * 64,
        source_reply_sha256="2" * 64,
        source_receipt_sha256="3" * 64,
        patch=verified,
        source_snapshot_digest="4" * 64,
        recipe_digest="5" * 64,
        openrouter_read_context_sha256="6" * 64,
    )


def _qualification(**overrides):
    """Valid owner-issued qualification for the fixture plan (fixed epoch)."""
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


def _scope():
    return {
        "repository": REPOSITORY,
        "repository_id": AIOA_REPOSITORY_ID,
        "branch": "aioa/change-" + OPERATION_ID,
        "paths": ("docs/note.md", "src/textutil.py"),
        "operations": ("ADD", "MODIFY"),
    }


def _join_kwargs(**overrides):
    values = {
        "title": "Update labels",
        "body": "Reviewed edit and add.",
        "operation_id": OPERATION_ID,
        "issued_at": ISSUED_AT,
        "base_tree_sha": _base_snapshot().sha,
        "source_reply_sha256": "2" * 64,
        "source_receipt_sha256": "3" * 64,
        "source_snapshot_digest": "4" * 64,
        "recipe_digest": "5" * 64,
        "openrouter_read_context_sha256": "6" * 64,
    }
    values.update(overrides)
    return values


# --- Qualification record -------------------------------------------------


def test_issue_produces_valid_record_for_exact_scope_and_round_trips():
    record = _qualification()
    assert record.version == 1
    assert validate_qualification(record, now=ISSUED_AT, **_scope()) is True
    restored = GitHubActuatorQualification.from_dict(record.to_dict())
    assert restored == record
    assert validate_qualification(restored, now=ISSUED_AT, **_scope()) is True


def test_validate_rejects_wrong_version_even_with_matching_digest():
    record = _qualification()
    raw = record.to_dict()
    raw["version"] = 2
    raw["decision_digest"] = sha256(
        canonical({key: raw[key] for key in raw if key != "decision_digest"})
    )
    wrong_version = GitHubActuatorQualification.from_dict(raw)
    assert validate_qualification(wrong_version, now=ISSUED_AT, **_scope()) is False
    assert validate_qualification(
        replace(record, version=2), now=ISSUED_AT, **_scope()
    ) is False


def test_validate_rejects_expired_and_not_yet_issued():
    record = _qualification()
    assert validate_qualification(record, now=QUAL_EXPIRES, **_scope()) is False
    assert validate_qualification(record, now=QUAL_ISSUED - 1, **_scope()) is False
    assert validate_qualification(record, now=QUAL_ISSUED, **_scope()) is True


def test_validate_rejects_wrong_scope():
    record = _qualification()
    scope = _scope()
    assert (
        validate_qualification(record, now=ISSUED_AT, **{**scope, "repository": "other/repo"})
        is False
    )
    assert (
        validate_qualification(record, now=ISSUED_AT, **{**scope, "branch": "aioa/demo-" + OPERATION_ID})
        is False
    )
    assert (
        validate_qualification(
            record, now=ISSUED_AT, **{**scope, "paths": ("agent-demo/x.py",)}
        )
        is False
    )
    assert (
        validate_qualification(record, now=ISSUED_AT, **{**scope, "operations": ("DELETE",)})
        is False
    )
    narrow = _qualification(paths=("src/",))
    assert validate_qualification(narrow, now=ISSUED_AT, **_scope()) is False


def test_validate_rejects_tampered_record():
    record = _qualification()
    assert (
        validate_qualification(
            replace(record, repository="other/repo"), now=ISSUED_AT, **_scope()
        )
        is False
    )
    assert validate_qualification(None, now=ISSUED_AT, **_scope()) is False
    assert validate_qualification("not-a-record", now=ISSUED_AT, **_scope()) is False


def test_revoke_makes_record_invalid_and_is_idempotent():
    record = _qualification()
    revoked = revoke_qualification(record)
    assert revoked.revoked is True
    assert validate_qualification(revoked, now=ISSUED_AT, **_scope()) is False
    # The original record object is unchanged (frozen) and still valid.
    assert record.revoked is False
    assert validate_qualification(record, now=ISSUED_AT, **_scope()) is True
    assert revoke_qualification(revoked) is revoked
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        revoke_qualification("not-a-record")


def test_from_dict_rejects_malformed_records():
    record = _qualification()
    raw = record.to_dict()
    raw.pop("owner_grant_id")
    with pytest.raises(ValueError, match="GITHUB_QUALIFICATION_RECORD_DENIED"):
        GitHubActuatorQualification.from_dict(raw)
    with pytest.raises(ValueError, match="GITHUB_QUALIFICATION_RECORD_DENIED"):
        GitHubActuatorQualification.from_dict({**record.to_dict(), "branches": "aioa/change-"})
    with pytest.raises(ValueError, match="GITHUB_QUALIFICATION_RECORD_DENIED"):
        GitHubActuatorQualification.from_dict(None)


# --- Qualified join: VerifiedPatchSet -> SelectedGitPlan --------------------


def test_join_without_qualification_raises_historical_error():
    verified = _verified_patchset()
    with pytest.raises(ValueError, match="GITHUB_PATCH_CONVERSION_NOT_QUALIFIED"):
        verified.create_only_plan(**_join_kwargs())


def test_join_with_valid_qualification_returns_selected_plan():
    verified = _verified_patchset()
    plan = verified.create_only_plan(
        **_join_kwargs(), qualification=_qualification()
    )
    assert type(plan) is SelectedGitPlan
    assert plan.patch is verified
    assert plan.repository == REPOSITORY
    assert plan.branch == "aioa/change-" + OPERATION_ID
    assert dict(plan.files) == {"docs/note.md": NOTE, "src/textutil.py": NEW}
    assert plan.payload()["schema"] == "aioa.github-selected-patch.v1"
    assert plan.digest == plan.digest


def test_join_with_expired_qualification_raises():
    verified = _verified_patchset()
    expired = _qualification(expires_at=ISSUED_AT)
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        verified.create_only_plan(**_join_kwargs(), qualification=expired)


def test_join_with_wrong_version_or_scope_raises():
    verified = _verified_patchset()
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        verified.create_only_plan(
            **_join_kwargs(), qualification=replace(_qualification(), version=2)
        )
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        verified.create_only_plan(
            **_join_kwargs(), qualification=_qualification(paths=("src/",))
        )
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        verified.create_only_plan(
            **_join_kwargs(),
            qualification=revoke_qualification(_qualification()),
        )


def test_join_with_delete_patchset_still_refused_by_plan_contract():
    verified = _delete_patchset()
    qualified = issue_qualification(
        repository=REPOSITORY,
        repository_id=AIOA_REPOSITORY_ID,
        branches=("aioa/change-",),
        paths=("src/", "docs/", "examples/"),
        operations=("ADD", "MODIFY", "DELETE"),
        owner_grant_id="owner-grant-1",
        issued_at=QUAL_ISSUED,
        expires_at=QUAL_EXPIRES,
    )
    with pytest.raises(ValueError, match="GITHUB_SELECTION_CANDIDATE_CHANGED"):
        verified.create_only_plan(
            **_join_kwargs(),
            qualification=qualified,
        )


# --- Gate 1: credential mint ----------------------------------------------


def test_mint_refuses_selected_plan_without_qualification():
    source = GitHubAppCredentialSource(
        "/definitely/missing/app-root", mode="LIVE", clock=lambda: ISSUED_AT
    )
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        source.mint(
            cancel=CancellationToken(),
            check=lambda: None,
            publication_plan=_selected_plan(),
        )


def test_mint_passes_gate_with_valid_qualification():
    # No app credentials exist under the fake root, so mint must fail at
    # configuration — past the qualification gate, not at it.
    source = GitHubAppCredentialSource(
        "/definitely/missing/app-root", mode="LIVE", clock=lambda: ISSUED_AT
    )
    with pytest.raises(ValueError, match="GITHUB_PRIVATE_CREDENTIAL_REQUIRED"):
        source.mint(
            cancel=CancellationToken(),
            check=lambda: None,
            publication_plan=_selected_plan(),
            qualification=_qualification(),
        )


# --- Gate 2: create-only transport ----------------------------------------


def _live_credential(plan):
    return InstallationCredential(
        bearer="x" * 16,
        installation_id=AIOA_GITHUB_INSTALLATION_ID,
        expires_at=int(time.time()) + 600,
        proof_digest="7" * 64,
        mode="LIVE",
        repository_id=plan.repository_id,
        repository=plan.repository,
        permission_scope=tuple(PERMISSIONS.items()),
        plan_digest=plan.digest,
    )


def test_create_only_refuses_live_without_qualification():
    plan = _selected_plan()
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        GitHubCreateOnly(plan, _base_snapshot(), None, mode="LIVE")


def test_create_only_live_opens_with_valid_qualification():
    plan = _selected_plan()
    now = int(time.time())
    port = GitHubCreateOnly(
        plan,
        _base_snapshot(),
        _live_credential(plan),
        mode="LIVE",
        clock=lambda: now,
        qualification=_live_qualification(),
    )
    assert port.mode == "LIVE"
    assert port.plan is plan
    assert port.commit_sha == plan.commit_sha_for_tree(port.tree.sha)


def test_create_only_offline_fixture_unchanged_without_qualification():
    # Historical allowance: V1 in OFFLINE_FIXTURE needs no qualification.
    plan = _selected_plan()
    port = GitHubCreateOnly(
        plan, _base_snapshot(), None, mode="OFFLINE_FIXTURE", transport=lambda *args: (200, b"{}")
    )
    assert port.mode == "OFFLINE_FIXTURE"
    assert port.plan is plan


# --- Gate 3: Core dispatch -------------------------------------------------


def _fake_route(plan, qualification=None):
    route = object.__new__(CoreRemoteGitRoute)
    route.plan = plan
    route.mode = "LIVE"
    route.qualification = qualification
    return route


def test_dispatch_refuses_selected_plan_without_qualification():
    route = _fake_route(_selected_plan())
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        route.dispatch(None, None, {}, None, cancel=CancellationToken())


def test_dispatch_opens_with_valid_qualification_argument():
    route = _fake_route(_selected_plan())
    sentinel = object()
    target = "runtime.service_guard.service.CoreServiceGuard.dispatch_registered_remote_git"
    with patch(target, return_value=sentinel) as stub:
        result = route.dispatch(
            None,
            None,
            {},
            None,
            cancel=CancellationToken(),
            qualification=_live_qualification(),
        )
    assert result is sentinel
    assert stub.call_count == 1
    assert stub.call_args.args[0] is route


def test_dispatch_opens_with_qualification_retained_on_route():
    route = _fake_route(_selected_plan(), qualification=_live_qualification())
    sentinel = object()
    target = "runtime.service_guard.service.CoreServiceGuard.dispatch_registered_remote_git"
    with patch(target, return_value=sentinel) as stub:
        assert (
            route.dispatch(None, None, {}, None, cancel=CancellationToken())
            is sentinel
        )
    assert stub.call_count == 1


# --- Gate 4: owner warrant --------------------------------------------------


def _warrant_fakes(plan):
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
        "operation_class": "GITHUB_REVIEWED_PATCH_COMMIT_PR_V1",
        "target_fingerprint": "sha256:" + "0" * 64,
        "expected_target_revision": "git-" + "1" * 40,
        "payload": {"policy_epoch": 7},
    }
    data = {"operation": operation, "expires_at": time.time() + 300}
    return host, data, route


def test_warrant_refuses_selected_plan_without_qualification():
    host, data, route = _warrant_fakes(_selected_plan())
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        _warrant(host, data, route)


def test_warrant_opens_with_valid_qualification():
    host, data, route = _warrant_fakes(_selected_plan())
    warrant = _warrant(host, data, route, qualification=_live_qualification())
    assert warrant.operation_class == "GITHUB_REVIEWED_PATCH_COMMIT_PR_V1"
    assert warrant.task_id == "github-" + OPERATION_ID
    assert warrant.money_reservation_id == "NONE"
    assert warrant.approval_digest.startswith("sha256:")
    assert warrant.lease_epoch == 7
