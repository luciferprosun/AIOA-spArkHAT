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
    qualification_scope_matches,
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
    assert qualification_scope_matches(record, now=ISSUED_AT, **_scope()) is True
    restored = GitHubActuatorQualification.from_dict(record.to_dict())
    assert restored == record
    assert qualification_scope_matches(restored, now=ISSUED_AT, **_scope()) is True


def test_validate_rejects_wrong_version_even_with_matching_digest():
    record = _qualification()
    raw = record.to_dict()
    raw["version"] = 2
    raw["decision_digest"] = sha256(
        canonical({key: raw[key] for key in raw if key != "decision_digest"})
    )
    wrong_version = GitHubActuatorQualification.from_dict(raw)
    assert qualification_scope_matches(wrong_version, now=ISSUED_AT, **_scope()) is False
    assert qualification_scope_matches(
        replace(record, version=2), now=ISSUED_AT, **_scope()
    ) is False


def test_validate_rejects_expired_and_not_yet_issued():
    record = _qualification()
    assert qualification_scope_matches(record, now=QUAL_EXPIRES, **_scope()) is False
    assert qualification_scope_matches(record, now=QUAL_ISSUED - 1, **_scope()) is False
    assert qualification_scope_matches(record, now=QUAL_ISSUED, **_scope()) is True


def test_validate_rejects_wrong_scope():
    record = _qualification()
    scope = _scope()
    assert (
        qualification_scope_matches(record, now=ISSUED_AT, **{**scope, "repository": "other/repo"})
        is False
    )
    assert (
        qualification_scope_matches(record, now=ISSUED_AT, **{**scope, "branch": "aioa/demo-" + OPERATION_ID})
        is False
    )
    assert (
        qualification_scope_matches(
            record, now=ISSUED_AT, **{**scope, "paths": ("agent-demo/x.py",)}
        )
        is False
    )
    assert (
        qualification_scope_matches(record, now=ISSUED_AT, **{**scope, "operations": ("DELETE",)})
        is False
    )
    narrow = _qualification(paths=("src/",))
    assert qualification_scope_matches(narrow, now=ISSUED_AT, **_scope()) is False


def test_validate_rejects_tampered_record():
    record = _qualification()
    assert (
        qualification_scope_matches(
            replace(record, repository="other/repo"), now=ISSUED_AT, **_scope()
        )
        is False
    )
    assert qualification_scope_matches(None, now=ISSUED_AT, **_scope()) is False
    assert qualification_scope_matches("not-a-record", now=ISSUED_AT, **_scope()) is False


def test_revoke_makes_record_invalid_and_is_idempotent():
    record = _qualification()
    revoked = revoke_qualification(record)
    assert revoked.revoked is True
    assert qualification_scope_matches(revoked, now=ISSUED_AT, **_scope()) is False
    # The original record object is unchanged (frozen) and still valid.
    assert record.revoked is False
    assert qualification_scope_matches(record, now=ISSUED_AT, **_scope()) is True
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


def test_join_rejects_recomputed_scope_metadata_and_replay():
    verified = _verified_patchset()
    record = _qualification(owner_grant_id="self-issued")
    assert qualification_scope_matches(record, now=ISSUED_AT, **_scope())
    for attempted in (record, GitHubActuatorQualification.from_dict(record.to_dict())):
        with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
            verified.create_only_plan(**_join_kwargs(), qualification=attempted)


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


def test_join_refuses_self_issued_delete_scope():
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
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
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


def test_mint_refuses_unsigned_qualification_before_credentials():
    source = GitHubAppCredentialSource(
        "/definitely/missing/app-root", mode="LIVE", clock=lambda: ISSUED_AT
    )
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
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


def test_create_only_live_rejects_unsigned_qualification_with_scoped_credential():
    plan = _selected_plan()
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        GitHubCreateOnly(plan, _base_snapshot(), _live_credential(plan), mode="LIVE",
                         qualification=_live_qualification())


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


@pytest.mark.parametrize("retained", [False, True])
def test_dispatch_rejects_unsigned_qualification_before_guard(retained):
    record = _live_qualification()
    route = _fake_route(_selected_plan(), qualification=record if retained else None)
    target = "runtime.service_guard.service.CoreServiceGuard.dispatch_registered_remote_git"
    with patch(target) as guard, pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        route.dispatch(None, None, {}, None, cancel=CancellationToken(),
                       qualification=None if retained else record)
    guard.assert_not_called()


def test_direct_guard_entry_rejects_selected_plan_before_start():
    from runtime.service_guard.service import CoreServiceGuard

    route = _fake_route(_selected_plan(), qualification=_live_qualification())
    route.core = SimpleNamespace(require=lambda *args, **kwargs: None)
    route.scope = "fixture"
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        CoreServiceGuard.dispatch_registered_remote_git(
            route, None, None, {}, None, cancel=CancellationToken())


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


def test_warrant_rejects_unsigned_qualification():
    host, data, route = _warrant_fakes(_selected_plan())
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        _warrant(host, data, route, qualification=_live_qualification())


@pytest.mark.parametrize("plan_schema", ["aioa.github-selected-patch.v1", "aioa.github-pdf-artifact-plan.v1"])
def test_native_approval_denies_before_reserving_worker(monkeypatch, plan_schema):
    from threading import RLock

    from runtime.meta_hackathon import github_write
    from runtime.mission.github_qualification import OWNER_AUTHORITY_MISSING

    def unexpected(*args, **kwargs):
        pytest.fail("A held approval reached the worker or publication route")

    host = SimpleNamespace(
        core=SimpleNamespace(require=lambda *args, **kwargs: None),
        _require_qualified_operator=lambda: None,
        missions=SimpleNamespace(scope="fixture", _lock=RLock(), _native_foundation=object(),
                                 _prepare_native_worker=unexpected),
        identity=SimpleNamespace(sign=lambda data: "fixture-signature"),
    )
    operation = {"state": "GITHUB_PROPOSED", "review_digest": "a" * 64,
                 "plan": {"schema": plan_schema, "repository": REPOSITORY}}
    monkeypatch.setattr(github_write, "_get", lambda *args: SimpleNamespace(payload=operation))
    monkeypatch.setattr(github_write, "_check", lambda *args, **kwargs: None)
    monkeypatch.setattr(github_write, "_route", unexpected)
    monkeypatch.setattr(github_write, "blockers", lambda *args, **kwargs: [])
    monkeypatch.setattr(github_write, "view", lambda *args: {"signature": "fixture-signature"})
    decisions = []
    monkeypatch.setattr(github_write, "_save",
                        lambda host, identity, data, **kwargs: decisions.append(data["policy_decision"]))
    value = {"op": "github_write_approve", "operation_id": OPERATION_ID,
             "review_digest": operation["review_digest"], "qualification": _live_qualification().to_dict()}
    for _ in range(2):
        result = github_write._dispatch(host, None, value)
        assert result["status"] == "BLOCKED_EXTERNAL" and result["execution_authorized"] is False
    assert all(decision["decision"] == "DENY" and
               decision["reasons"] == [QUALIFICATION_REQUIRED, OWNER_AUTHORITY_MISSING] for decision in decisions)
