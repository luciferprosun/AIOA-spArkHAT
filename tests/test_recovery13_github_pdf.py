"""RECOVERY-13: standalone PDF publication through the Git Data API.

Tests are self-contained: every fixture (PDF bytes, base tree, plan,
qualification) is built in this file from the modules under test. No
network, no keys, no live GitHub, no existing test modules. A separate
worker runs these dynamically; this file only pins the contract:

- a PDF is validated (header/trailer/size/path/receipt) before planning;
- PdfArtifactPlan is a standalone plan: one PDF, zero text files, no
  duration_*.py companions, outside the V1 reviewed-patch contract
  (V1 itself is untouched -- PDF in V1 is still forbidden);
- without a valid owner-issued qualification every gate refuses with
  VERSIONED_MODIFY_ACTUATOR_QUALIFICATION (mint, transport, Core
  dispatch, owner warrant); OFFLINE_FIXTURE keeps its historical
  allowance, exactly as for V1;
- the transport contract is report_blob -> tree -> commit -> branch ->
  draft_pr, and an independently GET-read blob verifies byte for byte
  (blob SHA, size, SHA-256, %PDF- / %%EOF shape);
- LocalGitPlan still rejects binaries, by definition;
- the Contents API route is a REJECTED publication route (no
  BinaryContentsPlan class exists on this line — it was dropped with
  the R12 Contents-API plan, see the adaptation README).
"""

import base64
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
from runtime.meta_hackathon.github_write import _decode, _warrant
from runtime.mission.git_publish import (
    AIOA_GITHUB_INSTALLATION_ID,
    AIOA_REPOSITORY_ID,
    DEMO_REPOSITORY,
    DEMO_REPOSITORY_ID,
    REPOSITORY,
    CoreRemoteGitRoute,
    GitTreeSnapshot,
    LocalGitPlan,
    PdfArtifactBlob,
    PdfArtifactPlan,
    SelectedGitPlan,
    git_object,
)
from runtime.mission.github_pdf_binary_path import (
    ZENODO_PDF_PATH,
    pdf_artifact_plan,
    pdf_artifact_scope,
    validate_pdf_bytes,
    verify_pdf_readback_blob,
    zenodo_pdf_plan,
)
from runtime.mission.github_qualification import (
    QUALIFICATION_REQUIRED,
    issue_qualification,
    require_qualified_pdf_plan,
    revoke_qualification,
    validate_qualification,
)
from runtime.mission.git_recipe import sha256
from runtime.providers.exact import CancellationToken

ISSUED_AT = 1765200000
QUAL_ISSUED = 1765190000
QUAL_EXPIRES = 1765203600
OLD = b"VALUE = 1\n"
OPERATION_ID = "a" * 32
RECEIPT = "4" * 64
PDF_PATH = ZENODO_PDF_PATH


def _pdf(size=8042):
    """One well-formed PDF of exactly ``size`` bytes (demo PDF is 8042 B)."""
    header, trailer = b"%PDF-1.4\n", b"\n%%EOF\n"
    assert size > len(header) + len(trailer)
    return header + b"a" * (size - len(header) - len(trailer)) + trailer


def _binary_pdf(size=1024):
    """A realistic PDF: binary bytes a text plan can never carry."""
    header, trailer = b"%PDF-1.4\n", b"\n%%EOF\n"
    body = b"\x00\xff\xfe binary \x00 content\n" * 8
    return header + body[: size - len(header) - len(trailer)] + trailer


def _base_snapshot():
    return GitTreeSnapshot.from_regular_blobs(
        {"src/textutil.py": git_object("blob", OLD)}
    )


def _plan(**overrides):
    values = {
        "pdf_bytes": _pdf(),
        "path": PDF_PATH,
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


def _qualification(**overrides):
    """Valid owner-issued qualification for the fixture plan (fixed epoch)."""
    values = {
        "repository": DEMO_REPOSITORY,
        "repository_id": DEMO_REPOSITORY_ID,
        "branches": ("aioa/pdf-",),
        "paths": ("agent-demo/",),
        "operations": ("ADD",),
        "owner_grant_id": "owner-grant-pdf-1",
        "issued_at": QUAL_ISSUED,
        "expires_at": QUAL_EXPIRES,
    }
    values.update(overrides)
    return issue_qualification(**values)


def _live_qualification(**overrides):
    """Valid qualification covering wall-clock now (for time-based gates)."""
    now = int(time.time())
    values = {
        "repository": DEMO_REPOSITORY,
        "repository_id": DEMO_REPOSITORY_ID,
        "branches": ("aioa/pdf-",),
        "paths": ("agent-demo/",),
        "operations": ("ADD",),
        "owner_grant_id": "owner-grant-pdf-1",
        "issued_at": now - 60,
        "expires_at": now + 3600,
    }
    values.update(overrides)
    return issue_qualification(**values)


# --- PDF validation --------------------------------------------------------


def test_validate_accepts_demo_size_pdf():
    raw = _pdf(8042)
    assert len(raw) == 8042  # same size as the verified Zenodo demo PDF
    assert validate_pdf_bytes(raw) is raw


def test_validate_rejects_non_pdf_and_bad_trailer():
    with pytest.raises(ValueError, match="GITHUB_PDF_DENIED"):
        validate_pdf_bytes(b"not a pdf")
    with pytest.raises(ValueError, match="GITHUB_PDF_DENIED"):
        validate_pdf_bytes(b"%PDF-1.4\ncontent without trailer")
    with pytest.raises(ValueError, match="GITHUB_PDF_DENIED"):
        # %%EOF without the trailing newline is not the pinned shape.
        validate_pdf_bytes(b"%PDF-1.4\ncontent\n%%EOF")
    with pytest.raises(ValueError, match="GITHUB_PDF_DENIED"):
        validate_pdf_bytes("not bytes")
    with pytest.raises(ValueError, match="GITHUB_PDF_SIZE_DENIED"):
        # Empty input fails the size bound first, before the shape check.
        validate_pdf_bytes(b"")


def test_validate_rejects_oversize_pdf():
    with pytest.raises(ValueError, match="GITHUB_PDF_SIZE_DENIED"):
        validate_pdf_bytes(_pdf(32768) + b"x")
    with pytest.raises(ValueError, match="GITHUB_PDF_SIZE_DENIED"):
        validate_pdf_bytes(b"%PDF-1.4\n" + b"a" * 32768 + b"\n%%EOF\n")
    # Exactly at the bound is accepted.
    assert len(validate_pdf_bytes(_pdf(32768))) == 32768


def test_blob_rejects_bad_path_receipt_and_oversize():
    with pytest.raises(ValueError, match="GITHUB_PDF_ARTIFACT_BINDING"):
        PdfArtifactBlob(_pdf(), RECEIPT, "docs/evil.pdf")
    with pytest.raises(ValueError, match="GITHUB_PDF_ARTIFACT_BINDING"):
        PdfArtifactBlob(_pdf(), RECEIPT, "agent-demo/notes.txt")
    with pytest.raises(ValueError, match="GITHUB_PDF_ARTIFACT_BINDING"):
        PdfArtifactBlob(_pdf(), RECEIPT, "agent-demo/../escape.pdf")
    with pytest.raises(ValueError, match="GITHUB_PDF_ARTIFACT_BINDING"):
        PdfArtifactBlob(_pdf(), "zz", PDF_PATH)
    with pytest.raises(ValueError, match="GITHUB_PDF_ARTIFACT_BINDING"):
        PdfArtifactBlob(b"%PDF-1.4\n" + b"a" * 40000 + b"\n%%EOF\n", RECEIPT, PDF_PATH)


def test_blob_metadata_is_the_receipt():
    blob = PdfArtifactBlob(_pdf(8042), RECEIPT, PDF_PATH)
    metadata = blob.metadata()
    assert metadata["path"] == PDF_PATH
    assert metadata["media_type"] == "application/pdf"
    assert metadata["bytes"] == 8042
    assert metadata["sha256"] == sha256(_pdf(8042))
    assert metadata["git_blob_sha"] == git_object("blob", _pdf(8042))
    assert metadata["receipt_sha256"] == RECEIPT


# --- Plan construction: standalone PDF, no duration files, outside V1 -----


def test_plan_is_standalone_pdf_without_text_files():
    plan = _plan()
    assert type(plan) is PdfArtifactPlan
    assert type(plan) is not SelectedGitPlan
    assert dict(plan.files) == {}
    assert plan.report is plan.pdf
    assert plan.branch == "aioa/pdf-" + OPERATION_ID
    assert plan.repository == DEMO_REPOSITORY
    assert plan.repository_id == DEMO_REPOSITORY_ID
    assert plan.pdf.path == PDF_PATH
    assert plan.pdf.raw == _pdf()
    assert "agent-demo/duration_ms.py" not in plan.manifest()
    assert "agent-demo/duration_cases.py" not in plan.manifest()
    assert set(plan.manifest()) == {PDF_PATH}


def test_plan_payload_is_pdf_schema_without_spark_report():
    plan = _plan()
    payload = plan.payload()
    assert payload["schema"] == "aioa.github-pdf-artifact-plan.v1"
    assert payload["operation_class"] == "GITHUB_PDF_ARTIFACT_COMMIT_PR_V1"
    assert "spark_report" not in payload
    assert "base_blobs" not in payload  # no V1 review-envelope keys
    assert payload["pdf_artifact"] == plan.pdf.metadata()
    assert payload["files"] == {}
    assert payload["draft"] is True
    assert payload["maintainer_can_modify"] is False
    assert payload["force"] is False
    assert payload["merge"] is False
    assert payload["write_retry_limit"] == 0
    assert payload["api_request_limit"] == 48
    assert plan.digest == plan.digest


def test_plan_steps_are_report_blob_then_tree_commit_branch_draft_pr():
    plan = _plan()
    base = _base_snapshot()
    tree = plan.tree_for(base)
    assert tree.entries[PDF_PATH][2] == git_object("blob", _pdf())
    steps = plan.steps(base, tree)
    assert list(steps) == ["report_blob", "tree", "commit", "branch", "draft_pr"]
    path, payload = steps["report_blob"]
    assert path == "/repos/" + DEMO_REPOSITORY + "/git/blobs"
    assert payload == {
        "encoding": "base64",
        "content": base64.b64encode(_pdf()).decode("ascii"),
    }
    assert steps["tree"][1]["tree"] == [
        {"path": PDF_PATH, "mode": "100644", "type": "blob",
         "sha": git_object("blob", _pdf())}
    ]
    assert steps["branch"][1] == {
        "ref": "refs/heads/aioa/pdf-" + OPERATION_ID,
        "sha": plan.commit_sha_for_tree(tree.sha),
    }
    assert steps["draft_pr"][1]["draft"] is True
    assert steps["draft_pr"][1]["maintainer_can_modify"] is False
    assert steps["draft_pr"][1]["base"] == "main"
    assert b"Binary file " + PDF_PATH.encode() in plan.diff_bytes()


def test_plan_refuses_existing_pdf_path_and_wrong_base():
    occupied = GitTreeSnapshot.from_regular_blobs(
        {PDF_PATH: git_object("blob", _pdf())}
    )
    bound_to_occupied = _plan(base=occupied)
    with pytest.raises(ValueError, match="GITHUB_CREATE_ONLY_REQUIRED"):
        bound_to_occupied.tree_for(occupied)
    plan = _plan()
    other = GitTreeSnapshot.from_regular_blobs(
        {"src/textutil.py": git_object("blob", b"VALUE = 9\n")}
    )
    with pytest.raises(ValueError, match="GITHUB_PDF_BASE_CHANGED"):
        plan.tree_for(other)


def test_zenodo_helper_builds_the_demo_path():
    plan = zenodo_pdf_plan(
        pdf_bytes=_pdf(),
        receipt_sha256=RECEIPT,
        operation_id=OPERATION_ID,
        title="Add Zenodo PDF",
        body="Standalone PDF artifact.",
        issued_at=ISSUED_AT,
        base=_base_snapshot(),
        base_sha="1" * 40,
        source_sha="1" * 40,
        capsule_digest="0" * 64,
        source_reply_sha256="2" * 64,
        source_receipt_sha256="3" * 64,
    )
    assert plan.pdf.path == "agent-demo/zenodo-21233163.pdf"
    assert plan.branch == "aioa/pdf-" + OPERATION_ID


def test_decode_round_trips_pdf_plan():
    plan = _plan()
    base = _base_snapshot()
    data = {
        "plan": plan.payload(),
        "pdf_bytes": base64.b64encode(_pdf()).decode("ascii"),
        "pdf_receipt_sha256": RECEIPT,
        "base_entries": {k: list(v) for k, v in base.entries.items()},
    }
    restored, restored_base = _decode(data)
    assert type(restored) is PdfArtifactPlan
    assert restored == plan
    assert restored.payload() == plan.payload()
    assert restored_base == base


# --- LocalGitPlan still rejects binaries -----------------------------------


def test_local_git_plan_rejects_binary_pdf():
    raw = _binary_pdf()
    assert b"\x00" in raw
    with pytest.raises(ValueError, match="GIT_FILE_SCOPE_DENIED"):
        LocalGitPlan(
            files={"report.pdf": raw},
            source_receipt_sha256="3" * 64,
            operation_id=OPERATION_ID,
        )


# --- Qualification: the same HELD gates as V1 ------------------------------


def test_qualification_valid_for_exact_pdf_scope():
    plan = _plan()
    assert pdf_artifact_scope(plan) == {
        "repository": DEMO_REPOSITORY,
        "repository_id": DEMO_REPOSITORY_ID,
        "branch": "aioa/pdf-" + OPERATION_ID,
        "paths": (PDF_PATH,),
        "operations": ("ADD",),
    }
    assert validate_qualification(
        _qualification(), now=ISSUED_AT, **pdf_artifact_scope(plan)
    ) is True


def test_qualification_rejects_wrong_scope_and_revoked():
    plan = _plan()
    scope = pdf_artifact_scope(plan)
    assert validate_qualification(
        _qualification(paths=("docs/",)), now=ISSUED_AT, **scope
    ) is False
    assert validate_qualification(
        _qualification(operations=("MODIFY",)), now=ISSUED_AT, **scope
    ) is False
    assert validate_qualification(
        _qualification(branches=("aioa/change-",)), now=ISSUED_AT, **scope
    ) is False
    assert validate_qualification(
        revoke_qualification(_qualification()), now=ISSUED_AT, **scope
    ) is False
    assert validate_qualification(
        _qualification(), now=QUAL_EXPIRES, **scope
    ) is False


def test_require_qualified_pdf_plan_refuses_without_qualification():
    plan = _plan()
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        require_qualified_pdf_plan(None, plan, now=ISSUED_AT)
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        require_qualified_pdf_plan(_qualification(paths=("docs/",)), plan,
                                   now=ISSUED_AT)
    require_qualified_pdf_plan(_qualification(), plan, now=ISSUED_AT)


def test_mint_refuses_pdf_plan_without_qualification():
    plan = _plan(aioa_repository=True)
    source = GitHubAppCredentialSource(
        "/definitely/missing/app-root", mode="LIVE", clock=lambda: ISSUED_AT
    )
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        source.mint(
            cancel=CancellationToken(),
            check=lambda: None,
            publication_plan=plan,
        )


def test_mint_passes_gate_with_valid_qualification():
    plan = _plan(aioa_repository=True)
    source = GitHubAppCredentialSource(
        "/definitely/missing/app-root", mode="LIVE", clock=lambda: ISSUED_AT
    )
    qualification = issue_qualification(
        repository=REPOSITORY,
        repository_id=AIOA_REPOSITORY_ID,
        branches=("aioa/pdf-",),
        paths=("agent-demo/",),
        operations=("ADD",),
        owner_grant_id="owner-grant-pdf-1",
        issued_at=QUAL_ISSUED,
        expires_at=QUAL_EXPIRES,
    )
    # No app credentials exist under the fake root, so mint must fail at
    # configuration -- past the qualification gate, not at it.
    with pytest.raises(ValueError, match="GITHUB_PRIVATE_CREDENTIAL_REQUIRED"):
        source.mint(
            cancel=CancellationToken(),
            check=lambda: None,
            publication_plan=plan,
            qualification=qualification,
        )


def _live_credential(plan, mode):
    return InstallationCredential(
        bearer="x" * 16,
        installation_id=12345,
        expires_at=int(time.time()) + 600,
        proof_digest="7" * 64,
        mode=mode,
        repository_id=plan.repository_id,
        repository=plan.repository,
        permission_scope=tuple(PERMISSIONS.items()),
        plan_digest=plan.digest if plan.aioa_repository else None,
    )


def test_create_only_refuses_live_without_qualification():
    plan = _plan()
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        GitHubCreateOnly(plan, _base_snapshot(), None, mode="LIVE")


def test_create_only_live_opens_with_valid_qualification():
    plan = _plan()
    now = int(time.time())
    port = GitHubCreateOnly(
        plan,
        _base_snapshot(),
        _live_credential(plan, "LIVE"),
        mode="LIVE",
        clock=lambda: now,
        qualification=_live_qualification(),
    )
    assert port.mode == "LIVE"
    assert port.plan is plan
    assert port.commit_sha == plan.commit_sha_for_tree(port.tree.sha)


def test_create_only_offline_fixture_unchanged_without_qualification():
    # Historical allowance: OFFLINE_FIXTURE needs no qualification.
    plan = _plan()
    port = GitHubCreateOnly(
        plan, _base_snapshot(), None, mode="OFFLINE_FIXTURE",
        transport=lambda *args: (200, b"{}"),
    )
    assert port.mode == "OFFLINE_FIXTURE"
    assert port.plan is plan


def test_execute_requires_independent_reader():
    plan = _plan()
    port = GitHubCreateOnly(
        plan,
        _base_snapshot(),
        _live_credential(plan, "OFFLINE_FIXTURE"),
        mode="OFFLINE_FIXTURE",
        transport=lambda *args: (200, b"{}"),
    )
    with pytest.raises(ValueError, match="GITHUB_INDEPENDENT_READER_REQUIRED"):
        port.execute(
            check=lambda: None,
            cancel=CancellationToken(),
            begin_step=lambda *args: True,
        )


def _fake_route(plan, qualification=None):
    route = object.__new__(CoreRemoteGitRoute)
    route.plan = plan
    route.mode = "LIVE"
    route.qualification = qualification
    return route


def test_dispatch_refuses_pdf_plan_without_qualification():
    route = _fake_route(_plan())
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        route.dispatch(None, None, {}, None, cancel=CancellationToken())


def test_dispatch_opens_with_valid_qualification():
    route = _fake_route(_plan())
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
        "operation_class": "GITHUB_PDF_ARTIFACT_COMMIT_PR_V1",
        "target_fingerprint": "sha256:" + "0" * 64,
        "expected_target_revision": "git-" + "1" * 40,
        "payload": {"policy_epoch": 7},
    }
    data = {"operation": operation, "expires_at": time.time() + 300}
    return host, data, route


def test_warrant_refuses_pdf_plan_without_qualification():
    host, data, route = _warrant_fakes(_plan())
    with pytest.raises(ValueError, match=QUALIFICATION_REQUIRED):
        _warrant(host, data, route)


def test_warrant_opens_with_valid_qualification():
    host, data, route = _warrant_fakes(_plan())
    warrant = _warrant(host, data, route, qualification=_live_qualification())
    assert warrant.operation_class == "GITHUB_PDF_ARTIFACT_COMMIT_PR_V1"
    assert warrant.task_id == "github-" + OPERATION_ID
    assert warrant.money_reservation_id == "NONE"
    assert warrant.approval_digest.startswith("sha256:")
    assert warrant.lease_epoch == 7


# --- Readback on fixtures ---------------------------------------------------


def _blob_response(raw):
    return {
        "sha": git_object("blob", raw),
        "size": len(raw),
        "encoding": "base64",
        "content": base64.b64encode(raw).decode("ascii"),
    }


def test_readback_blob_verifies_on_fixture():
    plan = _plan()
    receipt = verify_pdf_readback_blob(_blob_response(_pdf()), plan)
    assert receipt["verified"] is True
    assert receipt["path"] == PDF_PATH
    assert receipt["bytes"] == 8042
    assert receipt["sha256"] == sha256(_pdf())
    assert receipt["git_blob_sha"] == git_object("blob", _pdf())
    assert receipt["receipt_sha256"] == RECEIPT


def test_readback_blob_accepts_github_wrapped_base64():
    plan = _plan()
    content = base64.b64encode(_pdf()).decode("ascii")
    wrapped = "\n".join(content[i : i + 60] for i in range(0, len(content), 60))
    response = {**_blob_response(_pdf()), "content": wrapped}
    assert verify_pdf_readback_blob(response, plan)["verified"] is True


def test_readback_blob_rejects_tampered_wrong_size_and_wrong_encoding():
    plan = _plan()
    tampered = bytearray(_pdf())
    tampered[10] = ord("b") if tampered[10] != ord("b") else ord("c")
    with pytest.raises(ValueError, match="GITHUB_BLOB_READBACK_MISMATCH"):
        verify_pdf_readback_blob(_blob_response(bytes(tampered)), plan)
    wrong_size = {**_blob_response(_pdf()), "size": 8043}
    with pytest.raises(ValueError, match="GITHUB_BLOB_READBACK_MISMATCH"):
        verify_pdf_readback_blob(wrong_size, plan)
    wrong_encoding = {**_blob_response(_pdf()), "encoding": "utf-8"}
    with pytest.raises(ValueError, match="GITHUB_BLOB_READBACK_MISMATCH"):
        verify_pdf_readback_blob(wrong_encoding, plan)
    with pytest.raises(ValueError, match="GITHUB_BLOB_READBACK_MISMATCH"):
        verify_pdf_readback_blob(_blob_response(_pdf(8041)), plan)


# --- Contents API route: rejected, class dropped on this line ----------------
#
# The original R13 test here asserted that BinaryContentsPlan stayed in
# the tree, inert and HELD. On the a122ad8e line the class does not exist
# (the R12 Contents-API plan was dropped), so the test was removed;
# BINARY_CONTENTS_STATUS == "REJECTED" still records the decision.
