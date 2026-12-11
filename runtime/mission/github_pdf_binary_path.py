"""Standalone PDF publication through the Git Data API (RECOVERY-13).

Pure plan / validation / readback helpers. No transport, no credentials,
no network, no effect. Construction grants no dispatch capability: a plan
built here still opens no gate without a valid owner-issued qualification
(see :mod:`runtime.mission.github_qualification`).

Decision (see ``runtime/mission/github_pdf_binary_path.md``):

* The PDF path is the Git Data API blob path -- ``report_blob``
  (``POST /git/blobs``, base64) -> tree -> commit -> branch -> draft PR --
  as a separate, narrowly defined ``PdfArtifactPlan`` OUTSIDE the V1
  reviewed-patch contract. ``SelectedGitPlan`` / ``require_review_operation``
  are untouched: PDF in V1 is still forbidden.
* The Contents API path (``BinaryContentsPlan``, RECOVERY-12) is REJECTED
  as a publication route: one PUT commits straight to the branch, with no
  draft PR and no review. On this line the class does not exist at all
  (the R12 Contents-API plan was dropped); ``BINARY_CONTENTS_STATUS``
  below records the rejection in code, not just in prose.
* ``LocalGitPlan`` is untouched: a PDF is binary, not UTF-8 text ending
  in ``\\n``, and cannot fit it by definition.

Bounds (one PDF, ``agent-demo/<name>.pdf``):

* size 1..32768 bytes -- the bound already proven by ``SparkReportBlob``
  (the R12 ``BinaryContentsPlan`` shape was dropped on this line); ~4x the
  verified Zenodo demo PDF (8042 B), and its base64 form (~43692 chars)
  stays inside the 32768-byte proposal/response limits used elsewhere in
  the chain.
* header ``%PDF-`` and trailer ``%%EOF\\n`` (same shape check as
  ``SparkReportBlob``), bound to a 64-hex source receipt digest and a
  32-hex operation id.
* create-only: the branch is fresh (``aioa/pdf-<operation_id>``) and the
  path must not already exist in the base tree, so an existing PDF can
  never be overwritten.
"""

from __future__ import annotations

import base64

from runtime.mission.git_publish import (
    PDF_MAX_BYTES,
    PdfArtifactBlob,
    PdfArtifactPlan,
)
from runtime.mission.git_objects import git_object
from runtime.mission.git_recipe import require, sha256

#: The Contents-API binary plan is a rejected publication route. On this
#: line the class does not exist (the R12 Contents-API plan was dropped);
#: no code path may publish a PDF through the Contents API, which commits
#: straight to the branch, with no draft PR and no
#: GITHUB_REVIEWED_PATCH_COMMIT_PR_V1 review.
BINARY_CONTENTS_STATUS = "REJECTED"
BINARY_CONTENTS_REJECTION = (
    "Contents API commits directly to the branch: no draft PR and no "
    "review. PDF publication uses the Git Data API (PdfArtifactPlan) only."
)

ZENODO_PDF_PATH = "agent-demo/zenodo-21233163.pdf"
ZENODO_RECORD_ID = "21233163"


def validate_pdf_bytes(raw):
    """Accept exactly one bounded PDF; reject anything else before planning.

    Raises ``GITHUB_PDF_SIZE_DENIED`` for an out-of-bounds size and
    ``GITHUB_PDF_DENIED`` for a non-bytes value or a bad header/trailer.
    The plan dataclass itself re-checks the same shape with its own
    binding code (``GITHUB_PDF_ARTIFACT_BINDING``).
    """
    require(type(raw) is bytes, "GITHUB_PDF_DENIED")
    require(0 < len(raw) <= PDF_MAX_BYTES, "GITHUB_PDF_SIZE_DENIED")
    require(raw.startswith(b"%PDF-") and raw.endswith(b"%%EOF\n"),
            "GITHUB_PDF_DENIED")
    return raw


def pdf_artifact_plan(
    *,
    pdf_bytes,
    path,
    title,
    body,
    operation_id,
    issued_at,
    base,
    base_sha,
    source_sha,
    capsule_digest,
    source_reply_sha256,
    source_receipt_sha256,
    receipt_sha256,
    aioa_repository=False,
    openrouter_read_context_sha256=None,
):
    """Build a standalone ``PdfArtifactPlan`` for one validated PDF.

    ``base`` is the ``GitTreeSnapshot`` the plan is bound to (its SHA
    becomes ``base_tree_sha``); ``base_sha`` is the base commit SHA.
    ``receipt_sha256`` is the 64-hex digest of
    the signed source receipt the PDF bytes are bound to (e.g. the
    Spark-report / Zenodo source receipt). No text files are attached.
    """
    blob = PdfArtifactBlob(
        validate_pdf_bytes(pdf_bytes), receipt_sha256, path
    )
    return PdfArtifactPlan(
        title=title,
        body=body,
        operation_id=operation_id,
        issued_at=issued_at,
        base_sha=base_sha,
        base_tree_sha=base.sha,
        source_sha=source_sha,
        capsule_digest=capsule_digest,
        source_reply_sha256=source_reply_sha256,
        source_receipt_sha256=source_receipt_sha256,
        pdf=blob,
        aioa_repository=aioa_repository,
        openrouter_read_context_sha256=openrouter_read_context_sha256,
    )


def zenodo_pdf_plan(
    *,
    pdf_bytes,
    receipt_sha256,
    operation_id,
    title,
    body,
    issued_at,
    base,
    base_sha,
    source_sha,
    capsule_digest,
    source_reply_sha256,
    source_receipt_sha256,
    aioa_repository=False,
):
    """Build the ``PdfArtifactPlan`` for the verified Zenodo 21233163 PDF."""
    return pdf_artifact_plan(
        pdf_bytes=pdf_bytes,
        path=ZENODO_PDF_PATH,
        title=title,
        body=body,
        operation_id=operation_id,
        issued_at=issued_at,
        base=base,
        base_sha=base_sha,
        source_sha=source_sha,
        capsule_digest=capsule_digest,
        source_reply_sha256=source_reply_sha256,
        source_receipt_sha256=source_receipt_sha256,
        receipt_sha256=receipt_sha256,
        aioa_repository=aioa_repository,
    )


def pdf_artifact_scope(plan):
    """The exact scope a qualification must cover for this plan."""
    require(type(plan) is PdfArtifactPlan, "GITHUB_PDF_ARTIFACT_BINDING")
    return {
        "repository": plan.repository,
        "repository_id": plan.repository_id,
        "branch": plan.branch,
        "paths": (plan.pdf.path,),
        "operations": ("ADD",),
    }


def verify_pdf_readback_blob(blob_response, plan):
    """Verify one independently GET-read blob against the plan manifest.

    ``blob_response`` is the raw ``GET /git/blobs/<sha>`` response dict
    (``encoding == "base64"``, ``content``, ``sha``, ``size``). The
    returned receipt proves, without trusting the writer, that the bytes
    now on the remote are exactly the validated PDF: blob SHA, size,
    SHA-256 and the ``%PDF-`` / ``%%EOF\\n`` shape all match the manifest
    entry the plan committed to. Any mismatch raises
    ``GITHUB_BLOB_READBACK_MISMATCH``; nothing here POSTs.
    """
    require(type(plan) is PdfArtifactPlan, "GITHUB_PDF_ARTIFACT_BINDING")
    manifest = plan.manifest()[plan.pdf.path]
    require(
        type(blob_response) is dict
        and blob_response.get("encoding") == "base64"
        and type(blob_response.get("content")) is str,
        "GITHUB_BLOB_READBACK_MISMATCH",
    )
    try:
        raw = base64.b64decode(
            blob_response["content"].replace("\n", ""), validate=True
        )
    except (ValueError, TypeError):
        raise ValueError("GITHUB_BLOB_READBACK_MISMATCH") from None
    require(
        blob_response.get("sha") == manifest["git_blob_sha"]
        and blob_response.get("size") == manifest["bytes"]
        and sha256(raw) == manifest["sha256"]
        and git_object("blob", raw) == manifest["git_blob_sha"],
        "GITHUB_BLOB_READBACK_MISMATCH",
    )
    validate_pdf_bytes(raw)
    return {
        "path": plan.pdf.path,
        "media_type": "application/pdf",
        "bytes": len(raw),
        "sha256": sha256(raw),
        "git_blob_sha": git_object("blob", raw),
        "receipt_sha256": plan.pdf.receipt_sha256,
        "verified": True,
    }


__all__ = [
    "BINARY_CONTENTS_REJECTION",
    "BINARY_CONTENTS_STATUS",
    "ZENODO_PDF_PATH",
    "ZENODO_RECORD_ID",
    "pdf_artifact_plan",
    "pdf_artifact_scope",
    "validate_pdf_bytes",
    "verify_pdf_readback_blob",
    "zenodo_pdf_plan",
]
