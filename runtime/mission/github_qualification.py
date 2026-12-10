"""Versioned owner-issued qualification for the V1 GitHub modify actuator.

A qualification record is the *only* thing that opens the four HELD gates
of the ``GITHUB_REVIEWED_PATCH_COMMIT_PR_V1`` chain (credential mint,
create-only transport, Core dispatch, owner warrant) and the
``VerifiedPatchSet`` -> ``SelectedGitPlan`` join. Without a valid record
every gate behaves exactly as it did before this module existed
(fail-closed, ``VERSIONED_MODIFY_ACTUATOR_QUALIFICATION`` or, for the
unqualified join, ``GITHUB_PATCH_CONVERSION_NOT_QUALIFIED``).

Rules that keep the mechanism honest:

- Only :func:`issue_qualification` creates a valid record, and it is an
  explicit owner-issued act: the owner supplies the grant id, the scope
  and the validity window. No gate, route, transport or plan ever issues
  a qualification for itself; gates only *validate* a record handed to
  them.
- The record is versioned (``QUALIFICATION_VERSION``). A record stamped
  with any other version never qualifies, even if its digest matches.
- The decision digest (SHA-256 over the canonical record, excluding the
  digest field itself) binds every field, including the owner grant id,
  the scope and the revoked flag. A record loaded from storage whose
  digest does not recompute is rejected, so a stored record cannot be
  silently widened.
- Validation is a pure check (:func:`validate_qualification` returns a
  bool); gates use :func:`require_qualified_plan`, which raises the same
  ``VERSIONED_MODIFY_ACTUATOR_QUALIFICATION`` code the gates raised
  before. ``revoke_qualification`` returns a revoked copy with a
  recomputed digest; the original record object is unchanged (frozen).
- Records are plain data (``to_dict`` / ``from_dict``) so an owner can
  carry one in an approval value and a route can retain one in its
  durable proposal row. ``from_dict`` never recomputes the digest: a
  tampered stored record must fail validation, not silently repair.
"""

import re
import time
from dataclasses import dataclass, replace
from datetime import datetime

from runtime.mission.git_recipe import canonical, require, sha256

QUALIFICATION_SCHEMA = "aioa.github-actuator-qualification.v1"
QUALIFICATION_VERSION = 1
QUALIFICATION_REQUIRED = "VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"

_OPERATIONS = ("ADD", "MODIFY", "DELETE")
_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
_GRANT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_HEX64 = re.compile(r"[a-f0-9]{64}")


def _decision_digest(record):
    """SHA-256 binding every decision field except the digest itself."""
    return sha256(
        canonical(
            {
                "schema": record.schema,
                "version": record.version,
                "repository": record.repository,
                "repository_id": record.repository_id,
                "branches": list(record.branches),
                "paths": list(record.paths),
                "operations": list(record.operations),
                "owner_grant_id": record.owner_grant_id,
                "issued_at": record.issued_at,
                "expires_at": record.expires_at,
                "revoked": record.revoked,
            }
        )
    )


@dataclass(frozen=True, slots=True, repr=False)
class GitHubActuatorQualification:
    """One owner grant for the V1 modify actuator, scoped and expiring.

    ``branches`` and ``paths`` are *prefixes*: a plan qualifies when its
    branch starts with one of ``branches`` and every file path starts
    with one of ``paths``. ``operations`` lists the permitted patch
    operations (``ADD`` / ``MODIFY`` / ``DELETE``).
    """

    repository: str
    repository_id: int
    branches: tuple
    paths: tuple
    operations: tuple
    owner_grant_id: str
    issued_at: int
    expires_at: int
    revoked: bool = False
    decision_digest: str = ""
    schema: str = QUALIFICATION_SCHEMA
    version: int = QUALIFICATION_VERSION

    def __post_init__(self):
        # Shape only. Version and digest are *not* checked here: a record
        # with a wrong version or a mismatched digest must be constructible
        # (for example when loaded from storage) so that validation, not
        # construction, is what refuses it.
        require(
            type(self.schema) is str
            and type(self.version) is int
            and type(self.repository) is str
            and _REPOSITORY.fullmatch(self.repository) is not None
            and type(self.repository_id) is int
            and 1 <= self.repository_id <= 2**53,
            "GITHUB_QUALIFICATION_SCOPE_DENIED",
        )
        require(
            type(self.branches) is tuple
            and 1 <= len(self.branches) <= 8
            and all(
                type(prefix) is str
                and 1 <= len(prefix) <= 64
                and all(ord(c) >= 32 and ord(c) != 127 for c in prefix)
                for prefix in self.branches
            )
            and type(self.paths) is tuple
            and 1 <= len(self.paths) <= 8
            and all(
                type(prefix) is str
                and 1 <= len(prefix) <= 128
                and prefix.endswith("/")
                and all(ord(c) >= 32 and ord(c) != 127 for c in prefix)
                for prefix in self.paths
            )
            and type(self.operations) is tuple
            and 1 <= len(self.operations) <= 3
            and all(op in _OPERATIONS for op in self.operations),
            "GITHUB_QUALIFICATION_SCOPE_DENIED",
        )
        require(
            type(self.owner_grant_id) is str
            and _GRANT_ID.fullmatch(self.owner_grant_id) is not None
            and type(self.issued_at) is int
            and type(self.expires_at) is int
            and 1 <= self.issued_at < self.expires_at <= 253402300799
            and type(self.revoked) is bool
            and type(self.decision_digest) is str
            and (self.decision_digest == "" or _HEX64.fullmatch(self.decision_digest) is not None),
            "GITHUB_QUALIFICATION_BINDING_DENIED",
        )

    def to_dict(self):
        return {
            "schema": self.schema,
            "version": self.version,
            "repository": self.repository,
            "repository_id": self.repository_id,
            "branches": list(self.branches),
            "paths": list(self.paths),
            "operations": list(self.operations),
            "owner_grant_id": self.owner_grant_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "revoked": self.revoked,
            "decision_digest": self.decision_digest,
        }

    @classmethod
    def from_dict(cls, value):
        require(
            type(value) is dict
            and set(value)
            == {
                "schema",
                "version",
                "repository",
                "repository_id",
                "branches",
                "paths",
                "operations",
                "owner_grant_id",
                "issued_at",
                "expires_at",
                "revoked",
                "decision_digest",
            },
            "GITHUB_QUALIFICATION_RECORD_DENIED",
        )
        try:
            require(
                type(value["branches"]) is list
                and type(value["paths"]) is list
                and type(value["operations"]) is list,
                "GITHUB_QUALIFICATION_RECORD_DENIED",
            )
            return cls(
                repository=value["repository"],
                repository_id=value["repository_id"],
                branches=tuple(value["branches"]),
                paths=tuple(value["paths"]),
                operations=tuple(value["operations"]),
                owner_grant_id=value["owner_grant_id"],
                issued_at=value["issued_at"],
                expires_at=value["expires_at"],
                revoked=value["revoked"],
                decision_digest=value["decision_digest"],
                schema=value["schema"],
                version=value["version"],
            )
        except (TypeError, ValueError):
            raise ValueError("GITHUB_QUALIFICATION_RECORD_DENIED") from None


def issue_qualification(
    *,
    repository,
    repository_id,
    branches,
    paths,
    operations,
    owner_grant_id,
    issued_at,
    expires_at,
):
    """Owner-issued creation of a qualification record. The only issuer.

    The caller is the owner (or owner tooling): it supplies the grant id,
    the exact scope and the validity window. The decision digest is
    computed here, over the record as issued; nothing else in the codebase
    may mint a valid digest.
    """
    record = GitHubActuatorQualification(
        repository=repository,
        repository_id=repository_id,
        branches=tuple(sorted(set(branches))),
        paths=tuple(sorted(set(paths))),
        operations=tuple(sorted(set(operations))),
        owner_grant_id=owner_grant_id,
        issued_at=issued_at,
        expires_at=expires_at,
        revoked=False,
        decision_digest="",
        schema=QUALIFICATION_SCHEMA,
        version=QUALIFICATION_VERSION,
    )
    return replace(record, decision_digest=_decision_digest(record))


def revoke_qualification(record):
    """Return a revoked copy of ``record`` with a recomputed digest.

    The input record is unchanged (frozen). A revoked record never
    qualifies, even inside its original validity window. Revoking an
    already revoked record returns it unchanged.
    """
    require(
        type(record) is GitHubActuatorQualification, QUALIFICATION_REQUIRED
    )
    if record.revoked:
        return record
    revoked = replace(record, revoked=True)
    return replace(revoked, decision_digest=_decision_digest(revoked))


def validate_qualification(
    record,
    *,
    repository,
    repository_id,
    branch,
    paths,
    operations,
    now=None,
):
    """Pure check: does ``record`` qualify this exact scope right now?

    Checks, in order: exact record type, schema, version, not revoked,
    decision digest, validity window (``issued_at <= now < expires_at``),
    repository binding, branch prefix, every path prefix, every
    operation. Any failure -- including a malformed argument -- is
    ``False``; this function never raises and never grants.
    """
    try:
        if type(record) is not GitHubActuatorQualification:
            return False
        if record.schema != QUALIFICATION_SCHEMA:
            return False
        if record.version != QUALIFICATION_VERSION:
            return False
        if record.revoked:
            return False
        if record.decision_digest != _decision_digest(record):
            return False
        if now is None:
            now = int(time.time())
        elif isinstance(now, datetime):
            now = int(now.timestamp())
        if type(now) is not int:
            return False
        if not record.issued_at <= now < record.expires_at:
            return False
        if record.repository != repository or record.repository_id != repository_id:
            return False
        if type(branch) is not str or not any(
            branch.startswith(prefix) for prefix in record.branches
        ):
            return False
        paths = tuple(paths)
        operations = tuple(operations)
        if not all(
            type(path) is str
            and any(path.startswith(prefix) for prefix in record.paths)
            for path in paths
        ):
            return False
        if not all(op in record.operations for op in operations):
            return False
        return True
    except (AttributeError, TypeError, ValueError):
        return False


def require_qualified_plan(
    qualification,
    *,
    repository,
    repository_id,
    branch,
    paths,
    operations,
    now=None,
):
    """Raise ``VERSIONED_MODIFY_ACTUATOR_QUALIFICATION`` unless qualified.

    This is the single check every HELD gate calls. ``None`` (or any
    invalid record) fails exactly like the gates failed before this
    module existed.
    """
    require(
        validate_qualification(
            qualification,
            repository=repository,
            repository_id=repository_id,
            branch=branch,
            paths=paths,
            operations=operations,
            now=now,
        ),
        QUALIFICATION_REQUIRED,
    )


def require_qualified_pdf_plan(qualification, plan, *, now=None):
    """Validate a qualification against a ``PdfArtifactPlan``'s exact scope.

    Duck-typed on purpose, like :func:`require_qualified_selected_plan`:
    this module must not import the plan class (``runtime.mission.git_publish``
    imports this module). A PDF artifact is always a single ADD under
    ``agent-demo/`` on a fresh ``aioa/pdf-<operation_id>`` branch: the plan
    is create-only (``GitTreeSnapshot.add_files`` refuses a path that already
    exists in the base tree), so ``MODIFY`` / ``DELETE`` never qualify here.
    Any shape mismatch fails closed with the qualification code.
    """
    try:
        scope = {
            "repository": plan.repository,
            "repository_id": plan.repository_id,
            "branch": plan.branch,
            "paths": (plan.pdf.path,),
            "operations": ("ADD",),
        }
    except (AttributeError, TypeError):
        scope = None
    require(
        scope is not None
        and validate_qualification(qualification, now=now, **scope),
        QUALIFICATION_REQUIRED,
    )


def require_qualified_selected_plan(qualification, plan, *, now=None):
    """Validate a qualification against a ``SelectedGitPlan``'s exact scope.

    Duck-typed on purpose: this module must not import the plan class
    (``runtime.mission.git_publish`` imports this module). Any shape
    mismatch fails closed with the qualification code.
    """
    try:
        scope = {
            "repository": plan.repository,
            "repository_id": plan.repository_id,
            "branch": plan.branch,
            "paths": tuple(plan.files),
            "operations": tuple(
                change.operation for change in plan.patch.patchset.files
            ),
        }
    except (AttributeError, TypeError):
        scope = None
    require(
        scope is not None
        and validate_qualification(qualification, now=now, **scope),
        QUALIFICATION_REQUIRED,
    )
