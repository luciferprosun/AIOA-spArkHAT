"""Legacy GitHub scope records and the fail-closed owner authority gate.

The v1 digest detects accidental changes to stored metadata. Anyone can
recompute it. It carries no authority at the conversion, warrant, dispatch,
credential or transport boundary.

The existing ApprovalKeyChallenge proves possession of a submitted key.
ExactReview and the Guardian snapshot verifier currently support fixtures.
Production requires independently enrolled owner key provenance and a
Guardian transaction that binds and consumes the exact review once.
"""

import re
import time
from dataclasses import dataclass, replace
from datetime import datetime

from runtime.mission.git_recipe import canonical, require, sha256

QUALIFICATION_SCHEMA = "aioa.github-actuator-qualification.v1"
QUALIFICATION_VERSION = 1
TRUSTED_ACTION_SCHEMA = "aioa.trusted-action-admission.v2"
QUALIFICATION_REQUIRED = "VERSIONED_MODIFY_ACTUATOR_QUALIFICATION"
OWNER_AUTHORITY_MISSING = "GITHUB_OWNER_KEY_AND_EXACT_REVIEW_CONSUMPTION_UNBOUND"

_OPERATIONS = ("ADD", "MODIFY", "DELETE")
_REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
_GRANT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_HEX64 = re.compile(r"[a-f0-9]{64}")
_HEX32 = re.compile(r"[a-f0-9]{32}")


@dataclass(frozen=True, slots=True, repr=False)
class TrustedActionReview:
    """Signed review terms. Verification evidence alone carries no dispatch authority."""

    capability: str
    operation_id: str
    protected_review: object

    def __post_init__(self):
        from runtime.mobile_gateway.owner_delegation import OperationClass, ProtectedFixtureReview

        classes = {
            "github": OperationClass.GITHUB_COLLABORATION,
            "browser": OperationClass.BROWSER_TOOL_FIXTURE,
        }
        require(type(self.capability) is str and self.capability in classes
                and type(self.operation_id) is str and _HEX32.fullmatch(self.operation_id)
                and type(self.protected_review) is ProtectedFixtureReview
                and self.protected_review.review.operation_class is classes[self.capability],
                QUALIFICATION_REQUIRED)

    def payload(self):
        return {
            "schema": TRUSTED_ACTION_SCHEMA,
            "capability": self.capability,
            "operation_id": self.operation_id,
            "exact_review": self.protected_review.payload(),
        }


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
    """Legacy scope metadata for the V1 modify actuator.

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
    """Build legacy scope metadata for inspection and compatibility."""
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


def qualification_scope_matches(
    record,
    *,
    repository,
    repository_id,
    branch,
    paths,
    operations,
    now=None,
):
    """Check legacy metadata consistency for the supplied scope.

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
        if not paths or len(paths) != len(operations):
            return False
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
    """Hold the actuator until Core can consume a trusted exact owner review."""
    require_owner_actuator_authority()


def require_owner_actuator_authority():
    """Fail closed while production owner enrollment and consumption are unbound."""
    raise ValueError(QUALIFICATION_REQUIRED)


def require_qualified_pdf_plan(qualification, plan, *, now=None):
    """Check owner authority for the standalone PDF actuator."""
    require_owner_actuator_authority()


def require_qualified_selected_plan(qualification, plan, *, now=None):
    """Check owner authority for the selected patch actuator."""
    require_owner_actuator_authority()
