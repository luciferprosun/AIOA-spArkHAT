"""Core-owned local authority normalization.

Only the admitted Core CLI/HTTP composition calls ``local_operator``. Domain
services receive its sealed, single-purpose principal, never an operator flag.
The host can also install a bounded READ/PROPOSE registration for local TEST
guests against this same Core and seal.
The seal is process-local: it authenticates this boundary's immutable decision,
and is neither a reusable session token nor a new credential store.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import PurePosixPath
from threading import RLock
from typing import Callable


class AdmissionError(ValueError):
    """A fixed, transport-safe denial with no caller data."""

    def __init__(self) -> None:
        super().__init__("CORE_ADMISSION_DENIED")


class Capability(str, Enum):
    READ = "read"
    CANDIDATE = "candidate"
    PROPOSE = "propose"
    VALIDATE = "validate"
    OWNER_APPROVAL = "owner_approval"
    COMMIT = "commit"
    ACTIVATE = "activate"
    MANAGE = "manage"
    REVIEW = "review"
    EVIDENCE_CAPTURE = "evidence_capture"
    MIGRATE = "migrate"


class CoreActor(str, Enum):
    OWNER_HUMAN = "owner_human"
    HUMAN_REVIEWER = "human_reviewer"
    COMMIT_SERVICE = "commit_service"
    CRITIC = "critic"
    TEST_GUEST = "test_guest"


TEST_GUEST_HAT = "research"
TEST_GUEST_MODEL = "fixture/synthetic"
TEST_GUEST_SLOT = "alpha-read"
TEST_GUEST_LIFETIME_SECONDS = 1800
MAX_TEST_GUESTS = 32
_TEST_GUEST_CAPABILITIES = frozenset({Capability.READ, Capability.PROPOSE})


def _identity(value: str) -> None:
    if (
        type(value) is not str
        or not value.strip()
        or len(value) > 256
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise AdmissionError()


def _utc(value: datetime) -> datetime:
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise AdmissionError()
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True, repr=False)
class OwnerScope:
    tenant_id: str
    owner_id: str
    space_id: str
    slot_id: str

    def __post_init__(self) -> None:
        for value in (self.tenant_id, self.owner_id, self.space_id, self.slot_id):
            _identity(value)

    def binding(self) -> tuple[str, str, str, str]:
        return self.tenant_id, self.owner_id, self.space_id, self.slot_id


class DeploymentStoreMode(Enum):
    NEW_ONLY = "NEW_ONLY"
    EXISTING_ONLY = "EXISTING_ONLY"


@dataclass(frozen=True, slots=True, repr=False)
class DeploymentStoreBinding:
    """Trusted local operator configuration, shared across Core restarts."""

    scope: OwnerScope
    deployment: str
    generation: str
    directory: str
    directory_identity: tuple[int, int]
    mode: DeploymentStoreMode = DeploymentStoreMode.EXISTING_ONLY
    filename: str = "core-records.sqlite3"
    format_version: int = 1

    def __post_init__(self) -> None:
        if (
            type(self.scope) is not OwnerScope
            or type(self.deployment) is not str
            or re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", self.deployment) is None
            or type(self.generation) is not str
            or re.fullmatch(r"[0-9a-f]{32}", self.generation) is None
            or type(self.directory) is not str
            or not self.directory.startswith("/")
            or self.directory.startswith("//")
            or any(ord(char) < 32 or ord(char) == 127 for char in self.directory)
            or self.directory == "/"
            or str(PurePosixPath(self.directory)) != self.directory
            or ".." in PurePosixPath(self.directory).parts
            or type(self.directory_identity) is not tuple
            or len(self.directory_identity) != 2
            or any(type(value) is not int or value <= 0 for value in self.directory_identity)
            or type(self.mode) is not DeploymentStoreMode
            or type(self.filename) is not str
            or self.filename != "core-records.sqlite3"
            or type(self.format_version) is not int
            or self.format_version != 1
        ):
            raise AdmissionError()


@dataclass(frozen=True, slots=True, repr=False)
class LocalOwnerAssignment:
    """Explicit Core configuration, supplied by its operator, never from JSON/env."""

    scope: OwnerScope
    allowed_capabilities: frozenset[Capability]
    hat_ids: frozenset[str]
    model_binding_ids: frozenset[str]
    revision: int = 1
    operator_approved: bool = False
    hosted_multi_user: bool = False
    deployment_store: DeploymentStoreBinding | None = None

    def __post_init__(self) -> None:
        if type(self.scope) is not OwnerScope:
            raise AdmissionError()
        if self.operator_approved is not True or self.hosted_multi_user is not False:
            raise AdmissionError()
        if type(self.revision) is not int or self.revision < 1:
            raise AdmissionError()
        for name in ("allowed_capabilities", "hat_ids", "model_binding_ids"):
            values = getattr(self, name)
            if (
                not isinstance(values, (set, frozenset, tuple))
                or not 1 <= len(values) <= 128
            ):
                raise AdmissionError()
            object.__setattr__(self, name, frozenset(values))
        if any(type(value) is not Capability for value in self.allowed_capabilities):
            raise AdmissionError()
        for value in (*self.hat_ids, *self.model_binding_ids):
            _identity(value)
        store = self.deployment_store
        if store is not None and (
            type(store) is not DeploymentStoreBinding
            or store.scope != self.scope
            or Capability.MANAGE not in self.allowed_capabilities
            or Capability.READ not in self.allowed_capabilities
        ):
            raise AdmissionError()


@dataclass(frozen=True, slots=True, repr=False)
class CorePrincipal:
    scope: OwnerScope
    capability: Capability
    actor: CoreActor
    actor_session_id: str
    assignment_revision: int
    hat_ids: frozenset[str]
    model_binding_ids: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    _seal: bytes = field(default=b"", repr=False, compare=False)


@dataclass(frozen=True, slots=True, repr=False)
class _TestGuestAssignment:
    scope: OwnerScope
    expires_at: datetime


class CoreAdmission:
    """One Core composition owns this boundary and every principal it admits."""

    def __init__(
        self,
        assignment: LocalOwnerAssignment | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if assignment is not None and type(assignment) is not LocalOwnerAssignment:
            raise AdmissionError()
        self._assignment = assignment
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._seal_key = secrets.token_bytes(32)
        self._session = secrets.token_hex(32)
        self._closed = False
        self._guest_lock = RLock()
        self._guest_registrar = None
        self._test_guests: dict[str, _TestGuestAssignment] = {}

    @property
    def configured(self) -> bool:
        return self._assignment is not None and not self._closed

    @property
    def has_deployment_store(self) -> bool:
        return self._assignment is not None and self._assignment.deployment_store is not None

    def require_deployment_store(self, principal: CorePrincipal) -> DeploymentStoreBinding:
        self.require(principal, Capability.MANAGE)
        if not self.has_deployment_store or principal.actor is not CoreActor.OWNER_HUMAN:
            raise AdmissionError()
        return self._assignment.deployment_store

    def _signature(self, principal: CorePrincipal) -> bytes:
        body = [
            list(principal.scope.binding()),
            principal.capability.value,
            principal.actor.value,
            principal.actor_session_id,
            principal.assignment_revision,
            sorted(principal.hat_ids),
            sorted(principal.model_binding_ids),
            principal.issued_at.isoformat(),
            principal.expires_at.isoformat(),
        ]
        return hmac.digest(
            self._seal_key,
            json.dumps(body, separators=(",", ":")).encode(),
            hashlib.sha256,
        )

    def local_operator(self, capability: Capability) -> CorePrincipal:
        """Called after the existing Core transport has admitted its local operator."""
        actor = CoreActor.OWNER_HUMAN
        if capability in (Capability.COMMIT, Capability.ACTIVATE):
            actor = CoreActor.COMMIT_SERVICE
        elif capability is Capability.REVIEW:
            actor = CoreActor.HUMAN_REVIEWER
        return self._issue(capability, actor)

    def critic_candidate(self) -> CorePrincipal:
        """Core's Critic adapter obtains candidate purpose only, never owner approval."""
        return self._issue(Capability.CANDIDATE, CoreActor.CRITIC)

    def remaining_seconds(self, principal: CorePrincipal, capability: Capability, *, scope: OwnerScope) -> float:
        self.require(principal, capability, scope=scope)
        return max(0.0, (principal.expires_at - _utc(self._clock())).total_seconds())

    def _issue(self, capability: Capability, actor: CoreActor) -> CorePrincipal:
        assignment = self._assignment
        if (
            self._closed
            or assignment is None
            or type(capability) is not Capability
            or capability not in assignment.allowed_capabilities
        ):
            raise AdmissionError()
        stamp = _utc(self._clock())
        principal = CorePrincipal(
            assignment.scope,
            capability,
            actor,
            self._session,
            assignment.revision,
            assignment.hat_ids,
            assignment.model_binding_ids,
            stamp,
            stamp + timedelta(minutes=5),
        )
        object.__setattr__(principal, "_seal", self._signature(principal))
        return principal

    def bind_test_guest_enrollment(self, owner: CorePrincipal) -> object:
        """Bind one trusted registrar during operator-approved TEST composition."""
        with self._guest_lock:
            self.require(owner, Capability.OWNER_APPROVAL)
            if (
                self._guest_registrar is not None
                or owner.model_binding_ids != frozenset({TEST_GUEST_MODEL})
                or TEST_GUEST_HAT not in owner.hat_ids
            ):
                raise AdmissionError()
            self._guest_registrar = object()
            return self._guest_registrar

    def enroll_test_guest(self, registrar: object, session_id: str, scope: OwnerScope) -> None:
        """Activate a host-enrolled scope using the private registrar, once per epoch."""
        with self._guest_lock:
            if (
                not self.configured
                or registrar is None
                or registrar is not self._guest_registrar
                or type(scope) is not OwnerScope
                or scope.slot_id != TEST_GUEST_SLOT
                or scope == self._assignment.scope
                or type(session_id) is not str
                or len(session_id) != 64
                or any(char not in "0123456789abcdef" for char in session_id)
            ):
                raise AdmissionError()
            stamp = _utc(self._clock())
            self._test_guests = {
                key: value for key, value in self._test_guests.items() if stamp < value.expires_at
            }
            if (
                session_id in self._test_guests
                or len(self._test_guests) >= MAX_TEST_GUESTS
                or any(assignment.scope == scope for assignment in self._test_guests.values())
            ):
                raise AdmissionError()
            self._test_guests[session_id] = _TestGuestAssignment(
                scope=scope, expires_at=stamp + timedelta(seconds=TEST_GUEST_LIFETIME_SECONDS)
            )

    def test_guest(self, session_id: str, capability: Capability) -> CorePrincipal:
        """Issue the narrow purpose for a previously admitted internal guest ID."""
        with self._guest_lock:
            if (
                not self.configured
                or type(session_id) is not str
                or type(capability) is not Capability
                or capability not in _TEST_GUEST_CAPABILITIES
            ):
                raise AdmissionError()
            assignment = self._test_guests.get(session_id)
            stamp = _utc(self._clock())
            if assignment is None or stamp >= assignment.expires_at:
                raise AdmissionError()
            principal = CorePrincipal(
                assignment.scope,
                capability,
                CoreActor.TEST_GUEST,
                session_id,
                self._assignment.revision,
                frozenset({TEST_GUEST_HAT}),
                frozenset({TEST_GUEST_MODEL}),
                stamp,
                min(stamp + timedelta(minutes=5), assignment.expires_at),
            )
            object.__setattr__(principal, "_seal", self._signature(principal))
            return principal

    def close_test_guest_enrollment(self, registrar: object) -> None:
        with self._guest_lock:
            if registrar is None or registrar is not self._guest_registrar:
                raise AdmissionError()
            self._test_guests.clear()
            self._guest_registrar = None

    def _require_test_guest(
        self, principal: CorePrincipal, capability: Capability, scope: OwnerScope | None
    ) -> OwnerScope:
        with self._guest_lock:
            assignment = self._test_guests.get(principal.actor_session_id)
            if (
                not self.configured
                or assignment is None
                or type(scope) is not OwnerScope
                or type(capability) is not Capability
                or capability not in _TEST_GUEST_CAPABILITIES
                or principal.capability is not capability
                or principal.scope != assignment.scope
                or principal.scope != scope
                or principal.assignment_revision != self._assignment.revision
                or principal.hat_ids != frozenset({TEST_GUEST_HAT})
                or principal.model_binding_ids != frozenset({TEST_GUEST_MODEL})
                or not principal.issued_at <= _utc(self._clock()) < principal.expires_at <= assignment.expires_at
                or not hmac.compare_digest(principal._seal, self._signature(principal))
            ):
                raise AdmissionError()
            return principal.scope

    def require(
        self,
        principal: CorePrincipal,
        capability: Capability,
        *,
        scope: OwnerScope | None = None,
    ) -> OwnerScope:
        try:
            if type(principal) is CorePrincipal and principal.actor is CoreActor.TEST_GUEST:
                return self._require_test_guest(principal, capability, scope)
            assignment = self._assignment
            if (
                self._closed
                or assignment is None
                or type(principal) is not CorePrincipal
                or type(capability) is not Capability
                or principal.capability is not capability
                or principal.scope != assignment.scope
                or (scope is not None and principal.scope != scope)
                or principal.assignment_revision != assignment.revision
                or principal.actor_session_id != self._session
                or principal.hat_ids != assignment.hat_ids
                or principal.model_binding_ids != assignment.model_binding_ids
                or capability not in assignment.allowed_capabilities
                or not principal.issued_at <= _utc(self._clock()) < principal.expires_at
                or not hmac.compare_digest(principal._seal, self._signature(principal))
            ):
                raise AdmissionError()
            if (
                capability is Capability.OWNER_APPROVAL
                and principal.actor is not CoreActor.OWNER_HUMAN
            ):
                raise AdmissionError()
            if (
                principal.actor is CoreActor.CRITIC
                and capability is not Capability.CANDIDATE
            ):
                raise AdmissionError()
            return principal.scope
        except (AttributeError, TypeError, ValueError, OverflowError) as error:
            raise AdmissionError() from error

    def close(self) -> None:
        gate = getattr(self, "execution_gate", None)
        if gate is None:
            self._close_under_execution_gate()
            return
        with gate.hold():
            self._close_under_execution_gate()

    def _close_under_execution_gate(self) -> None:
        with self._guest_lock:
            self._closed = True
            self._seal_key = b""
            self._test_guests.clear()
            self._guest_registrar = None
