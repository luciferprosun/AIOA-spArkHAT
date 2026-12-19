"""Offline owner delegation and read-only Guardian fixture verification."""

from dataclasses import dataclass, replace
from enum import Enum

from runtime.memory_patch.contracts.serialization import canonical_sha256

from .wire import HEX32, HEX64, SHA40, MobileError, digest, public_key, unbase64, verify

REVIEW_SCHEMA = 'aioa.mobile.exact-operation-review.v1'
PROTECTED_REVIEW_SCHEMA = 'aioa.mobile.exact-operation-review.v2'
ENROLLMENT_SCHEMA = 'aioa.mobile.approval-key-enrollment-proof.v1'
_MAX_INT = 9007199254740991  # Canonical wire integers must also be exact on JavaScript.
_MAX_REVIEW_SECONDS = 60


def _require(condition):
    if not condition:
        raise MobileError(403)


def _hex(value, pattern=HEX64):
    _require(type(value) is str and pattern.fullmatch(value) is not None)


def _uint(*values, minimum=0):
    _require(all(type(value) is int and minimum <= value <= _MAX_INT for value in values))


class OperationClass(str, Enum):
    GITHUB_COLLABORATION = 'GITHUB_COLLABORATION_WRITE_V1'
    BROWSER_TOOL_FIXTURE = 'SPARK_BROWSER_TOOL_FIXTURE_V1'


@dataclass(frozen=True, slots=True)
class ApprovalBinding:
    owner_scope_digest: str
    host_id: str
    device_id: str
    approval_spki: str
    transport_spki: str
    source_sha: str
    capsule_digest: str
    core_instance: str
    admission_generation: int
    epoch: int

    def __post_init__(self):
        for value in (self.owner_scope_digest, self.host_id, self.device_id, self.capsule_digest, self.core_instance):
            _hex(value)
        _hex(self.source_sha, SHA40)
        _uint(self.admission_generation, self.epoch, minimum=1)
        public_key(self.approval_spki)
        public_key(self.transport_spki)
        _require(self.approval_spki != self.transport_spki
                 and self.device_id == digest(unbase64(self.transport_spki)))

    def review_fields(self):
        return {
            'owner_scope_digest': self.owner_scope_digest,
            'host_id': self.host_id,
            'device_id': self.device_id,
            'approval_key_digest': digest(unbase64(self.approval_spki)),
            'source_sha': self.source_sha,
            'capsule_digest': self.capsule_digest,
            'core_instance': self.core_instance,
            'admission_generation': self.admission_generation,
            'epoch': self.epoch,
        }


@dataclass(frozen=True, slots=True)
class Delegation:
    grant_id: str
    binding: ApprovalBinding
    operation_classes: tuple[OperationClass, ...]
    target_digest: str
    max_money_nano: int
    max_risk_units: int
    issued_at: int
    expires_at: int
    revoked: bool = False

    def __post_init__(self):
        _hex(self.grant_id, HEX32)
        _hex(self.target_digest)
        _uint(self.max_money_nano, self.max_risk_units, self.issued_at, self.expires_at)
        _require(type(self.binding) is ApprovalBinding and type(self.revoked) is bool
                 and self.issued_at < self.expires_at
                 and type(self.operation_classes) is tuple
                 and 1 <= len(self.operation_classes) <= len(OperationClass)
                 and all(type(value) is OperationClass for value in self.operation_classes)
                 and len(set(self.operation_classes)) == len(self.operation_classes))


@dataclass(frozen=True, slots=True)
class ExactReview:
    grant_id: str
    binding: ApprovalBinding
    session_id: str
    warrant_digest: str
    operation_class: OperationClass
    target_digest: str
    operation_digest: str
    money_nano: int
    risk_units: int
    nonce: str
    issued_at: int
    expires_at: int

    def __post_init__(self):
        for value in (self.grant_id, self.session_id, self.nonce):
            _hex(value, HEX32)
        for value in (self.warrant_digest, self.target_digest, self.operation_digest):
            _hex(value)
        _uint(self.money_nano, self.risk_units, self.issued_at, self.expires_at)
        _require(type(self.binding) is ApprovalBinding and type(self.operation_class) is OperationClass
                 and 0 < self.expires_at - self.issued_at <= _MAX_REVIEW_SECONDS)

    def payload(self):
        return {
            'schema': REVIEW_SCHEMA,
            **self.binding.review_fields(),
            'grant_id': self.grant_id,
            'session_id': self.session_id,
            'warrant_digest': self.warrant_digest,
            'operation_class': self.operation_class.value,
            'target_digest': self.target_digest,
            'operation_digest': self.operation_digest,
            'money_nano': self.money_nano,
            'risk_units': self.risk_units,
            'nonce': self.nonce,
            'issued_at': self.issued_at,
            'expires_at': self.expires_at,
        }


@dataclass(frozen=True, slots=True)
class LocalAdmissionFacts:
    """Fixture data for one local admission generation and a fresh clock observation."""

    binding: ApprovalBinding
    admitted_at: int
    expires_at: int
    clock_floor: int
    now: int
    stopped: bool = False
    enrollment_generation: int | None = None

    def __post_init__(self):
        _uint(self.admitted_at, self.expires_at, self.clock_floor, self.now)
        _require(type(self.binding) is ApprovalBinding and type(self.stopped) is bool)
        if self.enrollment_generation is not None:
            _uint(self.enrollment_generation, minimum=1)


@dataclass(frozen=True, slots=True)
class ReviewWindow:
    session_id: str
    warrant_digest: str
    session_expires_at: int
    warrant_expires_at: int

    def __post_init__(self):
        _hex(self.session_id, HEX32)
        _hex(self.warrant_digest)
        _uint(self.session_expires_at, self.warrant_expires_at)


def _review_expiry(grant, expected, local, window):
    _require(type(grant) is Delegation and type(expected) is ExactReview
             and type(local) is LocalAdmissionFacts and type(window) is ReviewWindow)
    expiry = min(local.expires_at, grant.expires_at, window.session_expires_at,
                 expected.expires_at, window.warrant_expires_at)
    _require(not (grant.revoked or local.stopped)
             and grant.binding == expected.binding == local.binding
             and expected.grant_id == grant.grant_id
             and expected.operation_class in grant.operation_classes
             and expected.target_digest == grant.target_digest
             and expected.money_nano <= grant.max_money_nano
             and expected.risk_units <= grant.max_risk_units
             and expected.session_id == window.session_id
             and expected.warrant_digest == window.warrant_digest
             and 0 < local.expires_at - local.admitted_at <= 3600
             and local.admitted_at <= grant.issued_at <= expected.issued_at <= local.now < expiry
             and grant.expires_at <= local.expires_at
             and local.clock_floor <= local.now)
    return expiry


def verify_fixture_review(
    grant: Delegation, expected: ExactReview, local: LocalAdmissionFacts | None,
    window: ReviewWindow, signature: str,
) -> int:
    """Return a fixture expiry only after verifying the independently built exact review."""
    expiry = _review_expiry(grant, expected, local, window)
    verify(grant.binding.approval_spki, signature, expected.payload())
    return expiry


@dataclass(frozen=True, slots=True)
class ApprovalKeyChallenge:
    """Exact statement for proof of possession during a future local enrollment."""

    binding: ApprovalBinding
    enrollment_generation: int
    session_id: str
    nonce: str
    issued_at: int
    expires_at: int

    def __post_init__(self):
        _require(type(self.binding) is ApprovalBinding)
        _hex(self.session_id, HEX32)
        _hex(self.nonce)
        _uint(self.enrollment_generation, minimum=1)
        _uint(self.issued_at, self.expires_at)
        _require(0 < self.expires_at - self.issued_at <= _MAX_REVIEW_SECONDS)

    def payload(self):
        return {
            'schema': ENROLLMENT_SCHEMA,
            **self.binding.review_fields(),
            'enrollment_generation': self.enrollment_generation,
            'session_id': self.session_id,
            'nonce': self.nonce,
            'issued_at': self.issued_at,
            'expires_at': self.expires_at,
        }


class EnrollmentStatus(str, Enum):
    HELD_KEY_PROVENANCE_UNAVAILABLE = 'HELD_KEY_PROVENANCE_UNAVAILABLE'


def verify_enrollment_proof(
    expected: ApprovalKeyChallenge, signature: str, *, now: int,
) -> EnrollmentStatus:
    """Check possession only. No host verifier currently establishes provenance."""
    _require(type(expected) is ApprovalKeyChallenge)
    _uint(now)
    _require(expected.issued_at <= now < expected.expires_at)
    verify(expected.binding.approval_spki, signature, expected.payload())
    return EnrollmentStatus.HELD_KEY_PROVENANCE_UNAVAILABLE


@dataclass(frozen=True, slots=True)
class ProtectedFixtureReview:
    review: ExactReview
    enrollment_generation: int
    grant_digest: str

    def __post_init__(self):
        _require(type(self.review) is ExactReview)
        _uint(self.enrollment_generation, minimum=1)
        _hex(self.grant_digest)

    def payload(self):
        return {
            'schema': PROTECTED_REVIEW_SCHEMA,
            'review': self.review.payload(),
            'enrollment_generation': self.enrollment_generation,
            'grant_digest': self.grant_digest,
        }


@dataclass(frozen=True, slots=True)
class ProtectedFixtureVerification:
    """Observation of one snapshot, with no receipt or authority to dispatch."""

    review_digest: str
    observed_at: int
    expires_at: int


def verify_protected_collaboration_fixture(
    journal, principal, plan, warrant, grant: Delegation, expected: ProtectedFixtureReview,
    local: LocalAdmissionFacts, window: ReviewWindow, signature: str, *, action_review=None,
) -> ProtectedFixtureVerification:
    """Verify one fixture review inside a Guardian snapshot with zero writes.

    Synthetic transport and admission inputs belong only to the non-Native
    protected fixture. Managed Native enrollment and consumption remain held.
    """
    from lab.archaioa.warrant import EffectWarrant
    from runtime.core_admission import Capability
    from runtime.mcp_bridge.github_collaboration import CollaborationPlan
    from runtime.memory_patch.persistence.ports import RecordKind, TransactionContext
    from runtime.mission.github_collaboration import FIXTURE_MODEL, _dependencies, _operation
    from runtime.mission.governor import ReservationRequest
    from runtime.mission.github_qualification import TrustedActionReview
    from runtime.mission.intent import INTENT_KINDS, CoreIntentJournal

    _require(type(journal) is CoreIntentJournal and type(plan) is CollaborationPlan
             and type(warrant) is EffectWarrant and type(expected) is ProtectedFixtureReview
             and type(local) is LocalAdmissionFacts and type(window) is ReviewWindow
             and type(grant) is Delegation)
    ledger, governor = journal.ledger, journal.governor
    ledger.core.require(principal, Capability.OWNER_APPROVAL, scope=ledger.scope)
    binding = ledger.runner._factory._guardian_binding
    _require(binding is not None and not binding.managed and binding.route is None
             and binding.ledger is ledger and binding.governor is governor)
    review = expected.review
    if action_review is not None:
        _require(type(action_review) is TrustedActionReview and action_review.capability == 'github'
                 and action_review.operation_id == plan.operation_id
                 and action_review.protected_review == expected)
    signed_terms = expected.payload() if action_review is None else action_review.payload()
    operation = _operation(plan, principal.actor_session_id, warrant.lease_epoch)
    operation_digest = canonical_sha256(operation)
    _require(review.binding.core_instance == principal.actor_session_id
             and review.binding.owner_scope_digest == canonical_sha256(ledger.scope)
             and review.binding.epoch == warrant.lease_epoch
             and 'sha256:' + review.warrant_digest == warrant.digest()
             and review.operation_class.value == warrant.operation_class == operation['operation_class']
             and review.operation_digest == operation_digest
             and warrant.operation_hash == 'sha256:' + operation_digest
             and warrant.target_fingerprint == 'sha256:' + review.target_digest == operation['target_fingerprint']
             and warrant.expected_target_revision == operation['expected_target_revision']
             and warrant.decision_dependency_root == _dependencies(plan)
             and warrant.money_reservation_id == 'NONE'
             and warrant.authority_scope.monetary_ceiling.currency == 'USD'
             and (review.money_nano, review.risk_units) == (0, 1)
             and expected.enrollment_generation == local.enrollment_generation
             and expected.grant_digest == canonical_sha256(grant))
    reservation = ReservationRequest(warrant.risk_reservation_id, warrant.task_id, 'github',
                                     FIXTURE_MODEL, operation_digest, 0, 1)

    def observe(tx):
        attempt = tx._adapter._guardian
        _require(attempt is not None and attempt.binding is binding and not attempt.writable)
        ledger.require_active_in_transaction(tx, warrant)
        state = governor._load(tx)
        now = governor._now()
        governor._clock(state, now)
        governor._epoch(state, warrant.lease_epoch)
        _, intent = journal._load(tx, warrant)
        rows = tx.scan(RecordKind.OPERATION, limit=1024)
        _require(local.now <= now and not state['kill'] and intent is None and len(rows) < 1024
                 and not any(item['state'] == 'UNKNOWN' for item in state['reservations'].values())
                 and not any(row.payload.get('schema') in INTENT_KINDS
                             and row.payload.get('resolution') is None for row in rows)
                 and reservation.request_id not in state['reservations'])
        # _load gives this view its own decoded snapshot. Test capacity on
        # that copy without writing a reservation or consuming the warrant.
        governor._reserve_state(state, reservation, warrant.lease_epoch, now)
        expiry = _review_expiry(
            grant, review, replace(local, now=now),
            replace(window, warrant_expires_at=min(window.warrant_expires_at,
                                                   int(warrant.expires_at.timestamp()))),
        )
        verify(grant.binding.approval_spki, signature, signed_terms)
        return ProtectedFixtureVerification(canonical_sha256(signed_terms), now, expiry)

    return ledger.runner.run(TransactionContext(principal, Capability.OWNER_APPROVAL), observe)
