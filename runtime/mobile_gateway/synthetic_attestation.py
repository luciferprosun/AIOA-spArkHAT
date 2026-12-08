"""Disconnected attestation contracts. The synthetic profile cannot enroll a device."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from secrets import token_hex

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import SignatureAlgorithmOID

from .owner_delegation import (
    ApprovalBinding, ApprovalKeyChallenge, _hex, _require, _uint,
)
from .wire import (
    HEX32, SHA40, Identity, MobileError, canonical, digest, public_key, unbase64, verify,
)

# Documentation PEN. Real Android Key Attestation has a different extension and encoding.
SYNTHETIC_OID = x509.ObjectIdentifier('1.3.6.1.4.1.32473.5')
CHALLENGE_SCHEMA = 'aioa.mobile.approval-attestation-challenge.v1'
STATUS_SCHEMA = 'aioa.mobile.synthetic-attestation-status.v1'
_MAX_DER_BYTES = 4096
_MAX_TIME = 253402300799  # Last UTC second representable by datetime.


class SyntheticAttestationResult(str, Enum):
    SYNTHETIC_ATTESTATION_VERIFIED = 'SYNTHETIC_ATTESTATION_VERIFIED'


@dataclass(frozen=True, slots=True)
class AttestationScope:
    host_id: str
    owner_scope_digest: str
    device_id: str
    session_id: str
    session_revision: int
    source_sha: str
    capsule_digest: str
    core_instance: str
    admission_revision: int
    admission_generation: int
    composition_digest: str
    fence_revision: int
    epoch: int
    enrollment_generation: int
    admission_expires_at: int
    session_expires_at: int
    tls_expires_at: int

    def __post_init__(self):
        for value in (self.host_id, self.owner_scope_digest, self.device_id, self.capsule_digest,
                      self.core_instance, self.composition_digest):
            _hex(value)
        _hex(self.session_id, HEX32)
        _hex(self.source_sha, SHA40)
        _uint(self.session_revision, self.admission_revision, self.admission_generation,
              self.epoch, self.enrollment_generation, minimum=1)
        _uint(self.fence_revision, self.admission_expires_at, self.session_expires_at, self.tls_expires_at)

    def deadline(self):
        return min(self.admission_expires_at, self.session_expires_at, self.tls_expires_at)


@dataclass(frozen=True, slots=True)
class PreKeyChallenge:
    scope: AttestationScope
    request_id: str
    nonce: str
    issued_at: int
    expires_at: int

    def __post_init__(self):
        _require(type(self.scope) is AttestationScope)
        _hex(self.request_id, HEX32)
        _hex(self.nonce)
        _uint(self.issued_at, self.expires_at)
        _require(0 < self.expires_at - self.issued_at <= 60 and self.expires_at <= self.scope.deadline())

    def payload(self):
        return {
            'schema': CHALLENGE_SCHEMA, 'scope': asdict(self.scope), 'request_id': self.request_id,
            'nonce': self.nonce, 'issued_at': self.issued_at, 'expires_at': self.expires_at,
        }

    def attestation_nonce(self):
        return digest(canonical(self.payload()))


def issue_fixture_challenge(host: Identity, scope: AttestationScope, *, now: int, clock_floor: int):
    """Sign a pre-key statement for the supplied offline scope, without storing it."""
    _require(type(host) is Identity and type(scope) is AttestationScope and host.audience == scope.host_id)
    _uint(now, clock_floor)
    _require(clock_floor <= now <= _MAX_TIME)
    challenge = PreKeyChallenge(scope, token_hex(16), token_hex(32), now, min(now + 60, scope.deadline()))
    return challenge, host.sign(challenge.payload())


@dataclass(frozen=True, slots=True)
class SyntheticAttestationPolicy:
    """Independent fixture pins, supplied by the verifier side of the test."""

    root_der: bytes
    status_signer_spki: str
    status_digest: str
    package: str
    signer_digest: str

    def __post_init__(self):
        _require(type(self.root_der) is bytes and 0 < len(self.root_der) <= _MAX_DER_BYTES)
        _require(type(self.package) is str and 0 < len(self.package) <= 128 and self.package.isascii())
        _hex(self.signer_digest)
        _hex(self.status_digest)
        public_key(self.status_signer_spki)


@dataclass(frozen=True, slots=True)
class SyntheticIssuerStatus:
    root_digest: str
    leaf_digest: str
    serial: str
    observed_at: int
    expires_at: int
    revoked: bool

    def __post_init__(self):
        _hex(self.root_digest)
        _hex(self.leaf_digest)
        _require(type(self.serial) is str and 0 < len(self.serial) <= 40
                 and self.serial[0] != '0' and all(c in '0123456789abcdef' for c in self.serial))
        _uint(self.observed_at, self.expires_at)
        _require(type(self.revoked) is bool and 0 < self.expires_at - self.observed_at <= 60)

    def payload(self):
        return {'schema': STATUS_SCHEMA, **asdict(self)}


def _certificate(raw, *, now, ca):
    _require(type(raw) is bytes and 0 < len(raw) <= _MAX_DER_BYTES)
    cert = x509.load_der_x509_certificate(raw)
    _require(cert.public_bytes(serialization.Encoding.DER) == raw)
    key = cert.public_key()
    _require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
             and cert.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA256
             and cert.not_valid_before <= now < cert.not_valid_after)
    expected_oids = {x509.ExtensionOID.BASIC_CONSTRAINTS, x509.ExtensionOID.KEY_USAGE}
    if not ca:
        expected_oids.add(SYNTHETIC_OID)
    _require({ext.oid for ext in cert.extensions} == expected_oids and all(ext.critical for ext in cert.extensions))
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    _require(constraints == x509.BasicConstraints(ca, 0 if ca else None)
             and usage == x509.KeyUsage(not ca, False, False, False, False, ca, False, False, False))
    return cert


def verify_synthetic_attestation(
    challenge: PreKeyChallenge, host_signature: str, *, host_spki: str,
    scope: AttestationScope, binding: ApprovalBinding, possession_signature: str,
    leaf_der: bytes, policy: SyntheticAttestationPolicy, status: SyntheticIssuerStatus,
    status_signature: str, now: int, clock_floor: int,
) -> SyntheticAttestationResult:
    """Observe one exact synthetic fixture. No enrollment, consumption or authority result."""
    _require(type(challenge) is PreKeyChallenge and type(scope) is AttestationScope
             and type(binding) is ApprovalBinding and type(policy) is SyntheticAttestationPolicy
             and type(status) is SyntheticIssuerStatus)
    _uint(now, clock_floor)
    _require(clock_floor <= now <= _MAX_TIME and challenge.scope == scope
             and challenge.issued_at <= now < challenge.expires_at
             and status.observed_at <= now < status.expires_at and not status.revoked
             and digest(unbase64(host_spki)) == scope.host_id)
    verify(host_spki, host_signature, challenge.payload())
    fields = binding.review_fields()
    fields.pop('approval_key_digest')
    _require(all(getattr(scope, name) == value for name, value in fields.items()))
    status_key = unbase64(policy.status_signer_spki)
    _require(status_key not in (unbase64(host_spki), unbase64(binding.transport_spki)))
    status_payload = status.payload()
    _require(policy.status_digest == digest(canonical(status_payload)))
    verify(policy.status_signer_spki, status_signature, status_payload)

    try:
        # The profile allows exactly one leaf directly below the independently pinned root.
        instant = datetime.fromtimestamp(now, timezone.utc).replace(tzinfo=None)
        root = _certificate(policy.root_der, now=instant, ca=True)
        leaf = _certificate(leaf_der, now=instant, ca=False)
        issuer_key = root.public_key()
        issuer_spki = issuer_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        _require(root.subject == root.issuer == leaf.issuer and root.serial_number != leaf.serial_number
                 and issuer_spki not in (status_key, unbase64(host_spki), unbase64(binding.transport_spki)))
        for cert in (root, leaf):
            issuer_key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
        leaf_spki = leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        _require(leaf_spki == unbase64(binding.approval_spki) and leaf_spki not in
                 (issuer_spki, unbase64(host_spki), status_key)
                 and status.root_digest == digest(policy.root_der)
                 and status.leaf_digest == digest(leaf_der)
                 and status.serial == format(leaf.serial_number, 'x'))
        # Exact bytes both bound parsing cost and rule out extra/duplicate policy fields.
        statement = canonical({
            'schema': 'aioa.mobile.synthetic-attestation.v1',
            'challenge': challenge.attestation_nonce(),
            'package': policy.package,
            'signer_digest': policy.signer_digest,
            'key_profile': 'GENERATED_P256_SIGN_SHA256',
            'auth_profile': 'HARDWARE_PER_OPERATION_STRONG_BIOMETRIC',
            'boot_profile': 'LOCKED_VERIFIED_FIXTURE',
        })
        _require(leaf.extensions.get_extension_for_oid(SYNTHETIC_OID).value.value == statement)
    except (ValueError, InvalidSignature, UnsupportedAlgorithm, x509.DuplicateExtension, OverflowError):
        raise MobileError(403) from None

    proof = ApprovalKeyChallenge(binding, scope.enrollment_generation, scope.session_id,
                                 challenge.attestation_nonce(), challenge.issued_at, challenge.expires_at)
    verify(binding.approval_spki, possession_signature, proof.payload())
    return SyntheticAttestationResult.SYNTHETIC_ATTESTATION_VERIFIED
