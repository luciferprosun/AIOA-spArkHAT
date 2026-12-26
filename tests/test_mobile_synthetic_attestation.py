"""Offline attestation contract tests with ephemeral synthetic keys only."""

from dataclasses import replace
from datetime import datetime, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from runtime.mobile_gateway.owner_delegation import ApprovalBinding, ApprovalKeyChallenge
from runtime.mobile_gateway.synthetic_attestation import (
    SYNTHETIC_OID, AttestationScope, SyntheticAttestationPolicy, SyntheticAttestationResult, SyntheticIssuerStatus,
    issue_fixture_challenge, verify_synthetic_attestation,
)
from runtime.mobile_gateway.wire import Identity, MobileError, canonical, digest

NOW = 1_800_000_000


def identity():
    return Identity(ec.generate_private_key(ec.SECP256R1()))


def name(common_name):
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])


def certificate(key, issuer, *, ca=False, statement=None, critical=True, now=NOW):
    builder = (x509.CertificateBuilder()
               .subject_name(name('fixture root' if ca else 'fixture key'))
               .issuer_name(name('fixture root'))
               .public_key(key.key.public_key())
               .serial_number(100 if ca else 222)
               .not_valid_before(datetime.fromtimestamp(now - 90, timezone.utc))
               .not_valid_after(datetime.fromtimestamp(now + 90, timezone.utc))
               .add_extension(x509.BasicConstraints(ca, 0 if ca else None), critical=True)
               .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, False, False, False),
                              critical=True))
    if statement is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(SYNTHETIC_OID, statement), critical=critical)
    return builder.sign(issuer.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.fixture
def fixture():
    host, transport, approval, issuer, status_signer = (identity() for _ in range(5))
    scope = AttestationScope(
        host.audience, '1' * 64, transport.audience, '2' * 32, 1, '3' * 40, '4' * 64,
        '5' * 64, 1, 2, '6' * 64, 0, 3, 1, NOW + 100, NOW + 45, NOW + 80,
    )
    binding = ApprovalBinding(scope.owner_scope_digest, scope.host_id, scope.device_id,
                              approval.spki, transport.spki, scope.source_sha, scope.capsule_digest,
                              scope.core_instance, scope.admission_generation, scope.epoch)
    challenge, host_signature = issue_fixture_challenge(host, scope, now=NOW, clock_floor=NOW)
    proof = ApprovalKeyChallenge(binding, scope.enrollment_generation, scope.session_id,
                                 challenge.attestation_nonce(), NOW, NOW + 45)
    statement = {
        'schema': 'aioa.mobile.synthetic-attestation.v1',
        'challenge': challenge.attestation_nonce(),
        'package': 'example.fixture.mobile',
        'signer_digest': '7' * 64,
        'key_profile': 'GENERATED_P256_SIGN_SHA256',
        'auth_profile': 'HARDWARE_PER_OPERATION_STRONG_BIOMETRIC',
        'boot_profile': 'LOCKED_VERIFIED_FIXTURE',
    }
    root = certificate(issuer, issuer, ca=True)
    leaf = certificate(approval, issuer, statement=canonical(statement))
    status = SyntheticIssuerStatus(digest(root), digest(leaf), 'de', NOW, NOW + 30, False)
    policy = SyntheticAttestationPolicy(root, status_signer.spki, digest(canonical(status.payload())),
                                        statement['package'], statement['signer_digest'])
    request = dict(challenge=challenge, host_signature=host_signature, host_spki=host.spki, scope=scope,
                   binding=binding, possession_signature=approval.sign(proof.payload()), leaf_der=leaf,
                   policy=policy, status=status, status_signature=status_signer.sign(status.payload()),
                   now=NOW + 1, clock_floor=NOW)
    return request, host, approval, issuer, status_signer, statement


def with_status(request, signer, status):
    return {**request, 'status': status, 'status_signature': signer.sign(status.payload()),
            'policy': replace(request['policy'], status_digest=digest(canonical(status.payload())))}


def test_exact_disconnected_observation_and_random_bounded_challenge(fixture):
    request, host, _, _, _, _ = fixture
    assert verify_synthetic_attestation(**request) is SyntheticAttestationResult.SYNTHETIC_ATTESTATION_VERIFIED
    challenge = request['challenge']
    other, _ = issue_fixture_challenge(host, request['scope'], now=NOW, clock_floor=NOW)
    assert challenge.expires_at == NOW + 45
    assert len(bytes.fromhex(challenge.nonce)) == 32
    assert challenge.request_id != other.request_id and challenge.nonce != other.nonce


@pytest.mark.parametrize('change', [
    {'now': NOW - 1}, {'now': NOW + 45}, {'now': NOW + 30}, {'clock_floor': NOW + 2},
    {'host_signature': ''}, {'possession_signature': ''}, {'status_signature': ''}, {'status': None},
    {'leaf_der': b'\x30\x01\x00'}, {'leaf_der': b'x' * 4097},
])
def test_bad_proof_evidence_and_time_are_denied(fixture, change):
    with pytest.raises(MobileError):
        verify_synthetic_attestation(**{**fixture[0], **change})


@pytest.mark.parametrize('field,value', [
    ('session_id', '8' * 32), ('session_revision', 2), ('admission_revision', 2),
    ('admission_generation', 3), ('composition_digest', 'b' * 64), ('fence_revision', 1),
    ('epoch', 4), ('enrollment_generation', 2), ('tls_expires_at', NOW),
])
def test_challenge_is_exact_to_independent_current_lineage(fixture, field, value):
    request = fixture[0]
    with pytest.raises(MobileError):
        verify_synthetic_attestation(**{**request, 'scope': replace(request['scope'], **{field: value})})


def test_denies_wrong_host_possession_key_and_reissued_challenge(fixture):
    request, host, _, _, _, _ = fixture
    other = identity()
    challenge, signature = issue_fixture_challenge(host, request['scope'], now=NOW, clock_floor=NOW)
    wrong = (
        {'host_signature': other.sign(request['challenge'].payload())},
        {'host_spki': other.spki},
        {'binding': replace(request['binding'], approval_spki=other.spki)},
        {'challenge': challenge, 'host_signature': signature},
    )
    for change in wrong:
        with pytest.raises(MobileError):
            verify_synthetic_attestation(**{**request, **change})


@pytest.mark.parametrize('field,value', [
    ('challenge', 'a' * 64), ('package', 'example.wrong.app'), ('signer_digest', 'a' * 64),
    ('key_profile', 'IMPORTED_P256'), ('auth_profile', 'TIMED_STRONG_BIOMETRIC'),
    ('auth_profile', 'SOFTWARE_PER_OPERATION_STRONG_BIOMETRIC'), ('auth_profile', 'WEAK_BIOMETRIC'),
    ('auth_profile', 'DEVICE_CREDENTIAL'), ('boot_profile', 'UNLOCKED'),
    ('extra', True),
])
def test_denies_signed_but_wrong_attestation_profile(fixture, field, value):
    request, _, approval, issuer, signer, statement = fixture
    leaf = certificate(approval, issuer, statement=canonical({**statement, field: value}))
    updated = with_status(request, signer, replace(request['status'], leaf_digest=digest(leaf)))
    with pytest.raises(MobileError):
        verify_synthetic_attestation(**{**updated, 'leaf_der': leaf})


def test_denies_ambiguous_extension_trailing_der_and_wrong_placement(fixture):
    request, _, approval, issuer, signer, statement = fixture
    raw = canonical(statement)
    for leaf in (
        certificate(approval, issuer, statement=raw[:-1] + b',"package":"duplicate"}'),
        certificate(approval, issuer, statement=raw, critical=False),
        certificate(approval, issuer),
        request['leaf_der'] + b'\0',
    ):
        updated = with_status(request, signer, replace(request['status'], leaf_digest=digest(leaf)))
        with pytest.raises(MobileError):
            verify_synthetic_attestation(**{**updated, 'leaf_der': leaf})
    bad_root = certificate(issuer, issuer, ca=True, statement=raw)
    updated = with_status(request, signer, replace(request['status'], root_digest=digest(bad_root)))
    with pytest.raises(MobileError):
        verify_synthetic_attestation(**{**updated, 'policy': replace(updated['policy'], root_der=bad_root)})


def test_leaf_from_unknown_even_valid_root_stays_denied(fixture):
    request, _, approval, _, signer, statement = fixture
    other = identity()
    leaf = certificate(approval, other, statement=canonical(statement))
    updated = with_status(request, signer, replace(request['status'], leaf_digest=digest(leaf)))
    with pytest.raises(MobileError):
        verify_synthetic_attestation(**{**updated, 'leaf_der': leaf})


@pytest.mark.parametrize('change', [
    {'revoked': True}, {'serial': 'dd'}, {'root_digest': 'a' * 64}, {'leaf_digest': 'a' * 64},
    {'observed_at': NOW + 2}, {'expires_at': NOW + 1},
])
def test_status_is_current_and_exact_to_leaf_and_issuer(fixture, change):
    request, _, _, _, signer, _ = fixture
    with pytest.raises(MobileError):
        verify_synthetic_attestation(**with_status(request, signer, replace(request['status'], **change)))


def test_signed_status_cannot_roll_back_independent_snapshot(fixture):
    request, _, _, _, signer, _ = fixture
    prior = replace(request['status'], observed_at=NOW - 1)
    with pytest.raises(MobileError):
        verify_synthetic_attestation(**{**request, 'status': prior, 'status_signature': signer.sign(prior.payload())})
