"""Public LIVE44 provisioning for the platform operator, outside the installed image.

All trust inputs come from the authorized registrar. Comparing independently
confirmed pins is not a signature, a proof of custody or a release authorization.
No role can be inferred from a model name, a comment, a filename or a login.
"""
import base64
import hashlib
import hmac
import re
import struct
from runtime.browser_agent.sparkhat_browser import _h2_authority as authority
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require

H2 = ("owner_platform", "guardian_issuer", "kernel_witness")
REVIEWERS = ("reviewer_1", "reviewer_2")
# Wire codes required by _h2_xfce.verify. Never guess which reviewer owns a code.
H1_CODES = ("SOL", "MUSE")
ROLES = (*H2, "assessor", "pam", *REVIEWERS)
IDENTITY = ("core_uid", "observer_uid", "host_sha256", "policy_sha256", "owner_sha256",
            "reviewer_1_sha256", "reviewer_2_sha256")
NATIVE = ("h2-enrollment.json", "h1-review-keys.json")


def fingerprint(public):
    """Offer both raw Ed25519 SHA-256 and the fingerprint printed by ssh-keygen."""
    require(_nonzero(public), "REGISTRATION_PUBLIC_KEY")
    raw = bytes.fromhex(public)
    algorithm = b"ssh-ed25519"
    blob = struct.pack(">I", len(algorithm)) + algorithm + struct.pack(">I", len(raw)) + raw
    ssh = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return {"raw_sha256": hashlib.sha256(raw).hexdigest(), "openssh": "SHA256:" + ssh}


def _slots(slots):
    fields(slots, H1_CODES)
    require(all(type(role) is str for role in slots.values())
            and set(slots.values()) == set(REVIEWERS), "REGISTRATION_EXPLICIT_H1_ROLES")


def _separation(public):
    fields(public, ROLES)
    require(_nonzero(*public.values()) and len(set(public.values())) == len(ROLES),
            "REGISTRATION_ROLE_ALIAS")


def _bind(public, identity, operator, slots):
    _slots(slots)
    _separation(public)
    fields(identity, IDENTITY)
    fields(operator, ("operator_uid", "operator_gid", "libcrypto_sha256"))
    data = {k: identity[k] for k in IDENTITY if not k.startswith("reviewer_")}
    data.update({code.lower() + "_sha256": identity[role + "_sha256"] for code, role in slots.items()})
    record = dict(schema="aioa.live44.h2.enrollment.v1", **operator, **data,
                  keys={k: public[k] for k in H2}, assessor_public_key=public["assessor"],
                  pam_public_key=public["pam"])
    trust = {code: public[role] for code, role in slots.items()}
    authority._check_enrollment(record)
    return record, trust


def unpack(record, trust, slots):
    _slots(slots)
    authority._check_enrollment(record)
    fields(trust, H1_CODES)
    public = dict(record["keys"], assessor=record["assessor_public_key"], pam=record["pam_public_key"])
    public.update({role: trust[code] for code, role in slots.items()})
    _separation(public)
    identity = {k: record[k] for k in IDENTITY if not k.startswith("reviewer_")}
    identity.update({role + "_sha256": record[code.lower() + "_sha256"] for code, role in slots.items()})
    return public, identity


def _confirmed(public, identity, control, release):
    fields(control, ("release", "provider", "h1_roles", "roles", "identity_sha256"))
    fields(release, ("head", "tree", "component_sha256", "host_image_sha256", "h1_subject_sha256"))
    require(canonical_bytes(control["release"]) == canonical_bytes(release),
            "REGISTRATION_RELEASE_CHANGED")
    _slots(control["h1_roles"])
    require(_nonzero(control["identity_sha256"]) and control["identity_sha256"] == digest(identity),
            "REGISTRATION_IDENTITY_CHANGED")
    require(type(control["provider"]) is str and
            re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9@._-]{0,127}", control["provider"]),
            "REGISTRATION_PROVIDER_REQUIRED")
    fields(control["roles"], ROLES)
    reviewers = set()
    for role in ROLES:
        row = control["roles"][role]
        fields(row, ("custodian_sha256", "fingerprint"))
        require(_nonzero(row["custodian_sha256"]), "REGISTRATION_CUSTODIAN_REQUIRED")
        if role in REVIEWERS:
            require(row["custodian_sha256"] not in reviewers, "REGISTRATION_CUSTODY_ALIAS")
            reviewers.add(row["custodian_sha256"])
        expected = row["fingerprint"]
        require(type(expected) is str and expected.isascii()
                and any(hmac.compare_digest(expected, ref) for ref in fingerprint(public[role]).values()),
                "REGISTRATION_FINGERPRINT_CHANGED")


def project(public, identity, operator, control, release):
    """Freeze the public inputs. The existing protected readback remains mandatory."""
    _separation(public)
    fields(identity, IDENTITY)
    _confirmed(public, identity, control, release)
    record, trust = _bind(public, identity, operator, control["h1_roles"])
    inverse = unpack(record, trust, control["h1_roles"])
    require(canonical_bytes(inverse) == canonical_bytes((public, identity)), "REGISTRATION_ROUNDTRIP")
    return dict(zip(NATIVE, map(canonical_bytes, (record, trust)), strict=True))
