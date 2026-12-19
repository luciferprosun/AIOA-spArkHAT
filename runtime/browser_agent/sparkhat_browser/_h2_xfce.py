"""Read-only, explicit historical XFCE acceptance path. No migration of v1 receipts."""
from dataclasses import asdict
from hashlib import sha256
import time

from runtime.host_authority_platform import linux
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint
from . import _h2_host as h
from ._h2_native_evidence import _nonzero, _signed

OBSERVED = dict(head="be06d0166b50e57bc3342744940a4fa2dac7a3a4",
                tree="0f83b053882436cbd0ec1f9c49393f04fea270b7")
HISTORY = dict(attempt="9c0b7f1a07f5d7a573ecfe8c17cd6fea4414e6078b70d40d6e6496bc3878bcd7",
               result="89e1d83daa2a7fe99ce578993b693071adb1ddf2b56a4667d5a4a689ad0e8135",
               port="1ec282a864a9c426b7c21c44d28b8cc581871b15bfb4768324dcc4e68e6fe9cb",
               readback="d3a16ecaedeec0984f02116687ad6cb769eb58c439cf792b5cddf4b063ad10a9",
               prior_adoption="9d99c1ac709acb6f91525157c74207cd1e562fc0b434c2e0c887d11a2c229831")
SCOPE = "H1_QUALIFICATION_ONLY_NO_REPLAY"
KIND = "XFCE_HISTORICAL_OBSERVATION_NEW_DECISION"
ACTION = "org.aioa.sparkhat.live44-h1-xfce-adopt"
PREFIX = "aioa.live44.h1."
REVIEW = PREFIX + "xfce-review.v2"
PAM = PREFIX + "xfce-fresh-auth.v2"
OWNER = PREFIX + "xfce-new-acceptance.v2"
BURN = PREFIX + "xfce-reservation.v2"
SECOND = 10**9


def subject(release, component):
    return dict(schema=PREFIX+"xfce-subject.v2", kind=KIND, scope=SCOPE, observed=dict(OBSERVED),
                route="XFCE_OPERATOR", original_artifacts=dict(HISTORY), target=asdict(release),
                component_sha256=component, historical_native_receipt="UNESTABLISHED",
                replay=False, h2_authorized=False)


def display(request, data):
    return (b"Accept only the historical XFCE H1 result for this target. New decision now.\n"
            b"No historical native receipt established. No H1 replay. No H2 authorization.\n"
            + canonical_bytes({"request":request,"subject":data}) + b"\n")


def _equal(row, expected):
    require(canonical_bytes(row) == canonical_bytes(expected), "H1_EXACT_BINDING_CHANGED")


def verify(value, verifier, enrollment, review_keys, proof, now):
    """All inputs except time come from protected snapshots. No new decision can be issued here."""
    from . import _h2_authority as a
    keys = a._check_enrollment(enrollment)
    item, ex, layout = value.h1, value.execution, value.layout
    old, transfer = item.evidence, item.transfer
    fields(proof, ("kind", "request", "reviews", "reservation", "new_xfce_auth", "new_xfce_acceptance"))
    require(type(old) is h._XfceHistory and proof["kind"] == KIND
            and type(transfer) is h._H1Transfer and transfer.scope == SCOPE
            and transfer.target == ex.release and old.host == ex.host
            and digest(proof) == old.xfce_proof_sha256
            and (old.release.head, old.release.tree) == (OBSERVED["head"], OBSERVED["tree"])
            and (old.attempt_sha256, old.result_sha256, old.port_sha256, old.cleanup_sha256,
                 transfer.prior_adoption_sha256) == tuple(HISTORY.values()), "H1_ORIGIN_CHANGED")
    data = subject(ex.release, ex.component_sha256)
    target = digest(data)
    require((layout.sol_sha256,layout.muse_sha256,item.owner_sha256) ==
            (enrollment["sol_sha256"],enrollment["muse_sha256"],enrollment["owner_sha256"])
            and ex.owner_sha256 == item.owner_sha256 and ex.host.boot_id == linux.boot_id()
            and ex.host.uid == enrollment["operator_uid"] and ex.host.gid == enrollment["operator_gid"]
            and ex.host.policy_sha256 == enrollment["policy_sha256"]
            and ex.host.host_sha256 == enrollment["host_sha256"], "H1_ENROLLED_TARGET_CHANGED")
    fields(review_keys, ("SOL","MUSE"))
    fields(proof["reviews"], ("SOL","MUSE"))
    public = (*review_keys.values(), *enrollment["keys"].values(),
              enrollment["pam_public_key"], enrollment["assessor_public_key"])
    require(_nonzero(*public) and len(set(public)) == 7, "H1_REVIEW_ROLE_ALIAS")

    def read(key, domain, packet):
        return _signed(verifier,key,domain,canonical_bytes(packet))

    req = proof["request"]
    start, wall, deadline = req["opened_ns"], req["opened_unix_ns"], req["deadline_ns"]
    challenge = req["challenge_sha256"]
    require(uint(start,1,now) and uint(wall,1) and uint(deadline,start+1,start+60*SECOND)
            and uint(item.expires_ns,now+1) and deadline <= item.expires_ns
            and _nonzero(challenge,ex.session_sha256) and challenge != ex.session_sha256,
            "H1_WINDOW_CHANGED")
    for role, review in (("SOL",item.sol),("MUSE",item.muse)):
        body, seal = read(review_keys[role],REVIEW,proof["reviews"][role])
        require(review.decision_sha256 == seal and review.evidence_sha256 == target
                and review.reviewer_sha256 == enrollment[role.lower()+"_sha256"]
                and review.decision == "EXACT_TRANSFER_PASS"
                and uint(body["issued_ns"],1,start) and uint(review.expires_ns,item.expires_ns),
                "H1_REVIEW_NOT_CURRENT")
        _equal(body,dict(schema=REVIEW,role=role,boot=ex.host.boot_id,decision=review.decision,
                         reviewer_sha256=review.reviewer_sha256,subject_sha256=target,
                         issued_ns=body["issued_ns"],expires_ns=review.expires_ns))
    # Expiry of the adoption itself is displayed and signed, independent of the 60 s login window.
    _equal(req,dict(action=ACTION,scope=SCOPE,subject_sha256=target,
                    reviews_sha256=digest(proof["reviews"]),enrollment_sha256=keys.enrollment_sha256,
                    owner_sha256=item.owner_sha256,uid=ex.host.uid,gid=ex.host.gid,boot=ex.host.boot_id,
                    session_sha256=ex.session_sha256,challenge_sha256=challenge,opened_ns=start,
                    opened_unix_ns=wall,deadline_ns=deadline,adoption_expires_ns=item.expires_ns))
    reservation, spent = read(enrollment["assessor_public_key"],BURN,proof["reservation"])
    at = reservation["reserved_ns"]
    history = dict(schema=PREFIX+"spent.v2",request_sha256=digest(req),challenge_sha256=challenge,
                   boot=ex.host.boot_id,reusable=False)
    require(uint(at,start,deadline-1) and reservation["history_sha256"] == digest(history),
            "H1_RESERVATION_REQUIRED")
    _equal(reservation,dict(schema=BURN,request_sha256=digest(req),challenge_sha256=challenge,
                            reserved_ns=at,history_sha256=reservation["history_sha256"],reusable=False))
    auth, auth_sha = read(enrollment["pam_public_key"],PAM,proof["new_xfce_auth"])
    owner, owner_sha = read(keys.owner_platform,OWNER,proof["new_xfce_acceptance"])
    shown, authenticated = auth["displayed_ns"],auth["authenticated_ns"]
    decided, unix_ns = owner["decided_ns"],owner["decided_unix_ns"]
    require(uint(shown,at+1,deadline-1) and uint(authenticated,shown+1,deadline-1)
            and uint(decided,authenticated,min(deadline-1,now)) and uint(unix_ns,wall+1,time.time_ns())
            and abs(unix_ns-wall-(decided-start)) < 10_000_000 and _nonzero(auth["polkit_cookie_sha256"])
            and item.issued_ns == decided and item.decision_sha256 == owner_sha
            and item.decision == "ADOPTED_H1_FOR_EXACT_TARGET_ONLY", "H1_DECISION_NOT_CURRENT")
    _equal(auth,dict(schema=PAM,action=ACTION,request_sha256=digest(req),reservation_sha256=spent,
                     displayed_sha256=sha256(display(req,data)).hexdigest(),displayed_ns=shown,
                     polkit_cookie_sha256=auth["polkit_cookie_sha256"],session_sha256=ex.session_sha256,
                     identity_uid=req["uid"],active=True,local=True,cached=False,fallback_admin=False,
                     authentication="fresh_auth_self",authenticated_ns=authenticated))
    _equal(owner,dict(schema=OWNER,request_sha256=digest(req),new_xfce_auth_sha256=auth_sha,
                      decision=item.decision,decided_ns=decided,decided_unix_ns=unix_ns,
                      scope=SCOPE,grants_h2=False,replay=False))
    seals = (*HISTORY.values(),old.approval_text_sha256,auth_sha,owner_sha,spent,item.sol.decision_sha256,
             item.muse.decision_sha256,value.approval.receipt_sha256,old.xfce_proof_sha256)
    require(_nonzero(*seals) and len(set(seals)) == len(seals), "H1_MIXED_RECEIPTS")
    return target


def installed_proof(value, now):
    from . import _h2_authority as a
    # Public reviewer keys are provisioned separately. No key is accepted from a proof.
    paths = (a._ENROLL,a.ETC/"h1-review-keys.json",a.ETC/"h1-xfce-proof.json")
    try:
        enrollment, trust, proof = rows = tuple(a._root_json(path) for path in paths)
        result = verify(value,a.SignatureVerifier(enrollment),enrollment,trust,proof,now)
        require(all(digest(saved)==digest(a._root_json(path)) for path,saved in zip(paths,rows,strict=True))
                and time.monotonic_ns() < value.h1.expires_ns, "H1_PROOF_DRIFT")
        return result
    except Exception as exc:
        raise h._Held("H2_H1_XFCE_PROOF_UNVERIFIED") from exc
