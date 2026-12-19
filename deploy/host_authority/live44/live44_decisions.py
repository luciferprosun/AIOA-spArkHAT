"""Exact adjuncts of native H1/H2 proofs. These messages cannot approve or consume a warrant."""
from hashlib import sha256
import json
import time

import live44_registry as registry
from runtime.host_authority_platform.wire import canonical_bytes, digest, require, uint
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf, _h2_authority as a, _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import (
    _signed, _nonzero, _CAPS, _check_offer, ACTIVE_NS, CLEANUP_NS)
from runtime.browser_agent.sparkhat_browser._h2_broker import TRANSPORT

DOMAIN = "aioa.live44.native-decision.v1"
RECEIPT = "aioa.live44.guardian-execution.v1"
PROPOSAL = "aioa.live44.preparation.v1"


def preparation(verifier, current, packet, approval, role, identity, scope, request_sha256, challenge):
    """Authenticate preparation metadata against the caller's live ApprovalBinding. No effect is granted."""
    from runtime.mobile_gateway.owner_delegation import ApprovalBinding
    current.check()
    target = current.body["binding"]
    require(type(approval) is ApprovalBinding and approval.host_id == target["host_sha256"]
            and approval.source_sha == target["release"]["head"] and _nonzero(request_sha256, challenge),
            "PREPARATION_CONTEXT")
    key = registry.principal(current.body, identity, role, scope, time.time_ns()//10**9)
    body, seal = _signed(verifier, key, PROPOSAL, packet)
    registry.same(body, dict(schema=PROPOSAL, registry_sha256=current.seal, identity_sha256=identity,
                  role=role, action=scope, approval=approval.review_fields(), request_sha256=request_sha256,
                  challenge_sha256=challenge, authorizes=False), "PREPARATION_DRIFT")
    current.check(seal)
    return dict(preparation_sha256=seal, authorizes=False)


def _body(current, record, action, scope, subject, boot, session, issued, expiry, nonce, limits, evidence):
    target = current.body["binding"]
    require(target["enrollment_sha256"] == digest(record)
            and sha256(boot.encode("ascii")).hexdigest() == target["boot_sha256"]
            and _nonzero(session, *evidence.values()) and uint(issued,1) and uint(expiry,issued+1),
            "DECISION_TARGET_CHANGED")
    body = dict(schema=DOMAIN, version=1, issuer_role="owner_platform", subject_role=subject,
                owner_sha256=record["owner_sha256"], registry_sha256=current.seal,
                action=action, scope=scope, release=target["release"], host_id=record["host_sha256"],
                boot_id=boot, session_id=session, issued_ns=issued, expires_ns=expiry,
                clock="CLOCK_MONOTONIC", nonce=nonce, one_time=True, limits=limits, evidence=evidence)
    return dict(body, decision_id=digest(body))


def h1(current, record, req, auth_sha, owner_sha):
    release = current.body["binding"]["release"]
    require(req["action"] == xf.ACTION and req["scope"] == xf.SCOPE
            and req["subject_sha256"] == release["h1_subject_sha256"]
            and req["enrollment_sha256"] == digest(record) and req["owner_sha256"] == record["owner_sha256"]
            and (req["uid"],req["gid"]) == (record["operator_uid"],record["operator_gid"])
            and _nonzero(req["challenge_sha256"]) and req["challenge_sha256"] != req["session_sha256"]
            and uint(req["deadline_ns"],req["opened_ns"]+1,
                     min(req["opened_ns"]+60*xf.SECOND,req["adoption_expires_ns"])), "H1_DECISION_DRIFT")
    return _body(current,record,xf.ACTION,xf.SCOPE,"H1_ADOPTION",req["boot"],req["session_sha256"],
                 req["opened_ns"],req["deadline_ns"],req["challenge_sha256"],
                 dict(adoption_expires_ns=req["adoption_expires_ns"], cost_usd=0, egress=False,
                      retry=0, grants_h2=False, replay_h1=False),
                 dict(history=digest(xf.HISTORY), request=digest(req), reviews=req["reviews_sha256"],
                      fresh_pam=auth_sha, acceptance=owner_sha))


def h2(current, record, offer, ex, owner_sha, result_sha):
    release = current.body["binding"]["release"]
    require(type(offer) is a._Offer and type(ex) is h._Execution
            and offer.write_close_mode == TRANSPORT and offer.boot == ex.host.boot_id
            and offer.enrollment_sha256 == digest(record) and offer.execution_sha256 == h._binding_hash(ex)
            and (offer.head,offer.tree) == (ex.release.head,ex.release.tree) == (release["head"],release["tree"])
            and ex.component_sha256 == release["component_sha256"]
            and ex.owner_sha256 == record["owner_sha256"] and ex.host.host_sha256 == record["host_sha256"]
            and ex.host.policy_sha256 == record["policy_sha256"]
            and (ex.host.uid, ex.host.gid) == (record["operator_uid"],record["operator_gid"]), "H2_DECISION_DRIFT")
    return _body(current,record,a._ACTION,h._SCOPE,"H2_OPERATOR",offer.boot,ex.session_sha256,
                 offer.issued_ns,offer.expires_ns,offer.attempt,
                 dict(native=list(_CAPS),cases=17,synthetic_gets=3,active_ns=ACTIVE_NS,total_ns=CLEANUP_NS,
                      chromium=1,max_tabs=2,public_egress=False,private_profile=False,cost_usd=0,retry=0),
                 dict(offer=offer.digest(),challenge=offer.challenge_sha256,execution=offer.execution_sha256,
                      h1=offer.h1_adoption_sha256,qualification=offer.qualification_sha256,
                      owner=owner_sha,transcript=result_sha))


def verify(current, verifier, record, packet, expected, *, archived=False):
    """Reconstruct expected only from verified inputs. An archived H1 can never reopen the prompt."""
    current.check(expected["decision_id"])
    body, seal = _signed(verifier, record["keys"]["owner_platform"], DOMAIN, canonical_bytes(packet))
    registry.same(body,expected,"DECISION_MISMATCH")
    require(body["registry_sha256"] == current.seal
            and current.body["binding"]["enrollment_sha256"] == digest(record), "DECISION_ROSTER")
    expires = body["expires_ns"]
    if archived:
        require(body["action"] == xf.ACTION and body["scope"] == xf.SCOPE, "H1_ARCHIVE_ONLY")
        expires = body["limits"]["adoption_expires_ns"]
    require(uint(time.monotonic_ns(),body["issued_ns"],expires-1), "DECISION_EXPIRED")
    revoked = current.body["revoked"]["decisions"]
    require(seal not in revoked and not set(body["evidence"].values()).intersection(revoked),
            "DECISION_WITHDRAWN")
    current.check(body["decision_id"])
    return seal


def accept_h2(current, verifier, record, authority, offer, evidence):
    expected = h2(current,record,offer,evidence.value.execution,sha256(evidence.owner).hexdigest(),
                  sha256(evidence.result).hexdigest())
    verify(current,verifier,record,authority,expected)
    return expected["decision_id"]


def archive_h1(directory, proof, verifier, record, signed=None, *, authority=None):
    """Append once beside the already spent reservation. The proof wire format stays unchanged."""
    from h2_recovery import _durable, _read
    req = proof["request"]
    current = authority if authority is not None else registry.installed_current()
    current.check()
    body = h1(current,record,req,digest(proof["new_xfce_auth"]),digest(proof["new_xfce_acceptance"]))
    withdrawn = current.body["revoked"]["decisions"]
    require(not any(digest(row) in withdrawn for row in proof["reviews"].values()), "REVIEW_WITHDRAWN")
    name = "decision-"+req["challenge_sha256"]+".json"
    if signed is not None:
        verify(current,verifier,record,signed,body)
        _durable(directory,name,signed)
    packet, _ = _read(directory,name,0o400,0)
    if signed is not None:
        registry.same(packet,signed,"H1_ARCHIVE_DRIFT")
    return verify(current,verifier,record,packet,body,archived=signed is None)


def receipt_body(packet, offer, warrant, claim, retirement, start, finish, cases):
    decision = packet["body"]
    require(_nonzero(claim,retirement,cases,decision["decision_id"]) and decision["action"] == a._ACTION
            and decision["evidence"]["offer"] == offer.digest() and decision["nonce"] == warrant.nonce
            and uint(start,offer.issued_ns,offer.expires_ns-CLEANUP_NS)
            and uint(finish,start,min(start+CLEANUP_NS,offer.expires_ns)-1), "H2_RECEIPT_BOUNDS")
    return dict(schema=RECEIPT, issuer_role="guardian_issuer", decision_id=decision["decision_id"],
                decision_sha256=digest(packet), offer_sha256=offer.digest(), warrant_sha256=warrant.digest(),
                claim_sha256=claim, retirement_sha256=retirement, started_ns=start, finished_ns=finish,
                cases_sha256=cases, case_count=17, operator_cleanup="VERIFIED",
                result="EVIDENCE_PENDING_REVIEW", authorizes=False, retry=False)


def complete(core, retirement, stop, cases):
    """Called after closing effects and acknowledging the operator's complete cleanup."""
    p, e, service = core.prompt, core.endpoint, core.service
    with service._gate.hold():
        require(not core.receipt_attempted,"H2_RECEIPT_ALREADY_ATTEMPTED")
        core.receipt_attempted = True  # Loss of the signature or reply never initiates another attempt.
        require(core.stop.is_set() and e.terminal and core.sent and not stop.is_set()
                and not core.uncertain, "H2_CLEANUP_UNSETTLED")
        core.authority.check(core.decision_id)
        require(digest(core.authority_packet)==core.decision_sha,"H2_RECEIPT_DECISION_CHANGED")
        claim = service.check_active(p.offer,p.warrant,core.evidence.owner,e.packet,p.reader)
        _check_offer(service._signer.keys,p.offer,p.warrant,time.monotonic_ns())
        body = receipt_body(core.authority_packet,p.offer,p.warrant,claim,retirement,
                            core.start,time.monotonic_ns(),cases)
        require(body["decision_id"] == core.decision_id, "H2_RECEIPT_DECISION")
        receipt = service._signer._seal(RECEIPT,body)
        core.authority.check(core.decision_id)
        require(not stop.is_set() and time.monotonic_ns() < core.start+CLEANUP_NS, "H2_RECEIPT_STOP")
        return json.loads(receipt)


def check_receipt(verifier, keys, receipt, packet, offer, warrant, claim, retirement, start):
    body, seal = _signed(verifier,keys.guardian_issuer,RECEIPT,canonical_bytes(receipt))
    expected = receipt_body(packet,offer,warrant,claim,retirement,start,body["finished_ns"],body["cases_sha256"])
    registry.same(body,expected,"H2_RECEIPT_MISMATCH")
    require(body["finished_ns"] <= time.monotonic_ns(), "H2_RECEIPT_TIME")
    return seal
