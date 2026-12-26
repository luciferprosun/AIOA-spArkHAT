"""Owner-signed public registration for the existing LIVE44 roles. No key generation or grant."""
from dataclasses import dataclass
from hashlib import sha256
import re
import time

import live44_enrollment as reg
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_contract import ETC, RUN
from runtime.host_authority_platform.supervisor import _root_json
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint
from runtime.browser_agent.sparkhat_browser import _h2_authority as a, _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero, _signed

REGISTRY = "aioa.live44.owner-registry.v1"
ANCHOR = ETC / "live44-owner.json"
PUBLIC = ETC / "live44-authority.json"
SCOPES = ("EVIDENCE_READ", "H1_PREPARE", "H2_PREPARE")
RESERVED = frozenset(("OWNER", "ROOT", "PLATFORM", "GUARDIAN", "CORE", "OPERATOR",
                      "SOL_H1", "MUSE_H1", *(k.upper() for k in reg.ROLES)))
STOP = ("STOP", "STOP_REQUESTED", "REVOKE", "stop.json", "STOP.json", "h2-stop.json", "p2-stop.json")


def same(left, right, reason):
    require(canonical_bytes(left) == canonical_bytes(right), reason)


def key_check(pub, fingerprint):
    require(_nonzero(pub) and reg.fingerprint(pub)["raw_sha256"] == fingerprint, "REGISTRY_PIN")


def root_check(pin, record):
    fields(pin, ("owner_sha256", "host_sha256", "public_key", "fingerprint", "generation",
                 "registry_sha256"))
    key_check(pin["public_key"], pin["fingerprint"])
    require(pin["owner_sha256"] == record["owner_sha256"] and pin["host_sha256"] == record["host_sha256"]
            and uint(pin["generation"], 1) and _nonzero(pin["registry_sha256"]), "REGISTRY_ROOT_CHANGED")


def binding(record, trust, profile, parent):
    pubs, identities = reg.unpack(record, trust, profile["control"]["h1_roles"])
    release = profile["control"]["release"]
    reg._confirmed(pubs, identities, profile["control"], release)
    require(all(type(s) is str and re.fullmatch("[a-f0-9]{40}", s) and s != "0"*40
                for s in (parent, release["head"], release["tree"])) and parent != release["head"]
            and _nonzero(*(release[k] for k in ("component_sha256","host_image_sha256","h1_subject_sha256")))
            and profile["enrollment_sha256"] == digest(record)
            and profile["review_keys_sha256"] == digest(trust), "REGISTRY_RELEASE")
    tech = {k:dict(fingerprint=reg.fingerprint(v)["raw_sha256"],
                   custodian_sha256=profile["control"]["roles"][k]["custodian_sha256"])
            for k,v in pubs.items()}
    require(len({t["custodian_sha256"] for t in tech.values()}) == len(reg.ROLES)
            and all(t["custodian_sha256"] != record["owner_sha256"] for t in tech.values())
            and all(tech[role]["custodian_sha256"] != identities[other+"_sha256"]
                    for role in reg.ROLES for other in reg.REVIEWERS if role != other),
            "REGISTRY_CUSTODY_ALIAS")
    return dict(owner_sha256=record["owner_sha256"], host_sha256=record["host_sha256"],
                enrollment_sha256=digest(record), profile_sha256=digest(profile),
                reviewers=[identities[k+"_sha256"] for k in reg.REVIEWERS],
                boot_sha256=profile["boot_sha256"], release=dict(release,parent=parent), technical=tech)


def _members(entries, tech, owner, root, reviewers):
    require(type(entries) is list and len(entries) <= 64, "REGISTRY_MEMBERS")
    seen = {owner, *reviewers, *(t["custodian_sha256"] for t in tech.values())}
    keys = {root, *(t["fingerprint"] for t in tech.values())}
    require(len(keys) == 8, "REGISTRY_KEY_ALIAS")
    roles = set()
    for entry in entries:
        fields(entry, ("identity_sha256","role","public_key","fingerprint","scopes"))
        identity, role, scopes = entry["identity_sha256"], entry["role"], entry["scopes"]
        key_check(entry["public_key"],entry["fingerprint"])
        require(_nonzero(identity) and identity not in seen and entry["fingerprint"] not in keys
                and type(role) is str and re.fullmatch("[A-Z][A-Z0-9_]{0,47}", role)
                and role not in RESERVED and role not in roles and type(scopes) is list and scopes
                and all(s in SCOPES for s in scopes) and scopes == sorted(set(scopes)), "REGISTRY_ACCESS")
        seen.add(identity)
        roles.add(role)
        keys.add(entry["fingerprint"])


def validate(body, target, root_fingerprint, now):
    fields(body, ("schema","issuer_role","generation","previous_sha256","issued_at","expires_at",
                  "owner_key_sha256","binding","members","revoked"))
    require(body["schema"] == REGISTRY and body["issuer_role"] == "OWNER"
            and body["owner_key_sha256"] == root_fingerprint and _nonzero(root_fingerprint)
            and uint(body["generation"],1) and uint(body["issued_at"],1,now)
            and uint(body["expires_at"],now+1)
            and (body["previous_sha256"] is None if body["generation"] == 1
                 else _nonzero(body["previous_sha256"])), "REGISTRY_INVALID_OR_STALE")
    same(body["binding"],target,"REGISTRY_SCOPE_CHANGED")
    _members(body["members"],target["technical"],target["owner_sha256"],root_fingerprint,target["reviewers"])
    revoked = body["revoked"]
    fields(revoked, ("identities","keys","decisions"))
    for values in revoked.values():
        require(type(values) is list and all(_nonzero(v) for v in values)
                and values == sorted(set(values)), "REGISTRY_REVOCATION_FORMAT")
    return body


def verify_registry(verifier, pin, packet, record, trust, profile, parent, now):
    """The owner key and current generation pin are independent, never extracted from the packet."""
    root_check(pin,record)
    body, seal = _signed(verifier,pin["public_key"],REGISTRY,canonical_bytes(packet))
    require(pin["generation"] == body["generation"] and pin["registry_sha256"] == seal,
            "REGISTRY_ROLLBACK")
    return validate(body,binding(record,trust,profile,parent),pin["fingerprint"],now)


def transition(verifier, current_pin, prior, candidate, record, trust, profile, parent, now):
    """Read-only preflight for an authorized rotation. No pin changes, writes or automatic enrollment."""
    root_check(current_pin,record)
    old, old_sha = _signed(verifier,current_pin["public_key"],REGISTRY,canonical_bytes(prior))
    require(old_sha == current_pin["registry_sha256"] and old["generation"] == current_pin["generation"]
            and old["owner_key_sha256"] == current_pin["fingerprint"],"REGISTRY_PREDECESSOR")
    body, seal = _signed(verifier,current_pin["public_key"],REGISTRY,canonical_bytes(candidate))
    validate(body,binding(record,trust,profile,parent),current_pin["fingerprint"],now)
    require(body["generation"] == old["generation"]+1 and body["previous_sha256"] == old_sha
            and body["issued_at"] >= old["issued_at"]
            and all(set(old["revoked"][k]) <= set(body["revoked"][k]) for k in body["revoked"]),
            "REGISTRY_ROLLBACK")
    return seal


def active(body, now, decision=None):
    require(body["issued_at"] <= now < body["expires_at"], "REGISTRY_EXPIRED")
    blocked = body["revoked"]
    require(body["owner_key_sha256"] not in blocked["keys"]
            and body["binding"]["owner_sha256"] not in blocked["identities"]
            and not set(body["binding"]["reviewers"]).intersection(blocked["identities"])
            and all(r["custodian_sha256"] not in blocked["identities"]
                    and r["fingerprint"] not in blocked["keys"] for r in body["binding"]["technical"].values())
            and (decision is None or (_nonzero(decision) and decision not in blocked["decisions"])),
            "REGISTRY_REVOKED")


def principal(body, identity, role, scope, now, decision=None):
    active(body,now,decision)
    matches = [r for r in body["members"] if r["identity_sha256"] == identity and r["role"] == role]
    require(len(matches)==1 and scope in SCOPES and scope in matches[0]["scopes"]
            and identity not in body["revoked"]["identities"]
            and matches[0]["fingerprint"] not in body["revoked"]["keys"], "ROLE_UNAUTHORIZED")
    return matches[0]["public_key"]


def _snapshot():
    return tuple(_root_json(p) for p in (ANCHOR, PUBLIC, a._ENROLL, ETC/"h1-review-keys.json",
                                         ETC/"live44-roles.json", ETC/"h2-release.json"))


def _quiet():
    for name in STOP:
        h._absent(RUN/name)


@dataclass(frozen=True, repr=False)
class Current:
    """An authenticated snapshot, not an authorization. Each effect must fence it again."""
    body: dict
    seal: str
    stamp: str
    signed_body: str
    boot: str
    clock_offset: int

    def check(self, decision=None):
        _quiet()
        now = time.time_ns()
        require(linux.boot_id() == self.boot and digest(_snapshot()) == self.stamp
                and digest(self.body) == self.signed_body
                and abs(now-time.monotonic_ns()-self.clock_offset) < 1_000_000_000, "REGISTRY_CHANGED")
        active(self.body, time.time_ns()//10**9, decision)
        _quiet()


def current(record, trust, profile, parent, verifier):
    """Only call with the measured image and protected service profile."""
    _quiet()
    snapshot = _snapshot()
    pin, packet, observed, keys, roster, _ = snapshot
    same((observed,keys,roster),(record,trust,profile),"REGISTRY_INPUT_CHANGED")
    boot = linux.boot_id()
    require(sha256(boot.encode("ascii")).hexdigest()==profile["boot_sha256"],"REGISTRY_BOOT")
    body = verify_registry(verifier,pin,packet,record,trust,profile,parent,time.time_ns()//10**9)
    result = Current(body,digest(packet),digest(snapshot),digest(body),boot,time.time_ns()-time.monotonic_ns())
    result.check()
    return result


def installed_current(anchors=None):
    """The measured protected code supplies enrollment and the pinned publication parent."""
    from live44_custody import installed, image
    if anchors is None:
        anchors, _ = installed()
    record, trust, profile, release = anchors
    result = current(record, trust, profile, image.PARENT, a.SignatureVerifier(record))
    same(_root_json(ETC/"h2-release.json"),release,"REGISTRY_RELEASE_CHANGED")
    result.check()
    return result
