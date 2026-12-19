"""Private H1 v2 signatories and manager exchange. No H1 replay or H2 grant."""
from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import json
import select
import os
import time

from h2_subject import _idle, _PENDING
from native_receipts import _receive, _live_channel
from runtime.host_authority_platform.launch_channel import ControlLink
from live44_custody import Custody, installed
import live44_registry as registry
import live44_decisions as decisions
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.review import challenge
from runtime.host_authority_platform.wire import (
    canonical_bytes, digest, fields, require, uint, MAX_PACKET_BYTES, unique_object, reject_number)
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf, _h2_authority as a, _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _signed, _nonzero
from runtime.browser_agent.sparkhat_browser._h2_issuer import _SealedKey

CODES = ("SOL", "MUSE")


def _idle_h1():
    _idle()
    h._absent(_PENDING)


def _body(record, code, target, boot, issued, expiry):
    require(code in CODES and _nonzero(target) and uint(issued, 1)
            and uint(expiry, issued+1), "H1_REVIEW_SCOPE")
    return dict(schema=xf.REVIEW, role=code, boot=boot, reviewer_sha256=record[code.lower()+"_sha256"],
                decision="EXACT_TRANSFER_PASS", subject_sha256=target, issued_ns=issued, expires_ns=expiry)


def _slot(profile, role):
    matches = [k for k in CODES if profile["control"]["h1_roles"][k] == role]
    require(role in ("reviewer_1", "reviewer_2") and len(matches) == 1, "H1_NO_REVIEW_ROLE")
    return matches[0]


def _one(raw, code, verifier, record, trust, target, boot, now):
    body, signature = _signed(verifier, trust[code], xf.REVIEW, raw)
    require(uint(body["issued_ns"], 1, now) and uint(body["expires_ns"], now + 1),
            "H1_REVIEW_NOT_CURRENT")
    xf._equal(body, _body(record, code, target, boot, body["issued_ns"], body["expires_ns"]))
    return h._Review(body["reviewer_sha256"], target, signature, body["decision"], body["expires_ns"])


def _pair(raw, record, trust, target, boot, now):
    fields(trust, CODES)
    require(type(raw) is bytes and 0 < len(raw) <= 2 * MAX_PACKET_BYTES + 32, "H1_REVIEW_PAIR_SIZE")
    pair = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object, parse_constant=reject_number,
                      parse_float=reject_number)
    fields(pair, CODES)
    require(canonical_bytes(pair) == raw, "H1_REVIEW_PAIR_ENCODING")
    a._check_enrollment(record)
    public = (*trust.values(), *record["keys"].values(), record["pam_public_key"], record["assessor_public_key"])
    require(_nonzero(*public) and len(set(public)) == 7, "H1_REVIEW_ROLE_ALIAS")
    verifier = a.SignatureVerifier(record)
    rows = {k: _one(canonical_bytes(pair[k]), k, verifier, record, trust, target, boot, now) for k in CODES}
    require(rows["SOL"].decision_sha256 != rows["MUSE"].decision_sha256, "H1_REVIEW_REUSED")
    return pair, rows


def review_once(*, seat, credential, service, stop, deadline, expires_ns):
    """Called only by the confined service. There is deliberately no requested role argument.

    The manager owns and closes its tty, actor pidfd and immutable credential.
    The sole output is a verified envelope. No automatic transfer or installation.
    """
    _idle_h1()
    ctx = Custody(seat=seat, credential=credential, service=service, stop=stop, deadline=deadline)
    slot = _slot(ctx.profile, ctx.role)
    record, trust = ctx.record, ctx.trust
    require(uint(expires_ns, deadline), "H1_REVIEW_EXPIRY")
    start = time.monotonic_ns()
    body = _body(record, slot, digest(ctx.subject), ctx.boot, start, expires_ns)
    material = dict(request=body, subject=ctx.subject, login_uid=ctx.user,
                    service_generation=service.launch_generation,
                    valid_for_seconds_at_display=(expires_ns-start)//xf.SECOND,
                    no_replay=True, grants_h2=False)
    with ExitStack() as stack:
        pidfd = os.pidfd_open(os.getpid())
        stack.callback(os.close, pidfd)
        ctx.verified = linux.pin_process(service, pidfd)
        ctx.confirm(material, _idle_h1, deadline)
        _idle_h1()
        ctx.use(material, ctx.role)
        verifier = a.SignatureVerifier(record)
        key = _SealedKey(verifier, trust[slot], digest(record), xf.REVIEW, credential)
        try:
            ctx.recheck()
            _idle_h1()
            ctx.seat.current(ctx.user, ctx.boot)
            packet = key._seal(xf.REVIEW, body)
        finally:
            key.close()
        _one(packet, slot, verifier, record, trust, digest(ctx.subject), ctx.boot, time.monotonic_ns())
        ctx.recheck()
        _idle_h1()
        return packet


def inspect_pair(raw):
    """Read-only check, independent of owner authentication and reservation."""
    _idle_h1()
    anchors, subject = installed()
    authority = registry.installed_current(anchors)
    record, trust, _, _ = anchors
    boot = linux.boot_id()
    pair, rows = _pair(raw, record, trust, digest(subject), boot, time.monotonic_ns())
    observed, current = installed()
    authority.check()
    _idle_h1()
    require(digest(anchors) == digest(observed) and digest(subject) == digest(current)
            and boot == linux.boot_id() and time.monotonic_ns() < min(r.expires_ns for r in rows.values()),
            "H1_REVIEW_READBACK_CHANGED")
    return dict(reviews_sha256=digest(pair), subject_sha256=digest(subject),
                reviews={k: asdict(v) for k, v in rows.items()}, boot=boot, enrollment_sha256=digest(record),
                replay=False, owner_adopted=False, grants_h2=False)


def adoption_request(raw, execution, adoption_expires_ns, stop):
    """Private supervisor. Constructs the input to h1_reservation.reserve_once, without spending it."""
    require(os.getresuid() == os.getresgid() == (0,0,0) and type(execution) is h._Execution
            and not stop.is_set(), "H1_SUPERVISOR_ONLY")
    checked = inspect_pair(raw)
    anchors, subject = installed()
    record = anchors[0]
    host = execution.host
    require(digest(record) == checked["enrollment_sha256"] and checked["boot"] == host.boot_id
            and checked["subject_sha256"] == digest(xf.subject(execution.release, execution.component_sha256))
            == digest(subject) and host.host_sha256 == record["host_sha256"]
            and host.policy_sha256 == record["policy_sha256"]
            and (host.uid, host.gid) == (record["operator_uid"], record["operator_gid"])
            and execution.owner_sha256 == record["owner_sha256"] and _nonzero(execution.session_sha256),
            "H1_ADOPTION_CHANGED")
    token = challenge()
    opened, wall = time.monotonic_ns(), time.time_ns()
    expires = min(v["expires_ns"] for v in checked["reviews"].values())
    require(uint(adoption_expires_ns, opened + 1, expires) and not stop.is_set()
            and _nonzero(token) and token != execution.session_sha256, "H1_ADOPTION_TIME_OR_STOP")
    _idle_h1()
    return dict(action=xf.ACTION, scope=xf.SCOPE, subject_sha256=checked["subject_sha256"],
                reviews_sha256=checked["reviews_sha256"], enrollment_sha256=digest(record),
                owner_sha256=execution.owner_sha256, uid=host.uid, gid=host.gid, boot=host.boot_id,
                session_sha256=execution.session_sha256, challenge_sha256=token, opened_ns=opened,
                opened_unix_ns=wall, deadline_ns=min(opened+60*xf.SECOND, adoption_expires_ns),
                adoption_expires_ns=adoption_expires_ns)


def _adoption_material(record, subject, pair, session_sha256, boot, expires_ns):
    require(_nonzero(session_sha256) and uint(expires_ns, 1), "H1_SESSION_BINDING")
    return dict(action=xf.ACTION, scope=xf.SCOPE, subject_sha256=digest(subject),
                reviews_sha256=digest(pair), enrollment_sha256=digest(record),
                owner_sha256=record["owner_sha256"], uid=record["operator_uid"], gid=record["operator_gid"],
                boot=boot, session_sha256=session_sha256, adoption_expires_ns=expires_ns)


def _check_request(expected, request, ready, now):
    start, wall = request["opened_ns"], request["opened_unix_ns"]
    token, deadline = request["challenge_sha256"], request["deadline_ns"]
    require(uint(start, ready, now) and uint(wall, 1) and _nonzero(token)
            and token != expected["session_sha256"]
            and uint(deadline, now+1, min(start+60*xf.SECOND, expected["adoption_expires_ns"])),
            "H1_STALE_OR_UNBOUND_REQUEST")
    xf._equal(request, dict(**expected, opened_ns=start, opened_unix_ns=wall,
                            challenge_sha256=token, deadline_ns=deadline))


def _check_attestations(request, subject, reservation, spent, auth, now):
    """Call only after both source signatures have been opened in their own domains."""
    challenge_id = request["challenge_sha256"]
    at = reservation["reserved_ns"]
    shown, authenticated = auth["displayed_ns"], auth["authenticated_ns"]
    history = dict(schema=xf.PREFIX+"spent.v2", request_sha256=digest(request),
                   challenge_sha256=challenge_id, boot=request["boot"], reusable=False)
    require(uint(at, request["opened_ns"], now) and uint(shown, at+1, now)
            and uint(authenticated, shown+1, now) and now < request["deadline_ns"]
            and _nonzero(auth["polkit_cookie_sha256"], spent), "H1_ATTESTATION_TIME")
    xf._equal(reservation, dict(schema=xf.BURN, request_sha256=digest(request), challenge_sha256=challenge_id,
                               reserved_ns=at, history_sha256=digest(history), reusable=False))
    xf._equal(auth, dict(schema=xf.PAM, action=xf.ACTION, request_sha256=digest(request),
                        reservation_sha256=spent, displayed_sha256=sha256(xf.display(request, subject)).hexdigest(),
                        displayed_ns=shown, authenticated_ns=authenticated, session_sha256=request["session_sha256"],
                        polkit_cookie_sha256=auth["polkit_cookie_sha256"], identity_uid=request["uid"],
                        active=True, local=True, cached=False, fallback_admin=False, authentication="fresh_auth_self"))


def adoption_once(*, seat, credential, service, stop, deadline, raw, session_sha256, adoption_expires_ns, parent):
    """Independent platform side for H1 only. No signing of PAM, assessor or other review roles."""
    _idle_h1()
    ctx = Custody(seat=seat, credential=credential, service=service, stop=stop, deadline=deadline)
    require(ctx.role == "owner_platform" and type(parent) is ControlLink
            and parent.peer == (os.getppid(),0,0) and os.getppid() > 1
            and {parent.pidfd,parent.sock.fileno()}.isdisjoint(ctx.retained), "H1_PLATFORM_REQUIRED")
    parent.watch_stop(ctx.stop)
    pair, rows = _pair(raw, ctx.record, ctx.trust, digest(ctx.subject), ctx.boot, time.monotonic_ns())
    require(uint(adoption_expires_ns, deadline, min(v.expires_ns for v in rows.values())),
            "H1_ROLE_EXPIRY")
    expected = _adoption_material(ctx.record, ctx.subject, pair, session_sha256, ctx.boot, adoption_expires_ns)
    material = dict(request=expected, subject=ctx.subject, replay=False, grants_h2=False,
                    condition="Only after separate fresh XFCE Owner adoption and signed reservation and PAM")
    with ExitStack() as stack:
        pidfd = os.pidfd_open(os.getpid())
        stack.callback(os.close, pidfd)
        ctx.verified = linux.pin_process(service, pidfd)
        def running():
            ctx.alive()
            _idle_h1()
            require(os.getppid() == parent.peer[0], "H1_MANAGER_CHANGED")
        def guard():
            running()
            parent._check(a._live_deadline(ctx.limit))
            _live_channel(parent.sock)
        def quiet():
            guard()
            require(not select.select([parent.sock],[],[],0)[0], "H1_UNEXPECTED_FRAME")
        ctx.confirm(material, quiet, deadline)
        ready = time.monotonic_ns()
        quiet()
        parent.send("h-one-reviewed", dict(review=digest(expected)), a._live_deadline(deadline))
        row = _receive(parent, "h-one-evidence", deadline, guard)
        fields(row, ("request", "reservation", "new_xfce_auth"))
        req = row["request"]
        _check_request(expected, req, ready, time.monotonic_ns())
        ctx.limit = min(deadline, req["deadline_ns"])
        verifier = a.SignatureVerifier(ctx.record)
        reservation, spent = _signed(verifier, ctx.record["assessor_public_key"], xf.BURN,
                                     canonical_bytes(row["reservation"]))
        auth, auth_sha = _signed(verifier, ctx.record["pam_public_key"], xf.PAM,
                                 canonical_bytes(row["new_xfce_auth"]))
        _check_attestations(req, ctx.subject, reservation, spent, auth, time.monotonic_ns())
        quiet()
        ctx.use(material, "owner_platform")
        key = _SealedKey(verifier, ctx.record["keys"]["owner_platform"], digest(ctx.record), xf.OWNER, credential)
        try:
            quiet()
            decided, wall = time.monotonic_ns(), time.time_ns()
            require(decided < ctx.limit and wall > req["opened_unix_ns"]
                    and abs(wall - req["opened_unix_ns"] - (decided - req["opened_ns"])) < 10_000_000,
                    "H1_CLOCK_DRIFT")
            body = dict(schema=xf.OWNER, request_sha256=digest(req), new_xfce_auth_sha256=auth_sha,
                        decision="ADOPTED_H1_FOR_EXACT_TARGET_ONLY", decided_ns=decided, decided_unix_ns=wall,
                        scope=xf.SCOPE, grants_h2=False, replay=False)
            owner = key._seal(xf.OWNER, body)
            expected_decision = decisions.h1(ctx.authority,ctx.record,req,auth_sha,sha256(owner).hexdigest())
            quiet()
            ctx.authority.check(expected_decision["decision_id"])
            manifest = json.loads(key._seal(decisions.DOMAIN,expected_decision))
            decisions.verify(ctx.authority,verifier,ctx.record,manifest,expected_decision)
        finally:
            key.close()
        ctx.recheck()
        quiet()
        parent.send("h-one-authority",manifest,a._live_deadline(ctx.limit))
        parent.send("h-one-signed", dict(request=digest(req), new_xfce_acceptance=json.loads(owner)),
                    a._live_deadline(ctx.limit))
        from native_platform import _until_close
        _until_close(parent, ctx.limit, running)


def _check_owner(req, auth, auth_sha, body, now, clock):
    decided, wall = body["decided_ns"], body["decided_unix_ns"]
    require(uint(decided, auth["authenticated_ns"], now) and now < req["deadline_ns"]
            and uint(wall, req["opened_unix_ns"]+1, clock)
            and abs(wall-req["opened_unix_ns"]-(decided-req["opened_ns"])) < 10_000_000,
            "H1_MANAGER_CLOCK")
    xf._equal(body, dict(schema=xf.OWNER, request_sha256=digest(req), new_xfce_auth_sha256=auth_sha,
                         decision="ADOPTED_H1_FOR_EXACT_TARGET_ONLY", decided_ns=decided, decided_unix_ns=wall,
                         scope=xf.SCOPE, grants_h2=False, replay=False))


def _history_stamp(req, reservation):
    from h1_reservation import _match_spent
    from runtime.host_authority_platform.launch_contract import STATE
    from runtime.host_authority_platform.supervisor import _root_directory
    fd = _root_directory(STATE/"h1-xfce-history")
    try:
        require(os.fstat(fd).st_mode & 0o7777 == 0o700, "H1_HISTORY_PERMISSIONS")
        return _match_spent(fd, dict(kind=xf.KIND, request=req, reservation=reservation))
    finally:
        os.close(fd)


def manager_adoption(*, link, peer, operator_pidfd, execution, raw, adoption_expires_ns, stop, deadline,
                     native_seat=None):
    """Private supervisor driver for a separately authorized H1 operation only.

    The caller owns a dedicated link and must close it and the child on all outcomes.
    Resume the first yield only on return to the operator session. The next steps
    take canonical *signed* bytes from the assessor and the protected PAM agent.
    The driver never issues either receipt or publishes its result.
    """
    from role_manager import _manager
    from h2_pending import _session
    from h1_reservation import reserve_once
    _manager()
    _idle_h1()
    require(type(execution) is h._Execution and type(peer) is linux.ProcessPin
            and type(link) is ControlLink and peer.peer == linux.PeerCredentials(*link.peer)
            and peer.security_label == "aioa-h2-platform (enforce)"
            and uint(deadline, time.monotonic_ns()+1, adoption_expires_ns), "H1_MANAGER_CONTEXT")
    stop = a._SessionStop(stop)
    link.watch_stop(stop)
    pinned = linux.pin_process(peer, link.pidfd)
    anchors, subject = installed()
    record, trust, profile, _ = anchors
    authority = registry.installed_current(anchors)
    account = profile["accounts"]["owner_platform"]
    require((peer.peer.uid, peer.peer.gid) == (account["service_uid"], account["service_gid"])
            and peer.boot == execution.host.boot_id == linux.boot_id(), "H1_MANAGER_PEER")
    pair, rows = _pair(raw, record, trust, digest(subject), peer.boot, time.monotonic_ns())
    require(uint(adoption_expires_ns, deadline, min(v.expires_ns for v in rows.values())),
            "H1_REVIEWS_TOO_SHORT")
    expected = _adoption_material(record, subject, pair, execution.session_sha256, peer.boot, adoption_expires_ns)
    limit = deadline
    def guard():
        authority.check()
        _idle_h1()
        require(not stop.is_set() and time.monotonic_ns() < limit, "H1_MANAGER_STOP")
        link._check(a._live_deadline(limit))
        _live_channel(link.sock)
        pinned.check()
    def stable():
        guard()
        require(not select.select([link.sock],[],[],0)[0], "H1_MANAGER_EXTRA_FRAME")
        actual, current = installed()
        require(digest(anchors) == digest(actual) and digest(subject) == digest(current), "H1_CONTROL_CHANGED")
        _session(execution, operator_pidfd)
        guard()
    ready = _receive(link, "h-one-reviewed", limit, guard)
    xf._equal(ready, dict(review=digest(expected)))
    returned = yield ("return-to-xfce", digest(expected))
    require(returned is None, "H1_UNSOLICITED_DECISION")
    stable()
    if native_seat is not None:
        from live44_prompt import preflight_seat
        preflight_seat(native_seat,execution,peer,record)
        stable()
    start = time.monotonic_ns()
    req = adoption_request(raw, execution, adoption_expires_ns, stop)
    limit = req["deadline_ns"] = min(deadline, req["deadline_ns"])
    _check_request(expected, req, start, time.monotonic_ns())
    guard()
    # Point of no retry. Only the installed root supervisor can reserve this challenge.
    reservation = reserve_once(req)
    guard()
    verifier = a.SignatureVerifier(record)
    packet = yield ("assessor-reservation", canonical_bytes(dict(request=req, reservation=reservation)))
    stable()
    signed, spent = _signed(verifier, record["assessor_public_key"], xf.BURN, packet)
    xf._equal(signed, reservation)
    burn = json.loads(packet)
    stamp = _history_stamp(req, burn)
    guard()
    from live44_prompt import owner_window, fresh_auth
    with owner_window(execution, operator_pidfd, req, subject, pair, burn, stop, stamp, guard) as pending:
        if native_seat is None:
            # Existing external service contract. Only its enrolled PAM signature is admissible.
            packet = yield ("fresh-xfce-pam", canonical_bytes(dict(request=req, subject=subject,
                            reservation=burn, pending_sha256=digest(pending))))
        else:
            packet = fresh_auth(native_seat,execution,pending,peer,operator_pidfd,stop,guard)
    stable()
    auth, auth_sha = _signed(verifier, record["pam_public_key"], xf.PAM, packet)
    _check_attestations(req, subject, reservation, spent, auth, time.monotonic_ns())
    require(_history_stamp(req, burn) == stamp, "H1_HISTORY_CHANGED")
    data = dict(request=req, reservation=burn, new_xfce_auth=json.loads(packet))
    guard()
    link.send("h-one-evidence", data, a._live_deadline(limit))
    manifest = _receive(link, "h-one-authority", limit, guard)
    response = _receive(link, "h-one-signed", limit, guard)
    fields(response, ("request", "new_xfce_acceptance"))
    require(response["request"] == digest(req), "H1_MANAGER_REQUEST")
    envelope = response["new_xfce_acceptance"]
    owner, seal = _signed(verifier, record["keys"]["owner_platform"], xf.OWNER, canonical_bytes(envelope))
    stable()
    _check_owner(req, auth, auth_sha, owner, time.monotonic_ns(), time.time_ns())
    ids = (*xf.HISTORY.values(), spent, auth_sha, seal, *(v.decision_sha256 for v in rows.values()))
    require(_nonzero(*ids) and len(ids) == len(set(ids)) and _history_stamp(req, burn) == stamp,
            "H1_MANAGER_READBACK")
    guard()
    from runtime.host_authority_platform.launch_contract import STATE
    from runtime.host_authority_platform.supervisor import _root_directory
    from h1_reservation import _match_spent
    proof = dict(kind=xf.KIND, reviews=pair, new_xfce_acceptance=envelope, **data)
    fd = _root_directory(STATE/"h1-xfce-history")
    try:
        require(os.fstat(fd).st_mode & 0o7777 == 0o700 and _match_spent(fd,proof)==stamp,
                "H1_HISTORY_CHANGED")
        decisions.archive_h1(fd,proof,verifier,record,manifest)
        require(_match_spent(fd,proof)==stamp,"H1_HISTORY_CHANGED")
    finally:
        os.close(fd)
    stable()
    return canonical_bytes(proof)
