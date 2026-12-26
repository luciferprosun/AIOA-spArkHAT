"""AIOA platform role. Existing external provider or local, independently operated VT.

Local review is on the manager's private channel before the XFCE window.
It cannot issue anything until the later native-decision passes all checks.
No CLI, network listener, secret pathname or generic signing endpoint.
"""
from contextlib import ExitStack
from dataclasses import asdict, dataclass, replace
import json
import os
from pathlib import Path
import select
import socket
import time

import h2_subject as subject
import native_flow as flow
from h2_recovery import check_live
from native_receipts import _pending, _events, _receive, _live_channel
from native_flow import Pins, a, h, linux, _PRESENTED, _signed
from role_manager import assigned_child, ManagedRoles, _manager
from h2_pending import _warrant
from live44_custody import Custody
from runtime.browser_agent.sparkhat_browser._h2_issuer import _SealedKey
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.supervisor import _root_directory
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint
from runtime.browser_agent.sparkhat_browser._h2_broker import TRANSPORT
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _CAPS, _OWNER, _verify_owner
from runtime.browser_agent.sparkhat_browser._h2_xfce import installed_proof

import live44_decisions as decisions
import live44_registry as registry

EVENTS = ("begin", "paint", "completed")


@dataclass(frozen=True, slots=True, repr=False)
class Review:
    pending: bytes
    request: bytes
    message: bytes
    deadline_ns: int
    prior_owner: bytes | None = None


def _equal(left, right, reason):
    require(canonical_bytes(left) == canonical_bytes(right), reason)


def _events_for(request, pending, pins, ex, now):
    fields(request, ("pending", "pins", "events", "returned", "pam", "presentation"))
    _equal(request["pins"], asdict(pins), "PLATFORM_PINS")
    require(request["pending"] == digest(pending) and now < pending["deadline_ns"],
            "PLATFORM_PENDING")
    events = request["events"]
    fields(events, EVENTS)
    seen = {}
    for kind in EVENTS:
        _events(kind, events[kind], pins, ex, pending, seen, now)
        seen[kind] = events[kind]
    require(uint(seen["begin"]["uid"], 1)
            and uint(request["returned"], seen["completed"]["authenticated"], now),
            "PLATFORM_TIMING")
    return seen


def _bound_receipts(pam, shown, request, pending, ex, offer, events):
    host = ex.host
    person = dict(pid=ex.pid, start_ticks=ex.start_ticks, uid=host.uid, gid=host.gid,
                  boot=host.boot_id, session_sha256=ex.session_sha256, owner_sha256=ex.owner_sha256)
    common = dict(action=a._ACTION, offer_sha256=offer.digest(), challenge_sha256=offer.challenge_sha256,
                  identity_uid=host.uid, authenticated_ns=events["completed"]["authenticated"],
                  polkit_cookie_sha256=events["begin"]["cookie"])
    _equal(pam, dict(schema=a._PAM, subject=person, policy_sha256=host.policy_sha256,
                     pam_service="polkit-1", authentication="fresh_auth_self", cached=False,
                     fallback_admin=False, active=True, local=True, **common), "PLATFORM_PAM")
    _equal(shown, dict(schema=_PRESENTED, pending_sha256=digest(pending),
                       displayed_sha256=pending["display_sha256"], displayed_ns=events["paint"]["shown"],
                       session_sha256=ex.session_sha256, pam_receipt_sha256=digest(request["pam"]),
                       **common), "PLATFORM_DISPLAY")


def _first(request, pending, pins, ex, offer, verifier, enrollment):
    events = _events_for(request, pending, pins, ex, time.monotonic_ns())
    pub = enrollment["pam_public_key"]
    pam, seal = _signed(verifier, pub, a._PAM, canonical_bytes(request["pam"]))
    shown, _ = _signed(verifier, pub, _PRESENTED, canonical_bytes(request["presentation"]))
    _bound_receipts(pam, shown, request, pending, ex, offer, events)
    body = dict(schema=_OWNER, offer_sha256=offer.digest(), authentication="fresh_auth_self",
                platform_receipt_sha256=seal, authenticated_ns=pam["authenticated_ns"],
                cached=False, fallback_admin=False)
    return Review(canonical_bytes(pending), canonical_bytes(request),
                  canonical_bytes([_OWNER, body]), pending["deadline_ns"])


def _reply(*, request, pending, pins, ex, layout, history, offer, enrollment, qualification, guard):
    keys = a._check_enrollment(enrollment)
    verifier = a.SignatureVerifier(enrollment)
    first = _first(request, pending, pins, ex, offer, verifier, enrollment)
    guard()
    owner = yield first
    guard()
    body, receipt = _verify_owner(verifier, keys, offer, offer.digest(), owner, time.monotonic_ns())
    require(first.message == canonical_bytes([_OWNER, body]), "PLATFORM_OWNER_BINDING")
    approval = h._NativeApproval(ex, offer.layout_sha256, offer.h1_adoption_sha256, receipt,
                                 offer.attempt, "AUTHORIZE_ONCE", h._SCOPE, *_CAPS,
                                 offer.issued_ns, offer.expires_ns, offer.write_close_mode)
    value = h._Readback(layout, ex, history, approval)
    a._verify_pam(verifier, enrollment, offer, value, request["pam"], owner, keys, time.monotonic_ns())
    installed_proof(value, time.monotonic_ns())
    require(a._qualified(verifier, enrollment, keys, qualification, value, time.monotonic_ns())
            == offer.qualification_sha256, "PLATFORM_QUALIFICATION")
    events = request["events"]
    evidence = flow.Finished(value, canonical_bytes(request["pam"]), owner,
                             canonical_bytes(request["presentation"]), b"", digest(pending),
                             events["begin"]["cookie"], events["paint"]["shown"],
                             events["completed"]["authenticated"], request["returned"])
    desired = canonical_bytes([flow.CALLBACK, flow.transcript(pending, pins, evidence)])
    guard()
    result = yield replace(first, message=desired, prior_owner=owner)
    guard()
    item = replace(evidence, result=result)
    flow.verify_result(verifier, enrollment, qualification, pending, pins, item)
    installed_proof(value, time.monotonic_ns())
    guard()
    return dict(request=digest(request), owner=json.loads(owner), result=json.loads(result))


def _role(pins, pin, generation):
    require(type(pins) is Pins and type(pin) is linux.ProcessPin
            and pin.launch_generation == generation and pin.boot == linux.boot_id()
            and pin.instance_sha256 == pins.platform_sha256
            and pin.security_label == "aioa-h2-platform (enforce)"
            and Path("/proc/self/attr/current").read_text().strip() == pin.security_label
            and pin.peer == linux.PeerCredentials(os.getpid(), os.getuid(), os.getgid())
            and min(os.getuid(), os.getgid()) > 0 and 0 not in os.getgroups()
            and os.getresuid() == (os.getuid(),) * 3 and os.getresgid() == (os.getgid(),) * 3
            and os.getppid() == pins.supervisor_pid > 1, "PLATFORM_PROTECTED_ROLE")


def _target(authority):
    authority.check()
    release = authority.body["binding"]["release"]
    return (release["head"],release["tree"]),release["component_sha256"]


def _scope(offer, execution, layout, history, authority):
    target, component = _target(authority)
    require(type(offer) is a._Offer and offer.write_close_mode == TRANSPORT
            and type(execution) is h._Execution and execution.component_sha256 == component
            and (offer.head, offer.tree) == target == (execution.release.head, execution.release.tree)
            and type(layout) is h._Layout and type(history) is h._AdoptedH1
            and type(history.transfer) is h._H1Transfer and history.transfer.target == execution.release
            and history.expires_ns >= offer.expires_ns
            and offer.execution_sha256 == h._binding_hash(execution)
            and offer.layout_sha256 == h._binding_hash(layout)
            and offer.h1_adoption_sha256 == h._binding_hash(history), "PLATFORM_SCOPE")


def _lease(pending):
    directory = _root_directory(a.RUN)
    try:
        return check_live(directory, pending)
    finally:
        os.close(directory)


def _until_close(parent, limit, guard):
    watch = select.poll()
    watch.register(parent.sock, select.POLLIN | select.POLLRDHUP)
    while True:
        guard()
        parent._check(a._live_deadline(limit))
        states = watch.poll(25)
        if states:
            flags = states[0][1]
            require(flags & (select.POLLRDHUP | select.POLLHUP)
                    and not flags & (select.POLLERR | select.POLLNVAL)
                    and parent.sock.recv(1, socket.MSG_DONTWAIT | socket.MSG_PEEK) == b"",
                    "PLATFORM_SECOND_FRAME")
            guard()
            return


def _serve(*, startup, generation, stop, deadline, pins, pin, layout, history, custody):
    """Private provider protocol. One owner proof, transcript and matching decision.

    The native provider must abort the suspended generator on refusal or loss
    of authority and enforce STOP and the original deadline while deciding.
    Neither the parent nor Core can supply decisions on this channel.
    """
    _role(pins, pin, generation)
    require(uint(deadline, time.monotonic_ns()+1), "PLATFORM_DEADLINE")
    limit = deadline
    stop = a._SessionStop(stop)
    offset = linux.boottime_ns() - time.monotonic_ns()
    with ExitStack() as stack:
        require(custody is None or (type(custody) is Custody and custody.role == "owner_platform"
                and custody.service == pin), "PLATFORM_ROLE_REQUIRED")
        authority = custody.authority if custody else registry.installed_current()
        retained = custody.retained if custody else frozenset({0, 1, 2})
        ports = stack.enter_context(assigned_child(role="platform", startup=startup,
                                                   generation=generation, retained=retained,
                                                   stop=stop, deadline=deadline))
        fields(ports, ("parent",))
        parent = ports["parent"]
        require(type(parent) is ControlLink and parent.peer == (pins.supervisor_pid, 0, 0),
                "PLATFORM_PARENT")
        parent.watch_stop(stop)
        def process(pid):
            fd = os.pidfd_open(pid)
            stack.callback(os.close, fd)
            return fd
        own = linux.pin_process(pin, process(os.getpid()))
        def live():
            authority.check()
            require(not stop.is_set() and time.monotonic_ns() < limit
                    and abs(linux.boottime_ns() - time.monotonic_ns() - offset) < 10_000_000,
                    "PLATFORM_STOP_OR_EXPIRY")
            _role(pins, pin, generation)
            own.check()
            if custody:
                custody.alive()
        # Assignment precedes offer creation. The manager and the protected
        # Core check the warrant. The platform never reads Guardian storage.
        if custody:
            custody.verified = own
            reviewed = _receive(parent, "platform-review", deadline, live)
            earlier = _check_review(reviewed, pins, generation, layout, history, custody.record, deadline, authority)
            limit = earlier.expires_ns

            def before_prompt():
                live()
                subject._idle()
                h._absent(subject._PENDING)
                _live_channel(parent.sock)
                parent._check(a._live_deadline(limit))
                require(not select.select([parent.sock], [], [], 0)[0], "PLATFORM_SECOND_FRAME")

            custody.confirm(reviewed, before_prompt, limit)
            before_prompt()
            custody.recheck()
            parent.send("platform-reviewed", dict(review=digest(reviewed)), a._live_deadline(limit))
        request = _receive(parent, "native-decision", limit, live)
        pending, enrollment, ex = _pending(pins)
        offer = a._decode(a._Offer, pending["offer"])
        _scope(offer, ex, layout, history, authority)
        require(offer.expires_ns <= deadline, "PLATFORM_DEADLINE")
        limit = offer.expires_ns
        live()
        pins.check(ex, enrollment)
        require(os.getuid() not in {
            ex.host.uid, pins.agent_uid, pins.authority_uid, enrollment["core_uid"], enrollment["observer_uid"]
        }, "PLATFORM_ROLE_OVERLAP")
        _equal(pending["offer"], asdict(offer), "PLATFORM_OFFER")
        if custody:
            _equal(reviewed, _review(offer, pins, generation), "PLATFORM_REVIEW_MISMATCH")
            _equal(custody.record, enrollment, "PLATFORM_REGISTRATION_DRIFT")
        qualification = a._root_json(a._QUALIFICATION)
        proof, seal = _signed(a.SignatureVerifier(enrollment), enrollment["assessor_public_key"],
                              a._QUALIFIED, canonical_bytes(qualification))
        args = (str(ex.pid), pending["user"], pending["session_id"], "seat0", offer.digest(), digest(pending))
        peer, ticks = subject._binding(pending, enrollment, proof, seal, args, linux.boot_id(),
                                       time.monotonic_ns())
        refs = proof["evidence"]
        require((refs["platform"], refs["owner_h1"], refs["sol_h1"], refs["muse_h1"]) ==
                (pins.surface_sha256, history.decision_sha256, history.sol.decision_sha256,
                 history.muse.decision_sha256), "PLATFORM_ASSESSOR_DRIFT")
        lease = _lease(pending)
        operator = process(peer.pid)
        def current():
            live()
            if custody:
                custody.recheck()
            subject._check_process(peer, ticks, operator)
            _equal(_pending(pins)[:2], (pending, enrollment), "PLATFORM_INPUT_CHANGED")
            _equal(a._root_json(a._QUALIFICATION), qualification, "PLATFORM_QUALIFICATION_CHANGED")
            require(_lease(pending) == lease and subject.require_target(ex, enrollment),
                    "PLATFORM_LEASE_CHANGED")
            _live_channel(parent.sock)
            parent._check(a._live_deadline(pending["deadline_ns"]))
            require(not select.select([parent.sock], [], [], 0)[0], "PLATFORM_SECOND_FRAME")
            live()
        current()
        exchange = _reply(request=request, pending=pending, pins=pins, ex=ex, layout=layout,
                          history=history, offer=offer, enrollment=enrollment,
                          qualification=qualification, guard=current)
        if custody:
            reply = _decide(custody, reviewed, exchange, request, pending, offer, current)
        else:
            reply = yield from exchange
        current()
        body = decisions.h2(authority,enrollment,offer,ex,digest(reply["owner"]),digest(reply["result"]))
        authority.check(body["decision_id"])
        verifier = a.SignatureVerifier(enrollment)
        if custody:
            key = _SealedKey(verifier,enrollment["keys"]["owner_platform"],digest(enrollment),
                             decisions.DOMAIN,custody.credential)
            try:
                current()
                manifest = json.loads(key._seal(decisions.DOMAIN,body))
            finally:
                key.close()
        else:
            signed = yield Review(canonical_bytes(pending),canonical_bytes(request),
                                  canonical_bytes([decisions.DOMAIN,body]),pending["deadline_ns"],
                                  canonical_bytes(reply["owner"]))
            _signed(verifier,enrollment["keys"]["owner_platform"],decisions.DOMAIN,signed)
            manifest = json.loads(signed)
        current()
        decisions.verify(authority,verifier,enrollment,manifest,body)
        parent.send("native-authority",manifest,a._live_deadline(pending["deadline_ns"]))
        parent.send("native-signed", reply, a._live_deadline(pending["deadline_ns"]))
        _until_close(parent, offer.expires_ns, live)


def _review(offer, pins, generation):
    return dict(action=a._ACTION, scope=h._SCOPE, offer=asdict(offer), offer_sha256=offer.digest(),
                generation=generation, processes_sha256=digest(asdict(pins)),
                conditions="Only after separate fresh Owner confirmation, Polkit/PAM and live checks",
                cases=17, synthetic_gets=3, one_writer=True, chromium=1, max_tabs=2,
                public_network=False, private_profile=False, active_seconds=80, cleanup_by_seconds=90,
                retries=0, fallback=False, cost_usd=0, limits=_CAPS)


def _check_review(row, pins, generation, layout, history, enrollment, deadline, authority=None):
    require(type(row) is dict and "offer" in row, "PLATFORM_OFFER_REQUIRED")
    offer = a._decode(a._Offer, row["offer"])
    _equal(row, _review(offer, pins, generation), "PLATFORM_REVIEW_CHANGED")
    target, component = _target(authority or registry.installed_current())
    keys = a._check_enrollment(enrollment)
    require(offer.enrollment_sha256 == keys.enrollment_sha256
            and offer.boot == linux.boot_id() and offer.write_close_mode == TRANSPORT
            and (offer.head, offer.tree) == target and offer.issued_ns <= time.monotonic_ns()
            < offer.expires_ns <= min(deadline, history.expires_ns)
            and offer.layout_sha256 == h._binding_hash(layout)
            and offer.h1_adoption_sha256 == h._binding_hash(history)
            and type(history.transfer) is h._H1Transfer
            and (history.transfer.target.head, history.transfer.target.tree) == target,
            "PLATFORM_OFFER_DRIFT")
    proof, seal = _signed(a.SignatureVerifier(enrollment), enrollment["assessor_public_key"],
                          a._QUALIFIED, canonical_bytes(a._root_json(a._QUALIFICATION)))
    require(seal == offer.qualification_sha256 and proof["boot"] == offer.boot
            and proof["enrollment_sha256"] == offer.enrollment_sha256
            and proof["scope"] == h._SCOPE and proof["component_sha256"] == component
            and proof["evidence"]["platform"] == pins.surface_sha256
            and proof["write_close_mode"] == TRANSPORT
            and uint(proof["expires_ns"], offer.expires_ns), "PLATFORM_QUALIFICATION")
    return offer


@dataclass(frozen=True, slots=True, repr=False)
class _TranscriptFields:
    """Unsigned input to transcript(). This object cannot be used as a Finished result."""
    pam: bytes
    owner: bytes
    presentation: bytes
    cookie: str
    shown: int
    authenticated: int
    returned: int


def _decide(ctx, review, exchange, request, pending, offer, guard):
    """Only drive the two messages constructed by _reply. Never sign a supplied digest."""
    try:
        first = next(exchange)
        guard()
        require(type(first) is Review and first.prior_owner is None
                and first.pending == canonical_bytes(pending)
                and first.request == canonical_bytes(request)
                and first.deadline_ns == pending["deadline_ns"] <= offer.expires_ns
                and review["offer_sha256"] == offer.digest(), "PLATFORM_UNSIGNED_BINDING")
        verifier = a.SignatureVerifier(ctx.record)
        keys = a._check_enrollment(ctx.record)
        pam, seal = _signed(verifier, ctx.record["pam_public_key"], a._PAM, canonical_bytes(request["pam"]))
        owner_body = dict(schema=_OWNER, offer_sha256=offer.digest(), authentication="fresh_auth_self",
                          platform_receipt_sha256=seal, authenticated_ns=pam["authenticated_ns"],
                          cached=False, fallback_admin=False)
        require(first.message == canonical_bytes([_OWNER, owner_body]), "PLATFORM_OWNER_CHANGED")
        ctx.use(review, "owner_platform")
        guard()
        key = _SealedKey(verifier, keys.owner_platform, digest(ctx.record), _OWNER, ctx.credential)
        try:
            guard()
            owner = key._seal(_OWNER, owner_body)
            guard()
            second = exchange.send(owner)
            guard()
            events = request["events"]
            pins = Pins(**request["pins"])
            evidence = _TranscriptFields(canonical_bytes(request["pam"]), owner,
                                         canonical_bytes(request["presentation"]),
                                         events["begin"]["cookie"], events["paint"]["shown"],
                                         events["completed"]["authenticated"], request["returned"])
            body = flow.transcript(pending, pins, evidence)
            require(type(second) is Review and second == replace(first, prior_owner=owner,
                    message=canonical_bytes([flow.CALLBACK, body])), "PLATFORM_TRANSCRIPT_DRIFT")
            guard()
            result = key._seal(flow.CALLBACK, body)
        finally:
            key.close()
        guard()
        try:
            exchange.send(result)
        except StopIteration as end:
            _equal(end.value, dict(request=digest(request), owner=json.loads(owner),
                                   result=json.loads(result)), "PLATFORM_REPLY_DRIFT")
            guard()
            return end.value
        raise RuntimeError("PLATFORM_EXTRA_REQUEST")
    finally:
        exchange.close()


def platform_once(*, startup, generation, stop, deadline, pins, pin, layout, history):
    """Keep the original external-provider adapter. All three linked signatures are mandatory."""
    yield from _serve(startup=startup, generation=generation, stop=stop, deadline=deadline, pins=pins,
                      pin=pin, layout=layout, history=history, custody=None)


def local_platform_once(*, startup, generation, stop, deadline, pins, pin, layout, history, seat, credential):
    """Private platform child. The manager owns the retained descriptors until exit."""
    _role(pins, pin, generation)
    ctx = Custody(seat=seat, credential=credential, service=pin, stop=stop, deadline=deadline)
    require(ctx.role == "owner_platform" and ctx.user not in {pins.agent_uid, pins.authority_uid}
            and os.getuid() not in {pins.agent_uid, pins.authority_uid},
            "PLATFORM_WRONG_ROLE")
    stream = _serve(startup=startup, generation=generation, stop=stop, deadline=deadline, pins=pins,
                    pin=pin, layout=layout, history=history, custody=ctx)
    try:
        next(stream)
    except StopIteration:
        return
    finally:
        stream.close()
    raise RuntimeError("PLATFORM_EXTERNAL_CONTROL_FORBIDDEN")


def review_before_xfce(manager, *, offer, warrant, history):
    """Manager-side preflight for the local backend, strictly before ManagedRoles.dispatch.

    On return the protected manager waits for the SAME operator session to be active.
    No approval is exported. Dispatch still performs the original checks and challenge.
    """
    _manager()
    require(type(manager) is ManagedRoles and not manager.spent
            and not hasattr(manager, "_local_review_started"), "PLATFORM_MANAGER_REQUIRED")
    manager._local_review_started = True
    try:
        authority = registry.installed_current()
        _scope(offer, manager.execution, manager.layout, history, authority)
        parent = manager.links.extra["platform"]
        peer = manager.extra["platform"]
        require(type(parent) is ControlLink and peer.peer == linux.PeerCredentials(*parent.peer)
                and peer.instance_sha256 == manager.pins.platform_sha256, "PLATFORM_SERVICE_CHANGED")
        handle = linux.pin_process(peer, parent.pidfd)
        row = _review(offer, manager.pins, manager.generation)
        def current():
            authority.check()
            subject._idle()
            h._absent(subject._PENDING)
            handle.check()
            require(not manager.spent and not manager.stop.is_set()
                    and time.monotonic_ns() < offer.expires_ns <= manager.deadline,
                    "PLATFORM_MANAGER_STOP")
        current()
        _warrant(a._check_enrollment(a._root_json(a._ENROLL)), offer, warrant)
        parent.send("platform-review", row, a._live_deadline(offer.expires_ns))
        response = _receive(parent, "platform-reviewed", offer.expires_ns, current)
        _equal(response, dict(review=digest(row)), "PLATFORM_RECEIPT_DRIFT")
        current()
    except BaseException:
        manager.close()
        raise
