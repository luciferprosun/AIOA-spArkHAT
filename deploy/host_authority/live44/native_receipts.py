"""Private, one-shot PAM attestor and verifier of the independent platform reply."""
from dataclasses import asdict
from hashlib import sha256
import json
import os
import select
import socket
import time

from native_flow import (Pins, NativeRound, a, h, linux, _nonzero, review_bytes, _PRESENTED, _signed)
from h2_pending import _challenge, _PENDING, _idle
from native_gio import Check, dispatch_check, system_bus, until, seat_once
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import fields, canonical_bytes, digest, require, uint
from runtime.browser_agent.sparkhat_browser._h2_issuer import _SealedKey
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _CAPS, _verify_owner
from runtime.browser_agent.sparkhat_browser._h2_linux import _live_channel


def _wait(link,limit,guard):
    require(type(link) is ControlLink,"NATIVE_CONTROL_REQUIRED")
    while True:
        guard()
        link._check(a._live_deadline(limit))
        _live_channel(link.sock)
        if select.select([link.sock],[],[],0.05)[0]:
            return


def _receive(link,kind,limit,guard):
    _wait(link,limit,guard)
    _,body,_=link.receive(a._live_deadline(limit),kind=kind)
    guard()
    return body


def _pending(pins):
    _idle()
    pending=a._root_json(_PENDING)
    data=a._root_json(a._ENROLL)
    a._check_enrollment(data)
    ex=a._decode(h._Execution,pending["execution"])
    pins.check(ex,data)
    require(pending["action"]==a._ACTION and pending["scope"]==h._SCOPE
            and ex.host.boot_id==linux.boot_id() and time.monotonic_ns()<pending["deadline_ns"]
            and pending["display_sha256"]==sha256(review_bytes(pending)).hexdigest(),
            "NATIVE_PENDING_DRIFT")
    return pending,data,ex


def _input(pins,adoption):
    if adoption is None:
        return _pending(pins),None
    from live44_prompt import participant
    return participant(pins,adoption)


def listen(link,pins,guard,limit,view,confirm,conversation,*,adoption=None):
    require(type(link) is ControlLink and link.peer[:2]==(pins.agent_pid,pins.agent_uid)
            and os.getpid()==pins.seat_pid, "NATIVE_SEAT_CHANNEL")
    request=_receive(link,"seat-prepare",limit,guard)
    (pending,_,_),check=_input(pins,adoption)
    require(request==dict(pending=digest(pending),seat=pins.seat_sha256),"NATIVE_SEAT_REQUEST")
    def current():
        if check is not None:
            check()
        return guard()
    seat_once(pending,pins,link,current,view,confirm,conversation)


def _events(kind,data,pins,ex,pending,seen,now):
    if kind=="begin":
        fields(data,("sender","cookie","pending","uid","caller_pid","subject_pid"))
        require(data["sender"]==pins.daemon and _nonzero(data["cookie"])
                and data["pending"]==digest(pending) and data["uid"]==ex.host.uid
                and data["caller_pid"]==pins.supervisor_pid and data["subject_pid"]==ex.pid,
                "NATIVE_ATTEST_BEGIN")
    elif kind=="paint":
        fields(data,("cookie","displayed_sha256","shown"))
        require(data["cookie"]==seen["begin"]["cookie"]
                and data["displayed_sha256"]==pending["display_sha256"]
                and uint(data["shown"],pending["requested_ns"]+1,now),"NATIVE_ATTEST_DISPLAY")
    else:
        fields(data,("cookie","authenticated","gained"))
        require(kind=="completed" and data["cookie"]==seen["begin"]["cookie"]
                and uint(data["authenticated"],seen["paint"]["shown"]+1,now)
                and data["gained"] is True,"NATIVE_ATTEST_PAM")


def _receipts(key,ex,pending,seen):
    offer=a._decode(a._Offer,pending["offer"])
    host=ex.host
    subject=dict(pid=ex.pid,start_ticks=ex.start_ticks,uid=host.uid,gid=host.gid,boot=host.boot_id,
                 session_sha256=ex.session_sha256,owner_sha256=ex.owner_sha256)
    shared=dict(action=a._ACTION,offer_sha256=offer.digest(),challenge_sha256=offer.challenge_sha256,
                identity_uid=host.uid,authenticated_ns=seen["completed"]["authenticated"],
                polkit_cookie_sha256=seen["begin"]["cookie"])
    body=dict(schema=a._PAM,subject=subject,policy_sha256=host.policy_sha256,pam_service="polkit-1",
              authentication="fresh_auth_self",cached=False,fallback_admin=False,active=True,local=True,**shared)
    pam=json.loads(key._seal(a._PAM,body))
    shown=dict(schema=_PRESENTED,pending_sha256=digest(pending),displayed_sha256=pending["display_sha256"],
               session_sha256=ex.session_sha256,pam_receipt_sha256=digest(pam),
               displayed_ns=seen["paint"]["shown"],**shared)
    return dict(pam=pam,presentation=json.loads(key._seal(_PRESENTED,shown)))


def attest_once(parent,seat,pins,guard,limit,credential,*,adoption=None):
    """The protected PAM role receives no password, cookie, platform key or operator socket."""
    require(type(parent) is type(seat) is ControlLink and parent.peer==(os.getppid(),0,0)
            and parent.peer[0]==pins.supervisor_pid and os.getpid()==pins.agent_pid
            and os.getresuid()==(pins.agent_uid,)*3 and parent.identity!=seat.identity,
            "NATIVE_ATTEST_ROLE")
    request=_receive(parent,"native-prepare",limit,guard)
    (pending,data,ex),check=_input(pins,adoption)
    limit=min(pending["deadline_ns"],limit)
    binding=dict(pending=digest(pending),seat=pins.seat_sha256)
    require(request==binding and seat.peer==(pins.seat_pid,ex.host.uid,ex.host.gid),"NATIVE_ATTEST_ROLE")
    def current():
        require(guard()==pins,"NATIVE_ATTEST_DRIFT")
        if check is None:
            require((pending,data,ex)==_pending(pins),"NATIVE_ATTEST_DRIFT")
        else:
            check()
        for peer in (parent,seat):
            peer._check(a._live_deadline(limit))
            _live_channel(peer.sock)
    current()
    seat.send("seat-prepare",binding,a._live_deadline(limit))
    require(_receive(seat,"seat-ready",limit,current)==binding,"NATIVE_REGISTRATION_DRIFT")
    parent.send("native-ready",binding,a._live_deadline(limit))
    seen={}
    for kind in ("begin","paint","completed"):
        msg=_receive(seat,"native-agent",limit,current)
        fields(msg,("event","data"))
        require(msg["event"]==kind,"NATIVE_ATTEST_ORDER")
        _events(kind,msg["data"],pins,ex,pending,seen,time.monotonic_ns())
        parent.send("native-agent",msg,a._live_deadline(limit))
        reply=_receive(parent,"native-ack",limit,current)
        require(reply==dict(digest=digest(msg)),"NATIVE_ATTEST_ACK")
        seen[kind]=msg["data"]
        seat.send("native-ack",reply,a._live_deadline(limit))
    # Only the supervisor's actual outstanding CheckAuthorization can authorize this step.
    done=_receive(parent,"native-return",limit,current)
    fields(done,("pending","events","returned"))
    require(done["pending"]==digest(pending) and done["events"]==digest(seen)
            and uint(done["returned"],seen["completed"]["authenticated"],time.monotonic_ns()),
            "NATIVE_ATTEST_RETURN")
    current()
    if check is not None:
        from live44_prompt import pam_body,xf
    domain=a._PAM if check is None else xf.PAM
    key=_SealedKey(a.SignatureVerifier(data),data["pam_public_key"],digest(data),domain,credential)
    try:
        if check is None:
            replies=_receipts(key,ex,pending,seen)
        else:
            body=pam_body(pending,seen)
            current()
            replies=dict(pam=json.loads(key._seal(domain,body)))
    finally:
        key.close()
    current()
    parent.send("native-proof",replies,a._live_deadline(limit))
    # Keep both pinned processes alive until the platform response has been verified.
    accepted=_receive(parent,"native-retire",limit,current)
    require(accepted==dict(pending=digest(pending)),"NATIVE_RETIRE_DRIFT")
    seat.send("seat-retire",accepted,a._live_deadline(limit))
    _,retired,_=seat.receive(a._live_deadline(limit),kind="seat-retired")
    require(retired==accepted,"NATIVE_SEAT_RETIRE_DRIFT")
    seat.sock.shutdown(socket.SHUT_WR)
    seat.close()
    parent.send("native-idle",retired,a._live_deadline(limit))
    from native_dispatch import closed
    until_ns=a._decode(a._Offer,pending["offer"]).expires_ns if check is None else limit
    def idle():
        require(linux.boot_id()==ex.host.boot_id and parent.peer==(os.getppid(),0,0),
                "NATIVE_PARENT_CHANGED")
    _wait(parent,until_ns,idle)
    _,end,_=parent.receive(a._live_deadline(until_ns),kind="h-two-close" if check is None else "h-one-close")
    require(end==accepted,"NATIVE_CLOSE_DRIFT")
    closed(parent,end,until_ns,kind="h-two-closed" if check is None else "h-one-closed")


def _finish(flow,agent,platform,layout,history,events):
    flow.live()
    require(flow.step=="finish" and tuple(events)==("begin","paint","completed"),"NATIVE_RESULT_REQUIRED")
    pending=flow.pending
    until_ns=pending["deadline_ns"]
    offer=a._decode(a._Offer,pending["offer"])
    keys=a._check_enrollment(flow.enrollment)
    require(h._binding_hash(layout)==offer.layout_sha256 and h._binding_hash(history)==offer.h1_adoption_sha256,
            "NATIVE_LAUNCH_BINDING")
    agent.send("native-return",dict(pending=digest(pending),events=digest(events),returned=flow.returned),
               a._live_deadline(until_ns))
    proof=_receive(agent,"native-proof",until_ns,flow.live)
    fields(proof,("pam","presentation"))
    for name,domain in (("pam",a._PAM),("presentation",_PRESENTED)):
        _signed(flow.verifier,flow.enrollment["pam_public_key"],domain,canonical_bytes(proof[name]))
    # No local substitute for the separately enrolled platform decision.
    request=dict(pending=digest(pending),pins=asdict(flow.pins),events=events,returned=flow.returned,**proof)
    platform.send("native-decision",request,a._live_deadline(until_ns))
    import live44_registry as registry
    import live44_decisions as decisions
    authority=registry.installed_current()
    packet=_receive(platform,"native-authority",until_ns,flow.live)
    response=_receive(platform,"native-signed",until_ns,flow.live)
    fields(response,("request","owner","result"))
    require(response["request"]==digest(request),"NATIVE_PLATFORM_DRIFT")
    owner=canonical_bytes(response["owner"])
    _,receipt=_verify_owner(flow.verifier,keys,offer,offer.digest(),owner,time.monotonic_ns())
    approval=h._NativeApproval(flow.ex,offer.layout_sha256,offer.h1_adoption_sha256,receipt,
             offer.attempt,"AUTHORIZE_ONCE",h._SCOPE,*_CAPS,offer.issued_ns,offer.expires_ns,offer.write_close_mode)
    value=h._Readback(layout,flow.ex,history,approval)
    result=flow.accept_signed(value,dict(owner=response["owner"],result=response["result"],**proof))
    flow.decision_id=decisions.accept_h2(authority,flow.verifier,flow.enrollment,packet,offer,result)
    flow.authority,flow.authority_packet=authority,packet
    return result


def authorize(stack,core,execution,offer,warrant,pins,current,agent,platform,layout,history):
    require(type(pins) is Pins and type(agent) is type(platform) is ControlLink
            and agent.peer[:2]==(pins.agent_pid,pins.agent_uid) and platform.identity!=agent.identity,
            "NATIVE_ROLE_LINKS")
    with _challenge(core,execution,offer,warrant) as (_,_,window):
        flow=NativeRound(window,pins,current)
        flow.live()
        bus=system_bus(stack,pins)
        request=dict(pending=digest(flow.pending),seat=pins.seat_sha256)
        limit=flow.pending["deadline_ns"]
        agent.send("native-prepare",request,a._live_deadline(limit))
        require(_receive(agent,"native-ready",limit,flow.live)==request,"NATIVE_SEAT_REQUIRED")
        check=Check(bus,flow,agent)
        dispatch_check(stack,check)
        until(lambda: flow.step=="finish",flow.live)
        evidence=_finish(flow,agent,platform,layout,history,check.events)
        agent.send("native-retire",dict(pending=digest(flow.pending)),a._live_deadline(limit))
        _,end,_=agent.receive(a._live_deadline(limit),kind="native-idle")
        require(end==dict(pending=digest(flow.pending)),"NATIVE_CLOSE_DRIFT")
    flow.accepted(evidence)
    return flow,evidence
