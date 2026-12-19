"""One foreground dispatch loop per enrolled process. No command line or direct authorization."""
from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import os
from pathlib import Path
import select
import socket
import time

from native_flow import a,h,linux,_signed,_nonzero,policy_readback
from native_receipts import authorize
import live44_decisions as decisions
from release_target import require_target, check_ci
from protected_core import _PromptState, _STAGES, accept_finish
from protected_supervisor import (Supervisor, WitnessDriver, pin_roles, role_peers, bind_processes,
                                  pin_pair, Leader, remote, launch, capture_data, _live_channel)
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import require,fields,digest,canonical_bytes,uint
from runtime.browser_agent.sparkhat_browser._h2_broker import TRANSPORT, CLEANUP_NS
from runtime.browser_agent.sparkhat_browser._h2_transport import _TransportEndpoint

NET="aioa.live44.h2.isolated-net.v1"


def readable(links,limit,stop):
    """Priority is insertion order. Any STOP, pidfd exit or hangup wins over data."""
    require(links and all(type(link) is ControlLink for link in links.values())
            and len({x.identity for x in links.values()})==len(links),"DISPATCH_LINK_ALIAS")
    fds=[x.sock.fileno() for x in links.values()]
    pids={x.pidfd for x in links.values()}
    require(not pids.intersection(fds),"DISPATCH_PIDFD_ALIAS")
    poll=select.poll()
    for fd in [*fds,*pids]:
        poll.register(fd,select.POLLIN|select.POLLRDHUP)
    while True:
        require(not stop.is_set() and time.monotonic_ns()<limit,"DISPATCH_STOP")
        for link in links.values():
            link._check(a._live_deadline(limit))
        remaining=limit-time.monotonic_ns()
        require(remaining>0,"DISPATCH_STOP")
        events=dict(poll.poll(min(40,(remaining+999_999)//1_000_000)))
        require(not stop.is_set() and time.monotonic_ns()<limit
                and all(fd in fds and mask==select.POLLIN for fd,mask in events.items()),
                "DISPATCH_LOST_OR_STOPPED")
        for key,link in links.items():
            if link.sock.fileno() in events:
                _live_channel(link.sock)
                return key


def receive_rights(stack,link,kind,until,count=4):
    _,body,rights=link.receive(a._live_deadline(until),kind=kind,count=count)
    for fd in rights:
        stack.callback(os.close,fd)
    require(len(rights)==len(set(rights))==count,"DISPATCH_BAD_RIGHTS")
    return body,rights


def closed(parent,record,until,*,kind="h-two-closed"):
    """Keep the caller's pidfd usable through receipt of the final acknowledgement."""
    parent.send(kind,record,a._live_deadline(until))
    poll=select.poll()
    poll.register(parent.sock,select.POLLIN|select.POLLRDHUP)
    while True:
        parent._check(a._live_deadline(until))
        remaining=until-time.monotonic_ns()
        require(remaining>0,"DISPATCH_CLOSE_TIMEOUT")
        ready=poll.poll(min(40,(remaining+999_999)//1_000_000))
        if ready:
            parent._check(a._live_deadline(until))
            mask=ready[0][1]
            require(mask & (select.POLLHUP|select.POLLRDHUP) and not mask & (select.POLLERR|select.POLLNVAL)
                    and parent.sock.recv(1,socket.MSG_PEEK|socket.MSG_DONTWAIT)==b"",
                    "DISPATCH_AFTER_CLOSE")
            return


def retire(links,records,until,stop,supervisor):
    receipt=None
    require(set(links)==set(records) and links and not stop.is_set(),"DISPATCH_RETIRE_ROLES")
    pending=dict(links)
    for role,link in pending.items():
        require(not stop.is_set(),"DISPATCH_STOP")
        link.send("h-two-close",records[role],a._live_deadline(until))
    while pending:
        role=readable(pending,until,stop)
        if role=="core" and receipt is None:
            _,receipt,_=pending[role].receive(a._live_deadline(until),kind="h-two-receipt")
            f=supervisor.flow
            f.authority.check(f.decision_id)
            decisions.check_receipt(f.verifier,a._check_enrollment(f.enrollment),receipt,
                                    f.authority_packet,supervisor.offer,supervisor.warrant,
                                    digest(supervisor.claim_record["claim"]),records["core"]["retirement"],
                                    supervisor.start)
            continue
        _,reply,_=pending.pop(role).receive(a._live_deadline(until),kind="h-two-closed")
        require(canonical_bytes(reply)==canonical_bytes(records[role]),"DISPATCH_CLOSE_DRIFT")
    require(receipt is not None and not stop.is_set(),"DISPATCH_MISSING_RECEIPT")
    supervisor.flow.authority.check(supervisor.flow.decision_id)
    # A pinned inherited duplicate must not keep the peer waiting for EOF.
    # Only close these private control directions after all roles acknowledged.
    for link in links.values():
        require(not stop.is_set() and time.monotonic_ns()<until,"DISPATCH_STOP")
        link.sock.shutdown(socket.SHUT_WR)
    return receipt


def checked_pair(body,rights,grant):
    fields(body,("grant","pair","rows"))
    rows=tuple(a._decode(Leader,item) for item in body["rows"])
    require(body["grant"]==grant and body["pair"]==pin_pair(rows,rights),"DISPATCH_PAIR")
    return rows


def checked_workers(body,rights,rows,grant,groups):
    fields(body,("grant","groups","workers"))
    workers=body["workers"]
    require(body["grant"]==grant and body["groups"]==groups,"DISPATCH_GROUP_DRIFT")
    remote.validate_workers(dict(workers=workers,binding=digest(
        [grant,groups,[asdict(row) for row in rows],workers])),grant,groups,rows,rights)
    for i,worker in enumerate(workers):
        fields(worker,("role","worker","peer_inode","accepted_inode","path"))
        linux._check_pidfd(rights[2*i],worker["worker"])
        require(os.fstat(rights[2*i+1]).st_ino==worker["accepted_inode"],"DISPATCH_PEER_DRIFT")
    return workers


def _cleanup_record(offer,retirement,until):
    require(type(offer) is a._Offer and _nonzero(retirement)
            and uint(until,max(offer.issued_ns+CLEANUP_NS,time.monotonic_ns()+1),offer.expires_ns),
            "DISPATCH_CLEANUP_DRIFT")
    return dict(offer=offer.digest(),retirement=retirement,cleanup_ns=until)


def _close_operator(operator,offer,retirement,until,stop):
    """Core has revoked before asking for the operator's final local readback."""
    data=_cleanup_record(offer,retirement,until)
    require(not stop.is_set(),"DISPATCH_STOP")
    operator.send("h-two-retire",data,a._live_deadline(until))
    readable(dict(operator=operator),until,stop)
    _,reply,_=operator.receive(a._live_deadline(until),kind="h-two-retired")
    cases=reply["cases_sha256"]
    require(not stop.is_set() and _nonzero(cases)
            and canonical_bytes(reply)==canonical_bytes(dict(data,cases_sha256=cases)),
            "CORE_OPERATOR_RETIREMENT_DRIFT")
    return cases


def _cases_sha256(receipts):
    """The operator and independent reviewer can recompute the same ordered evidence digest."""
    from runtime.browser_agent.sparkhat_browser._h2_broker import _CaseReceipt, _BrowserWitness
    from runtime.browser_agent.sparkhat_browser._h2_http import _load_cases
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    steps=_load_cases()["ordered_steps"]
    require(len(receipts)==len(steps)==17,"OPERATOR_CASE_COUNT")
    rows=[]
    for receipt,step in zip(receipts,steps,strict=True):
        require(type(receipt) is _CaseReceipt and type(receipt.browser) is _BrowserWitness
                and receipt.case_id==receipt.browser.case_id==step["id"]
                and receipt.browser.vector_sha256==canonical_sha256(step["vector"])
                and receipt.browser.record_sha256==canonical_sha256(receipt.browser.record),
                "OPERATOR_CASES_UNVERIFIED")
        rows.append((receipt.case_id,receipt.browser.vector_sha256,receipt.browser.record_sha256))
    return digest(rows)


def _operator_departure(core,offer,result,stop):
    """Never acknowledge from a partial case list, local cleanup failure or a mismatched receipt."""
    require(result["state"]=="EVIDENCE_PENDING_REVIEW" and result["cleanup"]=="VERIFIED"
            and result["reason"] is None and result["first_unsettled_case"] is None
            and result["browser_cleanup"]==result["receiver_cleanup"]=="VERIFIED"
            and len(result["cases"])==17 and result["kernel_records"],"OPERATOR_CLEANUP_UNVERIFIED")
    until=result["cleanup_ns"]
    seal=digest(result["kernel_records"][-1]["retirement"])
    data=_cleanup_record(offer,seal,until)
    readable(dict(core=core),until,stop)
    _,request,_=core.receive(a._live_deadline(until),kind="h-two-retire")
    require(not stop.is_set() and canonical_bytes(request)==canonical_bytes(data),
            "OPERATOR_RETIREMENT_DRIFT")
    closed(core,dict(data,cases_sha256=_cases_sha256(result["cases"])),until,kind="h-two-retired")
    require(not stop.is_set() and time.monotonic_ns()<until,"DISPATCH_STOP")


def core_once(prompt,parent,operator,observer,transport,approver,committer,stop):
    """Single Core writer. The synchronous parent fence has no competing reader."""
    require(type(prompt) is _PromptState and prompt.index==0 and not prompt.failed,"CORE_ALREADY_USED")
    limit=prompt.offer.expires_ns
    core=close=None
    links=dict(parent=parent,operator=operator,observer=observer)
    if prompt.offer.write_close_mode==TRANSPORT:
        require(type(transport) is ControlLink and transport.peer==observer.peer,"CORE_TRANSPORT_PEER")
        links["transport"]=transport
    else:
        require(transport is None,"CORE_UNEXPECTED_TRANSPORT")
    try:
        stop=a._SessionStop(stop)
        for link in links.values():
            link.watch_stop(stop)
        for _ in _STAGES:
            require(readable(links,limit,stop)=="parent","CORE_PROMPT_EARLY_REQUEST")
            prompt.serve_one(parent)
        require(readable(links,limit,stop)=="parent","CORE_FINISH_ORDER")
        core=accept_finish(prompt,parent,approver,committer)
        limit=min(limit,core.auth.expires_ns)
        require(readable(links,limit,stop)=="parent","CORE_NOT_PUBLISHED")
        _,start,_=parent.receive(a._live_deadline(limit),kind="h-two-open")
        require(start==dict(context=core.binding),"CORE_OPEN_DRIFT")
        with core.service._gate.hold():
            core._current()
            operator.send("h-two-open",dict(offer=prompt.offer.digest()),a._live_deadline(limit))
        while True:
            if core.start is not None:
                # Only the parent retirement frame is valid after active expiry.
                limit=min(limit,core.start+CLEANUP_NS)
            name=readable(links,limit,stop)
            if name=="parent":
                _,end,_=parent.receive(a._live_deadline(limit),kind="h-two-close")
                fields(end,("context","retirement"))
                require(core.sent and core.start is not None and end["context"]==core.binding,
                        "CORE_CLOSE_ORDER")
                core.revoke()
                until=core.start+CLEANUP_NS
                cases=_close_operator(operator,prompt.offer,end["retirement"],until,stop)
                proof=decisions.complete(core,end["retirement"],stop,cases)
                parent.send("h-two-receipt",proof,a._live_deadline(until))
                closed(parent,end,until)
                operator.sock.shutdown(socket.SHUT_WR)
                return
            if name=="transport":
                with core.service._gate.hold():
                    core._transport_guard(transport)
                    cookie=core.readback.net_cookie
                    require(cookie is not None,"CORE_BROWSER_NET_REQUIRED")
                    if close is None:
                        close=_TransportEndpoint(core.endpoint,transport,int(cookie))
                    require(close.cookie==int(cookie),"CORE_BROWSER_NET_DRIFT")
                close.serve_one()
            else:
                core.serve_one(links[name],observer=name=="observer")
    finally:
        prompt.failed=True
        if core is not None:
            core.revoke()
        for link in links.values():
            link.close()


def operator_once(spec,offer,stop):
    """Own the raw Core socket for this invocation. Only the installed consumer may read OPEN."""
    enrollment=a._root_json(a._ENROLL)
    a._check_enrollment(enrollment)
    require(os.getresuid()==(enrollment["operator_uid"],)*3 and os.getuid()!=0,"OPERATOR_UID")
    with ExitStack() as stack:
        opening=a._OperatorOpening(spec,enrollment["core_uid"],stack,stop)
        readable(dict(core=opening.channel.link),offer.expires_ns,stop)
        record=a._root_json(a._LAUNCH)
        a._assert_running(digest(record))
        actual=a._Offer.from_readback(a._readback(record["readback"]),a._check_enrollment(enrollment),
                  digest(a._root_json(a._QUALIFICATION)),record["challenge_sha256"],record["policy_epoch"])
        require(not stop.is_set() and record["core"]==spec and actual==offer,"OPERATOR_PREMATURE")
        result=launch._run_h2(opening=opening)
        if result.get("state")=="EVIDENCE_PENDING_REVIEW":
            _operator_departure(opening.channel.link,actual,result,stop)
        return result


def witness_once(driver,stop):
    require(type(driver) is WitnessDriver and driver.phase=="ready","WITNESS_ALREADY_USED")
    parent,e=driver.parent,driver.endpoint
    links=dict(parent=parent,operator=e.link)
    limit=e.offer.expires_ns
    try:
        stop=a._SessionStop(stop)
        for link in (parent,e.link,driver.core.link,driver.transport):
            if link is not None:
                link.watch_stop(stop)
        while driver.phase!="done":
            phase=driver.phase
            if phase!="ready":
                limit=driver.grant.cleanup_ns if phase in ("quiesce","fenced","retired") else driver.grant.active_ns
            if phase=="ready":
                name=readable(links,limit,stop)
                if name=="parent":
                    launch_spec=a._root_json(a._LAUNCH)
                    driver.advance("start",owner=canonical_bytes(launch_spec["owner"]),
                                   warrant=a.EffectWarrant.from_dict(launch_spec["warrant"]))
                else:
                    driver.advance("operator")
            elif phase in ("capture","workers"):
                require(readable(links,limit,stop)=="operator","WITNESS_EARLY_HANDOFF")
                kind="h-two-pair" if phase=="capture" else "h-two-peers"
                with ExitStack() as stack:
                    msg,rights=receive_rights(stack,e.link,kind,driver.grant.active_ns)
                    if phase=="capture":
                        checked_pair(msg,rights,driver.grant.digest)
                    else:
                        checked_workers(msg,rights,e.rows,driver.grant.digest,e.groups)
                    parent.send(kind,msg,a._live_deadline(driver.grant.active_ns),rights)
                # The next operator RPC is deliberately left queued behind this barrier.
                readable(dict(parent=parent),driver.grant.active_ns,stop)
                driver.advance(phase)
            elif phase=="fenced":
                readable(dict(parent=parent),driver.grant.cleanup_ns,stop)
                driver.advance("retired")
            else:
                require(readable(links,limit,stop)=="operator","WITNESS_UNEXPECTED_PARENT")
                if phase=="browser":
                    driver.advance("browser")
                with a._rechecking(limit):
                    driver.advance("operator")
        parent.send("h-two-done",dict(grant=driver.grant.digest,groups=e.groups,
                    retirement=e.retired[0]),a._live_deadline(driver.grant.cleanup_ns))
        readable(dict(parent=parent),driver.grant.cleanup_ns,stop)
        _,data,_=parent.receive(a._live_deadline(driver.grant.cleanup_ns),kind="h-two-close")
        require(data==dict(grant=driver.grant.digest),"WITNESS_CLOSE_DRIFT")
        closed(parent,data,driver.grant.cleanup_ns)
    except BaseException:
        e.fail()
        raise
    finally:
        parent.close()
        driver.stack.close()


def bind_extra(pins,execution,links,processes,seat_pidfd,peers):
    fields(links,("collector","platform"))
    fields(processes,("collector","platform","seat"))
    reserved={execution.host.uid,pins.authority_uid,*(p[1] for p in peers.values())}
    ids={execution.pid,pins.authority_pid,pins.supervisor_pid,*(p[0] for p in peers.values())}
    handles={}
    for role,pin in processes.items():
        require(type(pin) is linux.ProcessPin and pin.boot==execution.host.boot_id and pin.peer.pid>1
                and pin.instance_sha256==getattr(pins,role+"_sha256") and pin.peer.pid not in ids
                and pin.security_label=="aioa-h2-"+role+" (enforce)","DISPATCH_UNPROTECTED_ROLE")
        ids.add(pin.peer.pid)
        if role=="seat":
            require(pin.peer==linux.PeerCredentials(pins.seat_pid,execution.host.uid,execution.host.gid),
                    "DISPATCH_SEAT_ROLE")
            fd=seat_pidfd
        else:
            link=links[role]
            require(type(link) is ControlLink and pin.peer==linux.PeerCredentials(*link.peer)
                    and pin.peer.uid not in reserved and pin.peer.uid>0,"DISPATCH_ROLE_ALIAS")
            reserved.add(pin.peer.uid)
            fd=link.pidfd
        handles[role]=linux.pin_process(pin,fd)
    return handles


def _net(row,net,receiver,grant,pair):
    fields(row,("schema","grant","pair","browser","net","cookie","capture"))
    cookie=row["cookie"]
    require(row["schema"]==NET and row["grant"]==grant and row["pair"]==pair
            and row["browser"]==net.leader and row["net"]==net.net
            and type(cookie) is str and cookie.isascii() and cookie.isdecimal() and len(cookie)<=20
            and str(int(cookie))==cookie and 0<int(cookie)<2**64 and cookie!=receiver["net_cookie"]
            and row["capture"]==digest(receiver),"DISPATCH_NET_ALIAS")
    return cookie


def _pair(supervisor,collector):
    s=supervisor
    with ExitStack() as stack:
        data,rights=receive_rights(stack,s.links["observer"],"h-two-pair",s.deadline)
        rows=checked_pair(data,rights,s.grant)
        for row in rows:
            cmd=getattr(s.ex.invocation,row.role)
            require((row.uid,row.gid)==(s.ex.host.uid,s.ex.host.gid)
                    and sha256(b"".join(os.fsencode(v)+b"\0" for v in cmd.argv)).hexdigest()==row.argv_sha256
                    and int(Path(f"/proc/{row.launcher}/stat").read_bytes().rsplit(b")",1)[1].split()[1])==s.ex.pid,
                    "DISPATCH_UNRELATED_TREE")
        s.check()
        collector.send("h-two-bind",dict(pair=data,claim=s.claim_record,context=s.ctx),
                       a._live_deadline(s.deadline),rights)
        return stack.pop_all(),data,rows,rights


def _capture(s,collector,material):
    owned,data,rows,rights=material
    with owned,ExitStack() as stack:
        msg,(fd,)=receive_rights(stack,collector,"h-two-capture",s.deadline,1)
        fields(msg,("capture","browser"))
        capture=stack.enter_context(socket.socket(fileno=os.dup(fd)))
        expected=capture_data(rows[0],s.offer,s.grant,capture)
        body,_=_signed(s.flow.verifier,s.flow.enrollment["assessor_public_key"],NET,
                       canonical_bytes(msg["browser"]))
        s.net_cookie=_net(body,rows[1],expected,s.grant,data["pair"])
        s.leaders(rows,rights,capture,msg["capture"])


def drive(s,collector,stop):
    """Continue serving Core fences during capture, transfer and retirement."""
    require(type(s) is Supervisor and s.stage=="closed-to-effects","DISPATCH_ALREADY_USED")
    core,witness=s.links["core"],s.links["observer"]
    links=dict(core=core,witness=witness,collector=collector)
    material=retirement=workers=None
    try:
        stop=a._SessionStop(stop)
        for link in (*links.values(),s.links["agent"]):
            link.watch_stop(stop)
        s.activate()
        while True:
            peer=readable(links,s.deadline,stop)
            s.check(cleanup=s.stage in ("fenced","retired"))
            deadline=a._live_deadline(s.deadline)
            if peer=="core":
                before=s.stage
                s.serve_core()
                if before=="installing" and s.stage=="published":
                    core.send("h-two-open",dict(context=s.ctx),deadline)
            elif peer=="collector" and s.stage=="claimed" and material:
                _capture(s,collector,material)
                material=None
            elif peer=="collector" and s.stage=="armed" and workers:
                _,ready,_=collector.receive(deadline,kind="h-two-watching")
                require(ready==dict(grant=s.grant,groups=s.groups),"DISPATCH_WATCH_DRIFT")
                with workers[0]:
                    s.workers(workers[1],workers[2])
                workers=None
            elif peer=="collector" and s.stage=="fenced":
                _,packet,_=collector.receive(deadline,kind="h-two-retired")
                s.acknowledge_retirement(canonical_bytes(packet))
                retirement=digest(packet)
            elif peer=="witness" and s.stage=="claimed" and material is None:
                material=_pair(s,collector)
            elif peer=="witness" and s.stage=="paired":
                s.armed()
            elif peer=="witness" and s.stage=="armed" and workers is None:
                with ExitStack() as stack:
                    frame,rights=receive_rights(stack,witness,"h-two-peers",s.deadline)
                    checked=checked_workers(frame,rights,s.rows,s.grant,s.groups)
                    collector.send("h-two-watch",dict(grant=s.grant,groups=s.groups),deadline)
                    workers=(stack.pop_all(),checked,rights)
            elif peer=="witness" and s.stage=="workers":
                request=s.retirement_request()
                collector.send("h-two-drain",request,deadline)
            elif peer=="witness" and s.stage=="retired":
                _,end,_=witness.receive(deadline,kind="h-two-done")
                require(end==dict(grant=s.grant,groups=s.groups,retirement=retirement)
                        and _nonzero(retirement),"DISPATCH_STOP_PROOF")
                receipt=retire(dict(links,agent=s.links["agent"]),dict(agent=dict(pending=digest(s.flow.pending)),
                                  core=dict(context=s.ctx,retirement=retirement),witness=dict(grant=s.grant),
                                  collector=dict(grant=s.grant)),s.deadline,stop,s)
                s.flow.authority.check(s.flow.decision_id)
                require(not stop.is_set() and time.monotonic_ns()<s.deadline,"DISPATCH_STOP")
                return dict(state="EVIDENCE_PENDING_REVIEW",retirement_sha256=retirement,
                            decision=s.flow.authority_packet,receipt=receipt)
            else:
                raise RuntimeError("DISPATCH_UNEXPECTED_FRAME")
    finally:
        try:
            if material:
                material[0].close()
            if workers:
                workers[0].close()
        finally:
            s.stop()


def supervise_once(*,pins,execution,offer,warrant,layout,history,core,links,peers,processes,
                   extra,extra_processes,role_specs,pam_paths,operator_pidfd,seat_pidfd,stop):
    """Only for the existing protected parent. The operator cannot supply any of these handles."""
    require(os.getresuid()==os.getresgid()==(0,0,0) and os.getpid()==pins.supervisor_pid
            and type(core) is a._Link and core.link is links["core"],"DISPATCH_ROOT_PARENT")
    with ExitStack() as stack:
        for link in (*links.values(),*extra.values()):
            stack.callback(link.close)
        authority=decisions.registry.installed_current()
        enrollment=a._root_json(a._ENROLL)
        role_peers(enrollment,execution,pins,peers)
        seal=require_target(execution,enrollment)
        check_ci(layout,execution.release)
        handles=bind_processes(pins,execution,peers,links,processes)
        more=bind_extra(pins,execution,extra,extra_processes,seat_pidfd,peers)
        daemon=os.pidfd_open(pins.authority_pid)
        stack.callback(os.close,daemon)
        def current():
            authority.check()
            require(not stop.is_set() and policy_readback(pam_paths)==pins.policy_sha256
                    and seal==require_target(execution,enrollment),
                    "DISPATCH_STOP_OR_POLICY_DRIFT")
            linux._check_pidfd(daemon,pins.authority_pid)
            linux._check_pidfd(operator_pidfd,execution.pid)
            pin_roles(links,peers,a._live_deadline(offer.expires_ns))
            for handle in (*handles.values(),*more.values()):
                handle.check()
            for link in extra.values():
                _live_channel(link.sock)
            return pins
        current()
        flow,evidence=authorize(stack,core,execution,offer,warrant,pins,current,links["agent"],
                                extra["platform"],layout,history)
        authority.check(flow.decision_id)
        require(flow.authority.seal==authority.seal,"DISPATCH_REGISTRY_CHANGED")
        # The keyless listener is unregistered and its private socket has closed.
        more.pop("seat")
        s=Supervisor(stack,flow,evidence,links,peers,pam_paths,operator_pidfd,role_specs,
                     warrant,processes=processes)
        # Provision only this accepted transaction. Errors including retirement
        # refuse the result, even if the data channel itself returned success.
        from role_manager import attempt_resources
        with attempt_resources(s,stop):
            return drive(s,extra["collector"],stop)
