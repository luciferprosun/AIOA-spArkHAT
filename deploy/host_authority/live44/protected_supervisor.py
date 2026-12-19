"""Private supervisor integration. No service entry, spawning, provisioning, contacts or signal delivery.
Only an enrolled parent can pass real handles. On failure retain evidence and close dedicated links.
"""
from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import stat
import struct
import threading
import time

from native_flow import (NativeRound, Pins, a, h, linux, policy_readback, verify_result,
                         _signed, _nonzero)
from protected_core import ACTIVE_NS, CLEANUP_NS, context_digest, read_marker, receive_start
from h1_reservation import recheck_origin
from h2_pending import _session, _idle, _PENDING, _warrant
from h2_recovery import _file, _lease, _write, _snapshot, _noreplace, _stamp, fcntl
from runtime.host_authority_platform.host_state import Publication
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import fields, require, canonical_bytes, digest, uint
from runtime.browser_agent.sparkhat_browser import _h2_launch as launch, _h2_remote as remote
from runtime.browser_agent.sparkhat_browser._h2_barrier import Leader, pin_pair
from runtime.browser_agent.sparkhat_browser._h2_kernel import _protected_ports, _SO_COOKIE, _SO_NETNS_COOKIE
from runtime.browser_agent.sparkhat_browser._h2_linux import _live_channel
from runtime.browser_agent.sparkhat_browser._h2_observation import _ObserverEndpoint
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _verify_claim

CAPTURE="aioa.live44.h2.capture-provenance.v1"
DRAIN="aioa.live44.h2.kernel-drain.v1"
ROLES=("core","observer","agent")


def role_peers(enrollment,ex,pins,peers):
    a._check_enrollment(enrollment)
    pins.check(ex,enrollment)
    fields(peers,ROLES)
    require(all(len(peer)==3 and uint(peer[0],2) and uint(peer[1],1) and uint(peer[2],1)
                for peer in peers.values())
            and peers["core"][1]==enrollment["core_uid"]
            and peers["observer"][1]==enrollment["observer_uid"]
            and peers["agent"][:2]==(pins.agent_pid,pins.agent_uid)
            and len({ex.pid,pins.supervisor_pid,pins.authority_pid,pins.seat_pid,
                     *(r[0] for r in peers.values())})==7
            and (ex.host.uid,ex.host.gid)==(enrollment["operator_uid"],enrollment["operator_gid"]),
            "SUPERVISOR_ROLE_ALIAS")


def pin_roles(links,peers,deadline):
    fields(links,ROLES)
    require(all(type(link) is ControlLink and link.peer==peers[role]
                for role,link in links.items())
            and len({link.identity for link in links.values()})==3
            and len({fd for link in links.values() for fd in (link.sock.fileno(),link.pidfd)})==6,
            "SUPERVISOR_LINK_ALIAS")
    for link in links.values():
        link._check(deadline)
        _live_channel(link.sock)
        peer=linux.PeerCredentials(*link.peer)
        linux._require_credentials(Path(f"/proc/{peer.pid}/status").read_bytes(),peer)
        link._check(deadline)


def role_context(pins,processes):
    """Bound before the prompt by the signed execution digest. No PIDs from the operator."""
    fields(processes,ROLES)
    require(all(type(row) is linux.ProcessPin for row in processes.values())
            and len({row.instance_sha256 for row in processes.values()})==len(ROLES),
            "SUPERVISOR_PROCESS_ALIAS")
    return digest(["aioa.live44.h2.process-set.v1",asdict(pins),
                   {name:row.instance_sha256 for name,row in processes.items()}])


def bind_processes(pins,execution,peers,links,processes):
    require(role_context(pins,processes)==execution.context_sha256,"SUPERVISOR_CONTEXT_DRIFT")
    handles={}
    for name in ROLES:
        row=processes[name]
        require(row.peer==linux.PeerCredentials(*peers[name]) and row.boot==execution.host.boot_id,
                "SUPERVISOR_ROLE_REPLACED")
        handles[name]=linux.pin_process(row,links[name].pidfd)
    return handles


def capture_data(row,offer,grant,capture):
    require(type(capture) is socket.socket and capture.family==socket.AF_PACKET
            and row.role=="receiver","SUPERVISOR_CAPTURE_REQUIRED")
    def cookie(option):
        return struct.unpack("=Q",capture.getsockopt(socket.SOL_SOCKET,option,8))[0]
    net,sock=cookie(_SO_NETNS_COOKIE),cookie(_SO_COOKIE)
    require(net and sock,"SUPERVISOR_CAPTURE_COOKIE")
    return dict(schema=CAPTURE,offer_sha256=offer.digest(),grant_sha256=grant,net=row.net,
                receiver=row.leader,net_cookie=str(net),capture_cookie=str(sock),interface="lo")


def capture_binding(rows,offer,grant,setup,capture,proof,verifier,enrollment):
    data=capture_data(rows[0],offer,grant,capture)
    actual,_=_signed(verifier,enrollment["assessor_public_key"],CAPTURE,canonical_bytes(proof))
    require(canonical_bytes(actual)==canonical_bytes(data),"SUPERVISOR_CAPTURE_DRIFT")
    return digest(dict(schema="aioa.h2.leader-handoff.v1",offer=offer.digest(),grant=grant,
                  observer=setup,leaders=[asdict(r) for r in rows],receiver_net=rows[0].net,
                  net_cookie=data["net_cookie"],capture_cookie=data["capture_cookie"]))


def _names(name, attempt):
    require(name in ("h2-active.json", "h2-launch.json") and type(attempt) is str
            and h._hex(attempt,32) and attempt != "0"*32, "SUPERVISOR_RECORD_DENIED")
    stage = "."+name+"-"+attempt
    return stage, stage+".pin", stage+".retired"


def _pin(directory, name, attempt, fd, seal):
    d, f = os.fstat(directory), os.fstat(fd)
    return dict(schema="aioa.live44.h2.publication-inode.v1", name=name, attempt=attempt,
                boot=linux.boot_id(), directory=[d.st_dev,d.st_ino], sha256=seal,
                file=[f.st_dev,f.st_ino,f.st_uid,f.st_gid,f.st_size,f.st_mtime_ns])


def _find_owned(directory, name, stage, fd):
    matches=[]
    for entry in (stage, name):
        try:
            meta=os.stat(entry,dir_fd=directory,follow_symlinks=False)
        except FileNotFoundError:
            continue
        require(os.path.samestat(meta,os.fstat(fd)), "SUPERVISOR_FOREIGN_RECORD")
        matches.append(entry)
    require(len(matches)<=1,"SUPERVISOR_MULTIPLE_NAMES")
    return matches[0] if matches else None


def _withdraw(directory,name,attempt,fd,seal,owner):
    from h2_recovery import _read
    stage,receipt,retired=_names(name,attempt)
    src=_find_owned(directory,name,stage,fd)
    if src is None:
        # Anonymous O_TMPFILE has no name to withdraw before linkat.
        require(os.fstat(fd).st_nlink==0,"SUPERVISOR_MISSING_RECORD")
        return
    record,_=_read(directory,receipt,0o400,owner)
    spent,_=_read(directory,stage+".spent",0o400,owner)
    require(spent==dict(name=name,attempt=attempt,sha256=seal),"SUPERVISOR_RESERVATION_CHANGED")
    require(record==_pin(directory,name,attempt,fd,seal),"SUPERVISOR_FOREIGN_RECORD")
    mode=stat.S_IMODE(os.fstat(fd).st_mode)
    require(mode in (0o444,0o400), "SUPERVISOR_RECORD_MODE")
    row,info=_snapshot(directory,src,fd,mode,owner)
    require(digest(row)==seal,"SUPERVISOR_CHANGED_RECORD")
    os.fchmod(fd,0o400)
    os.fsync(fd)
    require(_find_owned(directory,name,stage,fd)==src,"SUPERVISOR_FOREIGN_RECORD")
    _noreplace(directory,src,retired)
    os.fsync(directory)
    after,observed=_snapshot(directory,retired,fd,0o400,owner)
    require(os.path.samestat(observed,info) and digest(after)==seal,"SUPERVISOR_RETIRE_UNCERTAIN")


def _publish(stack,directory,name,value,attempt):
    """Pin an anonymous inode first. Burn the attempt before exposing any name."""
    from h2_recovery import _durable
    stage,receipt,retired=_names(name,attempt)
    for entry in (name,stage,receipt,retired,stage+".spent"):
        try:
            os.stat(entry,dir_fd=directory,follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise FileExistsError(entry)
    owner=os.geteuid()
    seal=digest(value)
    _durable(directory,stage+".spent",dict(name=name,attempt=attempt,sha256=seal))
    fd=os.open(".",os.O_TMPFILE|os.O_RDWR|os.O_CLOEXEC,0o400,dir_fd=directory)
    stack.callback(os.close,fd)
    stack.callback(_withdraw,directory,name,attempt,fd,seal,owner)
    _lease(fd,fcntl.F_WRLCK)
    _write(fd,value,0o444)
    require(os.fstat(fd).st_nlink==0,"SUPERVISOR_ANONYMOUS_INODE")
    _durable(directory,receipt,_pin(directory,name,attempt,fd,seal))
    os.link(f"/proc/self/fd/{fd}",stage,dst_dir_fd=directory,follow_symlinks=True)
    os.fsync(directory)
    require(_find_owned(directory,name,stage,fd)==stage,"SUPERVISOR_STAGE_CHANGED")
    _noreplace(directory,stage,name)
    os.fsync(directory)
    current,meta=_snapshot(directory,name,fd,0o444,owner)
    require(digest(current)==seal,"SUPERVISOR_PUBLISH_CHANGED")
    return _stamp(meta)


def _reconcile(directory,name,attempt,seal):
    """Retirement only. Hold Publication exclusively. No ID release, resume, or auto-start."""
    stage,_,_=_names(name,attempt)
    require(_nonzero(seal),"SUPERVISOR_REQUIRED_DIGEST")
    matches=set(os.listdir(directory)).intersection((stage,name))
    require(len(matches)==1,"SUPERVISOR_AMBIGUOUS_ORPHAN")
    fd=os.open(matches.pop(),os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=directory)
    try:
        _lease(fd,fcntl.F_RDLCK)  # refuses a live OFD writer
        _withdraw(directory,name,attempt,fd,seal,os.geteuid())
    finally:
        os.close(fd)
    return dict(status="HELD", retired=True, ready=False, replay=False)


def reconcile_orphan(name,attempt,seal):
    require(os.getresuid()==os.getresgid()==(0,0,0),"SUPERVISOR_PROTECTION_REQUIRED")
    pub=Publication()
    try:
        pub.check()
        entries=set(os.listdir(pub.directory))
        require("h2-pending.json" not in entries and "h2-stop.json" not in entries
                and (name=="h2-active.json" or "h2-active.json" not in entries),
                "SUPERVISOR_RECONCILE_BUSY")
        result=_reconcile(pub.directory,name,attempt,seal)
        pub.check()
        return result
    finally:
        pub.close()


class Supervisor:
    """Root side only. This class never accepts a caller's launch command, PID list or key."""
    def __init__(self,stack,flow,evidence,links,peers,pam_paths,operator_pidfd,role_specs,warrant,*,processes):
        require(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and type(flow) is NativeRound
                and flow.step=="terminal" and not flow.stop.is_set()
                and os.getpid()==flow.pins.supervisor_pid,"SUPERVISOR_PROTECTION_REQUIRED")
        flow.accepted(evidence)
        self.flow,self.evidence=flow,evidence
        self.links,self.peers=links,peers
        self.pam_paths,self.operator=tuple(pam_paths),operator_pidfd
        self.offer=a._decode(a._Offer,flow.pending["offer"])
        self.ex=flow.ex
        self.ctx=context_digest(flow.pins,flow.qualification,evidence)
        self.auth=h._authorization(evidence.value)
        self.ports=_protected_ports()
        self.stopped=threading.Event()
        self.public=ExitStack()
        self.stage="opening"
        self.seen=set()
        self.grant=self.groups=self.rows=None
        self.net_cookie=None
        self.warrant=warrant
        self.deadline=self.auth.expires_ns
        stack.callback(self.stop)
        role_peers(flow.enrollment,self.ex,flow.pins,peers)
        pin_roles(links,peers,a._live_deadline(self.deadline))
        self.handles=bind_processes(flow.pins,self.ex,peers,links,processes)
        self.origin=recheck_origin(evidence.value,flow.verifier,flow.enrollment,flow.authority)
        self.check()
        verify_result(flow.verifier,flow.enrollment,flow.qualification,flow.pending,flow.pins,evidence)
        _warrant(a._check_enrollment(flow.enrollment),self.offer,warrant)
        require(self.ex==evidence.value.execution and self.ex.release==evidence.value.approval.execution.release
                and self.ex.component_sha256==launch._component_seal(Path(self.ex.invocation.cwd))
                and evidence.cookie==flow.cookie and evidence.returned==flow.returned
                and evidence.shown==flow.shown and evidence.authenticated==flow.authenticated,
                "SUPERVISOR_BUILD_DRIFT")
        fields(role_specs,("core","observer"))
        for name,spec in role_specs.items():
            fields(spec,("pid","uid","gid","pidfd","socket_fd","device","inode"))
            require((spec["pid"],spec["uid"],spec["gid"])==peers[name],"SUPERVISOR_ROLE_SPEC")
            for key in ("pidfd","socket_fd"):
                require((spec[key],name+"-"+key,digest(spec)) in self.ex.invocation.operator.fds,
                        "SUPERVISOR_OPERATOR_FD_CHANGED")
        self.launch=dict(schema="aioa.live44.h2.launch.v1",readback=json.loads(h._json_bytes(asdict(evidence.value))),
                         challenge_sha256=self.offer.challenge_sha256,policy_epoch=self.offer.policy_epoch,
                         warrant=warrant.to_dict(),owner=json.loads(evidence.owner),pam=json.loads(evidence.pam),
                         **role_specs)
        self.launch_sha=digest(self.launch)
        self.stage="closed-to-effects"

    def check(self,*,cleanup=False):
        f=self.flow
        f.authority.check(f.decision_id)
        require(f.authority_packet["body"]["decision_id"]==f.decision_id,"SUPERVISOR_DECISION_DRIFT")
        f.accepted(self.evidence)
        require(not self.stopped.is_set() and not f.stop.is_set() and self.ports==_protected_ports()
                and linux.boot_id()==self.ex.host.boot_id and time.monotonic_ns()<self.deadline
                and abs(linux.boottime_ns()-time.monotonic_ns()-f.delta)<10_000_000
                and digest(a._root_json(a._ENROLL))==digest(f.enrollment)
                and digest(a._root_json(a._QUALIFICATION))==self.offer.qualification_sha256,
                "SUPERVISOR_INACTIVE")
        role_peers(f.enrollment,self.ex,f.pins,self.peers)
        pin_roles(self.links,self.peers,a._live_deadline(self.deadline))
        for name,handle in self.handles.items():
            require(handle.pidfd==self.links[name].pidfd and handle.pin.peer==linux.PeerCredentials(
                    *self.peers[name]),"SUPERVISOR_LINK_CHANGED")
            handle.check()
        if not cleanup:
            require(self.origin==recheck_origin(self.evidence.value,f.verifier,f.enrollment,f.authority)
                    and f.current()==f.pins and policy_readback(self.pam_paths)==f.pins.policy_sha256
                    and _session(self.ex,self.operator)==(f.pending["user"],f.pending["session_id"]),
                    "SUPERVISOR_SESSION_CHANGED")
        if self.stage not in ("opening","closed-to-effects"):
            self.pub.check()
            a._assert_running(self.launch_sha)
            require(digest(a._root_json(a._LAUNCH))==self.launch_sha,"SUPERVISOR_LAUNCH_CHANGED")
            for path,stamp in self.stamps:
                require(_stamp(path.lstat())==stamp,"SUPERVISOR_PUBLICATION_CHANGED")

    def activate(self):
        try:
            require(self.stage=="closed-to-effects","SUPERVISOR_ORDER")
            self.check()
            _idle()
            self.pub=Publication()
            self.public.callback(self.pub.close)
            self.pub.check()
            require(_PENDING.name not in os.listdir(self.pub.directory),"SUPERVISOR_PROMPT_BUSY")
            self.stamps=[]
            for path,value in ((a._LAUNCH,self.launch),(a._ACTIVE,{"launch_sha256":self.launch_sha})):
                self.check()
                self.pub.check()
                stamp=_publish(self.public,self.pub.directory,path.name,value,self.offer.attempt)
                self.stamps.append((path,stamp))
            self.stage="installing"
            self.check()
            from protected_core import finish_frame
            payload=finish_frame(self.flow.pending,self.flow.pins,self.evidence)
            self.links["core"].send("h-two-authority",self.flow.authority_packet,a._live_deadline(self.deadline))
            self.links["core"].send("h-two-finish",payload,a._live_deadline(self.deadline))
        except BaseException:
            self.stop()
            raise

    def serve_core(self):
        """One ordered stream. A claim handoff must precede further post-claim challenges."""
        try:
            require(self.stage in ("installing","published","claimed","paired","armed","workers"),"SUPERVISOR_ORDER")
            link=self.links["core"]
            deadline=a._live_deadline(self.deadline)
            kind,query,_=link.receive(deadline)
            if kind=="h-two-installed":
                require(self.stage=="installing" and query==dict(context=self.ctx),"SUPERVISOR_CORE_DRIFT")
                self.check()
                self.stage="published"
                return
            if kind=="h-two-start":
                return self._handoff_start(query,deadline)
            require(kind=="h-two-fence","SUPERVISOR_UNEXPECTED_FRAME")
            fields(query,("nonce","context","started_ns","deadline_ns"))
            require(uint(query["deadline_ns"],time.monotonic_ns()+1,self.offer.expires_ns),
                    "SUPERVISOR_FENCE_EXPIRED")
            deadline=min(deadline,a._live_deadline(query["deadline_ns"]))
            nonce=query["nonce"]
            require((self.stage=="installing" and query["started_ns"] is None
                     or self.stage=="published"
                     or self.stage in ("claimed","paired","armed","workers") and query["started_ns"]==self.start)
                    and query["context"]==self.ctx and _nonzero(nonce) and nonce not in self.seen
                    and len(self.seen)<32768,"SUPERVISOR_FENCE_REPLAY")
            self.seen.add(nonce)
            if query["started_ns"] is not None:
                t=query["started_ns"]
                require(uint(t,self.evidence.returned,time.monotonic_ns()),"SUPERVISOR_START_DRIFT")
                deadline=min(deadline,a._live_deadline(t+ACTIVE_NS))
            self.check()
            marker=read_marker(self.evidence.value,self.auth,query["started_ns"])
            self.check()
            link.send("h-two-fenced",dict(request=digest(query),context=self.ctx,marker=marker,
                      browser_net=self.net_cookie),deadline)
        except BaseException:
            self.stop()
            raise

    def _handoff_start(self,row,deadline):
        from protected_core import FOLLOW, canonical_sha256
        try:
            require(self.stage=="published","SUPERVISOR_ORDER")
            self.check()
            fields(row,("start","claim"))
            keys=a._check_enrollment(self.flow.enrollment)
            verifier=self.flow.verifier
            seal=_verify_claim(verifier,keys,self.offer,self.warrant,self.evidence.owner,
                               canonical_bytes(row["claim"]),time.monotonic_ns())
            body,_=_signed(verifier,keys.guardian_issuer,FOLLOW,canonical_bytes(row["start"]))
            t=body["started_ns"]
            self.grant=canonical_sha256(self.auth)
            require(uint(t,self.evidence.returned,time.monotonic_ns()) and time.monotonic_ns()<t+ACTIVE_NS
                    and t+CLEANUP_NS<=self.deadline and read_marker(self.evidence.value,self.auth,t)
                    and canonical_bytes(body)==canonical_bytes(dict(schema=FOLLOW,claim_sha256=seal,
                         offer_sha256=self.offer.digest(),grant_sha256=self.grant,started_ns=t,
                         active_ns=t+ACTIVE_NS,cleanup_ns=t+CLEANUP_NS,context_sha256=self.ctx)),
                    "SUPERVISOR_CLAIM_DRIFT")
            self.start=t
            self.claim_record=row
            self.deadline=t+ACTIVE_NS
            deadline=min(deadline,a._live_deadline(self.deadline))
            self.links["observer"].send("h-two-context",dict(context=self.ctx),deadline)
            self.links["observer"].send("h-two-start",row,deadline)
            self.stage="claimed"
        except BaseException:
            self.stop()
            raise

    def leaders(self,rows,rights,capture,provenance):
        """Only pre-provisioned descriptors from the protected collector, both leaders still blocked."""
        try:
            require(self.stage=="claimed","SUPERVISOR_ORDER")
            self.check()
            pair=pin_pair(rows,rights)
            f=self.flow
            setup=f.qualification["body"]["evidence"]["observer"]
            for row in rows:
                require((row.uid,row.gid)==(self.ex.host.uid,self.ex.host.gid)
                        and linux._start_ticks(Path(f"/proc/{row.launcher}/stat").read_bytes(),
                                              row.launcher)==row.launcher_ticks,
                        "SUPERVISOR_LEADER_CHANGED")
                parent=Path(f"/proc/{row.launcher}/stat").read_bytes().rsplit(b")",1)[1].split()[1]
                require(int(parent)==self.ex.pid,"SUPERVISOR_FOREIGN_LAUNCHER")
            binding=capture_binding(rows,self.offer,self.grant,setup,capture,provenance,f.verifier,f.enrollment)
            link=self.links["observer"]
            deadline=a._live_deadline(self.deadline)
            link.send("h-two-capture",dict(rows=[asdict(r) for r in rows],proof=provenance),
                      deadline,(capture.fileno(),))
            require(pin_pair(rows,rights)==pair,"SUPERVISOR_PAIR_DRIFT")
            link.send("h-two-leaders",dict(pair=pair,binding=binding),deadline,rights)
            self.stage,self.rows="paired",rows
        except BaseException:
            self.stop()
            raise

    def armed(self):
        try:
            require(self.stage=="paired","SUPERVISOR_ORDER")
            self.check()
            link=self.links["observer"]
            deadline=a._live_deadline(self.deadline)
            _,reply,_=link.receive(deadline,kind="h-two-groups")
            fields(reply,("grant","groups","pair"))
            self.groups=reply["groups"]
            require(_nonzero(self.groups) and reply["grant"]==self.grant
                    and reply["pair"]==digest([asdict(r) for r in self.rows]),"SUPERVISOR_GROUP_DRIFT")
            self.stage="armed"
        except BaseException:
            self.stop()
            raise

    def workers(self,workers,rights):
        try:
            require(self.stage=="armed","SUPERVISOR_ORDER")
            self.check()
            link=self.links["observer"]
            deadline=a._live_deadline(self.deadline)
            value=dict(workers=workers,binding=digest([self.grant,self.groups,[asdict(r) for r in self.rows],workers]))
            remote.validate_workers(value,self.grant,self.groups,self.rows,rights)
            link.send("h-two-workers",value,deadline,rights)
            self.stage="workers"
            # The next witness message is the drain. Core fences stay active-only.
            self.deadline=self.start+CLEANUP_NS
        except BaseException:
            self.stop()
            raise

    def stop(self):
        self.stopped.set()
        self.stage="stopped"
        try:
            self.public.close()
        finally:
            for name in ROLES:
                self.links[name].close()

    def retirement_request(self):
        try:
            require(self.stage=="workers","SUPERVISOR_ORDER")
            self.check(cleanup=True)
            _,row,_=self.links["observer"].receive(a._live_deadline(self.deadline),kind="h-two-drain")
            fields(row,("grant","groups","profile","fenced_ns","mount","proof"))
            require(row["grant"]==self.grant and row["groups"]==self.groups
                    and row["mount"]==self.rows[1].mount and uint(row["fenced_ns"],1,time.monotonic_ns())
                    and len(row["profile"])==2 and all(uint(n) for n in row["profile"]),
                    "SUPERVISOR_DRAIN_CHANGED")
            self.fence=dict(grant=self.grant,groups=self.groups,profile=tuple(row["profile"]),
                            mount=row["mount"],ports=self.ports,fenced=row["fenced_ns"])
            self.stage="fenced"
            return dict(self.fence,proof=row["proof"])
        except BaseException:
            self.stop()
            raise

    def acknowledge_retirement(self,packet):
        """Forward only an independent signed readback. The supervisor cannot fabricate it."""
        try:
            require(self.stage=="fenced","SUPERVISOR_ORDER")
            self.check(cleanup=True)
            remote.retirement(self.flow.verifier,self.flow.enrollment,packet,**self.fence,now=time.monotonic_ns())
            self.links["observer"].send("h-two-retired",json.loads(packet),a._live_deadline(self.deadline))
            self.stage="retired"
        except BaseException:
            self.stop()
            raise


class WitnessDriver:
    """Protected side. Call transitions on readiness, never busy-wait for an operator or a helper."""
    def __init__(self,endpoint,parent,core,transport,stack):
        require(type(endpoint) is _ObserverEndpoint and type(parent) is ControlLink and
                parent.peer==(os.getppid(),0,0) and os.getppid()>1 and parent is not endpoint.link
                and type(core) is a._Link and core.link not in (parent,endpoint.link),
                "WITNESS_DRIVER_LINK")
        self.endpoint,self.parent,self.core,self.transport=endpoint,parent,core,transport
        self.stack=stack
        self.phase="ready"
        self.enrollment=a._root_json(a._ENROLL)
        require(endpoint.signer.keys==a._check_enrollment(self.enrollment) and
                os.getresuid()==(self.enrollment["observer_uid"],)*3 and
                core.link.peer[1]==self.enrollment["core_uid"] and
                (transport is None if endpoint.offer.write_close_mode=="ENGINE_OBSERVED" else
                type(transport) is ControlLink and transport.peer==core.link.peer
                and transport.sock.fileno()!=core.link.sock.fileno()),
                "WITNESS_DRIVER_ROLE")

    def advance(self,op,**kwargs):
        try:
            self._advance(op,**kwargs)
        except BaseException:
            self.phase="failed"
            try:
                self.endpoint.fail()
            finally:
                self.parent.close()
                self.stack.close()
            raise

    def _advance(self,op,*,warrant=None,owner=None,binding=None):
        import protected_pair as pair
        e=self.endpoint
        require(self.phase not in ("failed","done"),"WITNESS_TERMINAL")
        self.parent._check(a._live_deadline(e.offer.expires_ns))
        _live_channel(self.parent.sock)
        if op=="start":
            require(self.phase=="ready" and e.stage=="ready","WITNESS_ORDER")
            launch_spec=a._root_json(a._LAUNCH)
            self.value=a._readback(launch_spec["readback"])
            self.owner=canonical_bytes(launch_spec["owner"])
            self.warrant=a.EffectWarrant.from_dict(launch_spec["warrant"])
            _,data,_=self.parent.receive(a._live_deadline(e.offer.expires_ns),kind="h-two-context")
            fields(data,("context",))
            require(self.owner==owner and self.warrant==warrant and _nonzero(data["context"])
                    and binding in (None,data["context"]),"WITNESS_INPUT_DRIFT")
            binding=data["context"]
            self.grant,self.claim=receive_start(e,self.parent,self.core,h._authorization(self.value),
                                                self.warrant,self.owner,binding)
            pair.bind_claim(self.stack,e,self.grant,self.parent,self.claim,self.warrant,self.owner)
            self.phase="bootstrap"
        elif op=="capture":
            require(self.phase=="capture" and e.boot is not None,"WITNESS_ORDER")
            _,body,(fd,)=self.parent.receive(a._live_deadline(self.grant.active_ns),kind="h-two-capture",count=1)
            try:
                capture=self.stack.enter_context(socket.socket(fileno=os.dup(fd)))
            finally:
                os.close(fd)
            fields(body,("rows","proof"))
            rows=tuple(a._decode(Leader,v) for v in body["rows"])
            require(len(rows)==2,"WITNESS_PAIR")
            capture_binding(rows,e.offer,self.grant.digest,e.setup,capture,body["proof"],
                            e.signer.verifier,self.enrollment)
            pair.attach(self.stack,e,self.grant,self.parent,rows,capture,self.claim,self.warrant,
                        self.owner,self.transport)
            self.phase="arm"
        elif op=="workers":
            require(self.phase=="workers","WITNESS_ORDER")
            remote.attach_workers(self.stack,e,self.parent,self.value.layout,self.enrollment)
            self.phase="pins"
        elif op=="browser":
            require(self.phase=="browser","WITNESS_ORDER")
            remote.bind_chromium(self.stack,e)
            self.phase="observe"
        elif op=="retired":
            require(self.phase=="fenced","WITNESS_ORDER")
            e.read_retirement(self.parent)
            self.phase="retired"
        else:
            require(op=="operator" and self.phase in ("ready","bootstrap","arm","pins","observe","quiesce","retired"),
                    "WITNESS_ORDER")
            e.serve_one()
            if self.phase=="bootstrap":
                require(e.boot is not None,"WITNESS_BOOTSTRAP")
                self.phase="capture"
            elif self.phase=="arm":
                require(e.stage=="armed","WITNESS_ARM")
                self.parent.send("h-two-groups",dict(grant=self.grant.digest,groups=e.groups,pair=e.pair),
                                 a._live_deadline(self.grant.active_ns))
                self.phase="workers"
            elif self.phase=="pins":
                require(e.stage=="pinned","WITNESS_PINS")
                self.phase="browser"
            elif self.phase=="observe" and e.stage=="fenced":
                self.phase="quiesce"
            elif self.phase=="quiesce":
                require(e.stage=="draining","WITNESS_OPERATOR_DRAIN")
                measured=e.witness.drain_remote(e.pins[1])
                row=dict(grant=self.grant.digest,groups=e.groups,profile=e.initial.profile,
                         fenced_ns=e.witness._stop[1],mount=e.rows[1].mount)
                proof=dict(schema=DRAIN,measurement=measured,read_ns=time.monotonic_ns(),
                           ports=e.witness._ports,**row)
                row["proof"]=json.loads(e.signer._seal(DRAIN,proof))
                self.parent.send("h-two-drain",row,a._live_deadline(self.grant.cleanup_ns))
                self.phase="fenced"
            elif self.phase=="retired":
                require(e.stage=="stopped","WITNESS_STOP")
                self.phase="done"
