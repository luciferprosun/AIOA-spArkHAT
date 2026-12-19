"""One Core. Revalidate the supervisor, published resources, phase and Guardian under its STOP gate."""
from dataclasses import asdict
from hashlib import sha256
import json
import os
import threading
import time

from h2_pending import _PromptState, _STAGES, _warrant
from native_flow import verify_result, a, h, linux, _nonzero, _signed
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import require, canonical_bytes, digest, fields, uint
from runtime.memory_patch.contracts.serialization import canonical_sha256, canonical_json_bytes
from runtime.memory_patch.persistence.ports import TransactionContext, RecordKind
from runtime.core_admission import Capability
from runtime.browser_agent.sparkhat_browser._h2_broker import ACTIVE_NS, CLEANUP_NS, _Grant
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _verify_claim
from runtime.browser_agent.sparkhat_browser._h2_linux import _live_channel

FOLLOW = "aioa.live44.h2.core-observer-start.v1"


def marker_digest(value,auth,start):
    ex=value.execution
    require(uint(start,value.approval.issued_ns,time.monotonic_ns()),"CORE_MARKER_START")
    raw=canonical_json_bytes(dict(schema="live44-h2-attempt-v2",authorization=auth,
                grant_sha256=canonical_sha256(auth),started_monotonic_ns=start,boot_id=ex.host.boot_id,
                uid=ex.host.uid,pid=ex.pid,start_ticks=ex.start_ticks))+b"\n"
    return sha256(raw).hexdigest()


def read_marker(value,auth,start):
    """Supervisor side, read-only. Independent of the operator's in-memory slot."""
    layout=value.layout
    path=layout.center/h._H2_MARKER
    directory=path.parent.lstat()
    require(path.parent.resolve(strict=True)==path.parent and
            (directory.st_dev,directory.st_ino)==layout.h2_directory_identity
            and directory.st_uid==value.execution.host.uid and directory.st_mode & 0o777==0o700,
            "CORE_SLOT_CHANGED")
    for item in h._H2_HISTORY:
        h._absent(path.parent/item)
    if start is None:
        h._absent(path)
        return None
    expected=marker_digest(value,auth,start)
    before=path.lstat()
    require(before.st_uid==value.execution.host.uid and before.st_mode & 0o777==0o600,
            "CORE_MARKER_PERMISSIONS")
    h._file_bytes(path,expected)
    require(h._file_identity(before)==h._file_identity(path.lstat())
            and os.path.samestat(directory,path.parent.lstat()),"CORE_MARKER_CHANGED")
    return expected


def context_digest(pins,qualification,evidence):
    return digest([asdict(pins),digest(qualification),h._binding_hash(evidence.value),
                   sha256(evidence.result).hexdigest()])


class GuardedCore:
    """Install only on Core's private supervisor path. The operator can supply only request frames."""
    def __init__(self,prompt,enrollment,qualification,pending,pins,evidence,approver,committer,readback,authority_packet):
        require(type(prompt) is _PromptState and prompt.index==len(_STAGES) and not prompt.failed
                and prompt.snapshot is not None, "CORE_PROMPT_INCOMPLETE")
        service=prompt.service
        self.service,self.prompt,self.evidence=service,prompt,evidence
        self.enrollment,self.qualification,self.pending=enrollment,qualification,pending
        self.pins,self.readback=pins,readback
        self.stop=threading.Event()
        self.endpoint=None
        self.sent=False
        self.seen_ready=False
        self.uncertain=False
        self.receipt_attempted=False
        self.start=None
        self.binding=context_digest(pins,qualification,evidence)
        self.delta=linux.boottime_ns()-time.monotonic_ns()
        with service._gate.hold():
            require(not prompt.failed,"CORE_PROMPT_REUSED")
            prompt.failed=True  # permanently close even on failure
            require(service._signer.keys==a._check_enrollment(enrollment)
                    and prompt.snapshot[0]==digest(pending)
                    and prompt.offer==a._decode(a._Offer,pending["offer"])
                    and prompt.snapshot[2]==prompt.warrant.digest(),"CORE_PROMPT_DRIFT")
            verify_result(service._signer.verifier,enrollment,qualification,pending,pins,evidence)
            import live44_registry as registry
            import live44_decisions as decisions
            self.authority=registry.installed_current()
            self.authority_packet=authority_packet
            self.decision_id=decisions.accept_h2(self.authority,service._signer.verifier,enrollment,
                                                  authority_packet,prompt.offer,evidence)
            self.decision_sha=digest(authority_packet)
            self.auth=h._authorization(evidence.value)
            self._current()
            self._unused()
            for user,cap in ((prompt.reader,Capability.READ),(approver,Capability.OWNER_APPROVAL),
                             (committer,Capability.COMMIT)):
                service._ledger.core.require(user,cap,scope=service._ledger.scope)
            self.endpoint=a._CoreEndpoint(service,prompt.offer,prompt.warrant,evidence.owner,self.auth,
                    reader=prompt.reader,approver=approver,committer=committer)
            self.endpoint.protected_recheck=self._transport_guard
            self._current()

    def _transport_guard(self,link):
        require(self.sent and self.endpoint.packet and type(self.readback) is SupervisorReadback
                and self.readback.binding==self.binding,"CORE_TRANSPORT_DENIED")
        check_peer(link,self.evidence.value,self.enrollment,True)
        self._current()

    def _unused(self):
        p,s=self.prompt,self.service
        def free(tx):
            key=s._ledger._key(p.warrant)
            return all(tx.get(k,key) is None for k in (RecordKind.APPROVAL,RecordKind.OPERATION))
        require(s._runner.run(TransactionContext(p.reader,Capability.READ),free),"CORE_NONCE_OCCUPIED")

    def _until(self):
        until=self.auth.expires_ns
        if self.start is not None:
            until=min(until,self.start+ACTIVE_NS)
        return a._limit_ns(until)

    def _current(self):
        self.authority.check(self.decision_id)
        require(digest(self.authority_packet)==self.decision_sha,"CORE_DECISION_CHANGED")
        s,p=self.service,self.prompt
        require(not self.stop.is_set() and time.monotonic_ns()<self._until()
                and (self.endpoint is None or not self.endpoint.terminal)
                and p.service is s and p.snapshot[0]==digest(self.pending)
                and p.offer==a._decode(a._Offer,self.pending["offer"])
                and s._signer.keys==a._check_enrollment(self.enrollment)
                and p.snapshot[2]==p.warrant.digest()
                and self.binding==context_digest(self.pins,self.qualification,self.evidence),
                "CORE_STALE_OR_STOPPED")
        expected=None if self.start is None else marker_digest(self.evidence.value,self.auth,self.start)
        with a._rechecking(self._until()):
            require(self.readback(self.start)==(self.binding,expected),"CORE_SUPERVISOR_DRIFT")
        _warrant(s._signer.keys,p.offer,p.warrant)
        s._ledger._check(p.warrant)
        require(s._authority(p.offer,p.reader)==p.snapshot[1] and not self.stop.is_set()
                and abs(linux.boottime_ns()-time.monotonic_ns()-self.delta)<10_000_000
                and time.monotonic_ns()<self._until(),"CORE_EPOCH_OR_STOP")

        self.authority.check(self.decision_id)

    def revoke(self):
        self.stop.set()
        if self.endpoint is not None:
            self.endpoint.terminal=True

    def request(self,op,request):
        e=self.endpoint
        try:
            with self.service._gate.hold():
                claiming=op=="h-two-claim"
                if claiming:
                    require(self.seen_ready and self.start is None and not self.stop.is_set(),
                            "CORE_CLAIM_ORDER")
                    self.start=request["payload"]["started_ns"]
                    require(uint(self.start,self.evidence.returned,time.monotonic_ns())
                            and self.start+CLEANUP_NS<=self.auth.expires_ns,"CORE_TIME_BUDGET")
                self._current()
                if e.packet is None:
                    self._unused()
                result=e._request(op,request,recheck=self._current)
                self._current()
                if claiming:
                    self.service.check_active(e.offer,e.warrant,e.owner,e.packet,e.reader)
                elif e.packet is None:
                    self.seen_ready=True
                return result
        except BaseException:
            self.uncertain=self.start is not None
            self.revoke()
            raise

    def observation_record(self):
        """One independently signed start. No second claim and no operator-controlled start clock."""
        e=self.endpoint
        try:
            with self.service._gate.hold():
                require(e.packet and not self.sent,"CORE_ALREADY_SENT_OR_NO_CLAIM")
                self.sent=True
                self._current()
                seal=self.service.check_active(e.offer,e.warrant,e.owner,e.packet,e.reader)
                body=dict(schema=FOLLOW,claim_sha256=seal,offer_sha256=e.offer.digest(),
                          grant_sha256=e.grant_sha256,started_ns=e.started_ns,active_ns=e.active_ns,
                          cleanup_ns=e.started_ns+CLEANUP_NS,context_sha256=self.binding)
                packet=self.service._signer._seal(FOLLOW,body)
                self._current()
                return {"claim":json.loads(e.packet),"start":json.loads(packet)}
        except BaseException:
            self.revoke()
            raise

    def serve_one(self,link,*,observer=False):
        """Service only a readable endpoint, with distinct enrolled operator and witness links."""
        e=self.endpoint
        try:
            require(type(self.readback) is SupervisorReadback and self.readback.binding==self.binding
                    and type(observer) is bool,"CORE_PROTECTED_LINK_REQUIRED")
            check_peer(link,self.evidence.value,self.enrollment,observer)
            deadline=a._live_deadline(self._until())
            op,req,_=link.receive(deadline)
            fields(req,("nonce","offer_sha256","payload","deadline_ns"))
            require(uint(req["deadline_ns"],time.monotonic_ns()+1,e.offer.expires_ns),"CORE_REQUEST_EXPIRED")
            with a._rechecking(min(req["deadline_ns"],self._until())), self.service._gate.hold():
                require(not observer or (op=="h-two-state" and self.sent and e.packet),"CORE_DIRECTION")
                reply=self.request(op,req)
                if op=="h-two-claim":
                    self.readback.send_start(self)
                self._current()
                check_peer(link,self.evidence.value,self.enrollment,observer)
                deadline=min(deadline,a._live_deadline(self._until()))
                link.send("h-two-reply",{"request_sha256":digest([op,req]),"payload":reply},deadline)
        except BaseException:
            self.uncertain=self.start is not None
            self.revoke()
            link.close()
            raise


def check_peer(link,value,enrollment,observer):
    require(type(link) is ControlLink and os.getresuid()==(enrollment["core_uid"],)*3,
            "CORE_PROCESS_REQUIRED")
    launch=a._root_json(a._LAUNCH)
    a._assert_running(digest(launch))
    core,peer=launch["core"],launch["observer"]
    ex=value.execution
    target=(peer["pid"],enrollment["observer_uid"],peer["gid"]) if observer else (
            ex.pid,enrollment["operator_uid"],enrollment["operator_gid"])
    require((core["pid"],core["uid"],core["gid"])==(os.getpid(),os.getuid(),os.getgid())
            and a._readback(launch["readback"])==value and link.peer==target and target[1]!=os.getuid(),
            "CORE_PEER")
    link._check(a._live_deadline(value.approval.expires_ns))
    _live_channel(link.sock)


def receive_start(endpoint,link,core,auth,warrant,owner,binding):
    signer,offer=endpoint.signer,endpoint.offer
    require(type(link) is ControlLink and link.peer==(os.getppid(),0,0)
            and os.getppid()>1 and type(core) is a._Link and core.link is not link
            and core.link.peer[1]==a._root_json(a._ENROLL)["core_uid"],"OBSERVER_PEER")
    _,record,_=link.receive(a._live_deadline(auth.expires_ns),kind="h-two-start")
    def current():
        _live_channel(link.sock)
        link._check(a._live_deadline(auth.expires_ns))
        record=a._root_json(a._LAUNCH)
        a._assert_running(digest(record))
        require(core.link.peer==tuple(record["core"][k] for k in ("pid","uid","gid"))
                and record["observer"]["pid"]==os.getpid()
                and h._authorization(a._readback(record["readback"]))==auth,"OBSERVER_ROLE_DRIFT")
        return core.request("h-two-state",offer,{},a._limit_ns(auth.expires_ns))
    return _Grant._follow_consumed(signer.verifier,signer.keys,offer,warrant,owner,
                                   auth,record,binding,current)

class SupervisorReadback:
    """A challenge on a separate socket. Never block waiting for the operator while holding the gate."""
    def __init__(self,link,binding,expires_ns):
        require(type(link) is ControlLink and link.peer==(os.getppid(),0,0) and os.getppid()>1
                and os.getuid()!=0 and _nonzero(binding),"CORE_SUPERVISOR_LINK")
        self.link,self.binding,self.until=link,binding,expires_ns
        self.net_cookie=None

    def __call__(self,start):
        try:
            until=a._limit_ns(self.until if start is None else min(self.until,start+ACTIVE_NS))
            until=min(until,time.monotonic_ns()+a.SECOND)
            frame=dict(nonce=a.challenge(),context=self.binding,started_ns=start,deadline_ns=until)
            deadline=a._live_deadline(until)
            _live_channel(self.link.sock)
            self.link.send("h-two-fence",frame,deadline)
            _,row,_=self.link.receive(deadline,kind="h-two-fenced")
            fields(row,("request","context","marker","browser_net"))
            net=row["browser_net"]
            require((net is None or start is not None and type(net) is str and net.isascii()
                    and net.isdecimal() and len(net)<=20 and str(int(net))==net
                    and 0<int(net)<2**64) and self.net_cookie in (None,net),"CORE_NET_DRIFT")
            require(row["request"]==digest(frame) and row["context"]==self.binding
                    and (row["marker"] is None if start is None else _nonzero(row["marker"])),
                    "CORE_SUPERVISOR_RESPONSE")
            _live_channel(self.link.sock)
            self.link._check(deadline)
            require(time.monotonic_ns()<until and linux.boottime_ns()<deadline,"CORE_FENCE_EXPIRED")
            self.net_cookie=net
            return self.binding,row["marker"]
        except BaseException:
            self.link.close()
            raise

    def send_start(self,controller):
        try:
            require(type(controller) is GuardedCore and controller.readback is self,
                    "CORE_START_LINK")
            with controller.service._gate.hold():
                record=controller.observation_record()
                self.link.send("h-two-start",record,a._live_deadline(controller.endpoint.active_ns))
        except BaseException:
            self.link.close()
            controller.revoke()
            raise

def finish_frame(pending,pins,ev):
    """Use the OFD-locked launch snapshot for large immutable fields, never for a live signature."""
    return dict(header={key:val for key,val in pending.items() if key not in ("offer","execution")},
                pins=asdict(pins),pending_sha256=ev.pending_sha256,
                presentation=json.loads(ev.presentation),result=json.loads(ev.result))


def recover_finish(frame,launch,prompt):
    from native_flow import Finished,Pins
    fields(frame,("header","pins","pending_sha256","presentation","result"))
    fields(frame["header"],("schema","action","scope","user","seat","session_id","requested_ns",
                            "deadline_ns","display_sha256"))
    pending=dict(frame["header"],offer=asdict(prompt.offer),execution=launch["readback"]["execution"])
    require(digest(pending)==frame["pending_sha256"]==prompt.snapshot[0]
            and launch["warrant"]==prompt.warrant.to_dict()
            and launch["challenge_sha256"]==prompt.offer.challenge_sha256
            and launch["policy_epoch"]==prompt.offer.policy_epoch,"CORE_HANDOFF_CHANGED")
    body=frame["result"]["body"]
    evidence=Finished(a._readback(launch["readback"]),canonical_bytes(launch["pam"]),
                      canonical_bytes(launch["owner"]),canonical_bytes(frame["presentation"]),
                      canonical_bytes(frame["result"]),digest(pending),body["cookie_sha256"],
                      body["displayed_ns"],body["authenticated_ns"],body["authorized_ns"])
    return pending,Pins(**frame["pins"]),evidence


def accept_finish(prompt,link,approver,committer):
    """Execute in the enrolled Core process following the fifth prompt response."""
    try:
        require(type(prompt) is _PromptState and prompt.index==len(_STAGES) and not prompt.failed
                and type(link) is ControlLink and link.peer==(os.getppid(),0,0) and os.getppid()>1,
                "CORE_ROLE_CHANGED")
        enrollment=a._root_json(a._ENROLL)
        launch=a._root_json(a._LAUNCH)
        qualification=a._root_json(a._QUALIFICATION)
        a._assert_running(digest(launch))
        require(os.getresuid()==(enrollment["core_uid"],)*3 and launch["core"]["pid"]==os.getpid(),
                "CORE_SUPERVISION_REQUIRED")
        _,authority,_=link.receive(a._live_deadline(prompt.offer.expires_ns),kind="h-two-authority")
        _,frame,_=link.receive(a._live_deadline(prompt.offer.expires_ns),kind="h-two-finish")
        pending,pins,evidence=recover_finish(frame,launch,prompt)
        require(pins.supervisor_pid==link.peer[0],"CORE_PARENT_DRIFT")
        binding=context_digest(pins,qualification,evidence)
        channel=SupervisorReadback(link,binding,prompt.offer.expires_ns)
        controller=GuardedCore(prompt,enrollment,qualification,pending,pins,evidence,approver,committer,channel,authority)
        a._assert_running(digest(launch))
        link.send("h-two-installed",dict(context=binding),a._live_deadline(prompt.offer.expires_ns))
        return controller
    except BaseException:
        prompt.failed=True
        link.close()
        raise
