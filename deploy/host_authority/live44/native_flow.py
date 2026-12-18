"""One supervised H2 check. No registration, signing keys, password handling or launch entry."""
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import threading
import time

from h2_pending import _BackendWindow, review_bytes
from h2_completion import _PRESENTED
from h2_subject import a, h, linux, _nonzero, _signed
from runtime.host_authority_platform.supervisor import _root_bytes, _root_directory
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint

RULE = "e580c944f33690dc66c1941ee6730fec0ffeaa17064017638b2b65a0e5e3a38b"
POLICY = "dad124c093bc00ace478120987c4891a53a19634142c3c524cebb1b3633b39ae"
RULE_ROOTS = (Path("/etc/polkit-1/rules.d"),Path("/usr/share/polkit-1/rules.d"))
CALLBACK = "aioa.live44.h2.native-result.v1"
AGENT = "org.freedesktop.PolicyKit1.AuthenticationAgent"
AUTHORITY = "org.freedesktop.PolicyKit1.Authority"
SERVICE = "org.freedesktop.PolicyKit1"
OBJECT = "/org/freedesktop/PolicyKit1/Authority"
AGENT_PATH = "/org/aioa/Live44/AuthenticationAgent"


def policy_order(rules, policy_sha, pam_files):
    """Fingerprint the whole precedence chain. No inference about JS or PAM semantics."""
    require(policy_sha==POLICY and len(rules)>0 and pam_files
            and all(_nonzero(v) for v in pam_files.values()),"NATIVE_POLICY_MISSING")
    ordered=sorted(rules,key=lambda r:(os.fsencode(r[1]),r[0]))
    require(all(uint(rank,0,len(RULE_ROOTS)-1) and re.fullmatch(r"[a-zA-Z0-9._-]+\.rules",name)
                and _nonzero(seal) for rank,name,seal in ordered)
            and len({(i,n) for i,n,_ in ordered})==len(ordered)
            and sum(seal==RULE for _,_,seal in ordered)==1,"NATIVE_RULE_UNREVIEWED")
    return digest(dict(rules=ordered,action=policy_sha,pam=pam_files))


PAM_ROOTS=(Path("/etc/pam.d"),Path("/usr/lib/pam.d"))


def _includes(raw):
    """Conservative subset of the installed distribution's PAM grammar."""
    for line in raw.decode("ascii").splitlines():
        words=line.split("#",1)[0].split()
        if not words:
            continue
        require(b"\x00" not in raw and "\\" not in line,"NATIVE_PAM_SYNTAX")
        if words[0]=="@include":
            require(len(words)==2,"NATIVE_PAM_SYNTAX")
            yield words[1]
        else:
            require(len(words)>=3 and words[0].removeprefix("-") in
                    ("auth","account","password","session"),"NATIVE_PAM_SYNTAX")
            if words[1].lower() in ("include","substack"):
                require(len(words)==3,"NATIVE_PAM_SYNTAX")
                yield words[2]
            else:
                require(words[1] in ("required","requisite","sufficient","optional")
                        or words[1].startswith("["),"NATIVE_PAM_SYNTAX")


def pam_graph():
    result={}
    def visit(name,stack):
        require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}",name) and name not in stack
                and len(stack)<16 and len(result)<64,"NATIVE_PAM_INCLUDE")
        for root in PAM_ROOTS:
            path=root/name
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            # A symlink, unreadable override or race must never select the vendor fallback.
            raw=_root_bytes(path,1<<18)
            seal=sha256(raw).hexdigest()
            if path in result:
                require(result[path]==seal,"NATIVE_PAM_DRIFT")
                return
            result[path]=seal
            for other in _includes(raw):
                visit(other,stack+(name,))
            return
        raise FileNotFoundError("NATIVE_PAM_MISSING")
    visit("polkit-1",())
    return result


def policy_readback(pam_paths):
    # The assessor must pin the effective include graph, deny probes and distribution search roots.
    rules=[]
    for rank,root in enumerate(RULE_ROOTS):
        fd=_root_directory(root)
        try:
            before=set(os.listdir(fd))
            for name in before:
                if name.endswith(".rules"):
                    rules.append((rank,name,sha256(_root_bytes(root/name,1<<20)).hexdigest()))
            require(set(os.listdir(fd))==before and os.path.samestat(root.stat(),os.fstat(fd)),
                    "NATIVE_RULE_DRIFT")
        finally:
            os.close(fd)
    action=Path("/usr/share/polkit-1/actions")/(a._ACTION+".policy")
    pins=tuple(pam_paths)
    graph=pam_graph()
    require(len(pins)==len(graph) and set(pins)==set(graph) and graph==pam_graph(),
            "NATIVE_PAM_POLICY_UNBOUND")
    return policy_order(rules,sha256(_root_bytes(action,1<<20)).hexdigest(),
                        {str(p):seal for p,seal in graph.items()})


def cookie_hash(value):
    require(type(value) is str and 0<len(value)<=1024 and all(33<=ord(c)<=126 for c in value),
            "NATIVE_COOKIE_INVALID")
    return sha256(value.encode("ascii")).hexdigest()


def check_details(pending):
    # polkit 124 passes a localized message and a *separate* map of PIDs
    # to BeginAuthentication. Pin the message too, but render only local reviewed bytes.
    sha=digest(pending)
    return {"aioa.pending_sha256":sha,"aioa.offer_sha256":a._decode(a._Offer,pending["offer"]).digest(),
            "polkit.message":"AIOA LIVE44 H2 | isolated synthetic HTTP | request "+sha}


def begin_fields(pending, caller_pid, args):
    action, message, _icon, details, cookie, identities = args
    ex=a._decode(h._Execution,pending["execution"])
    expected={"polkit.caller-pid":str(caller_pid),"polkit.subject-pid":str(ex.pid)}
    require(action==a._ACTION and message==check_details(pending)["polkit.message"]
            and details==expected and uint(caller_pid,2)
            and canonical_bytes(identities)==canonical_bytes([("unix-user",{"uid":ex.host.uid})]),
            "NATIVE_CALLBACK_SUBJECT")
    return cookie_hash(cookie)


@dataclass(frozen=True)
class Pins:
    daemon: str
    authority_pid: int
    authority_uid: int
    supervisor_pid: int
    agent_pid: int
    agent_uid: int
    session_sha256: str
    policy_sha256: str
    # Independent assessor evidence of the protected display/input path for this boot.
    surface_sha256: str
    seat_pid: int
    seat_sha256: str
    platform_sha256: str
    collector_sha256: str

    def check(self, ex, enrollment):
        require(re.fullmatch(r":[0-9]+\.[0-9]+",self.daemon)
                and all(uint(n,2) for n in (self.authority_pid,self.supervisor_pid,self.agent_pid))
                and uint(self.seat_pid,2)
                and len({self.authority_pid,self.supervisor_pid,self.agent_pid,self.seat_pid,ex.pid})==5
                and _nonzero(self.seat_sha256,self.platform_sha256,self.collector_sha256)
                and len({self.seat_sha256,self.platform_sha256,self.collector_sha256})==3
                and uint(self.authority_uid) and uint(self.agent_uid,1)
                and len({self.agent_uid,self.authority_uid,ex.host.uid,enrollment["core_uid"],
                         enrollment["observer_uid"]})==5
                and _nonzero(self.session_sha256,self.policy_sha256,self.surface_sha256)
                and self.session_sha256==ex.session_sha256 and self.policy_sha256==ex.host.policy_sha256,
                "NATIVE_ROLE_DRIFT")


@dataclass(frozen=True)
class Finished:
    value: h._Readback
    pam: bytes
    owner: bytes
    presentation: bytes
    result: bytes
    pending_sha256: str
    cookie: str
    shown: int
    authenticated: int
    returned: int


def transcript(pending, pins, evidence):
    return dict(schema=CALLBACK,action=a._ACTION,pending_sha256=digest(pending),
                offer_sha256=a._decode(a._Offer,pending["offer"]).digest(),
                agent_pid=pins.agent_pid,agent_uid=pins.agent_uid,daemon=pins.daemon,
                seat_pid=pins.seat_pid,seat_sha256=pins.seat_sha256,platform_sha256=pins.platform_sha256,
                authority_pid=pins.authority_pid,authority_uid=pins.authority_uid,
                supervisor_pid=pins.supervisor_pid,session_sha256=pins.session_sha256,
                policy_sha256=pins.policy_sha256,surface_sha256=pins.surface_sha256,
                cookie_sha256=evidence.cookie,displayed_sha256=pending["display_sha256"],
                displayed_ns=evidence.shown,authenticated_ns=evidence.authenticated,
                authorized_ns=evidence.returned,owner_sha256=sha256(evidence.owner).hexdigest(),
                pam_sha256=sha256(evidence.pam).hexdigest(),presentation_sha256=sha256(evidence.presentation).hexdigest(),
                details_sha256=digest(check_details(pending)),decision="AUTHORIZE_ONCE",retained=False,cancelled=False)


def verify_result(verifier,enrollment,qualification,pending,pins,evidence):
    """Independent verification, including by Core after the prompt has closed."""
    require(type(evidence) is Finished and type(pins) is Pins, "NATIVE_FINISH_REQUIRED")
    value=evidence.value
    pins.check(value.execution,enrollment)
    keys=a._check_enrollment(enrollment)
    offer=a._decode(a._Offer,pending["offer"])
    now=time.monotonic_ns()
    seal=a._qualified(verifier,enrollment,keys,qualification,value,now)
    require(offer==a._Offer.from_readback(value,keys,seal,offer.challenge_sha256,offer.policy_epoch)
            and value.execution==value.approval.execution
            and value.execution==a._decode(h._Execution,pending["execution"])
            and value.approval.layout_sha256==offer.layout_sha256
            and value.approval.h1_adoption_sha256==offer.h1_adoption_sha256
            and value.approval.scope==h._SCOPE and value.approval.decision=="AUTHORIZE_ONCE"
            and qualification["body"]["evidence"]["platform"]==pins.surface_sha256
            and evidence.pending_sha256==digest(pending)
            and pending["display_sha256"]==sha256(review_bytes(pending)).hexdigest()
            and _nonzero(evidence.cookie)
            and uint(evidence.shown,pending["requested_ns"]+1,now)
            and uint(evidence.authenticated,evidence.shown+1,now)
            and uint(evidence.returned,evidence.authenticated,now)
            and evidence.returned < pending["deadline_ns"] and now < offer.expires_ns,
            "NATIVE_RESULT_CHANGED")
    auth=value.approval
    from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _CAPS
    require(canonical_bytes((auth.uses,auth.chromium,auth.writers,auth.gets,auth.active_ns,auth.total_ns,
            auth.retries,auth.fallbacks,auth.usd))==canonical_bytes(_CAPS), "NATIVE_CAPS_CHANGED")
    body,_=_signed(verifier,keys.owner_platform,CALLBACK,evidence.result)
    require(canonical_bytes(body)==canonical_bytes(transcript(pending,pins,evidence)),
            "NATIVE_TRANSCRIPT_CHANGED")
    pam,_=_signed(verifier,enrollment["pam_public_key"],a._PAM,evidence.pam)
    a._verify_pam(verifier,enrollment,offer,value,json.loads(evidence.pam),evidence.owner,keys,now)
    shown,_=_signed(verifier,enrollment["pam_public_key"],_PRESENTED,evidence.presentation)
    expected=dict(schema=_PRESENTED,action=a._ACTION,pending_sha256=digest(pending),
                  displayed_sha256=pending["display_sha256"],offer_sha256=offer.digest(),
                  challenge_sha256=offer.challenge_sha256,session_sha256=value.execution.session_sha256,
                  polkit_cookie_sha256=evidence.cookie,pam_receipt_sha256=sha256(evidence.pam).hexdigest(),
                  identity_uid=value.execution.host.uid,displayed_ns=evidence.shown,
                  authenticated_ns=evidence.authenticated)
    require(pam["polkit_cookie_sha256"]==evidence.cookie and pam["authenticated_ns"]==evidence.authenticated
            and canonical_bytes(shown)==canonical_bytes(expected),"NATIVE_PRESENTATION_DRIFT")


class NativeRound:
    """Supervisor state. Events come only from the enrolled agent link and outstanding Gio call."""
    def __init__(self,window,pins,current):
        require(type(window) is _BackendWindow and type(pins) is Pins, "NATIVE_PROTECTED_WINDOW_REQUIRED")
        self.window,self.pins,self.current=window,pins,current
        self.verifier,self.enrollment,self.qualification,self.pending,_=window._data
        self.bound=digest([self.enrollment,self.qualification,self.pending])
        self.ex=a._decode(h._Execution,self.pending["execution"])
        self.finished=None
        self.step="check"
        self.stop=threading.Event()
        self.lock=threading.RLock()
        self.delta=linux.boottime_ns()-time.monotonic_ns()
        self.cookie=self.shown=self.authenticated=self.returned=None

    def live(self):
        require(not self.stop.is_set() and self.current()==self.pins
                and digest([self.enrollment,self.qualification,self.pending])==self.bound
                and self.ex.host.boot_id==linux.boot_id()
                and abs(linux.boottime_ns()-time.monotonic_ns()-self.delta)<10_000_000
                and time.monotonic_ns()<self.pending["deadline_ns"], "NATIVE_CHECK_INACTIVE")
        self.pins.check(self.ex,self.enrollment)

    def cancel(self):
        self.stop.set()
        self.window.close()

    def event(self,kind,data):
        with self.lock:
            try:
                self.live()
                require(kind==self.step, "NATIVE_CALLBACK_ORDER")
                self.step="busy"
                self._accept(kind,data)
                self.live()
            except BaseException:
                self.cancel()
                raise

    def _accept(self,kind,data):
        if kind=="check":
            require(data==digest(self.pending),"NATIVE_CHECK_CHANGED")
            self.step="begin"
        elif kind=="begin":
            fields(data,("sender","cookie","pending","uid","caller_pid","subject_pid"))
            require(data["sender"]==self.pins.daemon and _nonzero(data["cookie"])
                    and data["pending"]==digest(self.pending) and data["uid"]==self.ex.host.uid
                    and data["caller_pid"]==self.pins.supervisor_pid and data["subject_pid"]==self.ex.pid,
                    "NATIVE_AGENT_CHANGED")
            self.cookie=data["cookie"]
            self.window.begin(self.cookie)
            self.after=time.monotonic_ns()
            self.step="paint"
        elif kind=="paint":
            fields(data,("cookie","displayed_sha256","shown"))
            require(data["cookie"]==self.cookie and data["displayed_sha256"]==self.pending["display_sha256"]
                    and uint(data["shown"],self.after+1,time.monotonic_ns()),"NATIVE_DISPLAY_CHANGED")
            self.shown=data["shown"]
            self.step="completed"
        elif kind=="completed":
            fields(data,("cookie","gained","authenticated"))
            require(data["gained"] is True and data["cookie"]==self.cookie
                    and uint(data["authenticated"],self.shown+1,time.monotonic_ns()),"NATIVE_PAM_DENIED")
            self.authenticated=data["authenticated"]
            self.step="result"
        elif kind=="result":
            require(canonical_bytes(data)==canonical_bytes((True,False,check_details(self.pending))),
                    "NATIVE_RETAINED_OR_DENIED")
            self.returned=time.monotonic_ns()
            self.step="finish"
        else:
            raise RuntimeError("NATIVE_CALLBACK_TERMINAL")

    def finish(self,evidence):
        with self.lock:
            try:
                self.live()
                require(self.step=="finish" and type(evidence) is Finished
                        and (self.cookie,self.shown,self.authenticated,self.returned)==
                        (evidence.cookie,evidence.shown,evidence.authenticated,evidence.returned),
                        "NATIVE_FINISH_DENIED")
                self.step="reconciling"
                verify_result(self.verifier,self.enrollment,self.qualification,self.pending,self.pins,evidence)
                self.window.reconcile(evidence.value,json.loads(evidence.pam),evidence.owner,evidence.presentation)
                self.live()
            except BaseException:
                self.cancel()
                raise
            self.finished=evidence
            self.step="terminal"

    def accepted(self,evidence):
        with self.lock:
            require(self.step=="terminal" and self.finished is evidence and not self.stop.is_set()
                    and digest([self.enrollment,self.qualification,self.pending])==self.bound,
                    "NATIVE_RECONCILIATION_REQUIRED")

    def accept_signed(self,value,packets):
        """One external completion. Both signing roles remain outside this process."""
        with self.lock:
            try:
                self.live()
                require(self.step=="finish" and type(value) is h._Readback,"NATIVE_COMPLETION_ORDER")
                fields(packets,("owner","pam","presentation","result"))
                item=Finished(value,canonical_bytes(packets["pam"]),canonical_bytes(packets["owner"]),
                              canonical_bytes(packets["presentation"]),canonical_bytes(packets["result"]),
                              digest(self.pending),self.cookie,self.shown,self.authenticated,self.returned)
                self.finish(item)
                self.accepted(item)
                return item
            except BaseException:
                self.cancel()
                raise
