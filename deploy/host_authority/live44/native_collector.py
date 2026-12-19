"""Private, separately confined host collector. No installer, external interface or CLI."""
from contextlib import ExitStack, contextmanager
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import socket
import stat
import struct
import time

from native_dispatch import NET, readable, receive_rights, checked_pair, closed
from protected_core import FOLLOW, canonical_sha256, ACTIVE_NS, CLEANUP_NS, read_marker
from protected_supervisor import CAPTURE, DRAIN, capture_data
from native_flow import a,h,linux,_signed,_nonzero
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.supervisor import _root_directory
from runtime.host_authority_platform.wire import require,fields,digest,uint,canonical_bytes
from runtime.browser_agent.sparkhat_browser import _h2_kernel as kernel, _h2_remote as remote
from runtime.browser_agent.sparkhat_browser._h2_barrier import pin_pair
from runtime.browser_agent.sparkhat_browser._h2_issuer import _SealedKey
from runtime.browser_agent.sparkhat_browser._h2_linux import PROFILE, _live_channel
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _verify_claim

_EVENT=struct.Struct("=iIII")
_UNMOUNT,_IGNORED,_DIRECTORY=0x2000,0x8000,0x40000000
_NEWNET=0x40000000


def _unmounted(wd,raw):
    """No delete, rename, overflow, unknown flag or event from another watch is enough."""
    require(len(raw)==2*_EVENT.size,"COLLECTOR_MOUNT_EVENTS")
    events=[(watch,mask & ~_DIRECTORY,cookie,size) for watch,mask,cookie,size in _EVENT.iter_unpack(raw)]
    require(events==[(wd,_UNMOUNT,0,0),(wd,_IGNORED,0,0)],"COLLECTOR_UNMOUNT_UNVERIFIED")


def _profile_watch(stack,row):
    proc=Path("/proc")/str(row.leader)
    path=(proc/"root").joinpath(*PROFILE.parts[1:])
    def inspect():
        meta=path.lstat()
        require((proc/"ns/mnt").stat().st_ino==row.mount and stat.S_ISDIR(meta.st_mode)
                and stat.S_IMODE(meta.st_mode)==0o700 and meta.st_uid==row.uid
                and not any(path.iterdir()),"COLLECTOR_PROFILE_UNSAFE")
        mounts=(proc/"mountinfo").read_text(encoding="ascii").splitlines()
        require(len([line for line in mounts if line.split()[4]=="/tmp" and " - tmpfs " in line])==1
                and meta.st_dev==path.parent.stat().st_dev and meta.st_dev!=Path("/tmp").stat().st_dev,
                "COLLECTOR_PROFILE_MOUNT")
        return [meta.st_dev,meta.st_ino]
    identity=inspect()
    lib=ctypes.CDLL(None,use_errno=True)
    fd=lib.inotify_init1(os.O_CLOEXEC|os.O_NONBLOCK)
    require(fd>=0,"COLLECTOR_INOTIFY_UNAVAILABLE")
    stack.callback(os.close,fd)
    # ONLYDIR, DONT_FOLLOW, DELETE_SELF and MOVE_SELF. UNMOUNT/IGNORED are always reported.
    wd=lib.inotify_add_watch(fd,os.fsencode(path),0x03000c00)
    require(wd>0 and inspect()==identity,"COLLECTOR_WATCH_DRIFT")
    return fd,wd,identity


def _retired(fd,wd,deadline):
    raw=b""
    while len(raw)<2*_EVENT.size:
        require(time.monotonic_ns()<deadline,"COLLECTOR_UNMOUNT_TIMEOUT")
        if select.select([fd],[],[],0.02)[0]:
            data=os.read(fd,4096)
            require(data,"COLLECTOR_MOUNT_EOF")
            raw+=data
    _unmounted(wd,raw)


@contextmanager
def _isolated(row):
    """Enter only a separately pinned loopback namespace, on this dedicated single task."""
    require(len(os.listdir("/proc/self/task"))==1,"COLLECTOR_THREADS")
    with ExitStack() as stack:
        current=os.open("/proc/self/ns/net",os.O_RDONLY|os.O_CLOEXEC)
        stack.callback(os.close,current)
        target=os.open(f"/proc/{row.leader}/ns/net",os.O_RDONLY|os.O_CLOEXEC)
        stack.callback(os.close,target)
        require(os.fstat(target).st_ino==row.net!=os.fstat(current).st_ino,"COLLECTOR_NET_ALIAS")
        lib=ctypes.CDLL(None,use_errno=True)
        require(lib.setns(target,_NEWNET)==0,"COLLECTOR_NET_UNAVAILABLE")
        try:
            require(os.stat("/proc/self/ns/net").st_ino==row.net and
                    socket.if_nameindex()==[(1,"lo")],"COLLECTOR_LOOPBACK_ONLY")
            yield
        finally:
            require(lib.setns(current,_NEWNET)==0 and os.path.samestat(
                    os.fstat(current),os.stat("/proc/self/ns/net")),"COLLECTOR_RESTORE_FAILED")


def _pin_capture(stack,rows):
    with _isolated(rows[0]):
        proto=kernel._ETH_P_ALL
        capture=stack.enter_context(socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(proto)))
        capture.bind(("lo",proto))
        require(capture.getsockname()[:2]==("lo",proto),"COLLECTOR_CAPTURE_WRONG_INTERFACE")
    with _isolated(rows[1]):
        # Unbound, unconnected socket used only to ask Linux for the namespace cookie.
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
            cookie,=struct.unpack("=Q",probe.getsockopt(socket.SOL_SOCKET,kernel._SO_NETNS_COOKIE,8))
            require(cookie and probe.getsockname()[1]==0,"COLLECTOR_NET_UNAVAILABLE")
    return capture,str(cookie)


def _kernel_write(fd,leaf,value):
    require(leaf in ("tracing_on","set_event_pid","cgroup.procs"),"COLLECTOR_FIXED_LEAF")
    child=os.open(leaf,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        data=(value+"\n").encode("ascii")
        require(os.write(child,data)==len(data),"COLLECTOR_SHORT_WRITE")
    finally:
        os.close(child)


def _disable(trace):
    _kernel_write(trace,"tracing_on","0")
    require(kernel._read_at(trace,"tracing_on").strip()=="0","COLLECTOR_TRACE_STILL_ACTIVE")


def _attach(stack,rows,attempt,check):
    """Only existing, empty per-attempt groups and a disabled trace instance are eligible."""
    require(h._hex(attempt,32) and attempt!="0"*32,"COLLECTOR_ATTEMPT")
    name="aioa-h2-"+attempt
    trace=_root_directory(kernel._TRACE_INSTANCES/name)
    stack.callback(os.close,trace)
    kernel._fs(trace,"tracefs")
    require(kernel._read_at(trace,"tracing_on").strip()=="0"
            and kernel._read_at(trace,"set_event_pid").strip() in ("","no pid")
            and kernel._read_at(trace,"options/event-fork").strip()=="1"
            and set(kernel._read_at(trace,"set_event").split())==kernel._TRACE_EVENTS,
            "COLLECTOR_TRACE_OCCUPIED")
    groups=[]
    for row in rows:
        path=kernel._CGROUPS/name/row.role
        fd=_root_directory(path)
        stack.callback(os.close,fd)
        kernel._fs(fd,"cgroup2")
        require(not kernel._read_at(fd,"cgroup.threads").split() and not any(
            stat.S_ISDIR(os.stat(n,dir_fd=fd,follow_symlinks=False).st_mode) for n in os.listdir(fd)),
            "COLLECTOR_GROUP_OCCUPIED")
        groups.append((path,fd))
    require(not os.path.samestat(*(os.fstat(fd) for _,fd in groups)),"COLLECTOR_GROUP_ALIAS")
    for (_,fd),row in zip(groups,rows,strict=True):
        check()
        _kernel_write(fd,"cgroup.procs",str(row.leader))
        require(kernel._read_at(fd,"cgroup.threads").split()==[str(row.leader)],"COLLECTOR_GROUP_DRIFT")
    check()
    _kernel_write(trace,"set_event_pid"," ".join(str(r.leader) for r in rows))
    require(set(kernel._read_at(trace,"set_event_pid").split())=={str(r.leader) for r in rows},
            "COLLECTOR_TRACE_DRIFT")
    stack.callback(_disable,trace)
    _kernel_write(trace,"tracing_on","1")
    return groups


def _groups(groups,rows):
    return digest([(str(path),r.leader,os.fstat(fd).st_ino,f"net:[{r.net}]",f"mnt:[{r.mount}]")
                   for (path,fd),r in zip(groups,rows,strict=True)])


def _check_quiet(groups,rights,paths,ports):
    require(kernel._protected_ports()==ports,"COLLECTOR_PORT_DRIFT")
    for path,fd in groups:
        require(os.path.samestat(path.stat(),os.fstat(fd)) and not kernel._read_at(fd,"cgroup.threads").split()
                and dict(line.split() for line in kernel._read_at(fd,"cgroup.events").splitlines())["populated"]=="0",
                "COLLECTOR_GROUP_LIVE")
    for fd in rights:
        require(select.select([fd],[],[],0)[0]==[fd] and "Pid:\t-1" in
                Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines(),"COLLECTOR_TASK_NOT_REAPED")
    for path in paths:
        path.retired()


def _verify_drain(data,key,verifier,grant,groups,ports,profile,mount):
    fields(data,("grant","groups","profile","fenced","ports","mount","proof"))
    proof,_=_signed(verifier,key,DRAIN,canonical_bytes(data["proof"]))
    require(_nonzero(proof["measurement"]) and uint(data["fenced"],1,time.monotonic_ns())
            and uint(proof["read_ns"],data["fenced"]+1,time.monotonic_ns())
            and canonical_bytes(proof)==canonical_bytes(dict(schema=DRAIN,measurement=proof["measurement"],
                grant=grant,groups=groups,profile=profile,mount=mount,ports=ports,
                fenced_ns=data["fenced"],read_ns=proof["read_ns"]))
            and canonical_bytes({k:v for k,v in data.items() if k!="proof"})==canonical_bytes(
                dict(grant=grant,groups=groups,profile=profile,mount=mount,ports=ports,fenced=data["fenced"])),
            "COLLECTOR_DRAIN_DRIFT")


def _claim(msg,launch,offer,verifier,keys):
    fields(msg,("claim","pair","context"))
    fields(msg["claim"],("start","claim"))
    value=a._readback(launch["readback"])
    warrant=a.EffectWarrant.from_dict(launch["warrant"])
    owner=canonical_bytes(launch["owner"])
    seal=_verify_claim(verifier,keys,offer,warrant,owner,
                       canonical_bytes(msg["claim"]["claim"]),time.monotonic_ns())
    auth=h._authorization(value)
    grant=canonical_sha256(auth)
    body,_=_signed(verifier,keys.guardian_issuer,FOLLOW,canonical_bytes(msg["claim"]["start"]))
    t=body["started_ns"]
    require(uint(t,offer.issued_ns,time.monotonic_ns()) and time.monotonic_ns()<t+ACTIVE_NS
            and t+CLEANUP_NS<=offer.expires_ns and read_marker(value,auth,t)
            and canonical_bytes(body)==canonical_bytes(dict(schema=FOLLOW,claim_sha256=seal,
                offer_sha256=offer.digest(),grant_sha256=grant,started_ns=t,active_ns=t+ACTIVE_NS,
                cleanup_ns=t+CLEANUP_NS,context_sha256=msg["context"])),"COLLECTOR_CLAIM")
    return value,grant,t


def collect_once(parent,offer,pins,credential,stop):
    """Requires an enrolled, independently confined assessor. Never sign caller-provided results."""
    require(type(parent) is ControlLink and parent.peer==(os.getppid(),0,0) and os.getppid()>1
            and os.getppid()==pins.supervisor_pid and os.getuid()!=0
            and Path("/proc/self/attr/current").read_text().strip()=="aioa-h2-collector (enforce)",
            "COLLECTOR_UNPROTECTED")
    with ExitStack() as stack:
        links=dict(parent=parent)
        readable(links,offer.expires_ns,stop)
        msg,rights=receive_rights(stack,parent,"h-two-bind",offer.expires_ns)
        launch=a._root_json(a._LAUNCH)
        a._assert_running(digest(launch))
        enrollment=a._root_json(a._ENROLL)
        keys=a._check_enrollment(enrollment)
        verifier=a.SignatureVerifier(enrollment)
        value,grant,t=_claim(msg,launch,offer,verifier,keys)
        qualification=a._root_json(a._QUALIFICATION)
        seal=a._qualified(verifier,enrollment,keys,qualification,value,time.monotonic_ns())
        require(offer==a._Offer.from_readback(value,keys,seal,launch["challenge_sha256"],launch["policy_epoch"]),
                "COLLECTOR_RELEASE_DRIFT")
        a._verify_pam(verifier,enrollment,offer,value,launch["pam"],canonical_bytes(launch["owner"]),
                      keys,time.monotonic_ns())
        rows=checked_pair(msg["pair"],rights,grant)
        pair=msg["pair"]["pair"]
        ex=value.execution
        pins.check(ex,enrollment)
        ports=kernel._protected_ports()
        cleanup=t+CLEANUP_NS
        def current():
            require(not stop.is_set() and time.monotonic_ns()<cleanup and linux.boot_id()==offer.boot
                    and kernel._protected_ports()==ports,"COLLECTOR_STOP")
            parent._check(a._live_deadline(cleanup))
            _live_channel(parent.sock)
            a._assert_running(digest(launch))
        def blocked():
            current()
            require(time.monotonic_ns()<t+ACTIVE_NS and pin_pair(rows,rights)==pair,"COLLECTOR_CHANGED")
            for row in rows:
                argv=getattr(ex.invocation,row.role).argv
                require((row.uid,row.gid)==(ex.host.uid,ex.host.gid) and
                        sha256(b"".join(os.fsencode(v)+b"\0" for v in argv)).hexdigest()==row.argv_sha256
                        and int(Path(f"/proc/{row.launcher}/stat").read_bytes().rsplit(b")",1)[1].split()[1])==ex.pid,
                        "COLLECTOR_UNRELATED_PID")
        blocked()
        key=_SealedKey(verifier,enrollment["assessor_public_key"],digest(enrollment),CAPTURE,credential)
        stack.callback(key.close)
        paths=[remote.PathPin(value.layout.ipc_root/name,ex.host.uid) for name in ("receiver.sock","relay.sock")]
        groups=_attach(stack,rows,offer.attempt,blocked)
        blocked()
        with ExitStack() as pending:
            capture,cookie=_pin_capture(pending,rows)
            blocked()
            evidence=capture_data(rows[0],offer,grant,capture)
            net=dict(schema=NET,grant=grant,pair=pair,browser=rows[1].leader,net=rows[1].net,
                     cookie=cookie,capture=digest(evidence))
            require(cookie!=evidence["net_cookie"],"COLLECTOR_NET_ALIAS")
            payload=dict(capture=json.loads(key._seal(CAPTURE,evidence)),browser=json.loads(key._seal(NET,net)))
            parent.send("h-two-capture",payload,a._live_deadline(t+ACTIVE_NS),(capture.fileno(),))
        readable(links,t+ACTIVE_NS,stop)
        _,ready,_=parent.receive(a._live_deadline(t+ACTIVE_NS),kind="h-two-watch")
        group=_groups(groups,rows)
        require(ready==dict(grant=grant,groups=group),"COLLECTOR_GROUP_CHANGED")
        current()
        fd,wd,profile=_profile_watch(stack,rows[1])
        parent.send("h-two-watching",ready,a._live_deadline(t+ACTIVE_NS))
        readable(links,cleanup,stop)
        _,row,_=parent.receive(a._live_deadline(cleanup),kind="h-two-drain")
        current()
        _verify_drain(row,keys.kernel_witness,verifier,grant,group,ports,profile,rows[1].mount)
        _retired(fd,wd,cleanup)
        _check_quiet(groups,rights,paths,ports)
        current()
        body=dict(schema=remote.RETIRE,grant_sha256=grant,groups_sha256=group,protected_ports_sha256=ports,
                  profile=profile,browser_mount=rows[1].mount,fenced_ns=row["fenced"],read_ns=time.monotonic_ns(),
                  mount_released=True,profile_destroyed=True,launchers_reaped=True,listener_count=0,
                  remaining_owned_tasks=0,post_fence_effects=0)
        packet=json.loads(key._seal(remote.RETIRE,body))
        _check_quiet(groups,rights,paths,ports)
        current()
        parent.send("h-two-retired",packet,a._live_deadline(cleanup))
        readable(links,cleanup,stop)
        _,end,_=parent.receive(a._live_deadline(cleanup),kind="h-two-close")
        require(end==dict(grant=grant),"COLLECTOR_CLOSE_DRIFT")
    closed(parent,end,cleanup)
