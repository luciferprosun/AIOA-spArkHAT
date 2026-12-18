"""Manager-side preparation for native_dispatch.supervise_once. No launch, FD transfer or grant."""
from dataclasses import dataclass, replace, asdict
import os
import re
import socket
import stat
import time

from native_roles import topology
from h2_subject import _idle, _PENDING
from protected_supervisor import role_peers, role_context
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_channel import fd_numbers, validate_socket
from runtime.host_authority_platform.wire import digest, fields, require, uint
from runtime.browser_agent.sparkhat_browser import _h2_host as h, _h2_authority as a
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero


NAMES = ("core", "observer")
MAX_FD = (1<<31)-1


def _live(stop,deadline):
    require(not stop.is_set() and uint(deadline,time.monotonic_ns()+1),"CHANNEL_STOP")


@dataclass(frozen=True,slots=True)
class Endpoint:
    pid: int
    uid: int
    gid: int
    pidfd: int
    socket_fd: int
    device: int
    inode: int

    def __post_init__(self):
        require(uint(self.pid,2,MAX_FD) and uint(self.uid,1,(1<<32)-2)
                and uint(self.gid,1,(1<<32)-2) and uint(self.pidfd,3,MAX_FD)
                and uint(self.socket_fd,3,MAX_FD) and self.pidfd!=self.socket_fd
                and uint(self.device) and uint(self.inode,1),"CHANNEL_SPEC")


def _rows(base,writer,ends):
    h._check_command(base)
    require(type(writer) is h._Writer and uint(writer.inherited_fd,3,MAX_FD)
            and _nonzero(writer.lease_sha256) and len(base.fds)==4
            and {n:name for n,name,_ in base.fds}==
                {0:"stdin",1:"stdout",2:"stderr",writer.inherited_fd:"writer"}
            and all(_nonzero(seal) for _,_,seal in base.fds), "CHANNEL_OPERATOR_BASE")
    fields(ends,NAMES)
    require(all(type(row) is Endpoint for row in ends.values())
            and all(len({getattr(row,key) for row in ends.values()})==2 for key in ("pid","uid"))
            and len({(row.device,row.inode) for row in ends.values()})==2,"CHANNEL_ALIAS")
    extra = tuple((getattr(ends[role],key),role+"-"+key,digest(asdict(ends[role])))
                  for role in NAMES for key in ("socket_fd","pidfd"))
    require(len({n for n,_,_ in base.fds+extra})==8,"CHANNEL_FD_ALIAS")
    command = replace(base,fds=base.fds+extra)
    h._check_command(command)
    return command


def _identities(pairs,mode):
    """Call before distribution, with the original mapping from native_roles.channels."""
    edges=topology(mode)
    fields(pairs,edges)
    identities={}
    for edge in edges:
        pair=pairs[edge]
        require(type(pair) is tuple and len(pair)==2 and all(type(s) is socket.socket for s in pair),
                "CHANNEL_PAIR")
        identities[edge]=tuple(validate_socket(s) for s in pair)
    require(len({item for pair in identities.values() for item in pair})==2*len(edges),"CHANNEL_REUSE")
    return identities


@dataclass(frozen=True,slots=True)
class Handoff:
    operator: h._Command
    core: Endpoint
    observer: Endpoint
    generation: int
    context: str

    def role_specs(self):
        return {name:asdict(getattr(self,name)) for name in NAMES}


def prepare(*,pairs,mode,pins,execution,processes,slots,stop,deadline):
    """Trusted manager only. Slot numbers are destinations, never parent descriptor numbers."""
    _live(stop,deadline)
    require(os.getresuid()==os.getresgid()==(0,0,0) and os.getpid()==pins.supervisor_pid,
            "CHANNEL_MANAGER_REQUIRED")
    _idle()
    h._absent(_PENDING)
    data = a._root_json(a._ENROLL)
    context = role_context(pins,processes)
    roles = {name:(p.peer.pid,p.peer.uid,p.peer.gid) for name,p in processes.items()}
    role_peers(data,execution,pins,roles)
    require(context==execution.context_sha256 and {p.boot for p in processes.values()}==
            {execution.host.boot_id}=={linux.boot_id()}
            and len({p.launch_generation for p in processes.values()})==1,"CHANNEL_GENERATION")
    fields(slots,NAMES)
    ends={}
    table = _identities(pairs,mode)
    for name in NAMES:
        fields(slots[name],("pidfd","socket_fd"))
        operator_side,_ = table[("operator",name)]
        ends[name]=Endpoint(*roles[name],**slots[name],device=operator_side.device,inode=operator_side.inode)
    command = _rows(execution.invocation.operator,execution.writer,ends)
    require(_identities(pairs,mode)==table and digest(data)==digest(a._root_json(a._ENROLL)),
            "CHANNEL_ALLOCATION_DRIFT")
    _idle()
    h._absent(_PENDING)
    _live(stop,deadline)
    return Handoff(command,ends["core"],ends["observer"],processes["core"].launch_generation,context)


def _kernel_endpoint(directory,row):
    """Check CLOEXEC and peer pidfd in the parked child's table without duplicating either FD."""
    for name in ("pidfd","socket_fd"):
        number=str(getattr(row,name))
        link="fd/"+number
        before=os.stat(link,dir_fd=directory)
        target=os.readlink(link,dir_fd=directory)
        info=linux._read_at(directory,"fdinfo/"+number,4096)
        flags=re.findall(rb"^flags:\s*([0-7]+)$",info,re.MULTILINE)
        require(len(flags)==1 and int(flags[0],8) & os.O_CLOEXEC,"CHANNEL_EXEC_LEAK")
        if name=="socket_fd":
            require(stat.S_ISSOCK(before.st_mode) and int(flags[0],8)&os.O_NONBLOCK
                    and target==f"socket:[{row.inode}]"
                    and (before.st_dev,before.st_ino)==(row.device,row.inode),"CHANNEL_REPLACED")
        else:
            require(target=="anon_inode:[pidfd]" and
                    re.findall(rb"^Pid:[ \t]+([0-9]+)$",info,re.MULTILINE)==[str(row.pid).encode()],
                    "CHANNEL_PEER_CHANGED")
        require(os.path.samestat(before,os.stat(link,dir_fd=directory))
                and info==linux._read_at(directory,"fdinfo/"+number,4096),"CHANNEL_CHANGED")


def readback(plan,execution,operator,operator_pidfd,processes,pins,stop,deadline):
    """Parked and confined child, after bootstrap FDs close and before the first prompt."""
    _live(stop,deadline)
    require(os.getresuid()==os.getresgid()==(0,0,0) and os.getpid()==pins.supervisor_pid
            and type(plan) is Handoff and type(operator) is linux.ProcessPin
            and operator.peer==linux.PeerCredentials(execution.pid,execution.host.uid,execution.host.gid)
            and operator.start_ticks==execution.start_ticks and operator.boot==execution.host.boot_id
            and operator.launch_generation==plan.generation
            and operator.executable_sha256==plan.operator.executable_sha256
            and plan.context==role_context(pins,processes)==execution.context_sha256
            and execution.invocation.operator==plan.operator,"CHANNEL_PROCESS")
    for role in NAMES:
        item=getattr(plan,role)
        require(processes[role].peer==linux.PeerCredentials(item.pid,item.uid,item.gid)
                and processes[role].launch_generation==plan.generation,"CHANNEL_ROLE")
    restore=replace(plan.operator,fds=plan.operator.fds[:4])
    require(_rows(restore,execution.writer,dict(core=plan.core,observer=plan.observer))==plan.operator,
            "CHANNEL_COMMAND")
    _idle()
    h._absent(_PENDING)
    handle=linux.pin_process(operator,operator_pidfd)
    expected={n for n,_,_ in plan.operator.fds}
    directory=os.open(f"/proc/{execution.pid}",linux._READ_FLAGS|os.O_DIRECTORY)
    try:
        for _ in range(2):
            handle.check()
            _live(stop,deadline)
            require(fd_numbers(execution.pid)==expected,"CHANNEL_FD_COUNT")
            require(linux._read_at(directory,"cmdline",65536)==
                    b"\0".join(os.fsencode(s) for s in plan.operator.argv)+b"\0","CHANNEL_ARGV")
            for role in NAMES:
                _kernel_endpoint(directory,getattr(plan,role))
            w=execution.writer
            info=os.stat("fd/"+str(w.inherited_fd),dir_fd=directory)
            require(stat.S_ISREG(info.st_mode) and (info.st_dev,info.st_ino)==(w.device,w.inode),
                    "CHANNEL_WRITER")
            rows=linux._read_at(directory,"fdinfo/"+str(w.inherited_fd),4096).decode("ascii").splitlines()
            h._check_flock((r.removeprefix("lock:") for r in rows if r.startswith("lock:")),
                           w.device,w.inode,w.pid)
            handle.check()
    finally:
        os.close(directory)
    _idle()
    h._absent(_PENDING)
    _live(stop,deadline)
    return plan.role_specs()
