"""Passive witness pins. Never accept, read, shutdown, unlink or transmit on operator sockets."""
from contextlib import ExitStack
from dataclasses import asdict
import os
from pathlib import Path
import re
import select
import socket
import stat
import time
from types import SimpleNamespace

from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import require, canonical_bytes, digest, fields, uint
from . import _h2_linux as local
from ._h2_http import _Held
from ._h2_native_evidence import _signed, _nonzero

RETIRE = "aioa.live44.h2.supervisor-retirement.v1"


def _role(uid,gid,observer):
    require(all(uint(n,1) for n in (uid,gid,observer)) and uid!=observer
            and os.getresuid()==(observer,)*3, "WITNESS_ROLE_CHANGED")


class WitnessPin:
    """Different from operator _Pin. Keep pidfd, full credentials and namespace identity live."""
    def __init__(self,pid,leader,observer,fd=None):
        self.leader,self.observer=leader,observer
        _role(leader.uid,leader.gid,observer)
        self.fd=os.pidfd_open(pid) if fd is None else os.dup(fd)
        try:
            self.identity=local._identity(pid)
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        row=self.leader
        _role(row.uid,row.gid,self.observer)
        ident=self.identity
        linux._check_pidfd(self.fd,ident.pid)
        expected=linux.PeerCredentials(ident.pid,row.uid,row.gid)
        linux._require_credentials(Path(f"/proc/{ident.pid}/status").read_bytes(),expected)
        require(local._identity(ident.pid)==ident and (ident.uid,ident.gid)==(row.uid,row.gid)
                and ident.net==f"net:[{row.net}]" and ident.mount==f"mnt:[{row.mount}]"
                and ident.pid_ns==f"pid:[{row.pid_ns}]" and ident.pid in local._process_tree(row.leader),
                "WITNESS_PIN_CHANGED")
        linux._check_pidfd(self.fd,ident.pid)

    def close(self):
        if self.fd is not None:
            fd,self.fd=self.fd,None
            os.close(fd)


class PathPin:
    def __init__(self,path,uid):
        self.path,self.uid=path,uid
        info=path.lstat()
        self.identity=(info.st_dev,info.st_ino)
        self.check()

    def check(self):
        parent=self.path.parent
        meta=parent.lstat()
        info=self.path.lstat()
        require(parent.resolve(strict=True)==parent and meta.st_uid==self.uid
                and stat.S_ISDIR(meta.st_mode) and stat.S_IMODE(meta.st_mode)==0o700
                and self.identity==(info.st_dev,info.st_ino) and stat.S_ISSOCK(info.st_mode)
                and info.st_uid==self.uid and stat.S_IMODE(info.st_mode)==0o600,"WITNESS_PATH_CHANGED")

    def retired(self):
        try:
            self.path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise _Held("WITNESS_LISTENER_STILL_PRESENT")
        # A missing pathname alone does not establish that the descriptor closed.
        for line in Path("/proc/net/unix").read_text(encoding="ascii").splitlines()[1:]:
            row=line.split(maxsplit=7)
            require(len(row)>=7 and (len(row)<8 or row[7]!=str(self.path)), "WITNESS_LISTENER_OPEN")


class WitnessChannel:
    """SCM_RIGHTS duplicates, only from the supervisor, never a second reader of the hello."""
    def __init__(self,stack,operator,observer,row,path,wire,rights):
        fields(wire,("role","worker","peer_inode","accepted_inode","path"))
        require(wire["role"]==row.role and uint(wire["worker"],2)
                and all(uint(wire[k],1) for k in ("peer_inode","accepted_inode"))
                and wire["peer_inode"]!=wire["accepted_inode"],"WITNESS_WORKER_FRAME")
        self.operator=operator
        self._listener=PathPin(path,row.uid)
        require(canonical_bytes(wire["path"])==canonical_bytes(self._listener.identity),"WITNESS_PATH_DRIFT")
        self._pin=WitnessPin(wire["worker"],row,observer,rights[0])
        stack.callback(self._pin.close)
        self.sock=stack.enter_context(socket.socket(fileno=os.dup(rights[1])))
        self.local=wire["accepted_inode"]
        self.remote=wire["peer_inode"]
        self.check()

    @property
    def binding(self):
        return self._pin.identity,self.remote,self.local,self._listener.identity

    def check(self):
        self._pin.check()
        self._listener.check()
        ident=self._pin.identity
        require(self.sock.family==socket.AF_UNIX
                and self.sock.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_SEQPACKET
                and self.sock.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==0
                and self.sock.getsockname()==str(self._listener.path)
                and local._peer_credentials(self.sock)==(ident.pid,ident.uid,ident.gid)
                and os.fstat(self.sock.fileno()).st_ino==self.local
                and local._owns_socket(self.operator,self.local)
                and local._owns_socket(ident.pid,self.remote),"WITNESS_WORKER_CHANGED")
        local._live_channel(self.sock)

    def retire(self):
        poll=select.poll()
        poll.register(self.sock,select.POLLRDHUP|select.POLLHUP|select.POLLERR)
        ready=poll.poll(0)
        require(len(ready)==1 and ready[0][1] & (select.POLLRDHUP|select.POLLHUP)
                and not ready[0][1] & (select.POLLERR|select.POLLNVAL)
                and not local._owns_socket(self.operator,self.local),"WITNESS_CHANNEL_NOT_RETIRED")
        self.sock.close()  # only this duplicate
        self._listener.retired()


def validate_workers(body,authority,groups,rows,rights):
    fields(body,("binding","workers"))
    workers=body["workers"]
    require(len(rights)==len(set(rights))==4 and all(uint(fd,3) for fd in rights)
            and len(workers)==len(rows)==2 and [w["role"] for w in workers]==[r.role for r in rows]
            ==["receiver","browser"] and len({w["worker"] for w in workers})==2
            and len({w[k] for w in workers for k in ("peer_inode","accepted_inode")})==4
            and body["binding"]==digest([authority,groups,[asdict(r) for r in rows],workers]),
            "WITNESS_HANDOFF_CHANGED")


def attach_workers(stack,endpoint,supervisor,layout,enrollment):
    from . import _h2_authority as a
    from ._h2_observation import _ObserverEndpoint
    require(type(endpoint) is _ObserverEndpoint and endpoint.stage=="armed"
            and type(supervisor) is ControlLink and supervisor.peer==(os.getppid(),0,0) and os.getppid()>1
            and endpoint.signer.keys==a._check_enrollment(enrollment)
            and endpoint.offer.layout_sha256==a._binding_hash(layout)
            and endpoint.link.peer[1:]==(enrollment["operator_uid"],enrollment["operator_gid"]),
            "WITNESS_SUPERVISOR_REQUIRED")
    w=endpoint.witness
    end=w._grant.active_ns
    w._grant.check()
    with ExitStack() as raw, ExitStack() as owned:
        _,msg,rights=supervisor.receive(a._live_deadline(end),kind="h-two-workers",count=4)
        for fd in rights:
            raw.callback(os.close,fd)
        rows=endpoint.rows
        validate_workers(msg,w._grant.digest,endpoint.groups,rows,rights)
        w._trace.read(end)
        values=[]
        for i,row in enumerate(rows):
            info=msg["workers"][i]
            require((row.uid,row.gid)==endpoint.link.peer[1:]
                    and w._trace._tasks.live.get(info["worker"])==row.leader,"WITNESS_LINEAGE")
            channel=WitnessChannel(owned,endpoint.link.peer[0],enrollment["observer_uid"],row,
                        layout.ipc_root/("receiver.sock" if i==0 else "relay.sock"),info,rights[2*i:2*i+2])
            values.append((channel,SimpleNamespace(proof={"init_pid":row.leader})))
        (receiver,rl),(relay,bl)=values
        w._grant.check()
        endpoint.bind_workers(relay,receiver,bl,rl)
        stack.enter_context(owned.pop_all())


def bind_chromium(stack,endpoint):
    """Select the main Chrome process by measured lineage and exact profile inside this group."""
    require(endpoint.stage=="pinned" and endpoint.initial is not None,"WITNESS_PRELAUNCH_MISSING")
    w=endpoint.witness
    w._grant.check()
    w._trace.read(w._grant.active_ns)
    root=endpoint.rows[1].leader
    candidates=[]
    for pid,leader in w._trace._tasks.live.items():
        if leader!=root:
            continue
        proc=Path("/proc")/str(pid)
        status=(proc/"status").read_text(encoding="ascii")
        if not re.search(rf"^Tgid:\s+{pid}$",status,re.M) or os.readlink(proc/"exe")!=local.CHROME:
            continue
        args=(proc/"cmdline").read_bytes().split(b"\0")
        if b"--remote-debugging-pipe" in args and not any(arg.startswith(b"--type=") for arg in args):
            match=re.search(r"^NSpid:\s+([0-9\t ]+)$",status,re.M)
            require(match is not None and len(match[1].split())>=2,"WITNESS_CHROME_PID")
            candidates.append((pid,int(match[1].split()[-1])))
    require(len(candidates)==1,"WITNESS_CHROME_COUNT")
    pid,inner=candidates[0]
    topology=local._Topology(endpoint.initial,{"chromium_pid":inner},*endpoint.pins[:2])
    stack.callback(topology.close)
    require(topology._chrome.identity.pid==pid,"WITNESS_CHROME_CHANGED")
    w._grant.check()
    endpoint.bind_browser(topology)


def retirement(verifier,enrollment,packet,*,grant,groups,ports,profile,mount,fenced,now):
    """Absence of the profile in the observer's own /tmp is not evidence about another mount."""
    body,seal=_signed(verifier,enrollment["assessor_public_key"],RETIRE,packet)
    require(_nonzero(grant,groups,ports) and uint(mount,1) and len(profile)==2
            and all(uint(n) for n in profile) and uint(body["read_ns"],fenced+1,now)
            and canonical_bytes(body)==canonical_bytes(dict(schema=RETIRE,grant_sha256=grant,
            groups_sha256=groups,protected_ports_sha256=ports,profile=profile,browser_mount=mount,
            fenced_ns=fenced,read_ns=body["read_ns"],mount_released=True,profile_destroyed=True,
            launchers_reaped=True,listener_count=0,remaining_owned_tasks=0,post_fence_effects=0)),
            "WITNESS_CLEANUP_UNVERIFIED")
    return seal
