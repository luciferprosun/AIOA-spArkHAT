"""Read-only admission of two stopped-at-launch namespace leaders.

This module has no launch, grant or release operation. It is intended for a
dedicated supervisor link. All expected identities originate in the supervisor's
protected plan. An operator-provided PID or file descriptor alone is insufficient.
"""
from contextlib import ExitStack
from dataclasses import dataclass, asdict
from hashlib import sha256
import os
from pathlib import Path
import stat
from types import SimpleNamespace

from runtime.browser_agent.chrome_process_read import _namespace_identity
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint, hex_id

ROLES = ("receiver", "browser")
NAMESPACES = ("net", "pid", "mnt")


@dataclass(frozen=True)
class Leader:
    role: str
    launcher: int
    leader: int
    launcher_ticks: int
    leader_ticks: int
    uid: int
    gid: int
    net: int
    pid_ns: int
    mount: int
    argv_sha256: str
    hold_fd: int
    hold_inode: int
    stdin_inode: int


def _check_process(pid, pidfd, uid, gid, ticks):
    linux._check_pidfd(pidfd, pid)
    proc = Path("/proc") / str(pid)
    linux._require_credentials((proc / "status").read_bytes(), linux.PeerCredentials(pid, uid, gid))
    require(linux._start_ticks((proc / "stat").read_bytes(), pid) == ticks, "LEADER_START_CHANGED")
    require(os.path.samefile(proc / "exe", "/usr/bin/bwrap"), "LEADER_NOT_BWRAP")


def _waiting(pid, fd):
    """The reviewed x86-64 bwrap must be in read(block_fd, buf, 1)."""
    require(os.uname().machine == "x86_64", "LEADER_ABI_CHANGED")
    state = Path(f"/proc/{pid}/syscall").read_text(encoding="ascii").split()
    return (len(state) >= 4 and state[0] == "0" and int(state[1], 0) == fd
            and int(state[3], 0) == 1)


def _leader(role, launcher, metadata, argv, block, hold, gate):
    def stamp(pid):
        return linux._start_ticks(Path(f"/proc/{pid}/stat").read_bytes(), pid)
    child = metadata["child-pid"]
    return Leader(role, launcher, child, stamp(launcher), stamp(child), os.getuid(), os.getgid(),
                  metadata["net-namespace"], metadata["pid-namespace"],
                  os.stat(f"/proc/{child}/ns/mnt").st_ino,
                  sha256(b"".join(os.fsencode(v) + b"\0" for v in argv)).hexdigest(),
                  block, os.fstat(hold.fileno()).st_ino, os.fstat(gate.fileno()).st_ino)


def _pin(row, launcher_fd, leader_fd):
    require(type(row) is Leader and all(uint(value, 1) for value in (
        row.launcher, row.leader, row.uid, row.gid, row.net, row.pid_ns, row.mount,
        row.launcher_ticks, row.leader_ticks, row.hold_inode, row.stdin_inode))
        and min(row.launcher, row.leader)>1 and uint(row.hold_fd, 3)
        and hex_id(row.argv_sha256) and row.hold_inode != row.stdin_inode, "LEADER_INVALID")
    _check_process(row.launcher, launcher_fd, row.uid, row.gid, row.launcher_ticks)
    _check_process(row.leader, leader_fd, row.uid, row.gid, row.leader_ticks)
    info = {"child-pid": row.leader, "net-namespace": row.net, "pid-namespace": row.pid_ns}
    _namespace_identity(SimpleNamespace(pid=row.launcher), info, leader_fd)
    proc = Path("/proc") / str(row.leader)
    require((proc / "ns/mnt").stat().st_ino == row.mount, "LEADER_MOUNT_CHANGED")
    cmd = (proc / "cmdline").read_bytes()
    require(len(cmd) <= 65536 and sha256(cmd).hexdigest() == row.argv_sha256, "LEADER_ARGS_CHANGED")
    for fd, inode in ((row.hold_fd, row.hold_inode), (0, row.stdin_inode)):
        meta = (proc / "fd" / str(fd)).stat()
        require(stat.S_ISFIFO(meta.st_mode) and meta.st_ino == inode, "LEADER_GATE_CHANGED")
    children = (proc / "task" / str(row.leader) / "children").read_text()
    require(not children.strip() and len(list((proc / "task").iterdir())) == 1, "LEADER_ALREADY_FORKED")
    require(_waiting(row.leader, row.hold_fd), "LEADER_NOT_BLOCKED")
    linux._check_pidfd(leader_fd, row.leader)
    linux._check_pidfd(launcher_fd, row.launcher)


def _distinct(rows):
    require(len(rows) == 2 and all(type(r) is Leader for r in rows) and
            tuple(r.role for r in rows) == ROLES and len({(r.uid, r.gid) for r in rows}) == 1 and
            len({p for r in rows for p in (r.launcher, r.leader)}) == 4 and
            len({n for r in rows for n in (r.hold_inode, r.stdin_inode)}) == 4, "LEADER_PAIR_CHANGED")
    for attr, ns in zip(("net", "pid_ns", "mount"), NAMESPACES, strict=True):
        own = os.stat("/proc/self/ns/" + ns).st_ino
        require(len({own, *(getattr(r, attr) for r in rows)}) == 3, "LEADER_NAMESPACE_ALIAS")


def pin_pair(rows, rights):
    """Pin only preselected launcher/init tuples, never arbitrary PIDs from the wire."""
    _distinct(rows)
    require(len(rights) == 4 and len(set(rights)) == 4, "LEADER_RIGHTS_CHANGED")
    for index, row in enumerate(rows):
        _pin(row, *rights[2*index:2*index+2])
    return digest([asdict(r) for r in rows])


def receive_pair(stack, link, rows, binding, deadline):
    require(type(link) is ControlLink and hex_id(binding) and binding != "0"*64, "LEADER_LINK_REQUIRED")
    with ExitStack() as pending:
        _, body, rights = link.receive(deadline, kind="h-two-leaders", count=4)
        for fd in rights:
            pending.callback(os.close, fd)
        fields(body, ("binding", "pair"))
        require(canonical_bytes(body) == canonical_bytes({
            "binding": binding, "pair": digest([asdict(r) for r in rows])}), "LEADER_HANDOFF_CHANGED")
        pair = pin_pair(rows, rights)
        require(linux.boottime_ns() < deadline, "LEADER_DEADLINE")
        stack.enter_context(pending.pop_all())
    return pair, rights
