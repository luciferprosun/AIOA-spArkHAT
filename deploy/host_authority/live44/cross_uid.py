"""Inactive qualification helper. No CLI, launcher, account changes, signing or grants.

Two separately confined service-manager workers, one dedicated unnamed pair.
Use only after protected enrollment and explicit host qualification approval.
"""
from contextlib import ExitStack
import fcntl
import os
import stat
import time

from native_dispatch import a, h, linux, readable, receive_rights
from release_target import IMAGE, check_ci, require_target
from runtime.browser_agent.sparkhat_browser._h2_launch import _component_seal
from runtime.host_authority_platform.launch_channel import ControlLink, fd_numbers
from runtime.host_authority_platform.review import challenge
from runtime.host_authority_platform.wire import digest, fields, require, uint, hex_id

DOMAIN = "aioa.live44.qualification.cross-uid.v1"


def _idle(stop, until):
    require(not stop.is_set() and uint(until, time.monotonic_ns()+1), "PROBE_STOP")
    for name in ("stop.json", "h2-stop.json", "h2-pending.json", "h2-launch.json", "h2-active.json"):
        try:
            (a.RUN / name).lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError("PROBE_BUSY_OR_STOPPED")


def _role(uid, gid, enrollment, actor, observer):
    require(type(actor) is type(observer) is linux.ProcessPin, "PROBE_PINS_REQUIRED")
    left, right = actor.peer, observer.peer
    require(left.uid == enrollment["operator_uid"] and left.gid == enrollment["operator_gid"]
            and right.uid == enrollment["observer_uid"] and left.uid != right.uid
            and left.pid != right.pid and actor.boot == observer.boot == linux.boot_id()
            and actor.security_label != observer.security_label
            and all(p.security_label.endswith(" (enforce)") for p in (actor, observer)),
            "PROBE_ROLE_ALIAS")
    for name, local, peer in (("operator", actor, observer), ("observer", observer, actor)):
        if (os.getpid(), uid, gid) == (local.peer.pid, local.peer.uid, local.peer.gid):
            return name, local, peer
    raise RuntimeError("PROBE_LOCAL_IDENTITY")


def _create(stack, binding):
    inputs = []
    for position in range(4):
        rd, wr = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        stack.callback(os.close, rd)
        try:
            marker = bytes.fromhex(digest([DOMAIN, binding, position]))
            require(os.write(wr, marker) == len(marker), "PROBE_SHORT_WRITE")
        finally:
            os.close(wr)
        inputs.append(rd)
    return tuple(inputs)


def _identities(handles):
    require(len(handles) == len(set(handles)) == 4, "PROBE_FD_COUNT")
    identities = []
    for fd in handles:
        meta = linux.inherited_fd(fd)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        require(stat.S_ISFIFO(meta.st_mode) and os.readlink(f"/proc/self/fd/{fd}") == f"pipe:[{meta.st_ino}]"
                and flags & os.O_NONBLOCK
                and flags & os.O_ACCMODE == os.O_RDONLY, "PROBE_FD_KIND")
        identities.append((meta.st_dev, meta.st_ino))
    require(len(set(identities)) == 4, "PROBE_ALIASED_PIPE")
    return digest(identities)


def _inspect(handles, binding, seal):
    require(_identities(handles) == seal, "PROBE_FD_DRIFT")
    for position, fd in enumerate(handles):
        expected = bytes.fromhex(digest([DOMAIN, binding, position]))
        require(os.read(fd, 33) == expected and os.read(fd, 1) == b"", "PROBE_BODY_DRIFT")
    require(_identities(handles) == seal, "PROBE_FD_DRIFT")


def _endpoint(link, role, binding, stop, until, guard):
    require(role in ("operator", "observer") and hex_id(binding) and binding != "0"*64,
            "PROBE_BAD_ENDPOINT")
    before = fd_numbers()
    def send(kind, row, rights=()):
        guard()
        link.send(kind, row, a._live_deadline(until), rights)
        guard()

    def receive(kind):
        readable({"peer": link}, until, stop)
        guard()
        _, body, _ = link.receive(a._live_deadline(until), kind=kind)
        guard()
        return body

    if role == "operator":
        first = challenge()
        send("probe-begin", dict(binding=binding, first=first))
        record = receive("probe-challenge")
        fields(record, ("binding", "first", "second"))
        require((record["binding"], record["first"]) == (binding, first), "PROBE_REPLY_DRIFT")
        second = record["second"]
    else:
        request = receive("probe-begin")
        fields(request, ("binding", "first"))
        require(request["binding"] == binding and hex_id(request["first"]), "PROBE_REQUEST_DRIFT")
        first, second = request["first"], challenge()
        send("probe-challenge", dict(binding=binding, first=first, second=second))
    require(hex_id(first) and hex_id(second) and first != second and "0"*64 not in (first, second),
            "PROBE_CHALLENGE_DRIFT")
    session = digest([DOMAIN, binding, first, second])
    with ExitStack() as held:
        if role == "operator":
            pipes = _create(held, session)
            seal = _identities(pipes)
            send("probe-pipes", dict(session=session, identities=seal), pipes)
            require(receive("probe-observed") == dict(session=session, identities=seal), "PROBE_NO_MATCH")
            require(_identities(pipes) == seal, "PROBE_FD_DRIFT")
        else:
            readable({"peer": link}, until, stop)
            guard()
            row, pipes = receive_rights(held, link, "probe-pipes", until)
            guard()
            fields(row, ("session", "identities"))
            require(row["session"] == session, "PROBE_SESSION_DRIFT")
            seal = row["identities"]
            _inspect(pipes, session, seal)
            send("probe-observed", row)
    # Both processes have released their four local descriptors.
    require(fd_numbers() == before, "PROBE_FD_LEAK")
    final = dict(observation=digest([session, seal, "closed"]))
    if role == "operator":
        send("probe-close", final)
        require(receive("probe-closed") == final, "PROBE_CLOSE_DRIFT")
    else:
        require(receive("probe-close") == final, "PROBE_CLOSE_DRIFT")
        send("probe-closed", final)
    guard()
    return final["observation"]


def measure(*, link, execution, layout, actor, observer, stop, until):
    """Fixed, post-CI release. Both workers stay parked until the assessor retires the pair."""
    _idle(stop, until)
    require(until <= time.monotonic_ns()+5_000_000_000 and type(link) is ControlLink
            and type(execution) is h._Execution and type(layout) is h._Layout, "PROBE_TARGET_REQUIRED")
    # This file is now part of the signed image. No recursive self-HEAD in source.
    # Verify measured files, exact PR records and the assessor's detached signature.
    h._check_layout(layout)
    check_ci(layout, execution.release)
    enrollment = a._root_json(a._ENROLL)
    keys = a._check_enrollment(enrollment)
    target = require_target(execution, enrollment)
    require(_component_seal(IMAGE) == execution.component_sha256, "PROBE_COMPONENT_DRIFT")
    role, local, peer = _role(os.getuid(), os.getgid(), enrollment, actor, observer)
    require(execution.host.boot_id == local.boot and execution.host.uid == actor.peer.uid
            and execution.host.gid == actor.peer.gid
            and link.peer == (peer.peer.pid, peer.peer.uid, peer.peer.gid)
            and os.getresuid() == (local.peer.uid,)*3 and os.getresgid() == (local.peer.gid,)*3,
            "PROBE_CREDENTIAL_DRIFT")
    binding = digest([DOMAIN, target, keys.enrollment_sha256, actor.instance_sha256, observer.instance_sha256])
    with ExitStack() as stack:
        mine = os.pidfd_open(os.getpid())
        stack.callback(os.close, mine)
        local_handle = linux.pin_process(local, mine)
        # Only the independent observer must read the operator's process across UIDs.
        observed = linux.pin_process(peer, link.pidfd) if role == "observer" else None
        def guard():
            _idle(stop, until)
            local_handle.check()
            link._check(a._live_deadline(until))
            if observed is not None:
                observed.check()
            _idle(stop, until)
        guard()
        seal = _endpoint(link, role, binding, stop, until, guard)
        check_ci(layout, execution.release)
        require(_component_seal(IMAGE) == execution.component_sha256, "PROBE_COMPONENT_DRIFT")
        require(a._root_json(a._ENROLL) == enrollment and require_target(execution, enrollment) == target,
                "PROBE_TARGET_DRIFT")
        guard()
    return dict(schema=DOMAIN, state="EVIDENCE_PENDING_REVIEW", role=role, binding=binding,
                observation=seal, authorized=False)
