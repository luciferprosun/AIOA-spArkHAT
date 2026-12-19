"""Private H2 role bootstrap on existing manager-created ControlLinks. No service entry or grant."""
from contextlib import ExitStack
from dataclasses import dataclass, replace
import os
import select
import socket
import time

import role_handoff as hand
from native_dispatch import a, h, bind_extra, bind_processes, readable, role_peers
from release_target import check_ci, require_target
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_channel import (
    ControlLink, fd_numbers, install_descriptors, validate_socket,
)
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint

_MANAGER = hand._PARENT
_CHILDREN = hand._ROLES
_OFFER = "h-two-assign"
_ACK = "h-two-parked"
_live = hand.operator._live


def _sides(role):
    require(role in _CHILDREN, "ASSIGN_ROLE")
    return tuple((edge, side) for edge in hand._EDGES for side in (0, 1)
                 if hand._owner(edge[side]) == role)


def child_slots():
    """Each child has its own table. Stay below the launcher's temporary copies at 64."""
    slots = {edge: [None, None] for edge in hand._EDGES}
    for role in _CHILDREN:
        for i, (edge, side) in enumerate(_sides(role)):
            slots[edge][side] = dict(socket_fd=16+2*i, pidfd=17+2*i)
    return {edge: tuple(pair) for edge, pair in slots.items()}


def _layout(role):
    table = child_slots()
    return {(edge, field): table[edge][side][field]
            for edge, side in _sides(role) for field in ("socket_fd", "pidfd")}


def _message(role, generation, parent, target, boot, rows):
    return dict(schema="aioa.live44.h2.role-assignment.v1", role=role, generation=generation,
                parent=parent, target=target, boot=boot, rows=rows)


def _validate(body, role, generation, parent, target, boot):
    fields(body, ("schema", "role", "generation", "parent", "target", "boot", "rows"))
    rows = body["rows"]
    sides, slots = _sides(role), child_slots()
    require(uint(generation, 1) and uint(parent, 2) and uint(target, 2) and target != parent
            and type(rows) is list and len(rows) == len(sides)
            and canonical_bytes(body) == canonical_bytes(_message(role,generation,parent,target,boot,rows)),
            "ASSIGN_CONTEXT")
    identities, peers, pids = set(), {}, {}
    for (edge, side), row in zip(sides, rows, strict=True):
        fields(row, ("edge", "pid", "uid", "gid", "device", "inode", "socket_fd", "pidfd"))
        name = hand._owner(edge[1-side])
        pair = slots[edge][side]
        peer = row["pid"], row["uid"], row["gid"]
        require(row["edge"] == list(edge) and all(uint(row[k], 16, 23) and row[k] == pair[k] for k in pair)
                and uint(peer[0], 2, (1<<31)-1) and peer[0] != target
                and all(uint(n, 0, (1<<32)-2) for n in peer[1:]), "ASSIGN_EDGE")
        require((peer == (parent,0,0) if name == _MANAGER
                 else peer[0] != parent and min(peer[1:]) > 0)
                and peers.setdefault(name,peer) == peer and pids.setdefault(peer[0],name) == name,
                "ASSIGN_PEER")
        identity = linux.FileIdentity(row["device"],row["inode"])
        require(identity not in identities, "ASSIGN_ALIAS")
        identities.add(identity)


def _verify_rights(rows, rights, *, received=True):
    """Borrow raw FDs during Linux identity checks. Leave ownership with the caller."""
    require(len(rights) == 2*len(rows) and (not received or len(set(rights)) == len(rights)),
            "ASSIGN_RIGHTS")
    for row, sockfd, pidfd in zip(rows, rights[::2], rights[1::2], strict=True):
        linux._check_pidfd(pidfd, row["pid"])
        linux.inherited_fd(sockfd)
        # Inspect a temporary copy. A failed socket constructor must not consume the original.
        with socket.fromfd(sockfd, socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel:
            require(validate_socket(channel) == linux.FileIdentity(row["device"],row["inode"]),
                    "ASSIGN_ENDPOINT")
            poll = select.poll()
            poll.register(channel, select.POLLIN | select.POLLRDHUP)
            require(not poll.poll(0), "ASSIGN_EARLY_TRAFFIC")


def _retire(fd, identity):
    # The operator's readiness consumer may already have taken and closed the socket.
    try:
        current = os.fstat(fd)
    except OSError as error:
        import errno
        if error.errno == errno.EBADF:
            return
        raise
    require(os.path.samestat(current,identity), "ASSIGN_REUSED_DESCRIPTOR")
    os.close(fd)


def _install(stack, body, rights, *, role, generation, parent, target, boot, before):
    """Take ownership immediately. install_descriptors closes the originals on every exit."""
    with ExitStack() as initial:
        for fd in set(rights):
            initial.callback(os.close, fd)
        _validate(body, role, generation, parent, target, boot)
        layout = _layout(role)
        require(not before.intersection(layout.values()) and not before.intersection(rights)
                and fd_numbers() == before | set(rights), "ASSIGN_COLLISION")
        _verify_rights(body["rows"],rights)
        initial.pop_all()
        install_descriptors(layout,rights,before)
    destinations = tuple(layout.values())
    for fd in destinations:
        stack.callback(_retire,fd,os.fstat(fd))
    _verify_rights(body["rows"],destinations)


def _eof(link, stop, deadline):
    poll = select.poll()
    poll.register(link.sock,select.POLLIN | select.POLLRDHUP)
    while True:
        _live(stop,deadline)
        link._check(a._live_deadline(deadline))
        rest = deadline - time.monotonic_ns()
        require(rest > 0, "ASSIGN_TIMEOUT")
        ready = poll.poll(min(40, (rest+999_999)//1_000_000))
        if not ready:
            continue
        flags = ready[0][1]
        require(flags & (select.POLLRDHUP | select.POLLHUP)
                and not flags & (select.POLLERR | select.POLLNVAL), "ASSIGN_TRAILING")
        data, control, flags, _ = link.sock.recvmsg(1,0,socket.MSG_PEEK | socket.MSG_DONTWAIT)
        require(not data and not control and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC),
                "ASSIGN_TRAILING")
        _live(stop,deadline)
        return

def accept(stack, *, startup, role, generation, retained, stop, deadline):
    """Confined child only. Consume its inherited boot socket and parent pidfd. No OPEN."""
    _live(stop,deadline)
    parent = os.getppid()
    require(type(startup) is ControlLink and startup.peer == (parent,0,0) and parent > 1
            and os.getresuid() == (os.getuid(),)*3 and os.getresgid() == (os.getgid(),)*3
            and min(os.getuid(),os.getgid()) > 0, "ASSIGN_PARENT")
    with ExitStack() as ports, ExitStack() as boot:
        boot.callback(startup.close)
        boot.callback(os.close,startup.pidfd)
        startup.watch_stop(stop)
        before = fd_numbers()
        layout = _layout(role)
        fixed = {startup.sock.fileno(),startup.pidfd}
        require(type(retained) is frozenset and {0,1,2} <= retained and not fixed.intersection(retained)
                and len(fixed) == 2 and before == retained | fixed and not before.intersection(layout.values())
                and (role != "operator" or len(retained) == 4), "ASSIGN_BASE")
        boot_id = linux.boot_id()
        # Other workers are provisioned sequentially. Start the one-second message limit
        # when this assignment arrives, still bounded by the original deadline and STOP.
        readable({"parent":startup},deadline,stop)
        _, body, rights = startup.receive(a._live_deadline(deadline), kind=_OFFER, count=len(layout))
        _install(ports,body,rights,role=role,generation=generation,parent=parent,target=os.getpid(),
                 boot=boot_id,before=before)
        _live(stop,deadline)
        require(os.getppid() == parent and linux.boot_id() == boot_id, "ASSIGN_REPARENTED")
        startup.send(_ACK, dict(assignment=digest(body)), a._live_deadline(deadline))
        _eof(startup,stop,deadline)
        # Close our bootstrap pidfd first. EOF on the socket is the final signal to the parent.
        boot.close()
        require(fd_numbers() == retained | set(layout.values()), "ASSIGN_RETIREMENT")
        _live(stop,deadline)
        stack.enter_context(ports.pop_all())
        return {tuple(row["edge"]): {k:v for k,v in row.items() if k != "edge"} for row in body["rows"]}


def _send(startup, body, sockets, rights, stop, deadline):
    _live(stop,deadline)
    _verify_rights(body["rows"],rights,received=False)
    startup.send(_OFFER,body,a._live_deadline(deadline),rights)
    _, reply, _ = startup.receive(a._live_deadline(deadline),kind=_ACK,count=0)
    require(reply == dict(assignment=digest(body)), "ASSIGN_RECEIPT")
    _live(stop,deadline)
    for channel in sockets:
        channel.close()
    startup.sock.shutdown(socket.SHUT_WR)
    _eof(startup,stop,deadline)


@dataclass(frozen=True,slots=True)
class ParkedLinks:
    execution: h._Execution
    core: a._Link
    links: dict
    extra: dict
    peers: dict
    role_specs: dict


def _peer(pin):
    p = pin.peer
    return p.pid, p.uid, p.gid


def _parent_links(stack,pairs,workers,starts):
    parent = {}
    for edge in hand._EDGES:
        if edge[0] != _MANAGER:
            continue
        role = edge[1]
        left, right = pairs[edge]
        pidfd = starts[role].pidfd
        peer = _peer(workers[role])
        if role == "core":
            # Use the sole allocated endpoint in the existing Core wrapper, without a duplicate.
            key = validate_socket(left)
            spec = dict(pid=peer[0],uid=peer[1],gid=peer[2],pidfd=pidfd,
                        socket_fd=left.fileno(),device=key.device,inode=key.inode)
            with ExitStack() as take:
                info = os.fstat(left.fileno())
                take.callback(_retire,left.detach(),info)
                core = a._Link(spec,peer[1],stack,take_socket=True)
                take.pop_all()
            pairs[edge] = (core.link.sock,right)
            parent[role] = core.link
        else:
            parent[role] = ControlLink(left,peer,pidfd)
    return core, {r:parent[r] for r in ("core","observer","agent")}, {
        r:parent[r] for r in ("collector","platform")}


def _release(layout, release):
    check_ci(layout,release)
    h._check_layout(layout)


def stage(stack, *, starts, pins, execution, processes, extra_processes, operator_pin, stop, deadline,
          layout=None):
    """Run inside the protected manager before any offer. All pidfds belong to its outer stack."""
    _live(stop,deadline)
    require(os.getresuid() == os.getresgid() == (0,0,0) and os.getpid() == pins.supervisor_pid,
            "ASSIGN_MANAGER_REQUIRED")
    require(type(execution) is h._Execution and type(layout) is h._Layout, "ASSIGN_RELEASE_REQUIRED")
    _release(layout,execution.release)
    fields(starts,_CHILDREN)
    fields(processes,("core","observer","agent"))
    fields(extra_processes,("platform","collector","seat"))
    workers = dict(processes,**extra_processes,operator=operator_pin)
    require(all(type(p) is linux.ProcessPin for p in workers.values())
            and all(type(link) is ControlLink for link in starts.values()), "ASSIGN_PINS")
    peers = {role:_peer(pin) for role,pin in processes.items()}
    generation = operator_pin.launch_generation
    require(_peer(operator_pin) == (execution.pid,execution.host.uid,execution.host.gid)
            and operator_pin.start_ticks == execution.start_ticks
            and operator_pin.executable_sha256 == execution.invocation.operator.executable_sha256
            and len({p.peer.pid for p in workers.values()}) == len(_CHILDREN)
            and len({s.identity for s in starts.values()}) == len(_CHILDREN)
            and len({n for s in starts.values() for n in (s.sock.fileno(),s.pidfd)}) == 2*len(_CHILDREN)
            and all(p.launch_generation == generation and p.boot == execution.host.boot_id
                    and starts[r].peer == _peer(p) and p.peer.pid not in (os.getpid(),pins.authority_pid)
                    for r,p in workers.items()), "ASSIGN_PIN_ALIAS")
    enrolled = a._root_json(a._ENROLL)
    role_peers(enrolled,execution,pins,peers)
    seal = require_target(execution,enrolled)

    def current():
        _live(stop,deadline)
        hand.operator._idle()
        h._absent(hand.operator._PENDING)
        require(digest(a._root_json(a._ENROLL)) == digest(enrolled), "ASSIGN_ENROLLMENT_CHANGED")
    pids = {r:link.pidfd for r,link in starts.items()}
    parent_roles = tuple(edge[1] for edge in hand._EDGES if edge[0] == _MANAGER)
    with ExitStack() as pending, ExitStack() as bootstrap:
        for link in starts.values():
            bootstrap.callback(link.close)
        for link in starts.values():
            link.watch_stop(stop)
        pids[_MANAGER] = os.pidfd_open(os.getpid())
        bootstrap.callback(os.close,pids[_MANAGER])
        pairs, plan = hand.allocate(pending, slots=child_slots(), pins=pins, execution=execution,
                                    processes=processes,stop=stop,deadline=deadline,
                                    supervisor_pidfds={role:pids[role] for role in parent_roles})
        hand._validate(plan.ends)
        bound = replace(execution,invocation=replace(execution.invocation,operator=plan.operator.operator))
        core, links, extra = _parent_links(pending,pairs,workers,starts)
        handles = bind_processes(pins,bound,peers,links,processes)
        handles.update(bind_extra(pins,bound,extra,extra_processes,pids["seat"],peers))
        handles["operator"] = linux.pin_process(operator_pin,pids["operator"])
        # Both endpoints of the observer/Core transport use separate slots from the control edge.
        for role in _CHILDREN:
            current()
            handles[role].check()
            selected = [end for end in plan.ends if end.holder == role]
            sockets,rights,rows = [],[],[]
            for end, (edge,side) in zip(selected,_sides(role),strict=True):
                peer = (os.getpid(),0,0) if end.remote == _MANAGER else _peer(workers[end.remote])
                row = dict(edge=list(edge),pid=peer[0],uid=peer[1],gid=peer[2],device=end.device,
                           inode=end.inode,socket_fd=end.socket_fd,pidfd=end.pidfd)
                rows.append(row)
                channel = pairs[edge][side]
                sockets.append(channel)
                rights.extend((channel.fileno(),pids[end.remote]))
            context = (role,generation,os.getpid(),workers[role].peer.pid,execution.host.boot_id)
            body = _message(*context, rows)
            _validate(body,*context)
            _send(starts[role],body,sockets,rights,stop,deadline)
            handles[role].check()
        bootstrap.close()
        current()
        _release(layout,bound.release)
        require(require_target(bound,enrolled)==seal,"ASSIGN_IMAGE_CHANGED")
        specs = hand.settle(plan,execution=bound,operator_pin=operator_pin,operator_pidfd=pids["operator"],
                            processes=processes,pins=pins,links=links,peers=peers,extra=extra,
                            extra_processes=extra_processes,seat_pidfd=pids["seat"],stop=stop,deadline=deadline)
        _live(stop,deadline)
        stack.enter_context(pending.pop_all())
        return ParkedLinks(bound, core, links, extra, peers, specs)
