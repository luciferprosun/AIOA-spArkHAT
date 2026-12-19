"""Manager-side Linux checks for the existing ten H2 channels. No entry point or signer."""
from dataclasses import dataclass
import os
import stat

import operator_channels as operator
from native_dispatch import TRANSPORT, bind_extra, bind_processes, pin_roles
from native_roles import channels, topology
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.launch_channel import fd_numbers
from runtime.host_authority_platform.wire import fields, require, uint

_PARENT = "supervisor"
_ROLES = ("core", "observer", "agent", "collector", "platform", "seat", "operator")
_EDGES = topology(TRANSPORT)


@dataclass(frozen=True, slots=True)
class End:
    edge: tuple
    holder: str
    remote: str
    device: int
    inode: int
    socket_fd: int
    pidfd: int


@dataclass(frozen=True, slots=True)
class Parked:
    operator: operator.Handoff
    ends: tuple


def _owner(role):
    # The transport edge is the second private observer <-> Core channel.
    return "observer" if role == "transport" else role


def _table(identities, slots):
    """Fixed destination numbers in each process, separate from the allocator's fds."""
    fields(identities, _EDGES)
    fields(slots, _EDGES)
    numbers = {name: set() for name in (*_ROLES, _PARENT)}
    seen, answer = set(), []
    for edge in _EDGES:
        require(type(identities[edge]) is tuple and len(identities[edge]) == 2
                and type(slots[edge]) is tuple and len(slots[edge]) == 2, "PARK_PAIR")
        for side, identity in enumerate(identities[edge]):
            holder, remote = _owner(edge[side]), _owner(edge[1-side])
            require(type(identity) is linux.FileIdentity and identity not in seen, "PARK_CHANNEL_ALIAS")
            seen.add(identity)
            row = slots[edge][side]
            fields(row, ("socket_fd", "pidfd"))
            pair = (row["socket_fd"], row["pidfd"])
            require(all(uint(n, 3, operator.MAX_FD) for n in pair) and len(set(pair)) == 2
                    and not numbers[holder].intersection(pair), "PARK_SLOT_ALIAS")
            numbers[holder].update(pair)
            answer.append(End(edge, holder, remote, identity.device, identity.inode, *pair))
    return tuple(answer)


def allocate(stack, *, slots, pins, execution, processes, stop, deadline, supervisor_pidfds=None):
    """Use only the system manager's own freshly allocated pairs, never an outside table."""
    operator._live(stop, deadline)
    require(os.getpid() == pins.supervisor_pid and os.getresuid() == os.getresgid() == (0, 0, 0),
            "PARK_MANAGER_REQUIRED")
    pairs = channels(stack, TRANSPORT)
    identities = operator._identities(pairs, TRANSPORT)
    if supervisor_pidfds is not None:
        # Parent numbers exist only after allocation. Never duplicate parent sockets to guessed slots.
        fields(slots, _EDGES)
        fields(supervisor_pidfds, [right for left, right in _EDGES if left == _PARENT])
        slots = dict(slots)
        for edge in _EDGES:
            if edge[0] == _PARENT:
                require(type(slots[edge]) is tuple and len(slots[edge]) == 2
                        and slots[edge][0] is None, "PARK_PARENT_SLOT")
                descriptor = supervisor_pidfds[edge[1]]
                linux.inherited_fd(descriptor)
                slots[edge] = (dict(socket_fd=pairs[edge][0].fileno(), pidfd=descriptor), slots[edge][1])
    ends = _table(identities, slots)
    plan = operator.prepare(pairs=pairs, mode=TRANSPORT, pins=pins, execution=execution,
                            processes=processes, slots={r: slots["operator", r][0] for r in operator.NAMES},
                            stop=stop, deadline=deadline)
    require(operator._identities(pairs, TRANSPORT) == identities and _table(identities, slots) == ends,
            "PARK_REPLACED")
    for item in ends:
        if item.holder == "operator":
            end = getattr(plan, item.remote)
            require((end.device, end.inode, end.socket_fd, end.pidfd) ==
                    (item.device, item.inode, item.socket_fd, item.pidfd), "PARK_OPERATOR_DRIFT")
    operator._live(stop, deadline)
    return pairs, Parked(plan, ends)


def _owned(directory, fds, expected, reserved):
    """Reject missing descriptors, retained send-side duplicates and other roles' socket ends."""
    seen = {}
    for number in fds:
        info = os.stat("fd/" + str(number), dir_fd=directory)
        if stat.S_ISSOCK(info.st_mode):
            key = info.st_dev, info.st_ino
            if key in reserved:
                seen[number] = key
    require(seen == expected, "PARK_FOREIGN_OR_DUPLICATED")


def _observe(pid, name, ends, pids, stop, deadline):
    operator._live(stop, deadline)
    selected = tuple(item for item in ends if item.holder == name)
    expected = {item.socket_fd: (item.device, item.inode) for item in selected}
    reserved = {(item.device, item.inode) for item in ends}
    require(selected and len(expected) == len(selected) and len(reserved) == len(ends), "PARK_TABLE")
    directory = os.open(f"/proc/{pid}", linux._READ_FLAGS | os.O_DIRECTORY)
    try:
        # The inherited contract, including CLOEXEC, is measured in the holder's own fd table.
        before = fd_numbers(pid)
        _owned(directory, before, expected, reserved)
        for end in selected:
            operator._live(stop, deadline)
            operator._kernel_endpoint(directory, _Probe(end.socket_fd, end.pidfd, pids[end.remote],
                                                        end.device, end.inode))
        after = fd_numbers(pid)
        require(before == after, "PARK_FD_CHANGE")
        _owned(directory, after, expected, reserved)
    finally:
        os.close(directory)
    operator._live(stop, deadline)


@dataclass(frozen=True, slots=True)
class _Probe:
    socket_fd: int
    pidfd: int
    pid: int
    device: int
    inode: int

def _validate(ends):
    require(type(ends) is tuple and len(ends) == 2 * len(_EDGES)
            and all(type(row) is End for row in ends), "PARK_TABLE")
    pairs = {edge: ends[2*i:2*i+2] for i, edge in enumerate(_EDGES)}
    identities = {edge: tuple(linux.FileIdentity(a.device, a.inode) for a in pair)
                  for edge, pair in pairs.items()}
    slots = {edge: tuple(dict(socket_fd=a.socket_fd, pidfd=a.pidfd) for a in pair)
             for edge, pair in pairs.items()}
    require(ends == _table(identities, slots), "PARK_EDGE_DRIFT")


def settle(parked, *, execution, operator_pin, operator_pidfd, processes, pins,
           links, peers, extra, extra_processes, seat_pidfd, stop, deadline):
    """At the handoff barrier, produce only role_specs for the existing supervise_once call."""
    operator._live(stop, deadline)
    require(os.getpid() == pins.supervisor_pid and os.getresuid() == os.getresgid() == (0, 0, 0)
            and type(parked) is Parked and type(parked.operator) is operator.Handoff, "PARK_MANAGER_REQUIRED")
    _validate(parked.ends)
    fields(processes, ("core", "observer", "agent"))
    fields(extra_processes, ("collector", "platform", "seat"))
    fields(links, processes)
    fields(extra, ("collector", "platform"))
    all_pins = dict(processes, **extra_processes, operator=operator_pin)
    require(all(type(row) is linux.ProcessPin and row.boot == execution.host.boot_id
                and row.launch_generation == parked.operator.generation for row in all_pins.values()),
            "PARK_GENERATION")
    pids = {r: pin.peer.pid for r, pin in all_pins.items()}
    pids[_PARENT] = pins.supervisor_pid
    require(len(set(pids.values())) == len(pids) and pins.authority_pid not in pids.values(), "PARK_PID_ALIAS")
    operator.role_peers(operator.a._root_json(operator.a._ENROLL), execution, pins, peers)
    pin_roles(links, peers, operator.a._live_deadline(deadline))
    handles = bind_processes(pins, execution, peers, links, processes)
    handles.update(bind_extra(pins, execution, extra, extra_processes, seat_pidfd, peers))
    handles["operator"] = linux.pin_process(operator_pin, operator_pidfd)
    parent = dict(links, **extra)
    for end in parked.ends:
        if end.holder == _PARENT:
            link = parent[end.remote]
            require((link.sock.fileno(), link.pidfd, link.identity.device, link.identity.inode)
                    == (end.socket_fd, end.pidfd, end.device, end.inode), "PARK_PARENT_DRIFT")
        if end.holder == "operator":
            peer = getattr(parked.operator, end.remote)
            require((peer.socket_fd, peer.pidfd, peer.device, peer.inode)
                    == (end.socket_fd, end.pidfd, end.device, end.inode), "PARK_OPERATOR_DRIFT")
    for handle in handles.values():
        handle.check()
    for role, pid in pids.items():
        _observe(pid, role, parked.ends, pids, stop, deadline)
    specs = operator.readback(parked.operator, execution, operator_pin, operator_pidfd,
                              processes, pins, stop, deadline)
    for handle in handles.values():
        handle.check()
    pin_roles(links, peers, operator.a._live_deadline(deadline))
    operator._live(stop, deadline)
    return specs
