"""Private service-manager side of an enrolled H2 transaction. No CLI, key or launch grant."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat
import time

from native_dispatch import TRANSPORT, a, h, linux, supervise_once
from native_flow import Pins, policy_readback
from protected_supervisor import Supervisor
from h2_pending import _warrant
from release_target import IMAGE, check_ci, require_target
from role_transfer import stage
from runtime.browser_agent.sparkhat_browser import _h2_kernel as kernel
from runtime.browser_agent.sparkhat_browser._h2_launch import _component_seal
from runtime.host_authority_platform.supervisor import _root_directory
from runtime.host_authority_platform.wire import digest, fields, hex_id, require, uint


def _manager():
    require(os.getresuid() == os.getresgid() == (0,0,0)
            and Path(__file__) == IMAGE / "role_manager.py", "H2_MANAGER_IMAGE_REQUIRED")


def _attempt_name(attempt):
    require(hex_id(attempt,32) and attempt != "0"*32,"H2_MANAGER_ATTEMPT")
    return "aioa-h2-" + attempt


def _empty(fd):
    events = dict(row.split() for row in kernel._read_at(fd, "cgroup.events").splitlines())
    require(events.get("populated") == "0" and not kernel._read_at(fd, "cgroup.threads").split()
            and not any(stat.S_ISDIR(os.stat(n,dir_fd=fd,follow_symlinks=False).st_mode)
                        for n in os.listdir(fd)), "H2_MANAGER_GROUP_BUSY")


def _write(directory, name, value):
    require(name in {"tracing_on","trace_clock","options/event-fork","set_event_pid",
                     "set_event","tracing_cpumask"}, "H2_MANAGER_TRACE_CONTROL")
    data = (value+"\n").encode("ascii")
    extra = os.O_APPEND if name == "set_event" else 0
    fd = os.open(name,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC|extra,dir_fd=directory)
    try:
        require(os.write(fd,data)==len(data),"H2_MANAGER_TRACE_SHORT")
    finally:
        os.close(fd)


def _disable(fd):
    _write(fd,"tracing_on","0")
    require(kernel._read_at(fd,"tracing_on").strip()=="0","H2_MANAGER_TRACE_RUNNING")


@contextmanager
def _new(parent, leaf, kind):
    """Refuse an occupied path. No recursive removal and no signalling unknown PIDs."""
    _manager()
    require(kind in ("tracefs","cgroup2") and type(leaf) is str and leaf not in ("",".","..")
            and "/" not in leaf,"H2_MANAGER_PATH")
    kernel._fs(parent,kind)
    os.mkdir(leaf,0o700,dir_fd=parent)
    info = os.stat(leaf,dir_fd=parent,follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode & 0o022,
            "H2_MANAGER_OWNER")
    fd = os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_DIRECTORY,dir_fd=parent)
    try:
        require(os.path.samestat(info,os.fstat(fd)), "H2_MANAGER_REPLACED")
        kernel._fs(fd,kind)
        if kind=="tracefs":
            _disable(fd)
        else:
            _empty(fd)
        try:
            yield fd
        finally:
            if kind=="tracefs":
                _disable(fd)
            else:
                _empty(fd)
            require(os.path.samestat(info,os.stat(leaf,dir_fd=parent,follow_symlinks=False)),
                    "H2_MANAGER_REPLACED")
            os.rmdir(leaf,dir_fd=parent)
    finally:
        os.close(fd)


def _mask(cpus):
    require(cpus and all(uint(n,0,4095) for n in cpus),"H2_MANAGER_CPU_SET")
    bits = sum(1 << n for n in set(cpus))
    return ",".join(f"{(bits >> (32*k)) & 0xffffffff:08x}" for k in range(max(cpus)//32,-1,-1))


def _configure(fd, cpus, operator=None):
    require(kernel._read_at(fd,"tracing_on").strip()=="0"
            and kernel._read_at(fd,"current_tracer").strip()=="nop"
            and kernel._read_at(fd,"set_event_pid").strip() in ("","no pid")
            and not kernel._read_at(fd,"set_event").split(), "H2_MANAGER_TRACE_BUSY")
    _write(fd,"trace_clock","mono")
    _write(fd,"options/event-fork","1")
    _write(fd,"tracing_cpumask",_mask(cpus))
    if operator is not None:
        require(uint(operator,2),"H2_MANAGER_BAD_PID")
        _write(fd,"set_event_pid",str(operator))
        require(kernel._read_at(fd,"set_event_pid").split()==[str(operator)],"H2_MANAGER_BOOT_PID")
    for event in sorted(kernel._TRACE_EVENTS):
        _write(fd,"set_event",event)
    require(set(kernel._read_at(fd,"set_event").split()) == kernel._TRACE_EVENTS
            and "[mono]" in kernel._read_at(fd,"trace_clock").split()
            and kernel._read_at(fd,"options/event-fork").strip()=="1"
            and int(kernel._read_at(fd,"tracing_cpumask").strip().replace(",",""),16)
            == int(_mask(cpus).replace(",",""),16)
            and kernel._read_at(fd,"tracing_on").strip()=="0","H2_MANAGER_TRACE_CONFIG")


@contextmanager
def attempt_resources(supervisor, stop):
    """Only after native acceptance, before opening any browser or receiver barrier."""
    _manager()
    require(type(supervisor) is Supervisor and supervisor.stage=="closed-to-effects"
            and supervisor.flow.step=="terminal" and not stop.is_set(), "H2_MANAGER_INACTIVE")
    supervisor.check()
    name = _attempt_name(supervisor.offer.attempt)
    cpus = kernel._online_cpus()
    require(cpus == frozenset(os.sched_getaffinity(0)), "H2_MANAGER_CPU_COVERAGE")
    with ExitStack() as stack:
        groups = _root_directory(kernel._CGROUPS)
        stack.callback(os.close,groups)
        instances = _root_directory(kernel._TRACE_INSTANCES)
        stack.callback(os.close,instances)
        parent = stack.enter_context(_new(groups,name,"cgroup2"))
        for role in ("browser","receiver"):
            stack.enter_context(_new(parent,role,"cgroup2"))
        leaders = stack.enter_context(_new(instances,name,"tracefs"))
        boot = stack.enter_context(_new(instances,name+"-boot","tracefs"))
        _configure(leaders,cpus)
        _configure(boot,cpus,supervisor.ex.pid)
        supervisor.check()
        linux._check_pidfd(supervisor.operator,supervisor.ex.pid)
        require(not stop.is_set() and kernel._online_cpus()==cpus
                and kernel._read_at(boot,"set_event_pid").split()==[str(supervisor.ex.pid)],
                "H2_MANAGER_PREEMPTED")
        _write(boot,"tracing_on","1")
        require(kernel._read_at(boot,"tracing_on").strip()=="1","H2_MANAGER_BOOT_TRACE")
        yield
    require(kernel._protected_ports()==supervisor.ports,"H2_MANAGER_PORT_DRIFT")

_CHILD_PORTS = {
    "core": ("parent", "operator", "observer", "transport"),
    "observer": ("parent", "operator", "core", "transport"),
    "agent": ("parent", "seat"),
    "collector": ("parent",),
    "platform": ("parent",),
    "seat": ("link",),
    "operator": ("core", "observer"),
}


def _port_names(role):
    """Project the existing ordered edges onto the arguments of the native consumers."""
    from role_transfer import _sides
    sides = _sides(role)
    names = _CHILD_PORTS[role]
    require(len(sides) == len(names), "H2_MANAGER_PORTS")
    answer = {}
    for (edge, side), name in zip(sides, names, strict=True):
        expected = ("transport" if edge[0] == "transport" else
                    "parent" if edge[1-side] == "supervisor" else
                    "link" if role == "seat" else edge[1-side])
        require(name == expected, "H2_MANAGER_TOPOLOGY")
        answer[edge] = name
    return answer


@contextmanager
def assigned_child(*, role, startup, generation, retained, stop, deadline):
    """Adopt only this service's inherited descriptors after parent and child retirement.

    The native platform keeps its own endpoint and credential. No authority
    records, secrets or effect callbacks travel through the assignment.
    """
    import socket
    from role_transfer import accept
    from runtime.host_authority_platform.launch_channel import ControlLink

    names = _port_names(role)
    require(Path(__file__) == IMAGE / "role_manager.py" and os.statvfs(IMAGE).f_flag & os.ST_RDONLY
            and min(os.getuid(), os.getgid()) > 0 and not stop.is_set()
            and Path("/proc/self/attr/current").read_text().strip().endswith(" (enforce)"),
            "H2_MANAGER_CHILD_REQUIRED")
    enrolled = a._root_json(a._ENROLL)
    a._check_enrollment(enrolled)
    if role in ("core", "observer", "operator", "seat"):
        expected = "operator" if role == "seat" else role
        require(os.getresuid() == (enrolled[expected + "_uid"],) * 3, "H2_MANAGER_CHILD_UID")
    with ExitStack() as stack:
        specs = accept(stack, startup=startup, role=role, generation=generation, retained=retained,
                       stop=stop, deadline=deadline)
        require(specs.keys() == names.keys(), "H2_MANAGER_CHILD_LAYOUT")
        ports = {}
        for edge, name in names.items():
            row = specs[edge]
            linux._check_pidfd(row["pidfd"], row["pid"])
            if role == "operator":
                # operator_once and _run_h2 must see the exact original eight FDs.
                ports[name] = row
            elif role == "observer" and name == "core":
                ports[name] = a._Link(row, enrolled["core_uid"], stack, take_socket=True)
            else:
                channel = stack.enter_context(socket.socket(fileno=row["socket_fd"]))
                peer = (row["pid"], row["uid"], row["gid"])
                link = ControlLink(channel, peer, row["pidfd"])
                require(link.identity == linux.FileIdentity(row["device"],row["inode"]), "H2_MANAGER_SOCKET")
                ports[name] = link
        require(not stop.is_set() and time.monotonic_ns() < deadline
                and enrolled == a._root_json(a._ENROLL), "H2_MANAGER_CHILD_DRIFT")
        yield ports


class ManagedRoles:
    """One manager-owned generation. The original Core and platform supply all credentials."""
    def __init__(self, *, starts, pins, execution, layout, processes, extra_processes, operator_pin,
                 pam_paths, stop, deadline):
        _manager()
        require(type(pins) is Pins and type(layout) is h._Layout and type(execution) is h._Execution
                and pins.supervisor_pid == os.getpid() and uint(deadline,time.monotonic_ns()+1),
                "H2_MANAGER_SCOPE")
        fields(starts, ("core","observer","agent","platform","collector","operator","seat"))
        self.stop, self.deadline = a._SessionStop(stop), deadline
        self.pins, self.layout, self.pam = pins, layout, tuple(pam_paths)
        self.processes, self.extra = dict(processes), dict(extra_processes)
        self.operator, self.seat = starts["operator"].pidfd, starts["seat"].pidfd
        self.stack = ExitStack()
        self.spent = False
        self.generation = operator_pin.launch_generation
        with ExitStack() as pending:
            require(not self.stop.is_set() and policy_readback(self.pam)==pins.policy_sha256
                    and _component_seal(IMAGE)==execution.component_sha256, "H2_MANAGER_SOURCE_OR_STOP")
            self.links = stage(pending,starts=dict(starts),pins=pins,execution=execution,
                               processes=self.processes,extra_processes=self.extra,operator_pin=operator_pin,
                               stop=self.stop,deadline=deadline,layout=layout)
            self.seal = require_target(self.execution,a._root_json(a._ENROLL))
            self.stack.enter_context(pending.pop_all())

    @property
    def execution(self):
        return self.links.execution

    def close(self):
        self.spent = True
        self.stack.close()

    def dispatch(self, *, offer, warrant, history):
        """The runtime cannot create an offer, select an account or start an unreviewed host."""
        _manager()
        require(not self.spent, "H2_MANAGER_REPLAY")
        self.spent = True
        try:
            ex, ports = self.execution, self.links
            require(type(offer) is a._Offer and offer.write_close_mode == TRANSPORT
                    and type(history) is h._AdoptedH1 and type(history.transfer) is h._H1Transfer
                    and history.transfer.target == ex.release
                    and offer.execution_sha256 == h._binding_hash(ex)
                    and offer.layout_sha256 == h._binding_hash(self.layout)
                    and offer.h1_adoption_sha256 == h._binding_hash(history)
                    and (offer.head,offer.tree)==(ex.release.head,ex.release.tree)
                    and offer.boot==ex.host.boot_id==linux.boot_id()
                    and time.monotonic_ns()<offer.expires_ns<=self.deadline and not self.stop.is_set(),
                    "H2_MANAGER_OFFER_DRIFT")
            record = a._root_json(a._ENROLL)
            keys = a._check_enrollment(record)
            _warrant(keys,offer,warrant)
            check_ci(self.layout,ex.release)
            require(self.seal == require_target(ex,record)
                    and digest(a._root_json(a._QUALIFICATION)) == offer.qualification_sha256
                    and policy_readback(self.pam) == self.pins.policy_sha256
                    and _component_seal(IMAGE) == ex.component_sha256, "H2_MANAGER_DRIFT")
            linux._check_pidfd(self.operator,ex.pid)
            linux._check_pidfd(self.seat,self.pins.seat_pid)
            require(not self.stop.is_set(), "H2_MANAGER_STOP")
            return supervise_once(pins=self.pins,execution=ex,offer=offer,warrant=warrant,layout=self.layout,
                                  history=history,core=ports.core,links=ports.links,peers=ports.peers,
                                  processes=self.processes,extra=ports.extra,extra_processes=self.extra,
                                  role_specs=ports.role_specs,pam_paths=self.pam,operator_pidfd=self.operator,
                                  seat_pidfd=self.seat,stop=self.stop)
        finally:
            self.close()
