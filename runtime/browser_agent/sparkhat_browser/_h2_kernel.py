"""Independent Linux measurements for the reviewed H2 host supervisor."""
from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import time

from runtime.host_authority_platform.supervisor import _root_directory
from runtime.host_authority_platform.linux import boot_id
from runtime.host_authority_platform.wire import digest

from ._h2_broker import ENGINE, TRANSPORT, _Grant
from ._h2_host import _require
from ._h2_http import FIXTURE_PORT, FRAME_LIMIT, IP, RELAY_PORT, _Held, _read_closed_input
from ._h2_issuer import _RoleSigner
from ._h2_linux import PROFILE, _Channel, _Pin, _PrivateListener, _Topology
from ._h2_native_evidence import _KERNEL, _nonzero, _signed


_TRACE_INSTANCES = Path("/sys/kernel/tracing/instances")
_CGROUPS = Path("/sys/fs/cgroup")
_TRACE_EVENTS = frozenset({
    "sched:sched_process_fork", "sched:sched_process_exec", "sched:sched_process_exit",
    "syscalls:sys_enter_setns",
})
_LOST = ("overrun", "commit overrun", "dropped events")
_ROW = re.compile(r".+?-(\d+)\s+\[(\d+)\]\s+\S+\s+(\d+)\.(\d{1,9}): (\w+): (.*)")
_FORK = re.compile(r"comm=.*? pid=(\d+) child_comm=.*? child_pid=(\d+)")
_EXEC = re.compile(r"filename=(\S+) pid=(\d+) old_pid=(\d+)")
_EXIT = re.compile(r"comm=.*? pid=(\d+) prio=-?\d+")
_SO_COOKIE, _SO_NETNS_COOKIE = 57, 71
_TCP_CLOSE_WAIT, _TCP_FIN_WAIT1, _TCP_FIN_WAIT2 = 8, 4, 5
_BYTES_RECEIVED_OFFSET = 128
_SOL_PACKET, _PACKET_STATISTICS, _ETH_P_ALL = 263, 6, 3
_PACKET_IGNORE_OUTGOING = 23


def _read_at(directory, name, limit=65536):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(limit + 1)
    _require(len(raw) <= limit, "H2_KERNEL_READ_TOO_LARGE")
    return raw.decode("ascii")


def _fs(fd, kind):
    fdinfo = Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="ascii")
    mount = re.search(r"^mnt_id:\s+(\d+)$", fdinfo, re.M)
    _require(mount is not None, "H2_KERNEL_MOUNT_UNVERIFIED")
    mounts = Path("/proc/self/mountinfo").read_text(encoding="ascii")
    _require(any(row.startswith(mount[1] + " ") and row.partition(" - ")[2].startswith(kind + " ")
                 for row in mounts.splitlines()), "H2_KERNEL_MOUNT_UNVERIFIED")


def _online_cpus():
    raw = Path("/sys/devices/system/cpu/online").read_text(encoding="ascii").strip()
    _require(re.fullmatch(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*", raw) is not None, "H2_KERNEL_CPU_MASK")
    result = set()
    for spec in raw.split(","):
        first, _, last = spec.partition("-")
        lo, hi = int(first), int(last or first)
        _require(0 <= lo <= hi < 4096, "H2_KERNEL_CPU_MASK")
        result.update(range(lo, hi + 1))
    return frozenset(result)


@dataclass(frozen=True, slots=True)
class _Group:
    directory: Path
    leader: int
    leader_pidfd: int
    net_namespace: str
    mount_namespace: str


class _TaskTree:
    """Track every observed fork, exec and exit, including reparented threads."""

    def __init__(self, leaders, images):
        self.live = {leader: leader for leader in leaders}
        self.seen = set(self.live)
        self.parents = {}
        self.images = frozenset(images)
        self.evidence = sha256()

    def accept(self, task, event, details):
        _require(task in self.live, "H2_KERNEL_UNENROLLED_TASK")
        if event == "sched_process_fork":
            match = _FORK.fullmatch(details)
            _require(match is not None and int(match[1]) == task, "H2_KERNEL_FORK_MALFORMED")
            child = int(match[2])
            _require(child > 1 and child not in self.seen and len(self.seen) < 4096,
                     "H2_KERNEL_PID_REUSED_OR_LIMIT")
            self.live[child] = self.live[task]
            self.seen.add(child)
            self.parents[child] = task
        elif event == "sched_process_exec":
            match = _EXEC.fullmatch(details)
            _require(match is not None and int(match[2]) == int(match[3]) == task and match[1] in self.images,
                     "H2_KERNEL_EXEC_UNAPPROVED")
        elif event == "sched_process_exit":
            match = _EXIT.fullmatch(details)
            _require(match is not None and int(match[1]) == task, "H2_KERNEL_EXIT_MALFORMED")
            del self.live[task]
        else:
            raise _Held("H2_KERNEL_NAMESPACE_TRANSITION_OR_TRACE_EVENT")
        self.evidence.update(f"{task} {event} {details}\n".encode("ascii"))

    def live_descendants(self, root):
        _require(root in self.live, "H2_KERNEL_CHROMIUM_LINEAGE_MISSING")
        lineage = {root}
        for child, parent in self.parents.items():
            if parent in lineage:
                lineage.add(child)
        return lineage.intersection(self.live)


class _TraceTree:
    """Drain a dedicated root-owned tracefs instance with per-CPU barriers."""

    def __init__(self, stack, attempt, groups, images):
        _require(type(attempt) is str and re.fullmatch(r"[a-f0-9]{32}", attempt) and len(groups) == 2
                 and all(type(group) is _Group and group.directory.is_relative_to(_CGROUPS)
                         and group.directory != _CGROUPS and ".." not in group.directory.parts
                         and group.directory.parent.name == "aioa-h2-" + attempt
                         and group.leader > 1 for group in groups)
                 and len({group.directory.parent for group in groups}) == 1
                 and {group.directory.name for group in groups} == {"browser", "receiver"}
                 and len({group.net_namespace for group in groups}) == 2
                 and len({group.mount_namespace for group in groups}) == 2
                 and all(group.net_namespace != os.readlink("/proc/self/ns/net")
                         and group.mount_namespace != os.readlink("/proc/self/ns/mnt") for group in groups)
                 and len({group.directory for group in groups}) == len({group.leader for group in groups}) == 2,
                 "H2_KERNEL_TRACE_ENROLLMENT_REQUIRED")
        self._trace = _root_directory(_TRACE_INSTANCES / ("aioa-h2-" + attempt))
        stack.callback(os.close, self._trace)
        _fs(self._trace, "tracefs")
        self._groups = []
        for group in groups:
            fd = _root_directory(group.directory)
            stack.callback(os.close, fd)
            _fs(fd, "cgroup2")
            info = os.fstat(fd)
            fdinfo = Path(f"/proc/self/fdinfo/{group.leader_pidfd}").read_text(encoding="ascii")
            _require(info.st_uid == 0 and not info.st_mode & 0o022
                     and re.search(rf"^Pid:\s+{group.leader}$", fdinfo, re.M) is not None,
                     "H2_KERNEL_GROUP_PIN_REQUIRED")
            self._groups.append((group, fd))
        self._tasks = _TaskTree((group.leader for group in groups), images)
        self._open_streams(stack, attempt, {str(group.leader) for group in groups})
        self._reconcile(stopped=False)

    def _open_streams(self, stack, attempt, roots):
        self._cpus = _online_cpus()
        self._pipes = {}
        self._tails = {}
        self._number = 0
        self._nonce = attempt
        self._terminal = False
        for cpu in self._cpus:
            fd = os.open(f"per_cpu/cpu{cpu}/trace_pipe", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK,
                         dir_fd=self._trace)
            stack.callback(os.close, fd)
            self._pipes[cpu], self._tails[cpu] = fd, b""
        self._marker = os.open("trace_marker", os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=self._trace)
        stack.callback(os.close, self._marker)
        _require(set(_read_at(self._trace, "set_event_pid").split()) == roots,
                 "H2_KERNEL_TRACE_ROOT_CHANGED")
        self._configuration()

    def _configuration(self):
        trace = self._trace
        mask = int(_read_at(trace, "tracing_cpumask").strip().replace(",", ""), 16)
        _require(mask == sum(1 << cpu for cpu in self._cpus)
                 and self._cpus == _online_cpus() == frozenset(os.sched_getaffinity(0))
                 and _read_at(trace, "tracing_on").strip() == "1"
                 and _read_at(trace, "current_tracer").strip() == "nop"
                 and "[mono]" in _read_at(trace, "trace_clock").split()
                 and _read_at(trace, "options/event-fork").strip() == "1"
                 and _read_at(trace, "set_event_notrace_pid").strip() in ("", "no pid")
                 and set(_read_at(trace, "set_event").split()) == _TRACE_EVENTS,
                 "H2_KERNEL_TRACE_CONFIGURATION_CHANGED")
        for event in _TRACE_EVENTS:
            directory = "events/" + event.replace(":", "/")
            _require(_read_at(trace, directory + "/filter").strip() == "none",
                     "H2_KERNEL_TRACE_FILTER_CHANGED")
        for cpu in self._cpus:
            counters = dict(row.split(":", 1) for row in _read_at(trace, f"per_cpu/cpu{cpu}/stats").splitlines())
            _require(all(counters.get(name, "").strip() == "0" for name in _LOST), "H2_KERNEL_TRACE_LOST")

    def _reconcile(self, *, stopped):
        for group, directory in self._groups:
            children = {int(value) for value in _read_at(directory, "cgroup.threads").split()}
            events = dict(line.split() for line in _read_at(directory, "cgroup.events").splitlines())
            _require(events.get("populated") == str(int(bool(children)))
                     and children == {pid for pid, root in self._tasks.live.items() if root == group.leader},
                     "H2_KERNEL_CGROUP_COVERAGE_LOST")
            for name in os.listdir(directory):
                _require(not stat.S_ISDIR(os.stat(name, dir_fd=directory, follow_symlinks=False).st_mode),
                         "H2_KERNEL_CGROUP_SUBTREE_CHANGED")
            for pid in children:
                _require(os.readlink(f"/proc/{pid}/ns/net") == group.net_namespace
                         and os.readlink(f"/proc/{pid}/ns/mnt") == group.mount_namespace,
                         "H2_KERNEL_TASK_NAMESPACE_CHANGED")
            if stopped:
                poll = select.poll()
                poll.register(group.leader_pidfd, select.POLLIN)
                ready = poll.poll(0)
                _require(not children and len(ready) == 1 and ready[0][1] & select.POLLIN
                         and not ready[0][1] & (select.POLLERR | select.POLLNVAL),
                         "H2_KERNEL_GROUP_EXIT_UNVERIFIED")

    def read(self, deadline_ns, *, stopped=False):
        """Return a process digest only after every CPU crosses its trace marker."""
        _require(not self._terminal, "H2_KERNEL_TRACE_TERMINAL")
        try:
            result = self._read(deadline_ns, stopped)
        except (OSError, ValueError, RuntimeError):
            self._terminal = True
            raise
        self._terminal = stopped
        return result

    def _read(self, deadline_ns, stopped):
        self._configuration()
        self._number += 1
        markers = {cpu: f"aioa-h2-{self._nonce}-{self._number}-{cpu}" for cpu in self._cpus}
        try:
            for cpu, marker in sorted(markers.items()):
                os.sched_setaffinity(0, {cpu})
                command = marker.encode("ascii")
                _require(os.write(self._marker, command) == len(command), "H2_KERNEL_TRACE_MARKER_LOST")
        finally:
            os.sched_setaffinity(0, self._cpus)
        pending = set(self._cpus)
        rows = []
        while pending:
            timeout = (deadline_ns - time.monotonic_ns()) / 1e9
            _require(timeout > 0, "H2_KERNEL_TRACE_DEADLINE")
            ready, _, _ = select.select([self._pipes[cpu] for cpu in pending], (), (), timeout)
            for cpu in sorted(pending):
                if self._pipes[cpu] in ready and self._drain(cpu, markers[cpu], rows):
                    pending.remove(cpu)
        # Cross-CPU fork and exit must be applied in kernel-clock order.
        for _, task, event, details in sorted(rows):
            self._tasks.accept(task, event, details)
        self._configuration()
        self._reconcile(stopped=stopped)
        return digest({"trace_sha256": self._tasks.evidence.hexdigest(), "live": sorted(self._tasks.live.items()),
                       "stopped": stopped})

    def _drain(self, cpu, marker, rows):
        try:
            raw = os.read(self._pipes[cpu], 65536)
        except BlockingIOError:
            return False
        _require(bool(raw), "H2_KERNEL_TRACE_CLOSED")
        chunks = (self._tails[cpu] + raw).split(b"\n")
        self._tails[cpu] = chunks.pop()
        _require(len(self._tails[cpu]) < 4096, "H2_KERNEL_TRACE_ROW_TOO_LARGE")
        crossed = False
        for index, chunk in enumerate(chunks):
            line = chunk.decode("ascii").strip()
            match = _ROW.fullmatch(line)
            _require(match is not None and int(match[2]) == cpu, "H2_KERNEL_TRACE_ROW_UNVERIFIED")
            task, event, details = int(match[1]), match[5], match[6]
            if event == "tracing_mark_write":
                _require(details == marker and task == os.getpid(), "H2_KERNEL_TRACE_MARKER_CHANGED")
                self._tails[cpu] = b"\n".join((*chunks[index + 1:], self._tails[cpu]))
                crossed = True
                break
            _require(len(rows) < 16384, "H2_KERNEL_TRACE_LIMIT")
            rows.append((int(match[3]) * 10**9 + int(match[4].ljust(9, "0")), task, event, details))
        return crossed


def _tcp_pin(sock):
    _require(type(sock) is socket.socket and sock.family == socket.AF_INET
             and sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) == socket.IPPROTO_TCP
             and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM,
             "H2_KERNEL_INGRESS_SOCKET_REQUIRED")
    cookie, = struct.unpack("=Q", sock.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, 8))
    netns, = struct.unpack("=Q", sock.getsockopt(socket.SOL_SOCKET, _SO_NETNS_COOKIE, 8))
    _require(cookie != 0 and netns != 0, "H2_KERNEL_SOCKET_COOKIE_UNAVAILABLE")
    return cookie, netns, sock.getsockname(), sock.getpeername()


def _fin_covers_frame(info, size):
    # tcpi_bytes_received advances in TCP sequence space, which includes FIN.
    return (len(info) >= _BYTES_RECEIVED_OFFSET + 8 and info[0] == _TCP_CLOSE_WAIT
            and struct.unpack_from("=Q", info, _BYTES_RECEIVED_OFFSET)[0] == size + 1)


def _peer_tcp_inode(table, local, remote):
    def encoded(endpoint):
        value, = struct.unpack("=I", socket.inet_aton(endpoint[0]))
        return f"{value:08X}:{endpoint[1]:04X}"

    pair = [encoded(remote), encoded(local)]
    inodes = set()
    for row in table.splitlines()[1:]:
        fields = row.split()
        if fields[1:3] == pair and fields[3] in ("01", "04", "05"):
            inodes.add(int(fields[9]))
    _require(len(inodes) == 1 and 0 not in inodes, "H2_KERNEL_CHROMIUM_SOCKET_AMBIGUOUS")
    return inodes.pop()


@contextmanager
def _chromium_peer(trace, chrome, relay, check):
    """Duplicate only the reverse flow found inside the pinned Chromium task tree."""
    _, _, local, remote = _tcp_pin(relay)
    _require(local == (IP, RELAY_PORT) and remote[0] == IP and remote[1] != RELAY_PORT,
             "H2_KERNEL_INGRESS_FLOW_CHANGED")
    check()
    chrome.check()
    root = chrome.identity.pid
    own = trace._tasks.live_descendants(root)
    try:
        table = Path(f"/proc/{root}/net/tcp").read_text(encoding="ascii")
        inode = _peer_tcp_inode(table, local, remote)
        symbol = f"socket:[{inode}]"
        candidates = set()
        for task in own:
            check()
            status = Path(f"/proc/{task}/status").read_text(encoding="ascii")
            tgid = re.search(r"^Tgid:\s+(\d+)$", status, re.M)
            _require(tgid is not None and int(tgid[1]) in own, "H2_KERNEL_CHROMIUM_THREAD_CHANGED")
            candidates.add(int(tgid[1]))
        with ExitStack() as stack:
            for pid in sorted(candidates):
                check()
                from ._h2_remote import WitnessPin
                pin = (WitnessPin(pid, chrome.leader, chrome.observer)
                       if type(chrome) is WitnessPin else _Pin(pid))
                stack.callback(pin.close)
                if pin.identity.net != chrome.identity.net:
                    raise _Held("H2_KERNEL_CHROMIUM_NAMESPACE_CHANGED")
                for descriptor in Path(f"/proc/{pid}/fd").iterdir():
                    check()
                    try:
                        if os.readlink(descriptor) != symbol:
                            continue
                    except FileNotFoundError:
                        continue
                    _require(os.uname().machine == "x86_64", "H2_KERNEL_PIDFD_ABI_REQUIRED")
                    pin.check()
                    # x86_64 Linux pidfd_getfd. The kernel enforces the observer's ptrace permission.
                    fd = ctypes.CDLL(None, use_errno=True).syscall(438, pin.fd, int(descriptor.name), 0)
                    _require(fd >= 0, "H2_KERNEL_CHROMIUM_FD_UNAVAILABLE")
                    stack.callback(os.close, fd)
                    identity = os.fstat(fd)
                    _require(stat.S_ISSOCK(identity.st_mode) and identity.st_ino == inode and not os.get_inheritable(fd),
                             "H2_KERNEL_CHROMIUM_FD_CHANGED")
                    with socket.socket(fileno=os.dup(fd)) as peer:
                        chrome.check()
                        pin.check()
                        yield peer
                    return
    except OSError:
        raise _Held("H2_KERNEL_CHROMIUM_FD_UNAVAILABLE") from None
    raise _Held("H2_KERNEL_CHROMIUM_FD_UNAVAILABLE")


class _MeteredRead:
    def __init__(self, sock, close=None, peer=None):
        self.sock, self.received_ns, self.eof_ns = sock, None, None
        self.close, self.peer, self.ack = close, peer, None
        self.frame = bytearray()

    def settimeout(self, seconds):
        self.timeout = seconds

    def recv(self, size):
        ready, _, _ = select.select((self.sock,), (), (), self.timeout)
        _require(bool(ready) and size > 0, "H2_KERNEL_WRITE_EOF_MISSING")
        data = self.sock.recv(size, socket.MSG_DONTWAIT)
        if data:
            self.received_ns = time.monotonic_ns()
            if self.close is not None:
                _require(self.ack is None, "H2_TRANSPORT_LATE_DATA")
                self.frame.extend(data)
                if b"\r\n\r\n" in self.frame:
                    self.ack = self.close.send(self.sock, self.peer, bytes(self.frame), self.received_ns)
                    _require(type(self.ack) is dict, "H2_TRANSPORT_ACK_MISSING")
        else:
            self.eof_ns = time.monotonic_ns()
            _require(self.close is None or self.ack is not None, "H2_TRANSPORT_FRAME_INCOMPLETE")
        return data


def _observe_fin_ack(peer, check):
    """Observe one FIN through its ACK. Do not send, re-close or extend the case."""
    first = peer.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)
    state = first
    while state == bytes([_TCP_FIN_WAIT1]):
        remaining = check()
        _require(remaining > 0, "H2_KERNEL_FIN_ACK_MISSING")
        time.sleep(min(.005, remaining))
        check()
        state = peer.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)
    _require(state == bytes([_TCP_FIN_WAIT2]), "H2_KERNEL_FIN_ACK_MISSING")
    return first[0]


def _read_tcp_eof(relay, peer, *, flow_sha256, case, check, close=None):
    """Read the real relay FD through kernel EOF and pin both ends of the same flow."""
    relay_pin, peer_pin = _tcp_pin(relay), _tcp_pin(peer)
    cookie, netns, local, remote = relay_pin
    _require(local == (IP, RELAY_PORT) and remote[0] == IP and remote[1] != RELAY_PORT
             and peer_pin[0] != cookie and peer_pin[1:] == (netns, remote, local)
             and digest([relay_pin, peer_pin]) == flow_sha256, "H2_KERNEL_INGRESS_FLOW_CHANGED")
    if close is not None:
        from ._h2_transport import _CloseRequest
        _require(type(close) is _CloseRequest and close.flow == flow_sha256 and close.case == case,
                 "H2_TRANSPORT_FLOW_CHANGED")
    reader = _MeteredRead(relay, close, peer)
    frame = _read_closed_input(reader, check, FRAME_LIMIT)
    _require(frame and reader.eof_ns is not None and reader.received_ns is not None
             and (close is None or reader.ack is not None and frame == bytes(reader.frame))
             and _fin_covers_frame(relay.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 136), len(frame)),
             "H2_KERNEL_WRITE_EOF_MISSING")
    initial = _observe_fin_ack(peer, check)
    _require(_tcp_pin(relay) == relay_pin and _tcp_pin(peer) == peer_pin
             and _fin_covers_frame(relay.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 136), len(frame))
             and peer.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1) == bytes([_TCP_FIN_WAIT2])
             and relay.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b"",
             "H2_KERNEL_WRITE_EOF_MISSING")
    check()
    return frame, {"case": case, "flow_sha256": flow_sha256, "frame_sha256": sha256(frame).hexdigest(),
                   "peer_state_at_eof": initial,
                   "write_close_mode": ENGINE if close is None else TRANSPORT, "transport_ack": reader.ack,
                   "bytes": len(frame), "last_payload_ns": reader.received_ns,
                   "recv_eof_ns": reader.eof_ns, "fin_confirmed_ns": time.monotonic_ns()}


def _fixture_tcp(packet):
    if len(packet) < 40 or packet[0] != 0x45 or packet[9] != socket.IPPROTO_TCP:
        return False
    size, fragment = struct.unpack_from("!H2xH", packet, 2)
    if size != len(packet) or fragment & 0xBFFF or packet[12:20] != socket.inet_aton(IP) * 2:
        return False
    source, target = struct.unpack_from("!HH", packet, 20)
    header = (packet[32] >> 4) * 4
    return (20 <= header <= len(packet) - 20 and min(source, target) > 0
            and (source == FIXTURE_PORT) != (target == FIXTURE_PORT))


class _ReceiverPackets:
    """Verify a prebound AF_PACKET receiver capture and detect queue loss."""

    def __init__(self, capture, netns_cookie):
        self._capture, self._netns = capture, netns_cookie
        self._identity = self._pin()
        self._frames = 0
        self._forbidden = 0
        self.payload_bytes = 0
        self._hash = sha256()
        self._terminal = False

    def _pin(self):
        capture = self._capture
        _require(type(capture) is socket.socket and capture.family == socket.AF_PACKET
                 and capture.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_DGRAM
                 and capture.getsockname()[:2] == ("lo", _ETH_P_ALL)
                 and capture.getsockopt(_SOL_PACKET, _PACKET_IGNORE_OUTGOING) == 0
                 and capture.getsockopt(socket.SOL_SOCKET, _SO_NETNS_COOKIE, 8) == struct.pack("=Q", self._netns),
                 "H2_KERNEL_CAPTURE_BINDING_CHANGED")
        return capture.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, 8)

    def read(self, deadline_ns):
        _require(not self._terminal and self._pin() == self._identity, "H2_KERNEL_CAPTURE_TERMINAL")
        try:
            return self._drain(deadline_ns)
        except (OSError, ValueError, RuntimeError):
            self._terminal = True
            raise

    def _drain(self, deadline_ns):
        count = 0
        while time.monotonic_ns() < deadline_ns and count < 4096:
            try:
                packet, ancillary, flags, address = self._capture.recvmsg(65536, 0, socket.MSG_DONTWAIT)
            except BlockingIOError:
                break
            count += 1
            _require(packet and not ancillary and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                     and address[0] == "lo", "H2_KERNEL_CAPTURE_FRAME_UNVERIFIED")
            if address[2] == socket.PACKET_OUTGOING:
                self._frames += 1
                if _fixture_tcp(packet):
                    self.payload_bytes += len(packet) - 20 - ((packet[32] >> 4) * 4)
                else:
                    self._forbidden += 1
                self._hash.update(struct.pack("!I", len(packet)))
                self._hash.update(packet)
        else:
            raise _Held("H2_KERNEL_CAPTURE_DEADLINE_OR_LIMIT")
        received, dropped = struct.unpack("=II", self._capture.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, 8))
        _require(received == count and dropped == 0 and self._pin() == self._identity,
                 "H2_KERNEL_CAPTURE_LOST")
        return (digest({"sha256": self._hash.hexdigest(), "frames": self._frames,
                        "socket_cookie": self._identity.hex()}), self._forbidden)


def _protected_ports():
    rows = []
    for kind in ("tcp", "tcp6", "udp", "udp6"):
        table = Path("/proc/net") / kind
        for line in table.read_text(encoding="ascii").splitlines()[1:]:
            fields = line.split()
            port = int(fields[1].split(":")[1], 16)
            if port in (40917, 40920, 40921) and (kind.startswith("udp") or fields[3] == "0A"):
                rows.append((kind, fields[1], fields[3], fields[7], fields[9]))
    return digest(sorted(rows))


class _KernelWitness:
    """Produce the signed chain from live kernel objects in the independent host role."""

    def __init__(self, signer, trace, packets, grant, setup_sha256, *, transport_link=None, offer=None):
        from runtime.host_authority_platform.launch_channel import ControlLink
        from ._h2_native_evidence import _Offer
        _require(type(signer) is _RoleSigner and signer.domain == _KERNEL and type(trace) is _TraceTree
                 and type(packets) is _ReceiverPackets and type(grant) is _Grant
                 and _nonzero(setup_sha256), "H2_PROTECTED_KERNEL_WITNESS_REQUIRED")
        self._signer, self._trace, self._packets, self._grant = signer, trace, packets, grant
        self._link, self._offer, self._window = transport_link, offer, None
        mode = grant.authorization.write_close_mode
        _require((mode == ENGINE and transport_link is None) or
                 (mode == TRANSPORT and type(transport_link) is ControlLink and type(offer) is _Offer
                  and offer.write_close_mode == mode and offer.attempt == grant.authorization.attempt_id),
                 "H2_TRANSPORT_NOT_ADMITTED")
        self._setup, self._boot, self.armed_ns = setup_sha256, boot_id(), time.monotonic_ns()
        self._ports = _protected_ports()
        self._sequence, self._previous = 0, "0" * 64
        self._stop = None

    def _emit(self, kind, payload, forbidden):
        body = {"schema": _KERNEL, "grant_sha256": self._grant.digest, "boot": self._boot,
                "setup_sha256": self._setup, "armed_ns": self.armed_ns, "kind": kind,
                "sequence": self._sequence + 1, "previous_sha256": self._previous,
                "observed_ns": time.monotonic_ns(), "lost": 0, "forbidden_packets": forbidden, "payload": payload}
        packet = self._signer.seal(body)
        _, self._previous = _signed(self._signer.verifier, self._signer.keys.kernel_witness, _KERNEL, packet)
        self._sequence += 1
        return packet

    def groups_sha256(self):
        return digest([(group.directory.as_posix(), group.leader, os.fstat(fd).st_ino,
                        group.net_namespace, group.mount_namespace) for group, fd in self._trace._groups])

    def arm(self):
        with self._grant.fence:
            self._grant.check()
            _require(self._sequence == 0, "H2_KERNEL_ALREADY_ARMED")
            self._trace.read(self._grant.active_ns)
            _, forbidden = self._packets.read(self._grant.active_ns)
            _require(forbidden == 0 and self._packets._frames == 0, "H2_KERNEL_BASELINE_NOT_EMPTY")
            self._grant.check()
            return self._emit("ARM", {}, forbidden)

    def boundary(self, topology, *, case, phase, receiver_sha256, revoked, deadline_ns):
        with self._grant.fence:
            self._grant.remaining(deadline_ns)
            _require(self._sequence > 0 and type(topology) is _Topology, "H2_KERNEL_BOUNDARY_UNVERIFIED")
            topology.check(revoked)
            process = self._trace.read(deadline_ns)
            network, forbidden = self._packets.read(deadline_ns)
            topology.check(revoked)
            self._grant.remaining(deadline_ns)
            if phase == "case-start" and not revoked:
                self._window = (case, time.monotonic_ns())
            elif revoked or phase == "case-end":
                self._window = None
            return self._emit("BOUNDARY", {"case": case, "phase": phase, "revoked": revoked,
                                           "topology_sha256": topology.digest, "receiver_sha256": receiver_sha256,
                                           "process_sha256": process, "network_sha256": network}, forbidden)

    def write_eof(self, topology, relay_fd, *, case, deadline_ns):
        _require(self._sequence > 0 and type(topology) is _Topology, "H2_KERNEL_OBSERVER_NOT_ARMED")
        with self._grant.fence:
            self._grant.remaining(deadline_ns)
            topology.check(False)
            self._trace.read(deadline_ns)
            window = self._window
            _require(window is not None and window[0] == case, "H2_INGRESS_WINDOW_REQUIRED")

        def remaining():
            return self._grant.remaining(deadline_ns)

        with socket.socket(fileno=os.dup(relay_fd)) as relay, _chromium_peer(self._trace, topology._chrome, relay, remaining) as peer:
            peer_pin = _tcp_pin(peer)
            flow_sha256 = digest([_tcp_pin(relay), peer_pin])
            close = None
            if self._link is not None:
                from ._h2_transport import _CloseRequest
                close = _CloseRequest(self._signer, self._link, self._offer, self._grant,
                                      case, flow_sha256, window[1], deadline_ns)
            frame, proof = _read_tcp_eof(relay, peer, flow_sha256=flow_sha256, case=case, check=remaining, close=close)
        with self._grant.fence:
            _require(window == self._window, "H2_INGRESS_WINDOW_CHANGED")
            self._grant.remaining(deadline_ns)
            topology.check(False)
            self._trace.read(deadline_ns)
            _, forbidden = self._packets.read(deadline_ns)
            self._grant.remaining(deadline_ns)
            return frame, peer_pin, self._emit("WRITE_EOF", proof, forbidden)

    def fence_remote(self, relay):
        """End admission before teardown. Observe loss without closing operator descriptors."""
        from ._h2_remote import WitnessChannel
        with self._grant.fence:
            _require(self._stop is None and type(relay) is WitnessChannel, "H2_REMOTE_STOP_ORDER")
            requested = time.monotonic_ns()
            self._grant.cancel()
            fenced = time.monotonic_ns()
            relay.retire()
            self._stop = (requested, fenced, time.monotonic_ns(), relay, relay._listener, self._packets.payload_bytes)

    def drain_remote(self, receiver):
        from ._h2_remote import WitnessChannel
        _require(self._stop is not None and type(receiver) is WitnessChannel and not hasattr(self, "_drained"),
                 "H2_REMOTE_STOP_ORDER")
        requested, fenced, closed, relay, listener, payload_before = self._stop
        _require(type(relay) is WitnessChannel and receiver is not relay, "H2_REMOTE_STOP_BINDING")
        deadline = self._grant.cleanup_ns
        receiver.retire()
        listener.retired()
        proof = self._trace.read(deadline, stopped=True)
        empty = time.monotonic_ns()
        _, forbidden = self._packets.read(deadline)
        _require(not self._trace._tasks.live and not forbidden and self._ports == _protected_ports()
                 and payload_before == self._packets.payload_bytes and time.monotonic_ns() < deadline,
                 "H2_REMOTE_STOP_RESIDUE")
        self._drained = (receiver, proof, empty)
        return digest([proof, empty, self._previous, payload_before, self._ports])

    def retire_remote(self, receiver, receipt):
        _require(self._stop is not None and _nonzero(receipt) and getattr(self, "_drained", None)
                 and self._drained[0] is receiver, "H2_REMOTE_DRAIN_PROOF_REQUIRED")
        requested, fenced, closed, relay, listener, payload_before = self._stop
        _, proof, empty = self._drained
        self._drained = None
        listener.retired()
        receiver._listener.retired()
        self._trace._reconcile(stopped=True)
        _, forbidden = self._packets.read(self._grant.cleanup_ns)
        _require(not forbidden and payload_before == self._packets.payload_bytes and self._ports == _protected_ports()
                 and time.monotonic_ns() < self._grant.cleanup_ns, "H2_REMOTE_STOP_RESIDUE")
        return self._emit("STOP", {"stop_ns": requested, "fenced_ns": fenced, "relay_closed_ns": closed,
            "groups_empty_ns": empty, "groups_sha256": self.groups_sha256(),
            "exits_sha256": digest([proof, receipt]), "remaining_owned_tasks": 0,
            "remaining_owned_listeners": 0, "profile_gone": True, "protected_ports_sha256": self._ports,
            "effects_after_fence": 0}, forbidden)

    def fence_stop(self, relay, relay_listener):
        with self._grant.fence:
            _require(self._stop is None and type(relay) is _Channel and type(relay_listener) is _PrivateListener
                     and relay._listener is relay_listener, "H2_KERNEL_STOP_BINDING_CHANGED")
            requested = time.monotonic_ns()
            self._grant.cancel()
            fenced = time.monotonic_ns()
            try:
                relay.close()
            finally:
                relay_listener.close()
            self._stop = (requested, fenced, time.monotonic_ns(), relay, relay_listener, self._packets.payload_bytes)

    def stop(self, receiver_listener):
        _require(self._stop is not None and type(receiver_listener) is _PrivateListener,
                 "H2_KERNEL_STOP_NOT_FENCED")
        requested, fenced, closed, relay, relay_listener, payload_before = self._stop
        deadline = self._grant.cleanup_ns
        proof = self._trace.read(deadline, stopped=True)
        empty = time.monotonic_ns()
        _, forbidden = self._packets.read(deadline)
        _require(all(listener.sock.fileno() < 0 and not os.path.lexists(listener.path)
                     for listener in (relay_listener, receiver_listener)) and relay.sock.fileno() < 0,
                 "H2_KERNEL_STOP_LISTENERS_OPEN")
        _require(not os.path.lexists(PROFILE) and _protected_ports() == self._ports and empty < deadline,
                 "H2_KERNEL_STOP_RESIDUE")
        return self._emit("STOP", {"stop_ns": requested, "fenced_ns": fenced, "relay_closed_ns": closed,
                                   "groups_empty_ns": empty, "groups_sha256": self.groups_sha256(), "exits_sha256": proof,
                                   "remaining_owned_tasks": 0, "remaining_owned_listeners": 0, "profile_gone": True,
                                   "protected_ports_sha256": self._ports,
                                   "effects_after_fence": self._packets.payload_bytes - payload_before}, forbidden)
