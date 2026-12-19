"""Private Linux descriptor and namespace plumbing for H2."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import threading
import time

from runtime.memory_patch.contracts.serialization import canonical_sha256

from ._h2_broker import SECOND, _ReceiverCounts
from ._h2_http import (
    FRAME_LIMIT, IP, RELAY_PORT, RESPONSE_LIMIT, FIXTURE_PORT, TCP_CANARY_PORT, UDP_CANARY_PORT,
    _FixtureReceipt, _Held,
)
from .egress import _private_net, _process_tree
from .p1_launch import _host_pid


PROFILE = Path("/tmp/live44-h2-profile")
CHROME = "/opt/google/chrome/chrome"
IPC_MOUNT = "/run/h2-broker.sock"
PROXY = f"--proxy-server=http://{IP}:{RELAY_PORT}"
CHROMIUM_FLAGS = (
    PROXY, "--proxy-bypass-list=<-loopback>", "--disable-quic",
    "--disable-background-networking", "--disable-component-update",
)
_LOSS = select.POLLERR | select.POLLHUP | select.POLLNVAL | select.POLLRDHUP
_FD = struct.Struct("=i")
_FRAME_SIZE = struct.Struct("!H")
_RIGHTS = (socket.SOL_SOCKET, socket.SCM_RIGHTS)
_RELAY_REPLY_LIMIT = 1 + _FRAME_SIZE.size + FRAME_LIMIT + RESPONSE_LIMIT


def _peer_credentials(sock):
    return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def _live_channel(sock):
    poll = select.poll()
    poll.register(sock, _LOSS)
    if poll.poll(0):
        raise _Held("H2_IPC_CHANNEL_LOST")


def _packet(sock, limit, timeout):
    sock.settimeout(timeout)
    data, ancillary, flags, _ = sock.recvmsg(limit, 0)
    if not data or ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise _Held("H2_IPC_RECORD_UNVERIFIED")
    _live_channel(sock)
    return data


def _send(sock, data):
    _live_channel(sock)
    if sock.send(data, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != len(data):
        raise _Held("H2_TRANSMISSION_INCOMPLETE")


def _send_ingress_fd(channel, accepted):
    _live_channel(channel)
    if channel.sendmsg([b"I"], [(*_RIGHTS, _FD.pack(accepted.fileno()))],
                       socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != 1:
        raise _Held("H2_INGRESS_FD_TRANSMISSION_INCOMPLETE")


@contextmanager
def _receive_ingress_fd(channel, timeout):
    channel.settimeout(timeout)
    data, controls, flags, address = channel.recvmsg(1, socket.CMSG_SPACE(2 * _FD.size), socket.MSG_CMSG_CLOEXEC)
    rights = []
    try:
        for level, kind, value in controls:
            if (level, kind) == _RIGHTS:
                complete = len(value) // _FD.size * _FD.size
                rights.extend(fd for (fd,) in _FD.iter_unpack(value[:complete]))
        if (data != b"I" or len(controls) != 1 or controls[0][:2] != _RIGHTS
                or len(controls[0][2]) != _FD.size or len(rights) != 1 or address not in (None, "")
                or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)):
            raise _Held("H2_INGRESS_FD_UNVERIFIED")
        fd, = rights
        if os.get_inheritable(fd) or not stat.S_ISSOCK(os.fstat(fd).st_mode):
            raise _Held("H2_INGRESS_FD_UNVERIFIED")
        _live_channel(channel)
        yield fd
    finally:
        for fd in rights:
            os.close(fd)


def _relay_reply(frame, response):
    if not (type(frame) is bytes and 0 < len(frame) <= FRAME_LIMIT
            and type(response) is bytes and 0 < len(response) <= RESPONSE_LIMIT):
        raise _Held("H2_RELAY_REPLY_UNEXPECTED")
    return b"R" + _FRAME_SIZE.pack(len(frame)) + frame + response


def _unpack_relay_reply(packet):
    if len(packet) <= 1 + _FRAME_SIZE.size or not packet.startswith(b"R"):
        raise _Held("H2_RELAY_REPLY_UNEXPECTED")
    size, = _FRAME_SIZE.unpack_from(packet, 1)
    start = 1 + _FRAME_SIZE.size
    frame, response = packet[start:start + size], packet[start + size:]
    if not 0 < size == len(frame) <= FRAME_LIMIT or not 0 < len(response) <= RESPONSE_LIMIT:
        raise _Held("H2_RELAY_REPLY_UNEXPECTED")
    return frame, response


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    finally:
        sock.close()


def _private_directory(path):
    info = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise _Held("H2_PRIVATE_DIRECTORY_REQUIRED")


def _isolated_loopback(proc):
    devices = (proc / "net/dev").read_text(encoding="ascii").splitlines()[2:]
    routes = (proc / "net/route").read_text(encoding="ascii").splitlines()[1:]
    routes6 = (proc / "net/ipv6_route").read_text(encoding="ascii").splitlines()
    if ({line.split(":", 1)[0].strip() for line in devices} != {"lo"} or routes
            or any(line.split()[-1] != "lo" for line in routes6)):
        raise _Held("H2_NAMESPACE_ROUTES_UNVERIFIED")


def _receiver_ports(proc):
    def sockets(table, tcp):
        rows = (proc / f"net/{table}").read_text(encoding="ascii").splitlines()[1:]
        return {row[1]: int(row[9]) for row in map(str.split, rows) if not tcp or row[3] == "0A"}

    tcp = sockets("tcp", True)
    udp = sockets("udp", False)
    if (set(tcp) != {f"0100007F:{p:04X}" for p in (FIXTURE_PORT, TCP_CANARY_PORT)}
            or set(udp) != {f"0100007F:{UDP_CANARY_PORT:04X}"}
            or sockets("tcp6", True) or sockets("udp6", False)
            or any(not _owns_socket(proc.name, inode) for inode in (*tcp.values(), *udp.values()))):
        raise _Held("H2_RECEIVER_PORTS_UNVERIFIED")


def _require_no_privilege(proc):
    status = (proc / "status").read_text(encoding="ascii")
    if (not re.search(r"^CapEff:[\t ]+0+$", status, re.M)
            or not re.search(r"^NoNewPrivs:[\t ]+1$", status, re.M)):
        raise _Held("H2_CHILD_ISOLATION_REQUIRED")


def _child_context(host_net, host_pidns, host_mount):
    proc = Path("/proc/self")
    if (os.geteuid() == 0
            or any(os.readlink(proc / "ns" / kind) == host or not re.fullmatch(rf"{kind}:\[[0-9]+\]", host)
                   for kind, host in (("net", host_net), ("pid", host_pidns), ("mnt", host_mount)))):
        raise _Held("H2_CHILD_ISOLATION_REQUIRED")
    _require_no_privilege(proc)
    _isolated_loopback(proc)


@dataclass(frozen=True)
class _Identity:
    pid: int
    start_ticks: int
    uid: int
    gid: int
    net: str
    pid_ns: str
    mount: str


def _identity(pid):
    proc = Path(f"/proc/{pid}")
    start = int((proc / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()[19])
    info = proc.stat()
    return _Identity(pid, start, info.st_uid, info.st_gid,
                     *(os.readlink(proc / "ns" / name) for name in ("net", "pid", "mnt")))


class _Pin:
    def __init__(self, pid):
        self.fd = os.pidfd_open(pid)
        try:
            self.identity = _identity(pid)
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        identity = self.identity
        if (self.fd is None or select.select([self.fd], (), (), 0)[0]
                or f"Pid:\t{identity.pid}" not in Path(f"/proc/self/fdinfo/{self.fd}").read_text().splitlines()
                or _identity(identity.pid) != identity
                or (identity.uid, identity.gid) != (os.getuid(), os.getgid())):
            raise _Held("H2_PROCESS_IDENTITY_LOST")

    def close(self):
        if self.fd is not None:
            fd, self.fd = self.fd, None
            os.close(fd)


def _owns_socket(pid, inode):
    label = f"socket:[{inode}]"
    for entry in Path(f"/proc/{pid}/fd").iterdir():
        try:
            if os.readlink(entry) == label:
                return True
        except FileNotFoundError:
            continue
    return False


class _PrivateListener:
    def __init__(self, path):
        _private_directory(path.parent)
        self.path = path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.identity = None
        try:
            self.sock.bind(str(path))
            info = path.lstat()
            self.identity = (info.st_dev, info.st_ino)
            os.chmod(path, 0o600)
            self.sock.listen(1)
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self):
        info = self.path.lstat()
        if (self.identity != (info.st_dev, info.st_ino) or not stat.S_ISSOCK(info.st_mode)
                or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise _Held("H2_IPC_LISTENER_CHANGED")

    def accept(self, lifecycle, ready, grant, role):
        self.check()
        proof = lifecycle.proof
        if not proof.get("command_released") or not proof.get("init_pid"):
            raise _Held("H2_LAUNCH_IDENTITY_UNAVAILABLE")
        pid = _host_pid(proof["init_pid"], ready["pid"])
        self.sock.settimeout(min(2, grant.remaining()))
        connection, _ = self.sock.accept()
        try:
            return _Channel(self, connection, pid, ready["ipc_inode"], proof, grant, role)
        except BaseException:
            _shutdown(connection)
            raise

    def close(self):
        self.sock.close()
        if self.identity is not None:
            info = self.path.lstat()
            if self.identity != (info.st_dev, info.st_ino) or not stat.S_ISSOCK(info.st_mode):
                raise _Held("H2_IPC_LISTENER_CLEANUP_UNVERIFIED")
            self.path.unlink()
            self.identity = None


class _Channel:
    def __init__(self, listener, sock, pid, peer_inode, proof, grant, role):
        self.sock = sock
        self._listener = listener
        self._peer_inode = peer_inode
        self._local_inode = os.fstat(sock.fileno()).st_ino
        self._path_identity = listener.identity
        self._proof = proof
        self._close_lock = threading.Lock()
        self._pin = _Pin(pid)
        try:
            self.check()
            # No string from a child can substitute for the live credential checks.
            if _packet(sock, 128, min(2, grant.remaining())) != _hello(grant.digest, role):
                raise _Held("H2_IPC_HELLO_MISMATCH")
        except BaseException:
            self._pin.close()
            raise

    @property
    def binding(self):
        return (self._pin.identity, self._peer_inode, self._local_inode, self._path_identity)

    def check(self):
        self._listener.check()
        self._pin.check()
        identity = self._pin.identity
        if (self._listener.identity != self._path_identity
                or _peer_credentials(self.sock) != (identity.pid, identity.uid, identity.gid)
                or identity.net != f'net:[{self._proof["net_namespace"]}]'
                or identity.pid_ns != f'pid:[{self._proof["pid_namespace"]}]'
                or identity.mount == os.readlink("/proc/self/ns/mnt")
                or os.fstat(self.sock.fileno()).st_ino != self._local_inode
                or not _owns_socket(identity.pid, self._peer_inode)):
            raise _Held("H2_IPC_PEER_MISMATCH")
        _live_channel(self.sock)

    def close(self):
        with self._close_lock:
            try:
                _shutdown(self.sock)
            finally:
                self._pin.close()


def _hello(grant_sha256, role):
    return f"H2/{role}/{grant_sha256}".encode("ascii")


class _ReceiverLease:
    def __init__(self, channel):
        self.channel = channel
        self._pending = False

    def check(self):
        self.channel.check()

    def transmit(self, frame):
        if self._pending:
            raise _Held("H2_RECEIVER_ALREADY_BUSY")
        self._pending = True
        _send(self.channel.sock, b"Q" + frame)

    def receive(self, remaining):
        if not self._pending:
            raise _Held("H2_RECEIVER_REPLY_UNEXPECTED")
        packet = _packet(self.channel.sock, RESPONSE_LIMIT + 1, remaining())
        if not packet.startswith(b"R"):
            raise _Held("H2_RECEIVER_REPLY_UNEXPECTED")
        self._pending = False
        return packet[1:]

    def counters(self, remaining):
        self.check()
        if self._pending:
            raise _Held("H2_RECEIVER_COUNTERS_BUSY")
        _send(self.channel.sock, b"C")
        packet = _packet(self.channel.sock, FRAME_LIMIT, remaining())
        if not packet.startswith(b"C"):
            raise _Held("H2_RECEIVER_COUNTERS_MISSING")
        sample = json.loads(packet[1:])
        sample["receipts"] = tuple(_FixtureReceipt(**row) for row in sample["receipts"])
        return _ReceiverCounts(**sample), canonical_sha256(sample)

    def close(self):
        self.channel.close()


def _namespace_tree(init_pid, worker, *peers):
    init = _identity(init_pid)
    if (init.net, init.pid_ns) != (worker.net, worker.pid_ns):
        raise _Held("H2_PROCESS_TREE_MISMATCH")
    members = _process_tree(init_pid)
    if any(identity.pid not in members or _identity(identity.pid) != identity for identity in (worker, *peers)):
        raise _Held("H2_PROCESS_TREE_MISMATCH")
    if any(os.readlink(f"/proc/{pid}/ns/net") != init.net for pid in members):
        raise _Held("H2_PROCESS_TREE_NAMESPACE_MISMATCH")
    if _identity(init_pid) != init:
        raise _Held("H2_PROCESS_TREE_MISMATCH")
    return init


def _profile_identity(proc, *, empty=False, channel=None):
    from ._h2_remote import WitnessChannel
    uid = os.getuid()
    if type(channel) is WitnessChannel:
        channel._pin.check()
        uid = channel._pin.identity.uid
    path = (proc / "root").joinpath(*PROFILE.parts[1:])
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o700 or (empty and any(path.iterdir()))):
        raise _Held("H2_PROFILE_UNVERIFIED")
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class _PrelaunchReadback:
    browser_init: _Identity
    receiver_init: _Identity
    listener: str
    profile: tuple[int, int]


def _prelaunch_readback(relay, receiver, browser_lifecycle, receiver_lifecycle):
    """Observe the two owned namespaces from the parent before Chromium starts."""
    relay.check()
    receiver.check()
    browser, fixture = relay.binding[0], receiver.binding[0]
    for kind, attribute in (("net", "net"), ("pid", "pid_ns"), ("mnt", "mount")):
        if len({getattr(browser, attribute), getattr(fixture, attribute),
                os.readlink(f"/proc/self/ns/{kind}")}) != 3:
            raise _Held("H2_PRELAUNCH_NAMESPACE_MISMATCH")
    browser_proc = Path(f"/proc/{browser.pid}")
    fixture_proc = Path(f"/proc/{fixture.pid}")
    for proc in (browser_proc, fixture_proc):
        _require_no_privilege(proc)
        _isolated_loopback(proc)
    _receiver_ports(fixture_proc)
    listener = _private_net(browser_proc, RELAY_PORT, browser_proc)
    profile = _profile_identity(browser_proc, empty=True, channel=relay)
    browser_init = _namespace_tree(browser_lifecycle.proof["init_pid"], browser)
    receiver_init = _namespace_tree(receiver_lifecycle.proof["init_pid"], fixture)
    return _PrelaunchReadback(browser_init, receiver_init, listener, profile)


class _Topology:
    """Live proc/PIDFD/channel checks. Continuous observation is a separate input."""
    def __init__(self, prelaunch, browser_ready, relay, receiver):
        self.relay = relay
        self.receiver = receiver
        self._prelaunch = prelaunch
        from ._h2_remote import WitnessChannel, WitnessPin
        pid = _host_pid(prelaunch.browser_init.pid, browser_ready["chromium_pid"])
        if type(relay) is WitnessChannel and type(receiver) is WitnessChannel:
            self._chrome = WitnessPin(pid, relay._pin.leader, relay._pin.observer)
        else:
            if type(relay) is WitnessChannel or type(receiver) is WitnessChannel:
                raise _Held("H2_MIXED_PROCESS_ROLES")
            self._chrome = _Pin(pid)
        try:
            self._fixed = self._measure(False)
            self.digest = canonical_sha256(self._fixed)
        except BaseException:
            self.close()
            raise

    def _measure(self, revoked):
        self._chrome.check()
        self.receiver.check()
        chrome = self._chrome.identity
        relay = self.relay.binding[0]
        receiver = self.receiver.binding[0]
        host = os.readlink("/proc/self/ns/net")
        if chrome.net != relay.net or len({chrome.net, receiver.net, host}) != 3:
            raise _Held("H2_NETWORK_NAMESPACE_MISMATCH")
        if not revoked:
            self.relay.check()
        chrome_proc = Path(f"/proc/{chrome.pid}")
        receiver_proc = Path(f"/proc/{receiver.pid}")
        _isolated_loopback(chrome_proc)
        _isolated_loopback(receiver_proc)
        _receiver_ports(receiver_proc)
        profile = _profile_identity(chrome_proc, channel=self.relay)
        if profile != self._prelaunch.profile:
            raise _Held("H2_LIVE_PROFILE_CHANGED")
        with (chrome_proc / "cmdline").open("rb") as stream:
            raw = stream.read(16385)
        args = raw.split(b"\0")
        required = {os.fsencode(arg) for arg in (*CHROMIUM_FLAGS, f"--user-data-dir={PROFILE}",
                                                "--remote-debugging-pipe")}
        denied = {os.fsencode(arg) for arg in (
            "--no-sandbox", "--disable-setuid-sandbox", "--disable-sandbox",
            "--remote-debugging-port", "--proxy-pac-url", "--no-proxy-server",
        )}
        names = [arg.split(b"=", 1)[0] for arg in args]
        if (len(raw) > 16384 or os.readlink(chrome_proc / "exe") != CHROME
                or not required <= set(args)
                or denied.intersection(names) or any(names.count(arg.split(b"=", 1)[0]) != 1 for arg in required)):
            raise _Held("H2_CHROMIUM_COMMAND_UNVERIFIED")
        browser_init = _namespace_tree(self._prelaunch.browser_init.pid, relay, chrome)
        receiver_init = _namespace_tree(self._prelaunch.receiver_init.pid, receiver)
        if (browser_init, receiver_init) != (self._prelaunch.browser_init, self._prelaunch.receiver_init):
            raise _Held("H2_LIVE_NAMESPACE_CHANGED")
        if not revoked:
            listener = _private_net(chrome_proc, RELAY_PORT, Path(f"/proc/{relay.pid}"))
            if listener != self._prelaunch.listener:
                raise _Held("H2_LIVE_RELAY_LISTENER_CHANGED")
        else:
            for table in ("tcp", "tcp6"):
                rows = (chrome_proc / "net" / table).read_text(encoding="ascii").splitlines()[1:]
                if any(row.split()[3] == "0A" for row in rows):
                    raise _Held("H2_RELAY_LISTENER_STILL_OPEN")
            listener = self._fixed["listener"]
        return {"chrome": chrome, "relay": self.relay.binding, "receiver": self.receiver.binding,
                "listener": listener, "profile": profile,
                "browser_init": browser_init, "receiver_init": receiver_init,
                "argv_sha256": canonical_sha256(raw.hex())}

    def check(self, revoked):
        # The relay pin must remain recorded after revocation. Its socket and
        # listener closure must also be verified by the independent observer.
        if self._measure(revoked) != self._fixed:
            raise _Held("H2_LIVE_BINDING_CHANGED")

    def close(self):
        self._chrome.close()


def _remaining(deadline_ns):
    seconds = (deadline_ns - time.monotonic_ns()) / SECOND
    if seconds <= 0:
        raise _Held("H2_CHILD_DEADLINE")
    return seconds
