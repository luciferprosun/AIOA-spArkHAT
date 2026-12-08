"""Bounded AF_UNIX packet I/O on pre-existing supervisor descriptors."""

from dataclasses import dataclass
import os
import select
import socket
import stat
import struct
from threading import RLock

from . import PlatformHeld
from .linux import FileIdentity, PeerCredentials, ProcessPin, boottime_ns, inherited_fd, pin_process, wait_fd
from .wire import MAX_PACKET_BYTES, decode_packet, encode_packet, require, uint


_DIRECTIONS = {
    ('broker', 'console'): frozenset({'offer'}),
    ('console', 'broker'): frozenset({'decision'}),
    ('broker', 'core'): frozenset({'read-request'}),
    ('core', 'broker'): frozenset({'core-readback'}),
}
_FENCES = frozenset({'stop', 'close'})
_UCRED = struct.Struct('=iII')
_FD = struct.Struct('=i')
_CONTROL_BYTES = socket.CMSG_SPACE(_UCRED.size) + socket.CMSG_SPACE(8 * _FD.size)
_CHANNEL_LOSS = select.POLLERR | select.POLLHUP | select.POLLNVAL | select.POLLRDHUP
_WAIT = object()


@dataclass(frozen=True, slots=True, repr=False)
class InheritedChannel:
    """Supervisor descriptor expectations. The values alone prove no provenance."""

    local_role: str
    peer_role: str
    socket_fd: int
    socket_identity: FileIdentity
    local_process: ProcessPin
    local_pidfd: int
    peer_process: ProcessPin
    peer_pidfd: int
    expires_ns: int


def _validate_spec(spec):
    require(type(spec) is InheritedChannel, 'BOOTSTRAP_DESCRIPTOR_DENIED')
    descriptors = (spec.socket_fd, spec.local_pidfd, spec.peer_pidfd)
    require(type(spec.local_role) is str and type(spec.peer_role) is str
            and (spec.local_role, spec.peer_role) in _DIRECTIONS
            and all(uint(value, 3, (1 << 31) - 1) for value in descriptors) and len(set(descriptors)) == 3
            and type(spec.socket_identity) is FileIdentity
            and type(spec.local_process) is ProcessPin and type(spec.peer_process) is ProcessPin
            and spec.local_process.peer.pid == os.getpid() != spec.peer_process.peer.pid
            and spec.local_process.peer.uid != spec.peer_process.peer.uid
            and spec.local_process.boot == spec.peer_process.boot
            and uint(spec.expires_ns, 1) and boottime_ns() < spec.expires_ns, 'BOOTSTRAP_DESCRIPTOR_DENIED')


def _socket_identity(fd, expected):
    info = inherited_fd(fd)
    require(stat.S_ISSOCK(info.st_mode) and FileIdentity.from_stat(info) == expected and not os.get_blocking(fd),
            'CHANNEL_DESCRIPTOR_CHANGED')


def _channel_alive(fd):
    poll = select.poll()
    poll.register(fd, _CHANNEL_LOSS)
    require(not any(flags & _CHANNEL_LOSS for _, flags in poll.poll(0)), 'DESCRIPTOR_LOST')


def _close_fd(fd):
    try:
        os.close(fd)
    except OSError:
        pass


def open_candidate_channel(spec, *, observer=None):
    """Inspect and duplicate inherited descriptors without creating a socket or listener."""
    _validate_spec(spec)
    owned = []
    sock = None
    try:
        _socket_identity(spec.socket_fd, spec.socket_identity)
        for descriptor in (spec.socket_fd, spec.local_pidfd, spec.peer_pidfd):
            inherited_fd(descriptor)
            owned.append(os.dup(descriptor))
        _socket_identity(owned[0], spec.socket_identity)
        sock = socket.socket(fileno=owned[0])  # Wrap the duplicate of the existing socket.
        owned.pop(0)
        require(sock.family == socket.AF_UNIX
                and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET
                and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0
                and sock.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
                and sock.getsockname() == sock.getpeername() == '', 'CHANNEL_SOCKET_PROFILE_DENIED')
        _channel_alive(sock.fileno())
        if observer is None:
            local = pin_process(spec.local_process, owned[0])
            peer = pin_process(spec.peer_process, owned[1])
        else:
            from .launch_channel import ObservedPeer, RoleControl

            require(type(observer) is RoleControl, 'CHANNEL_OBSERVER_REQUIRED')
            local = ObservedPeer(spec.local_process, owned[0], observer, spec.expires_ns)
            peer = ObservedPeer(spec.peer_process, owned[1], observer, spec.expires_ns)
        require(boottime_ns() < spec.expires_ns, 'PLATFORM_DEADLINE')
        channel = PacketChannel(spec, sock, local, peer, tuple(owned))
        sock, owned = None, []
        return channel
    except OSError:
        raise PlatformHeld('CHANNEL_BOOTSTRAP_UNAVAILABLE') from None
    finally:
        try:
            if sock is not None:
                sock.close()
        finally:
            for fd in owned:
                _close_fd(fd)


def _packet_credentials(ancillary):
    for level, kind, value in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            # recvmsg already installed these copies. Refusal must release them.
            for (fd,) in _FD.iter_unpack(value[:len(value) // _FD.size * _FD.size]):
                _close_fd(fd)
    require(len(ancillary) == 1, 'ANCILLARY_DATA_DENIED')
    level, kind, value = ancillary[0]
    require((level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS) and len(value) == _UCRED.size,
            'ANCILLARY_DATA_DENIED')
    return PeerCredentials(*_UCRED.unpack(value))


class PacketChannel:
    """Candidate packet I/O. Peer observations carry no effect authority."""

    def __init__(self, spec, sock, local, peer, pidfds):
        self._spec, self._socket, self._local, self._peer = spec, sock, local, peer
        self._pidfds = pidfds
        self._lock = RLock()
        self._closed = False

    @property
    def roles(self):
        return self._spec.local_role, self._spec.peer_role

    @property
    def local_pin(self):
        return self._local.pin

    @property
    def peer_pin(self):
        return self._peer.pin

    @property
    def expires_ns(self):
        return self._spec.expires_ns

    @property
    def closed(self):
        with self._lock:
            return self._closed

    def _check(self, deadline_ns):
        require(not self._closed, 'CHANNEL_CLOSED')
        require(uint(deadline_ns, 1) and boottime_ns() < min(self.expires_ns, deadline_ns), 'PLATFORM_DEADLINE')
        _socket_identity(self._socket.fileno(), self._spec.socket_identity)
        _channel_alive(self._socket.fileno())
        self._local.check()
        self._peer.check()
        from .launch_channel import ObservedPeer

        if type(self._peer) is ObservedPeer:
            self._peer.observe(deadline_ns)
        require(boottime_ns() < min(self.expires_ns, deadline_ns), 'PLATFORM_DEADLINE')

    def assert_current(self, deadline_ns):
        with self._lock:
            try:
                self._check(deadline_ns)
            except PlatformHeld:
                self.stop()
                raise
            except OSError:
                self.stop()
                raise PlatformHeld('CHANNEL_IO_FAILED') from None

    def stop(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._socket.close()
            finally:
                for fd in self._pidfds:
                    _close_fd(fd)

    close = stop

    def send(self, kind, payload, deadline_ns):
        allowed = self._allowed(self.roles)
        require(type(kind) is str and kind in allowed, 'PACKET_DIRECTION_DENIED')
        packet = encode_packet(kind, payload)
        self._transfer(deadline_ns, packet=packet, fence=kind in _FENCES)

    def receive(self, deadline_ns):
        return self._transfer(deadline_ns)

    def _transfer(self, deadline_ns, packet=None, *, fence=False):
        try:
            while True:
                with self._lock:
                    try:
                        self._check(deadline_ns)
                        fd = self._socket.fileno()
                        result = self._transfer_once(packet, deadline_ns)
                        if fence:
                            require(result is not _WAIT, 'FENCE_DELIVERY_FAILED')
                            self.stop()
                        if result is not _WAIT:
                            return result
                    except (PlatformHeld, OSError):
                        self.stop()
                        raise
                # Polling never reads or sends on the numeric fd. STOP may close it here.
                wait_fd(fd, select.POLLIN if packet is None else select.POLLOUT, min(self.expires_ns, deadline_ns))
        except (PlatformHeld, OSError) as error:
            self.stop()
            if type(error) is PlatformHeld:
                raise
            raise PlatformHeld('CHANNEL_IO_FAILED') from None

    def _transfer_once(self, packet, deadline_ns):
        try:
            if packet is None:
                response = self._socket.recvmsg(MAX_PACKET_BYTES + 1, _CONTROL_BYTES,
                                                socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC)
            else:
                sent = self._socket.send(packet, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        except BlockingIOError:
            return _WAIT
        if packet is None:
            return self._accept_packet(response, deadline_ns)
        require(sent == len(packet), 'PACKET_SEND_INCOMPLETE')
        self._check(deadline_ns)

    def _accept_packet(self, response, deadline_ns):
        raw, controls, flags, address = response
        credentials = _packet_credentials(controls)
        require(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and address in ('', None), 'PACKET_TRUNCATED_OR_FOREIGN')
        require(credentials == self.peer_pin.peer, 'PACKET_PEER_CHANGED')
        self._check(deadline_ns)
        kind, payload = decode_packet(raw, self._allowed(self.roles[::-1]))
        require(kind not in _FENCES, 'CHANNEL_FENCED')
        self._check(deadline_ns)
        return kind, payload

    def _allowed(self, roles):
        # Candidate channels retain the legacy READ-only direction contract.
        live = getattr(self, '_supervisor', None)
        if live is None:
            return _DIRECTIONS[roles] | _FENCES
        from .supervisor import _SupervisorEndpoint

        if type(live) is _SupervisorEndpoint and live._owns_channel(self):
            if roles == ('broker', 'core'):
                return _DIRECTIONS[roles] | _FENCES | {'handoff'}
            if roles == ('core', 'broker'):
                return _DIRECTIONS[roles] | _FENCES | {'handoff-receipt'}
        return _DIRECTIONS[roles] | _FENCES
