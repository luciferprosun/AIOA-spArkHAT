"""Private launch and observation messages on unnamed supervisor socket pairs."""

import fcntl
import os
import re
import select
import socket
import struct
from threading import RLock

from . import PlatformHeld
from .launch_contract import CONTROL_FD, FD_LAYOUT, SUPERVISOR_PIDFD, control_frame, decode_control
from .linux import FileIdentity, _check_pidfd, boottime_ns, inherited_fd, wait_fd
from .transport import _socket_identity
from .wire import MAX_PACKET_BYTES, fields, require


_CRED = struct.Struct('=iII')
_FD = struct.Struct('=i')
_MAX_RIGHTS = max(map(len, FD_LAYOUT.values()))
_ANCILLARY = socket.CMSG_SPACE(_CRED.size) + socket.CMSG_SPACE(_MAX_RIGHTS * _FD.size)


def new_pair():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
    try:
        for endpoint in (left, right):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            validate_socket(endpoint)
        return left, right
    except BaseException:
        left.close()
        right.close()
        raise


def validate_socket(sock):
    identity = FileIdentity.from_stat(inherited_fd(sock.fileno()))
    _socket_identity(sock.fileno(), identity)
    require(sock.family == socket.AF_UNIX and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET
            and sock.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
            and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0
            and sock.getsockname() == sock.getpeername() == '', 'HOST_CONTROL_SOCKET_CHANGED')
    return identity


def _ancillary(controls, flags, address, peer, count, received, *, sender=None):
    """Keep ownership of all installed rights until the caller accepts the complete frame."""
    credentials, rights_rows = [], 0
    valid = True
    for level, kind, value in controls:
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            aligned = len(value) // _FD.size * _FD.size
            received.extend(fd for (fd,) in _FD.iter_unpack(value[:aligned]))
            rights_rows += 1
            valid &= aligned == len(value) and aligned > 0
        elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS) and len(value) == _CRED.size:
            credentials.append(_CRED.unpack(value))
        else:
            valid = False
    require(valid and credentials == [peer] and rights_rows == int(count != 0) and len(received) == count
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and (address in ('', None) if sender is None else sender(address)),
            'HOST_CONTROL_PEER_OR_DESCRIPTORS_CHANGED')


class ControlLink:
    def __init__(self, sock, peer, pidfd):
        self.sock, self.peer, self.pidfd = sock, peer, pidfd
        self.identity = validate_socket(sock)
        self._autobound_peer = None
        self._stop = None

    def watch_stop(self, stop):
        require(self._stop is None and not stop.is_set(), 'HOST_CONTROL_STOPPED')
        self._stop = stop

    def _sender(self, address):
        # validate_socket established a connected, initially unnamed pair.
        # With SO_PASSCRED Linux may autobind a sender on its first sendmsg.
        # Require the kernel's current peer address and pin the transition.
        current = self.sock.getpeername()
        if address in ('', None):
            return self._autobound_peer is None and current == ''
        if (type(address) is not bytes or re.fullmatch(rb'\x00[0-9a-f]{5}', address) is None
                or address != current or self._autobound_peer not in (None, address)):
            return False
        self._autobound_peer = address
        return True

    def _check(self, deadline):
        require(self._stop is None or not self._stop.is_set(), 'HOST_CONTROL_STOPPED')
        require(boottime_ns() < deadline, 'HOST_CONTROL_DEADLINE')
        _check_pidfd(self.pidfd, self.peer[0])
        _socket_identity(self.sock.fileno(), self.identity)
        require(self._stop is None or not self._stop.is_set(), 'HOST_CONTROL_STOPPED')
        require(boottime_ns() < deadline, 'HOST_CONTROL_DEADLINE')

    def send(self, kind, body, deadline, rights=()):
        raw = control_frame(kind, body)
        ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, b''.join(_FD.pack(fd) for fd in rights))] if rights else []
        while True:
            self._check(deadline)
            try:
                total = self.sock.sendmsg([raw], ancillary, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
            except BlockingIOError:
                wait_fd(self.sock.fileno(), select.POLLOUT, deadline)
                continue
            require(total == len(raw), 'HOST_CONTROL_FRAME_INCOMPLETE')
            return

    def receive(self, deadline, *, kind=None, count=0):
        received = []
        try:
            while True:
                self._check(deadline)
                try:
                    raw, ancillary, flags, address = self.sock.recvmsg(
                        MAX_PACKET_BYTES + 1, _ANCILLARY, socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC)
                except BlockingIOError:
                    wait_fd(self.sock.fileno(), select.POLLIN, deadline)
                    continue
                _ancillary(ancillary, flags, address, self.peer, count, received, sender=self._sender)
                for fd in received:
                    inherited_fd(fd)
                actual, body = decode_control(raw)
                self._check(deadline)
                require(kind is None or actual == kind, 'HOST_CONTROL_ORDER_CHANGED')
                return actual, body, tuple(received)
        except BaseException:
            for fd in received:
                os.close(fd)
            raise

    def close(self):
        self.sock.close()


def fd_numbers(pid='self'):
    path = f'/proc/{pid}/fd'
    # listdir's own FD is present in its snapshot only when reading ourselves.
    return {int(name) for name in os.listdir(path) if name.isdecimal() and os.path.lexists(f'{path}/{name}')}


def install_descriptors(layout, received, before):
    moved = []
    try:
        require(len(received) == len(layout) and not before.intersection(layout.values()), 'HOST_DESCRIPTOR_COLLISION')
        # SCM_RIGHTS can allocate at the final target number. Stage every copy
        # away from the table before closing the original rights.
        for fd in received:
            moved.append(fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 64))
    finally:
        for fd in received:
            os.close(fd)
        if len(moved) != len(received):
            for fd in moved:
                os.close(fd)
    installed = []
    try:
        for target, fd in zip(layout.values(), moved, strict=True):
            os.dup2(fd, target, inheritable=False)
            installed.append(target)
        require(fd_numbers() - set(moved) == before | set(layout.values()), 'HOST_DESCRIPTOR_ALLOWLIST_CHANGED')
    except BaseException:
        for fd in installed:
            os.close(fd)
        raise
    finally:
        for fd in moved:
            os.close(fd)


class RoleControl:
    """A child talks only to its original root parent over the inherited link."""

    def __init__(self, parent_pid):
        self._lock = RLock()
        self.link = ControlLink(socket.socket(fileno=CONTROL_FD), (parent_pid, 0, 0), SUPERVISOR_PIDFD)
        self.launch_sha256 = None

    def request(self, kind, body, deadline):
        with self._lock:
            cut = min(deadline, boottime_ns() + 1_000_000_000)
            self.link.send(kind, {'launch_sha256': self.launch_sha256, 'request': body}, cut)
            _, reply, _ = self.link.receive(cut, kind=kind)
            fields(reply, ('launch_sha256', 'response'))
            require(reply['launch_sha256'] == self.launch_sha256, 'HOST_CONTROL_LAUNCH_CHANGED')
            return reply['response']

    def check(self, deadline):
        require(self.request('check', {}, deadline) == {}, 'HOST_LAUNCH_REVOKED')

    def close(self):
        with self._lock:
            self.link.close()


class ObservedPeer:
    """Unix peer credentials and pidfd locally, protected /proc inspection by the parent."""

    def __init__(self, pin, pidfd, observer, expiry):
        self.pin, self.pidfd, self._observer, self._expiry = pin, pidfd, observer, expiry
        _check_pidfd(pidfd, pin.peer.pid)

    def check(self):
        try:
            _check_pidfd(self.pidfd, self.pin.peer.pid)
        except OSError:
            raise PlatformHeld('PEER_EXITED') from None

    def observe(self, deadline):
        self._observer.check(min(self._expiry, deadline))
