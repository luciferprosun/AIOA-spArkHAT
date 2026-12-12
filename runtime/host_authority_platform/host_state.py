"""Root-managed launch publication and continuous physical-session checks."""

import ctypes
import fcntl
import os
import secrets
import stat
import struct
import time

from . import PlatformHeld
from .console import SessionPin, _check_terminal, observe_local_session
from .launch_contract import ETC, HOST, RUN, VT
from .linux import FileIdentity, boot_id, boottime_ns, pin_process
from .supervisor import _process_pin, _root_bytes, _root_directory, _root_json, _stamp
from .wire import canonical_bytes, digest, require


_RENAME_NOREPLACE = 1
_LIBC = ctypes.CDLL(None, use_errno=True)
_VT_GETSTATE = 0x5603
_TIOCGEXCL = 0x80045440
_PASSWD = ETC.parent / 'passwd'


def _noreplace(directory, source, target):
    if _LIBC.renameat2(ctypes.c_int(directory), ctypes.c_char_p(os.fsencode(source)), ctypes.c_int(directory),
                       ctypes.c_char_p(os.fsencode(target)), ctypes.c_uint(_RENAME_NOREPLACE)) != 0:
        raise OSError(ctypes.get_errno(), 'renameat2')


class Publication:
    """Own only the files this invocation publishes in the dedicated runtime directory."""

    def __init__(self):
        self.directory = _root_directory(RUN)
        self.records = {}
        self.revoked = False
        try:
            fcntl.flock(self.directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(self.directory)
            require(info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o755
                    and not set(os.listdir(self.directory)).intersection(
                        {'attempt.json', 'launch.json', 'active.json', 'core-readiness.json', 'pending-go.json',
                         'auth-result.json', 'stop.json',
                         'review.json', 'effective-workspace.json', 'token-meter.json', 'settlement-contract.json',
                         'billing-evidence.json', 'owner-readiness.json'}), 'HOST_RUNTIME_DIRECTORY_DIRTY')
        except BaseException:
            os.close(self.directory)
            raise

    def publish(self, name, value):
        require(not self.revoked and name in ('attempt.json', 'launch.json', 'active.json', 'core-readiness.json',
                                              'pending-go.json', 'auth-result.json')
                and name not in self.records, 'HOST_PUBLICATION_ALREADY_USED')
        temp = '.launch-' + secrets.token_hex(16)
        fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, 0o400,
                     dir_fd=self.directory)
        try:
            with os.fdopen(fd, 'wb') as stream:
                # The roles and the policy verifier receive no directory write permission.
                os.fchmod(stream.fileno(), 0o400 if name == 'core-readiness.json' else 0o444)
                stream.write(canonical_bytes(value))
                stream.flush()
                os.fsync(stream.fileno())
                _noreplace(self.directory, temp, name)
                self.records[name] = (_stamp(os.fstat(stream.fileno())), digest(value))
            os.fsync(self.directory)
        except BaseException:
            try:
                os.unlink(temp, dir_fd=self.directory)
            except FileNotFoundError:
                pass
            raise

    def check(self):
        check_dir = _root_directory(RUN)
        try:
            require(os.path.samestat(os.fstat(check_dir), os.fstat(self.directory)) and not self.revoked,
                    'HOST_LAUNCH_REVOKED')
        finally:
            os.close(check_dir)
        for name, (stamp, sha) in self.records.items():
            path = RUN / name
            require(_stamp(path.lstat()) == stamp and digest(_root_json(path)) == sha, 'HOST_PUBLICATION_CHANGED')
        if os.path.lexists(RUN / 'stop.json'):
            raise PlatformHeld('HOST_STOP_REQUESTED')

    def revoke(self):
        self.revoked = True
        changed = False
        for name in ('active.json', 'pending-go.json', 'auth-result.json', 'core-readiness.json', 'launch.json'):
            if name in self.records:
                stamp, _ = self.records.pop(name)
                try:
                    info = os.stat(name, dir_fd=self.directory, follow_symlinks=False)
                    if _stamp(info) == stamp:
                        os.unlink(name, dir_fd=self.directory)
                        changed = True
                except FileNotFoundError:
                    pass
        if changed:
            os.fsync(self.directory)

    def close(self):
        try:
            self.revoke()
        finally:
            os.close(self.directory)


class HostSeat:
    """Supplement external seat custody with current kernel, logind and account checks."""

    def __init__(self, enrollment, activation, stack, namespaces):
        pin = _process_pin(enrollment['human']['process'])
        data = enrollment['session']
        self.session = SessionPin(**{**data, 'metadata_identity': FileIdentity(**data['metadata_identity'])})
        require(pin.boot == activation['boot'] and pin.namespaces[0] == namespaces[0]
                and pin.namespaces[2] == namespaces[2], 'HOST_HUMAN_SUBJECT_CHANGED')
        fd = os.pidfd_open(pin.peer.pid, 0)
        stack.callback(os.close, fd)
        self.subject = pin_process(pin, fd)
        self.identity = FileIdentity(**enrollment['terminal'])
        self.boot, self.expires_ns = activation['boot'], activation['expires_ns']
        self._lease = {'schema': 'aioa.direct-chat.seat-lease.v1', 'boot': self.boot,
                       'session_sha256': enrollment['console_session_sha256'],
                       'account_sha256': enrollment['account_sha256'],
                       'exclusive_physical_vt_sha256': enrollment['exclusive_physical_vt_sha256'],
                       'subject_instance_sha256': pin.instance_sha256, 'expires_ns': self.expires_ns}
        lease = HOST / 'seat-lease.json'
        require(_root_json(lease, 4096) == self._lease, 'HOST_EXCLUSIVE_SEAT_LEASE_REQUIRED')
        self._lease_stamp = _stamp(lease.lstat())
        account = enrollment['human']
        self._passwd_stamp = _stamp(_PASSWD.lstat())
        rows = [line.split(':') for line in _root_bytes(_PASSWD, 131072).decode('utf-8').splitlines()]
        matching = [row for row in rows if len(row) == 7 and (row[0] == account['user'] or row[2] == str(account['uid']))]
        require(len(matching) == 1 and matching[0][0] == account['user']
                and matching[0][2:4] == [str(account['uid']), str(account['gid'])], 'HOST_HUMAN_ACCOUNT_CHANGED')
        self._suspend_delta = boottime_ns() - time.monotonic_ns()
        flags = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        self._state_fd = os.open('/dev/tty0', flags | os.O_RDONLY)
        stack.callback(os.close, self._state_fd)
        state_device = os.fstat(self._state_fd)
        require(stat.S_ISCHR(state_device.st_mode) and (os.major(state_device.st_rdev), os.minor(state_device.st_rdev))
                == (4, 0), 'HOST_VT_CONTROL_CHANGED')
        self.terminal = os.open(f'/dev/tty{VT}', flags | os.O_RDWR)
        stack.callback(os.close, self.terminal)
        self.check()

    def check(self):
        require(boot_id() == self.boot and boottime_ns() < self.expires_ns
                and abs(boottime_ns() - time.monotonic_ns() - self._suspend_delta) < 10_000_000,
                'HOST_BOOT_OR_SUSPEND_CHANGED')
        lease = HOST / 'seat-lease.json'
        require(_stamp(lease.lstat()) == self._lease_stamp and _root_json(lease, 4096) == self._lease
                and _stamp(_PASSWD.lstat()) == self._passwd_stamp, 'HOST_SEAT_OR_ACCOUNT_REVOKED')
        self.subject.check()
        observe_local_session(self.session, self.subject.pin)
        _check_terminal(self.terminal, self.identity, VT)
        vt = struct.unpack('=HHH', fcntl.ioctl(self._state_fd, _VT_GETSTATE, bytes(6)))[0]
        exclusive, = struct.unpack('=I', fcntl.ioctl(self.terminal, _TIOCGEXCL, bytes(4)))
        require(vt == VT and exclusive == 1, 'HOST_PHYSICAL_VT_LOST')
