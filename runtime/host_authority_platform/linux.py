"""Linux reads for a supervisor's candidate process and descriptor pins."""

from dataclasses import asdict, dataclass
import hashlib
import os
import re
import select
import stat
import time

from . import PlatformHeld
from .wire import digest, hex_id, require, uint


NAMESPACES = ('ns/pid', 'ns/mnt', 'ns/user')
_BOOT_ID = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
_READ_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
_MAX_EXE_BYTES = 64 * 1024 * 1024
_POLL_FAILURE = select.POLLERR | select.POLLHUP | select.POLLNVAL


@dataclass(frozen=True, slots=True)
class FileIdentity:
    device: int
    inode: int

    def __post_init__(self):
        require(uint(self.device) and uint(self.inode, 1), 'FILE_IDENTITY_DENIED')

    @classmethod
    def from_stat(cls, info):
        return cls(info.st_dev, info.st_ino)


@dataclass(frozen=True, slots=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int

    def __post_init__(self):
        require(uint(self.pid, 1, (1 << 31) - 1) and uint(self.uid, 1, (1 << 32) - 2)
                and uint(self.gid, 1, (1 << 32) - 2), 'PEER_CREDENTIALS_DENIED')


@dataclass(frozen=True, slots=True, repr=False)
class ProcessPin:
    peer: PeerCredentials
    boot: str
    start_ticks: int
    launch_generation: int
    namespaces: tuple[FileIdentity, ...]
    executable: FileIdentity
    executable_sha256: str
    security_label: str
    cgroup: str

    def __post_init__(self):
        require(type(self.peer) is PeerCredentials and type(self.boot) is str and _BOOT_ID.fullmatch(self.boot)
                and uint(self.start_ticks, 1) and uint(self.launch_generation, 1)
                and type(self.namespaces) is tuple and len(self.namespaces) == len(NAMESPACES)
                and all(type(value) is FileIdentity for value in self.namespaces)
                and type(self.executable) is FileIdentity and hex_id(self.executable_sha256)
                and all(type(value) is str and 0 < len(value) <= 512 and value.isprintable()
                        for value in (self.security_label, self.cgroup))
                and self.cgroup.startswith('/'), 'PROCESS_PIN_DENIED')

    @property
    def instance_sha256(self):
        return digest(['aioa.platform.process.v1', asdict(self)])


def boottime_ns():
    try:
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        raise PlatformHeld('BOOTTIME_UNAVAILABLE') from None


def inherited_fd(fd):
    require(uint(fd, 3, (1 << 31) - 1), 'INHERITED_DESCRIPTOR_DENIED')
    try:
        require(os.get_inheritable(fd) is False, 'DESCRIPTOR_CLOEXEC_REQUIRED')
        return os.fstat(fd)
    except OSError:
        raise PlatformHeld('INHERITED_DESCRIPTOR_UNAVAILABLE') from None


def wait_fd(fd, events, deadline_ns):
    """One short wait. The owning channel rechecks STOP and identity after it."""
    remaining = deadline_ns - boottime_ns()
    require(remaining > 0, 'PLATFORM_DEADLINE')
    poll = select.poll()
    poll.register(fd, events)
    ready = poll.poll(min(50, (remaining + 999_999) // 1_000_000))
    require(not any(flags & _POLL_FAILURE for _, flags in ready), 'DESCRIPTOR_LOST')


def _read_at(directory, name, limit):
    fd = os.open(name, _READ_FLAGS, dir_fd=directory)
    try:
        result = bytearray()
        while chunk := os.read(fd, limit + 1 - len(result)):
            result.extend(chunk)
            require(len(result) <= limit, 'PROC_OBSERVATION_TOO_LARGE')
        return bytes(result)
    finally:
        os.close(fd)


def boot_id():
    current = _read_at(None, '/proc/sys/kernel/random/boot_id', 64).decode('ascii').strip()
    require(_BOOT_ID.fullmatch(current), 'BOOT_ID_UNAVAILABLE')
    return current


def _check_pidfd(fd, pid):
    inherited_fd(fd)
    require(os.readlink(f'/proc/self/fd/{fd}') == 'anon_inode:[pidfd]', 'PIDFD_REQUIRED')
    info = _read_at(None, f'/proc/self/fdinfo/{fd}', 4096)
    require(re.findall(rb'^Pid:[ \t]+([0-9]+)$', info, re.MULTILINE) == [str(pid).encode()],
            'PIDFD_PROCESS_CHANGED')
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    require(not poll.poll(0), 'PEER_EXITED')


def _start_ticks(raw, pid):
    head, sep, body = raw.rpartition(b') ')
    require(sep and head.startswith(f'{pid} ('.encode()), 'PROC_STAT_DENIED')
    fields = body.split()
    require(len(fields) >= 20 and fields[0] not in (b'Z', b'X', b'x') and fields[19].isdigit(), 'PROC_STAT_DENIED')
    result = int(fields[19])
    require(uint(result, 1), 'PROC_STAT_DENIED')
    return result


def _require_credentials(status, peer):
    for name, value in ((b'Uid', peer.uid), (b'Gid', peer.gid)):
        rows = re.findall(rb'^' + name + rb':[ \t]+([^\n]+)$', status, re.MULTILINE)
        require(len(rows) == 1 and rows[0].split() == [str(value).encode()] * 4, 'PROCESS_CREDENTIALS_CHANGED')


def _identity_at(directory, name):
    # These are fixed kernel namespace links below an opened proc PID directory.
    return FileIdentity.from_stat(os.stat(name, dir_fd=directory))


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _exe_at(directory, hash_image):
    # The kernel's fixed exe link addresses the process image, including a replaced pathname.
    info = os.stat('exe', dir_fd=directory)
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= _MAX_EXE_BYTES, 'EXECUTABLE_IDENTITY_DENIED')
    sha = None
    if hash_image:
        fd = os.open('exe', os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory)
        try:
            require(_stamp(os.fstat(fd)) == _stamp(info), 'EXECUTABLE_CHANGED')
            hasher = hashlib.sha256()
            total = 0
            while chunk := os.read(fd, min(65_536, info.st_size + 1 - total)):
                total += len(chunk)
                require(total <= info.st_size, 'EXECUTABLE_CHANGED')
                hasher.update(chunk)
            require(total == info.st_size and _stamp(os.fstat(fd)) == _stamp(info)
                    and _stamp(os.stat('exe', dir_fd=directory)) == _stamp(info), 'EXECUTABLE_CHANGED')
            sha = hasher.hexdigest()
        finally:
            os.close(fd)
    return FileIdentity.from_stat(info), _stamp(info), sha


def _observe(pin, pidfd, hash_image):
    pid = pin.peer.pid
    try:
        _check_pidfd(pidfd, pid)
        require(boot_id() == pin.boot, 'PROCESS_BOOT_CHANGED')
        directory = os.open(f'/proc/{pid}', _READ_FLAGS | os.O_DIRECTORY)
        try:
            require(_start_ticks(_read_at(directory, 'stat', 4096), pid) == pin.start_ticks, 'PROCESS_RESTARTED')
            _require_credentials(_read_at(directory, 'status', 16_384), pin.peer)
            require(tuple(_identity_at(directory, name) for name in NAMESPACES) == pin.namespaces,
                    'PROCESS_NAMESPACE_CHANGED')
            require(_read_at(directory, 'attr/current', 1024).decode().removesuffix('\n') == pin.security_label,
                    'PROCESS_LABEL_CHANGED')
            require(_read_at(directory, 'cgroup', 4096).decode().splitlines() == ['0::' + pin.cgroup],
                    'PROCESS_CGROUP_CHANGED')
            exe, stamp, sha = _exe_at(directory, hash_image)
            require(exe == pin.executable and (not hash_image or sha == pin.executable_sha256), 'EXECUTABLE_CHANGED')
            require(_start_ticks(_read_at(directory, 'stat', 4096), pid) == pin.start_ticks, 'PROCESS_RESTARTED')
        finally:
            os.close(directory)
        _check_pidfd(pidfd, pid)
        require(boot_id() == pin.boot, 'PROCESS_BOOT_CHANGED')
        return stamp
    except PlatformHeld:
        raise
    except (OSError, ValueError, OverflowError):
        raise PlatformHeld('PROCESS_OBSERVATION_UNAVAILABLE') from None


@dataclass(frozen=True, slots=True, repr=False)
class ProcessHandle:
    pin: ProcessPin
    pidfd: int
    executable_stamp: tuple[int, ...]

    def check(self):
        require(_observe(self.pin, self.pidfd, False) == self.executable_stamp, 'EXECUTABLE_CHANGED')


def pin_process(pin, pidfd):
    require(type(pin) is ProcessPin, 'PROCESS_PIN_DENIED')
    return ProcessHandle(pin, pidfd, _observe(pin, pidfd, True))
