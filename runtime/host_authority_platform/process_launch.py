"""Linux exec boundary and privileged inspection for the fixed role set."""

import ctypes
import fcntl
import hashlib
import os
import re
import signal
import stat

from .launch_channel import fd_numbers
from .launch_contract import CONTROL_FD, ENTRY_FDS, ENV, IMAGE, PYTHON, SUPERVISOR_PIDFD, UNIT_CGROUP
from .linux import (NAMESPACES, FileIdentity, PeerCredentials, ProcessPin, _identity_at, _read_at, _start_ticks,
                    pin_process)
from .wire import require


_PROC = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
_LIBC = ctypes.CDLL(None, use_errno=True)
_PR_SET_DUMPABLE, _PR_SET_PDEATHSIG = 4, 1
_PR_CAPBSET_DROP, _PR_SET_NO_NEW_PRIVS, _PR_SET_SECCOMP = 24, 38, 22
_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL = 47, 4
_AUDIT_ARCH_X86_64 = 0xc000003e
# Linux nsfs UAPI USER_NS_INIT_INO and PID_NS_INIT_INO.
_INITIAL_USER_INODE, _INITIAL_PID_INODE = 0xeffffffd, 0xeffffffc
_CAPS = (b'CapInh', b'CapPrm', b'CapEff', b'CapBnd', b'CapAmb')


def _prctl(option, arg=0, third=0):
    if _LIBC.prctl(ctypes.c_int(option), ctypes.c_ulong(arg), ctypes.c_ulong(third),
                  ctypes.c_ulong(0), ctypes.c_ulong(0)) == -1:
        raise OSError(ctypes.get_errno(), 'prctl')


def _status_fields(raw):
    return dict(line.split(b':', 1) for line in raw.splitlines() if b':' in line)


def parent_filter_count():
    return int(_status_fields(_read_at(None, '/proc/self/status', 32768))[b'Seccomp_filters'])


def check_role_hardening(pid, parent_filters):
    status = _status_fields(_read_at(None, f'/proc/{pid}/status', 32768))
    require(all(int(status[name], 16) == 0 for name in _CAPS)
            and status[b'Groups'].strip() == b'' and status[b'NoNewPrivs'].strip() == b'1'
            and status[b'Seccomp'].strip() == b'2' and int(status[b'Seccomp_filters']) == parent_filters + 1,
            'HOST_ROLE_PRIVILEGES_CHANGED')


def _role_filter(role):
    # Classic BPF over struct seccomp_data. Permit thread clones, keep all
    # roles in their exec image, and keep the broker and console off the network.
    kill, allow, denied, enosys = 0x80000000, 0x7fff0000, 0x00050001, 0x00050026
    load, equal, greater_equal, test_bits, ret = 0x20, 0x15, 0x35, 0x45, 0x06
    code = [(load, 0, 0, 4), (equal, 1, 0, _AUDIT_ARCH_X86_64), (ret, 0, 0, kill),
            (load, 0, 0, 0), (greater_equal, 0, 1, 0x40000000), (ret, 0, 0, kill)]
    denied_calls = (57, 58, 59, 101, 272, 308, 310, 311, 322, 438)
    if role != 'core':
        denied_calls += (41, 53)
    for syscall in denied_calls:
        code.extend(((equal, 0, 1, syscall), (ret, 0, 0, denied)))
    code.extend(((equal, 0, 1, 435), (ret, 0, 0, enosys),  # glibc's clone fallback
                 (equal, 0, 3, 56), (load, 0, 0, 16),
                 (test_bits, 1, 0, 0x10000), (ret, 0, 0, denied), (ret, 0, 0, allow)))
    return code


class _Instruction(ctypes.Structure):
    _fields_ = [('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte), ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint)]


class _Program(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ushort), ('code', ctypes.POINTER(_Instruction))]


def confine_role(role):
    require(os.uname().machine == 'x86_64' and len(os.listdir('/proc/self/task')) == 1, 'HOST_ROLE_PLATFORM_DENIED')
    _prctl(_PR_SET_DUMPABLE, 0)
    code = _role_filter(role)
    instructions = (_Instruction * len(code))(*(_Instruction(*row) for row in code))
    program = _Program(len(code), instructions)
    _prctl(_PR_SET_SECCOMP, 2, ctypes.addressof(program))


def process_start(pid):
    return _start_ticks(_read_at(None, f'/proc/{pid}/stat', 4096), pid)


def initial_namespaces(*, supervisor=False):
    require(_read_at(None, '/proc/self/uid_map', 128).split() == [b'0', b'0', b'4294967295']
            and _read_at(None, '/proc/self/gid_map', 128).split() == [b'0', b'0', b'4294967295'],
            'HOST_INITIAL_USER_NAMESPACE_REQUIRED')
    identities = tuple(_identity_at(None, '/proc/self/' + name) for name in NAMESPACES)
    require((identities[0].inode, identities[2].inode) == (_INITIAL_PID_INODE, _INITIAL_USER_INODE),
            'HOST_INITIAL_USER_NAMESPACE_REQUIRED')
    if supervisor:
        require(identities[0] == _identity_at(None, '/proc/1/ns/pid')
                and identities[2] == _identity_at(None, '/proc/1/ns/user'), 'HOST_INITIAL_USER_NAMESPACE_REQUIRED')
    return identities


def supervisor_profile(enrollment):
    require(os.getresuid() == os.getresgid() == (0, 0, 0) and os.uname().machine == 'x86_64'
            and _read_at(None, '/proc/self/cgroup', 4096).decode().splitlines() == ['0::' + UNIT_CGROUP]
            and _read_at(None, '/proc/self/attr/current', 1024).decode().removesuffix('\n')
            == enrollment['supervisor_label'], 'HOST_ROOT_SUPERVISOR_REQUIRED')


def open_exec(enrollment):
    from .supervisor import _root_directory, _stamp

    directory = _root_directory(PYTHON.parent)
    try:
        fd = os.open(PYTHON.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022
                and 0 < info.st_size <= 64 * 1024 * 1024, 'HOST_PYTHON_IMAGE_DENIED')
        with os.fdopen(os.dup(fd), 'rb') as stream:
            found = hashlib.file_digest(stream, 'sha256').hexdigest()
        require(found == enrollment['python_sha256'] and _stamp(os.fstat(fd)) == _stamp(info)
                and _stamp(PYTHON.lstat()) == _stamp(info), 'HOST_PYTHON_IMAGE_CHANGED')
        return fd, FileIdentity.from_stat(info)
    except BaseException:
        os.close(fd)
        raise


def _role_exec(role, ids, exec_fd, control, supervisor_pidfd, null_fd, parent):
    try:
        moved = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 64) for fd in (null_fd, control, supervisor_pidfd, exec_fd)]
        for target in range(3):
            os.dup2(moved[0], target, inheritable=True)
        os.dup2(moved[1], CONTROL_FD, inheritable=True)
        os.dup2(moved[2], SUPERVISOR_PIDFD, inheritable=True)
        for fd in fd_numbers() - ENTRY_FDS - {moved[3]}:
            os.close(fd)
        _prctl(_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_CLEAR_ALL)
        cap_last = int(_read_at(None, '/proc/sys/kernel/cap_last_cap', 32))
        require(0 < cap_last < 64, 'HOST_CAPABILITY_PROFILE_UNKNOWN')
        for cap in range(cap_last + 1):
            _prctl(_PR_CAPBSET_DROP, cap)
        _prctl(_PR_SET_NO_NEW_PRIVS, 1)
        os.setgroups([])
        os.setresgid(*([ids['gid']] * 3))
        os.setresuid(*([ids['uid']] * 3))
        _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)
        require(os.getppid() == parent and os.getresuid() == (ids['uid'],) * 3
                and os.getresgid() == (ids['gid'],) * 3 and not os.getgroups(), 'HOST_ROLE_DROP_FAILED')
        argv = (str(PYTHON), '-I', '-S', '-B', str(IMAGE / 'direct-chat-role.py'), role)
        os.execve(moved[3], argv, ENV)
    finally:
        os._exit(78)


def fork_role(role, ids, exec_fd, control, supervisor_pidfd, null_fd):
    parent = os.getpid()
    pid = os.fork()
    if pid == 0:
        _role_exec(role, ids, exec_fd, control, supervisor_pidfd, null_fd, parent)
    return pid


def pin_role(pid, pidfd, start, ids, boot, generation, namespaces, exe, sha, filters):
    pin = ProcessPin(PeerCredentials(pid, ids['uid'], ids['gid']), boot, start, generation,
                     namespaces, exe, sha, ids['label'], UNIT_CGROUP)
    handle = pin_process(pin, pidfd)
    check_role_hardening(pid, filters)
    return handle


def observed_fds(pid):
    return {fd: os.stat(f'/proc/{pid}/fd/{fd}') for fd in fd_numbers(pid)}


def observed_info(pid, fd):
    return _read_at(None, f'/proc/{pid}/fdinfo/{fd}', 4096)


def verify_pidfd(raw, pid):
    require(re.findall(rb'^Pid:[ \t]+([0-9]+)$', raw, re.MULTILINE) == [str(pid).encode()],
            'HOST_DESCRIPTOR_PIDFD_CHANGED')


def terminate_children(children, *, grace=32):
    """Reap only forked children. The pidfd prevents signaling a recycled PID."""
    import time

    alive = dict(children)
    for pid, fd in alive.items():
        try:
            signal.pidfd_send_signal(fd, signal.SIGTERM) if fd is not None else os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + grace
    while alive:
        for pid in tuple(alive):
            try:
                exited, _ = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                exited = pid
            if exited:
                alive.pop(pid)
        if not alive or time.monotonic() >= deadline:
            break
        time.sleep(0.02)
    for pid, fd in alive.items():
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL) if fd is not None else os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    # An uninterruptible child is fenced by the removed marker and closed
    # links. Do not block the supervisor indefinitely waiting for its reap.
    deadline = time.monotonic() + 1
    while alive and time.monotonic() < deadline:
        for pid in tuple(alive):
            try:
                if os.waitpid(pid, os.WNOHANG)[0]:
                    alive.pop(pid)
            except ChildProcessError:
                alive.pop(pid)
        if alive:
            time.sleep(0.02)
    return not alive
