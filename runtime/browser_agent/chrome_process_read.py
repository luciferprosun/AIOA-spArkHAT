"""Owned Chrome process for networkless local document renders and UI fixtures.

Live public navigation remains blocked. The document worker receives one broker
response over a read-only mount. It runs in private Linux namespaces with no
owner home, credentials or host network mounted.
"""
from contextlib import ExitStack
from datetime import datetime, timezone
import errno
import fcntl
from functools import partial
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import select
import selectors
import signal
import socket
import stat
import struct
import subprocess
import threading
import time

from runtime.providers.exact import CancellationToken
from . import agent_preview_worker
from .chrome_read_adapter import BrowserReadError

ROOT = Path(__file__).resolve().parents[2]


def require(value, code='CHROME_FIXTURE_DENIED'):
    if not value: raise BrowserReadError(code)


def run_bounded(argv, cancel, timeout, *, max_bytes=2097152, pass_fds=(), hard_deadline=None):
    if type(cancel) is ChromiumLifecycle:
        require(hard_deadline is not None and argv[0] == '/usr/bin/bwrap', 'CHROME_LOCAL_LAUNCH_UNKNOWN')
        deadline = min(hard_deadline, time.monotonic() + timeout)
        return _run_isolated_chromium(argv, cancel, deadline, max_bytes, pass_fds)
    require(type(cancel) is CancellationToken and not cancel.cancelled, 'BROWSER_STOPPED')
    process = _launch_process(argv, subprocess.DEVNULL, pass_fds)
    try:
        raw, stderr = _collect_output(process, cancel, time.monotonic() + timeout, max_bytes)
    finally:
        # Clean descendants even if the leader has exited. It is not reaped
        # until after signalling, so this PGID cannot be reused in the meantime.
        for sig in (signal.SIGTERM,signal.SIGKILL):
            try:os.killpg(process.pid,sig)
            except ProcessLookupError:pass
            if sig==signal.SIGTERM:time.sleep(.02)
        process.wait(timeout=1)
        process.stdout.close();process.stderr.close()
    return process.returncode, raw, stderr


def _launch_process(argv, stdin, pass_fds):
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        stdin=stdin, close_fds=True, pass_fds=pass_fds, start_new_session=True,
        env={'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8', 'PYTHONDONTWRITEBYTECODE':'1'})


def _collect_output(process, cancel, deadline, max_bytes):
    buffers = [bytearray(), bytearray()]
    with selectors.DefaultSelector() as selector:
        for number, pipe in enumerate((process.stdout, process.stderr)):
            selector.register(pipe, selectors.EVENT_READ, number)
        while True:
            require(not cancel.cancelled, 'BROWSER_STOPPED')
            require(time.monotonic() < deadline, 'BROWSER_TIMEOUT_UNKNOWN')
            if type(cancel) is ChromiumLifecycle and cancel._owner_grant is not None:
                cancel._owner_grant.check_resources()
            # Keep ownership of the leader until cleanup. Pipe EOF proves no
            # more output and gives no information about process termination.
            exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if not selector.get_map():
                if exited is not None:
                    return bytes(buffers[0]), bytes(buffers[1])
                time.sleep(.01)
                continue
            for key, _ in selector.select(.02):
                data = os.read(key.fileobj.fileno(), 16384)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                buffers[key.data].extend(data)
                require(sum(map(len, buffers)) <= max_bytes, 'BROWSER_OUTPUT_LIMIT_UNKNOWN')


class ChromiumLifecycle:
    """One Core invocation, with STOP linearized against both launch gates."""

    def __init__(self, parent_cancel=None, *, owner_grant=None):
        self._owner_grant = owner_grant
        self._lock = threading.Lock()
        self._stopped = threading.Event()
        self._parent_cancel = parent_cancel
        self.cleanup = 'NOT_LAUNCHED'
        self.proof = {}

    @property
    def cancelled(self):
        return self._stopped.is_set() or bool(self._parent_cancel and self._parent_cancel.cancelled)

    def cancel(self):
        with self._lock:
            self._stopped.set()

    def authorize_launch(self, deadline):
        if self._owner_grant is not None:
            self._owner_grant.check()
        with self._lock:
            require(not self.cancelled, 'BROWSER_STOPPED')
            require(time.monotonic() < deadline, 'BROWSER_TIMEOUT_UNKNOWN')
            require(self.cleanup == 'NOT_LAUNCHED', 'CHROME_LOCAL_LAUNCH_UNKNOWN')
            self.cleanup = 'UNKNOWN'

    def release(self, gate, deadline):
        if self._owner_grant is not None:
            with self._owner_grant.fence:
                self._owner_grant.check()
                self._release(gate, deadline)
        else:
            self._release(gate, deadline)

    def _release(self, gate, deadline):
        with self._lock:
            require(not self.cancelled, 'BROWSER_STOPPED')
            require(time.monotonic() < deadline, 'BROWSER_TIMEOUT_UNKNOWN')
            require(self.cleanup == 'UNKNOWN' and not self.proof['command_released'],
                    'CHROME_LOCAL_LAUNCH_UNKNOWN')
            require(gate.write(b'\x01') == 1, 'CHROME_LOCAL_LAUNCH_UNKNOWN')
            self.proof['command_released'] = True


_CHROME_ENTRY = (
    'import os, sys\n'
    'if os.read(0, 1) != b"\\x01": os._exit(125)\n'
    'fd = os.open("/dev/null", os.O_RDONLY)\n'
    'os.dup2(fd, 0)\n'
    'os.close(fd)\n'
    'os.execv(sys.argv[1], sys.argv[1:])\n'
)

_LAB_ENTRY = (
    'import os, sys\n'
    'if os.read(0, 1) != b"\\x01": os._exit(125)\n'
    'os.execv(sys.argv[1], sys.argv[1:])\n'
)


def _pipe(stack):
    read_fd, write_fd = os.pipe()
    return (stack.enter_context(os.fdopen(read_fd, 'rb', buffering=0)),
            stack.enter_context(os.fdopen(write_fd, 'wb', buffering=0)))


def _launcher_info(stream, deadline, cancel):
    raw = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        require(not cancel.cancelled, 'BROWSER_STOPPED')
        require(remaining > 0, 'BROWSER_TIMEOUT_UNKNOWN')
        if not select.select([stream], [], [], min(.02, remaining))[0]:
            continue
        chunk = os.read(stream.fileno(), 2048)
        if not chunk:
            break
        raw.extend(chunk)
        require(len(raw) <= 2048, 'CHROME_NAMESPACE_IDENTITY_UNKNOWN')
    if not raw:
        return None

    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError('duplicate launcher metadata')
        return values

    try:
        info = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise BrowserReadError('CHROME_NAMESPACE_IDENTITY_UNKNOWN') from None
    require(type(info) is dict, 'CHROME_NAMESPACE_IDENTITY_UNKNOWN')
    return info


_IDENTITY_ERROR = 'CHROME_NAMESPACE_IDENTITY_UNKNOWN'


def _proc_ids(raw, key):
    """Read one complete numeric procfs field, never a partial or duplicate row."""
    prefix = key + b':'
    rows = [line[len(prefix):] for line in raw.splitlines() if line.startswith(prefix)]
    require(len(rows) == 1 and re.fullmatch(rb'[ \t]+[0-9]+(?:[ \t]+[0-9]+)*[ \t]*', rows[0]),
            _IDENTITY_ERROR)
    return rows[0].split()


def _namespace_identity(process, info, pidfd, *, new_session=False):
    """Pin bwrap's PID 1 on a specific side of its setsid(), never either group."""
    child = info.get('child-pid')
    require(type(child) is int and child > 1 and child != process.pid, _IDENTITY_ERROR)
    proc = Path('/proc') / str(child)
    expected_group = child if new_session else process.pid
    try:
        # A pidfd stays bound even if a numeric PID is subsequently recycled.
        # Check liveness on *both* sides of the procfs reads.
        require(not select.select([pidfd], [], [], 0)[0]
                and os.readlink(f'/proc/self/fd/{pidfd}') == 'anon_inode:[pidfd]', _IDENTITY_ERROR)
        status = (proc / 'status').read_bytes()
        pinned = Path(f'/proc/self/fdinfo/{pidfd}').read_bytes()

        pid = str(child).encode('ascii')
        group = [str(expected_group).encode('ascii'), b'1' if new_session else b'0']
        require(_proc_ids(status, b'PPid') == [str(process.pid).encode('ascii')]
                and _proc_ids(status, b'Pid') == _proc_ids(pinned, b'Pid') == [pid]
                and _proc_ids(status, b'NSpid') == _proc_ids(pinned, b'NSpid') == [pid, b'1']
                and _proc_ids(status, b'NSpgid') == _proc_ids(status, b'NSsid') == group
                and os.path.samefile(proc / 'exe', '/usr/bin/bwrap')
                and os.path.samefile(f'/proc/{process.pid}/exe', '/usr/bin/bwrap')
                and os.getpgid(process.pid) == os.getsid(process.pid) == process.pid
                and os.getpgid(child) == os.getsid(child) == expected_group, _IDENTITY_ERROR)
        # H2 independently pins the mount at its signed barrier. The document
        # launcher also requires the reported mount after setsid.
        for kind in (('pid', 'net', 'mnt') if new_session else ('pid', 'net')):
            identity = info.get(kind + '-namespace')
            require(type(identity) is int and identity > 0
                    and os.readlink(proc / 'ns' / kind) == f'{kind}:[{identity}]'
                    and os.stat(f'/proc/self/ns/{kind}').st_ino != identity, _IDENTITY_ERROR)
        require(not select.select([pidfd], [], [], 0)[0], _IDENTITY_ERROR)
    except (OSError, ValueError):
        raise BrowserReadError(_IDENTITY_ERROR) from None


def _start_session(process, metadata, initfd, hold, cancel, deadline):
    """Allow only bwrap setup. The entry script still blocks on a separate pipe."""
    child = metadata['child-pid']
    require(not cancel.cancelled, 'BROWSER_STOPPED')
    require(time.monotonic() < deadline, 'BROWSER_TIMEOUT_UNKNOWN')
    require(hold.write(b'A') == 1, _IDENTITY_ERROR)
    hold.close()
    # --info-fd precedes --new-session. A fixed delay or accepting either PGID
    # would make admission depend on which process the scheduler ran first.
    while True:
        require(not cancel.cancelled, 'BROWSER_STOPPED')
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'BROWSER_TIMEOUT_UNKNOWN')
        try:
            sid = os.getsid(child)
            if sid == child:
                break
            require(sid == process.pid and not select.select(
                [initfd], [], [], min(.005, remaining))[0], _IDENTITY_ERROR)
        except OSError:
            raise BrowserReadError(_IDENTITY_ERROR) from None
    _namespace_identity(process, metadata, initfd, new_session=True)


def _group_empty(pgid, deadline):
    # pidfd readability can precede the kernel removing the last group member.
    # This is observation only. Never signal a numeric group after wait().
    while True:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(.005, remaining))


def _cleanup_chromium(process, initfd, proof):
    # PID-namespace init exit requires the kernel to kill and reap namespace
    # members, including descendants that started another process group.
    deadline = time.monotonic() + 1
    if initfd is not None:
        try:
            # Once the command exited, allow the namespace reaper to finish
            # normally. STOP and unfinished commands retain immediate cleanup.
            grace = .1 if proof.get('output_complete') else 0
            if not select.select([initfd], [], [], grace)[0]:
                try:
                    signal.pidfd_send_signal(initfd, signal.SIGKILL)
                    proof['init_signal'] = 'SIGKILL_DELIVERED'
                except ProcessLookupError:
                    proof['init_signal'] = 'EXIT_RACE'
            else:
                proof['init_signal'] = 'ALREADY_EXITED'
            proof['namespace_exited'] = bool(select.select([initfd], [], [],
                max(0, deadline - time.monotonic()))[0])
        except OSError:
            proof['init_signal'] = 'UNKNOWN'
    if not proof.get('namespace_exited'):
        # Best effort for the known launcher group while its leader PID is
        # still ours. A group signal cannot establish namespace cleanup.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proof['launcher_exit'] = process.wait(timeout=max(0, deadline - time.monotonic()))
    except (OSError, subprocess.TimeoutExpired):
        return False
    proof['group_empty'] = _group_empty(process.pid, deadline)
    if 'init_pid' in proof:
        proof['init_group_empty'] = _group_empty(proof['init_pid'], deadline)
    return bool(proof.get('namespace_exited') and proof['group_empty']
                and proof.get('init_group_empty', True))


def _run_isolated_chromium(argv, cancel, deadline, max_bytes, pass_fds, *, converse=None, fence=None, terminal=False):
    with ExitStack() as stack:
        info, info_write = _pipe(stack)
        hold_read, hold = _pipe(stack)
        gate_read, gate = _pipe(stack)
        argv = [argv[0], '--info-fd', str(info_write.fileno()),
                '--block-fd', str(hold_read.fileno()), *argv[1:]]
        cancel.authorize_launch(deadline)
        process = _launch_process(argv, gate_read, (*pass_fds, info_write.fileno(), hold_read.fileno()))
        proof = cancel.proof
        proof.update(launcher_pid=process.pid, command_released=False)
        initfd = None
        try:
            info_write.close()
            hold_read.close()
            gate_read.close()
            metadata = _launcher_info(info, deadline, cancel)
            if metadata is not None:
                child = metadata.get('child-pid')
                require(type(child) is int and child > 1, 'CHROME_NAMESPACE_IDENTITY_UNKNOWN')
                try:
                    candidate = os.pidfd_open(child)
                except (OSError, OverflowError):
                    raise BrowserReadError(_IDENTITY_ERROR) from None
                stack.callback(os.close, candidate)
                _namespace_identity(process, metadata, candidate)
                initfd = candidate
                proof.update(init_pid=child, pid_namespace=metadata['pid-namespace'],
                             net_namespace=metadata['net-namespace'])
                _start_session(process, metadata, initfd, hold, cancel, deadline)
                proof['session_verified'] = True
                if converse is None:
                    cancel.release(gate, deadline)
                else:
                    with fence:
                        cancel._parent_cancel.check(deadline)
                        cancel.release(gate, deadline)
                    _lab_conversation(process, gate, cancel._parent_cancel, deadline, converse, fence,
                                      terminal=terminal)
            raw, stderr = _collect_output(process, cancel, deadline, max_bytes)
            proof['output_complete'] = True
        finally:
            try:
                if _cleanup_chromium(process, initfd, proof):
                    cancel.cleanup = 'VERIFIED'
            finally:
                process.stdout.close()
                process.stderr.close()
        return process.returncode, raw, stderr


def _lab_conversation(process, gate, cancel, deadline, converse, fence, *, terminal=False):
    pending = bytearray()
    diagnostics = 0
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        selector.register(process.stderr, selectors.EVENT_READ)

        def exchange(frame):
            nonlocal diagnostics
            require(len(frame) <= 1024, 'LAB_COMMAND_DENIED')
            # One request is outstanding. The atomic frame fits within PIPE_BUF.
            with fence:
                cancel.check(deadline)
                require(gate.write(frame) == len(frame), 'LAB_ACK_UNKNOWN')
            while b'\n' not in pending:
                cancel.check(deadline)
                for key, _ in selector.select(.02):
                    block = os.read(key.fd, 4096)
                    if key.fileobj is process.stderr:
                        diagnostics += len(block)
                        require(diagnostics <= 65536, 'LAB_ACK_UNKNOWN')
                        if not block:
                            selector.unregister(key.fileobj)
                    else:
                        require(block and len(pending) + len(block) <= 4096, 'LAB_ACK_UNKNOWN')
                        pending.extend(block)
            line, _, extra = pending.partition(b'\n')
            require(not extra, 'LAB_ACK_UNKNOWN')
            pending.clear()
            return bytes(line)

        converse(exchange)
        # Exclude another command after the final ACK. A retained worker waits for this
        # EOF before writing its cleanup result, even if the kernel coalesces pipe writes.
        if terminal:
            gate.close()


def sandbox_command(output, width, height, source_sha):
    output=Path(output).absolute(); info=output.lstat()
    require(output.resolve()==output and stat.S_ISDIR(info.st_mode) and info.st_uid==os.getuid()
            and stat.S_IMODE(info.st_mode)==0o700)
    require((width,height) in ((390,844),(1280,900)) and re.fullmatch('[a-f0-9]{40}',source_sha))
    argv=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session','--cap-drop','ALL',
        '--clearenv','--setenv','PATH','/usr/bin:/bin','--setenv','HOME','/tmp/home',
        '--setenv','LANG','C.UTF-8','--setenv','PYTHONPATH','/app',
        '--setenv','AIOA_FIXTURE_SOURCE_HEAD',source_sha,
        '--setenv','AIOA_HOST_NETNS',os.readlink('/proc/self/ns/net')]
    for name in ('/usr','/bin','/lib','/lib64','/opt/google/chrome',
                 '/etc/ld.so.cache','/etc/fonts','/etc/nsswitch.conf','/etc/hosts','/etc/localtime'):
        if Path(name).exists():argv+=['--ro-bind',name,name]
    # Deliberately exclude .git, .local, .env, the home directory and other repos.
    for name in ('runtime','web','lab'):
        argv+=['--ro-bind',str(ROOT/name),'/app/'+name]
    # Mount every remaining capsule file individually. Unknown source roots
    # fail closed rather than yielding an incomplete capsule inside the worker.
    from runtime.meta_hackathon.runtime_adapter import SOURCE_FILES, sealed_source_path
    created=set()
    for name in SOURCE_FILES:
        if name.startswith(('runtime/','web/','lab/')):continue
        require(name=='LICENSE' or name.startswith(('protocol/','clients/')),
                'CHROME_SOURCE_SCOPE_DENIED')
        try:source=sealed_source_path(name,root=ROOT)
        except (ValueError,OSError):raise BrowserReadError('CHROME_SOURCE_SEAL_DENIED') from None
        for parent in reversed(Path(name).parents):
            if parent==Path('.'):continue
            destination='/app/'+parent.as_posix()
            if destination not in created:
                argv+=['--dir',destination];created.add(destination)
        argv+=['--ro-bind',str(source),'/app/'+name]
    argv+=['--ro-bind',str(ROOT/'tests/fixtures/meta_p03_ui_probe.js'),'/app/probe.js',
        '--bind',str(output),'/out','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
        '--dir','/tmp/home','--chdir','/app','--','/usr/bin/python3','-B','-m',
        'runtime.browser_agent.chrome_process_read','--worker',str(width),str(height)]
    return argv


class NetworklessChromeReadDriver:
    def navigate_read(self, url):
        # No env variable, caller flag, forged receipt or model URL can enable it.
        raise BrowserReadError('CHROME_LIVE_BLOCKED_CONTAINMENT')

    def capture_ui(self, output, *, width=390, height=844, source_sha, cancel=None):
        cancel=cancel or CancellationToken()
        require(not any(Path(output).iterdir()),'CHROME_OUTPUT_NOT_EMPTY')
        status,raw,_=run_bounded(sandbox_command(output,width,height,source_sha),cancel,15)
        require(status==0,'CHROME_LOCAL_PROCESS_UNKNOWN')
        try:value=json.loads(raw)
        except Exception:raise BrowserReadError('CHROME_LOCAL_READBACK_UNKNOWN') from None
        require(value.get('scope')=='LOCAL_UI_BROWSER_TESTED' and value.get('external_network') is False
                and value.get('source_sha')==source_sha and value.get('ui',{}).get('passed') is True)
        return value


# Fixed by the local TEST profile. No caller-supplied path, URL or page bytes.
MISSION_FIXTURE_URL = 'file:///fixture.html'
MISSION_FIXTURE_TITLE = 'PH-RAPID local synthetic page'
MISSION_FIXTURE_TEXT = 'The synthetic greenhouse sensor reads 27 degrees.'
_MISSION_CHROME_TIMEOUT = 8


def _mission_document(title, content, invocation, *, body_end=''):
    return (
        '<!DOCTYPE html>\n<html><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; form-action 'none'; base-uri 'none'\">"
        f'<title>{title}</title></head>'
        f'<body><main data-invocation="{invocation}">{content}</main>{body_end}</body></html>\n'
    )


def mission_fixture_sha256():
    return hashlib.sha256(_mission_document(MISSION_FIXTURE_TITLE, MISSION_FIXTURE_TEXT,
                                            '0' * 64).encode()).hexdigest()


def _expected_mission_dom(invocation):
    # Chromium parses the input's final LF in the "after after body" state
    # and appends it to the body. Dump-dom then adds its own final LF.
    require(type(invocation) is str and re.fullmatch('[a-f0-9]{64}', invocation),
            'CHROME_LOCAL_READBACK_UNKNOWN')
    return _mission_document(MISSION_FIXTURE_TITLE, MISSION_FIXTURE_TEXT, invocation,
                             body_end='\n').encode('ascii')


def _verify_mission_dom(raw, invocation):
    expected = _expected_mission_dom(invocation)
    require(type(raw) is bytes and len(raw) == len(expected) and raw == expected,
            'CHROME_LOCAL_READBACK_UNKNOWN')
    return {
        'environment': 'LOCAL_CHROMIUM_TEST', 'url': MISSION_FIXTURE_URL,
        'title': MISSION_FIXTURE_TITLE, 'text': MISSION_FIXTURE_TEXT,
        'fixture_sha256': mission_fixture_sha256(), 'dom_sha256': hashlib.sha256(raw).hexdigest(),
        'raw_dom': raw.decode('ascii'),
        'invocation_sha256': invocation, 'verification': 'EXACT_FIXED_DOM',
    }


def _networkless_browser_argv():
    argv = [
        '/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
        '--cap-drop', 'ALL', '--clearenv', '--setenv', 'PATH', '/usr/bin:/bin',
        '--setenv', 'HOME', '/tmp/home', '--setenv', 'LANG', 'C.UTF-8',
    ]
    for name in ('/usr', '/bin', '/lib', '/lib64', '/opt/google/chrome', '/etc/ld.so.cache',
                 '/etc/fonts', '/etc/localtime'):
        if Path(name).exists():
            argv += ['--ro-bind', name, name]
    return argv


_PRIVATE_PROFILE = [
    '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--dir', '/tmp/home',
    '--dir', '/tmp/ph09-profile', '--chmod', '0700', '/tmp/ph09-profile', '--chdir', '/',
]


_PREVIEW_CLEANUP_HELD = threading.Event()


def agent_preview_blocker():
    if _PREVIEW_CLEANUP_HELD.is_set():
        return 'CHROME_CLEANUP_UNKNOWN'
    if not all(Path(path).is_file() for path in ('/usr/bin/bwrap', '/opt/google/chrome/chrome')):
        return 'CHROME_LOCAL_DEPENDENCY_UNAVAILABLE'
    return None


def owner_document_blocker():
    """Reject an incomplete Linux Python build before any owner DNS or GET."""
    if (not callable(getattr(os, 'memfd_create', None)) or not callable(getattr(os, 'pidfd_open', None))
            or not callable(getattr(signal, 'pidfd_send_signal', None))
            or any(not hasattr(os, flag) for flag in ('MFD_ALLOW_SEALING', 'MFD_CLOEXEC'))
            or any(not hasattr(fcntl, flag) for flag in ('F_ADD_SEALS', 'F_SEAL_WRITE', 'F_SEAL_GROW',
                                                         'F_SEAL_SHRINK', 'F_SEAL_SEAL'))):
        return 'CHROME_LOCAL_PRIMITIVES_UNAVAILABLE'
    return None


def _sealed_input(stack, name, data):
    fd = os.memfd_create(name, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    handle = stack.enter_context(os.fdopen(fd, 'w+b'))
    handle.write(data)
    handle.flush()
    handle.seek(0)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    return fd


def render_broker_document(body, content_type, binding, source, *, cancel, deadline, fixture_runner=None,
                           owner_grant=None):
    """Run the source-sealed worker and require a bound acknowledgement after cleanup."""
    from runtime.meta_hackathon.runtime_adapter import current_source, sealed_source_path

    cancel.check(deadline)
    blocker = agent_preview_blocker() if fixture_runner is None else None
    require(blocker is None, blocker)
    require(type(body) is bytes and len(body) <= agent_preview_worker.DOCUMENT_LIMIT
            and content_type in ('text/html', 'text/plain')
            and type(binding) is str and re.fullmatch('[a-f0-9]{64}', binding))
    worker = 'runtime/browser_agent/agent_preview_worker.py'
    try:
        code = sealed_source_path(worker, root=ROOT).read_bytes()
        require(current_source(expected_files={worker: hashlib.sha256(code).hexdigest()}) == source,
                'CHROME_SOURCE_SEAL_DENIED')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise BrowserReadError('CHROME_SOURCE_SEAL_DENIED') from None
    body_sha256 = hashlib.sha256(body).hexdigest()
    lifecycle = ChromiumLifecycle(cancel, owner_grant=owner_grant)
    profile = _PRIVATE_PROFILE
    if owner_grant is not None:
        # --size applies to the following tmpfs, including HOME and the new profile.
        i = profile.index('--tmpfs')
        profile = ['--setenv', 'AIOA_DOCUMENT_PROFILE', 'OWNER_PUBLIC_READ_V1',
                   *profile[:i], '--size', str(128 << 20), *profile[i:]]
    runner = run_bounded if fixture_runner is None else fixture_runner
    with ExitStack() as stack:
        try:
            worker_fd = _sealed_input(stack, 'aioa-document-worker', code)
            body_fd = _sealed_input(stack, 'aioa-document-body', body)
            argv = [
                *_networkless_browser_argv(), '--setenv', 'AIOA_HOST_NETNS', os.readlink('/proc/self/ns/net'),
                '--ro-bind-data', str(worker_fd), '/document_worker.py',
                '--ro-bind-data', str(body_fd), '/document-response', *profile,
                '--', '/usr/bin/python3', '-I', '-S', '-B', '-c', _CHROME_ENTRY,
                '/usr/bin/python3', '-I', '-S', '-B', '/document_worker.py',
                '--document', content_type, binding, body_sha256,
            ]
            status, raw, stderr = runner(argv, lifecycle, _MISSION_CHROME_TIMEOUT, max_bytes=65536,
                                         pass_fds=(worker_fd, body_fd), hard_deadline=deadline)
        except (OSError, subprocess.SubprocessError):
            raise BrowserReadError('CHROME_LOCAL_LAUNCH_UNKNOWN') from None
        finally:
            if fixture_runner is None and lifecycle.proof.get('command_released') and lifecycle.cleanup != 'VERIFIED':
                _PREVIEW_CLEANUP_HELD.set()
    cancel.check(deadline)
    if status != 0 and b'Failed to create NETLINK_ROUTE socket' in stderr:
        raise BrowserReadError('CHROME_LOCAL_NET_NAMESPACE_DENIED')
    require(lifecycle.cleanup == 'VERIFIED' and lifecycle.proof.get('command_released') is True,
            'CHROME_CLEANUP_UNKNOWN')
    require(status == 0, 'CHROME_DOCUMENT_PROCESS_UNKNOWN')
    require(type(raw) is bytes and len(raw) <= 65536, 'CHROME_DOCUMENT_READBACK_UNKNOWN')
    try:
        result = json.loads(raw)
    except (ValueError, RecursionError):
        raise BrowserReadError('CHROME_DOCUMENT_READBACK_UNKNOWN') from None
    fields = {'url', 'binding', 'body_sha256', 'title', 'text', 'full_text', 'truncated', 'closed'}
    if owner_grant is not None:
        fields.add('lengths')
    require(type(result) is dict and set(result) == fields
            and result['url'] == agent_preview_worker.DOCUMENT_URL and result['binding'] == binding
            and result['body_sha256'] == body_sha256 and result['closed'] is True
            and type(result['title']) is str and len(result['title']) <= agent_preview_worker.TITLE_LIMIT
            and type(result['text']) is str and len(result['text']) <= agent_preview_worker.TEXT_LIMIT
            and type(result['full_text']) is str and len(result['full_text']) <= agent_preview_worker.TEXT_LIMIT
            and type(result['truncated']) is bool, 'CHROME_DOCUMENT_READBACK_UNKNOWN')
    if owner_grant is not None:
        lengths = result['lengths']
        limits = {'title': agent_preview_worker.TITLE_LIMIT, 'text': agent_preview_worker.TEXT_LIMIT,
                  'full_text': agent_preview_worker.TEXT_LIMIT}
        require(type(lengths) is dict and set(lengths) == set(limits)
                and all(type(lengths[k]) is int and 0 <= lengths[k] <= 4 * agent_preview_worker.DOCUMENT_LIMIT
                        and len(result[k]) == min(lengths[k], cap) for k, cap in limits.items())
                and result['truncated'] == any(lengths[k] > limits[k] for k in ('title', 'text')),
                'CHROME_DOCUMENT_READBACK_UNKNOWN')
    return result


def read_agent_preview(request, *, cancel, deadline):
    """Run the fixed synthetic workflow inside the owned Chromium namespace."""
    from runtime.meta_hackathon.runtime_adapter import current_source, sealed_source_path

    blocker = agent_preview_blocker()
    require(blocker is None, blocker)
    require(type(request) is dict and set(request) == {'sample_text', 'follow_details', 'screenshot'}
            and type(request['sample_text']) is str and len(request['sample_text']) <= 64
            and type(request['follow_details']) is bool and type(request['screenshot']) is bool)
    worker = 'runtime/browser_agent/agent_preview_worker.py'
    try:
        source = current_source()
        code = sealed_source_path(worker, root=ROOT).read_bytes()
    except (OSError, ValueError):
        raise BrowserReadError('CHROME_SOURCE_SEAL_DENIED') from None
    with os.fdopen(os.memfd_create('aioa-browser-preview-worker'), 'w+b') as handle:
        handle.write(code)
        handle.seek(0)
        fd = handle.fileno()
        argv = [
            *_networkless_browser_argv(), '--ro-bind-data', str(fd), '/preview_worker.py',
            *_PRIVATE_PROFILE, '--', '/usr/bin/python3', '-I', '-S', '-B', '-c', _CHROME_ENTRY,
            '/usr/bin/python3', '-I', '-S', '-B', '/preview_worker.py', json.dumps(request),
        ]
        lifecycle = ChromiumLifecycle(cancel)
        try:
            status, raw, stderr = run_bounded(argv, lifecycle, 22, max_bytes=300000,
                                              pass_fds=(fd,), hard_deadline=deadline)
        except OSError:
            raise BrowserReadError('CHROME_LOCAL_LAUNCH_UNKNOWN') from None
        finally:
            if lifecycle.proof.get('command_released') and lifecycle.cleanup != 'VERIFIED':
                _PREVIEW_CLEANUP_HELD.set()
        if status != 0 and b'Failed to create NETLINK_ROUTE socket' in stderr:
            raise BrowserReadError('CHROME_LOCAL_NET_NAMESPACE_DENIED')
        require(status == 0, 'CHROME_LOCAL_PROCESS_UNKNOWN')
        require(lifecycle.cleanup == 'VERIFIED' and lifecycle.proof.get('command_released'),
                'CHROME_CLEANUP_UNKNOWN')
        require(not cancel.cancelled, 'BROWSER_STOPPED')
        try:
            require(current_source() == source, 'CHROME_SOURCE_SEAL_DENIED')
        except (OSError, ValueError):
            raise BrowserReadError('CHROME_SOURCE_SEAL_DENIED') from None
        try:
            result = json.loads(raw)
        except ValueError:
            raise BrowserReadError('CHROME_LOCAL_READBACK_UNKNOWN') from None
        return result, source


def run_agent_lab(source, binding, converse, *, cancel, deadline, fence):
    """Run one private Lab conversation through the existing PID/net admission."""
    from runtime.meta_hackathon.runtime_adapter import current_source, sealed_source_path

    cancel.check(deadline)
    blocker = agent_preview_blocker()
    require(blocker is None, blocker)
    require(type(binding) is str and re.fullmatch('[a-f0-9]{64}', binding), 'LAB_BINDING_DENIED')
    worker = 'runtime/browser_agent/agent_preview_worker.py'
    lifecycle = ChromiumLifecycle(cancel)
    try:
        code = sealed_source_path(worker, root=ROOT).read_bytes()
        require(current_source(expected_files={worker: hashlib.sha256(code).hexdigest()}) == source,
                'CHROME_SOURCE_SEAL_DENIED')
        with ExitStack() as stack:
            fd = _sealed_input(stack, 'aioa-lab-worker', code)
            argv = [
                *_networkless_browser_argv(), '--setenv', 'AIOA_HOST_NETNS', os.readlink('/proc/self/ns/net'),
                '--ro-bind-data', str(fd), '/preview_worker.py', *_PRIVATE_PROFILE,
                '--', '/usr/bin/python3', '-I', '-S', '-B', '-c', _LAB_ENTRY,
                '/usr/bin/python3', '-I', '-S', '-B', '/preview_worker.py', '--interact-lab', binding,
            ]
            status, trailing, stderr = _run_isolated_chromium(
                argv, lifecycle, deadline, 65536, (fd,), converse=converse, fence=fence)
        if (status != 0 and not lifecycle.proof.get('command_released')
                and b'Failed to create NETLINK_ROUTE socket' in stderr):
            raise BrowserReadError('CHROME_LOCAL_NET_NAMESPACE_DENIED')
        require(status == 0 and not trailing and lifecycle.proof.get('command_released')
                and lifecycle.cleanup == 'VERIFIED', 'LAB_CLEANUP_UNKNOWN')
        cancel.check(deadline)
    except BrowserReadError:
        raise
    except (OSError, ValueError, subprocess.SubprocessError):
        raise BrowserReadError('LAB_WORKER_UNKNOWN') from None
    finally:
        if lifecycle.proof.get('command_released') and lifecycle.cleanup != 'VERIFIED':
            _PREVIEW_CLEANUP_HELD.set()


def read_mission_fixture(invocation, *, cancel, deadline):
    """Render one passive local document with an owned, tmpfs-only profile."""
    require(type(invocation) is str and re.fullmatch('[a-f0-9]{64}', invocation))
    require(type(cancel) is ChromiumLifecycle and not cancel.cancelled, 'BROWSER_STOPPED')
    require(time.monotonic() < deadline, 'BROWSER_TIMEOUT_UNKNOWN')
    with os.fdopen(os.memfd_create('aioa-ph09-fixture'), 'w+b') as fixture:
        fixture.write(_mission_document(MISSION_FIXTURE_TITLE, MISSION_FIXTURE_TEXT, invocation).encode())
        fixture.seek(0)
        fixture_fd = fixture.fileno()
        argv = [
            *_networkless_browser_argv(), '--ro-bind-data', str(fixture_fd), '/fixture.html',
            *_PRIVATE_PROFILE, '--',
            '/usr/bin/python3', '-I', '-S', '-B', '-c', _CHROME_ENTRY,
            '/opt/google/chrome/chrome', '--headless', '--disable-gpu', '--disable-dev-shm-usage',
            '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
            '--disable-sync', '--disable-extensions', '--disable-component-update',
            '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND',
            '--user-data-dir=/tmp/ph09-profile', '--dump-dom', MISSION_FIXTURE_URL,
        ]
        timeout = min(_MISSION_CHROME_TIMEOUT, deadline - time.monotonic())
        require(timeout > 0, 'BROWSER_TIMEOUT_UNKNOWN')
        try:
            status, raw, stderr = run_bounded(argv, cancel, timeout, max_bytes=65536,
                                              pass_fds=(fixture_fd,), hard_deadline=deadline)
        except OSError:
            raise BrowserReadError('CHROME_LOCAL_LAUNCH_UNKNOWN') from None
        require(not cancel.cancelled, 'BROWSER_STOPPED')
        require(time.monotonic() < deadline, 'BROWSER_TIMEOUT_UNKNOWN')
        if status != 0:
            # Release only fixed diagnostic codes. Never project raw process stderr.
            if b'bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted' in stderr:
                raise BrowserReadError('CHROME_LOCAL_NET_NAMESPACE_DENIED')
            raise BrowserReadError('CHROME_LOCAL_PROCESS_UNKNOWN')
        require(cancel.cleanup == 'VERIFIED' and cancel.proof.get('command_released'),
                'CHROME_CLEANUP_UNKNOWN')
        return _verify_mission_dom(raw, invocation)


class _ProofParser(HTMLParser):
    def __init__(self):super().__init__();self.selected=False;self.parts=[]
    def handle_starttag(self,tag,attrs):
        if tag=='pre' and dict(attrs).get('id')=='p03-ui-proof':self.selected=True
    def handle_endtag(self,tag):
        if tag=='pre':self.selected=False
    def handle_data(self,data):
        if self.selected:self.parts.append(data)


def _worker(width,height):
    """Fixed test worker, never an alternate product entrypoint or LIVE host."""
    os.umask(0o077)
    namespace=os.readlink('/proc/self/ns/net')
    require(namespace!=os.environ.get('AIOA_HOST_NETNS')
        and {name for _,name in socket.if_nameindex()}=={'lo'}
        and len(Path('/proc/net/route').read_text().splitlines())==1
        and not Path('/home/l').exists() and not Path('/run/user/1000').exists())
    require(int(re.search(r'^CapEff:\s+([a-f0-9]+)',Path('/proc/self/status').read_text(),re.M)[1],16)==0)
    with socket.socket() as sock:
        sock.settimeout(.2)
        require(sock.connect_ex(('198.51.100.1',443)) in (errno.ENETUNREACH,errno.EHOSTUNREACH,errno.ENETDOWN))
    from runtime.meta_hackathon.runtime_adapter import OfflineMetaComposition,current_source
    from runtime.webapp import AOIAWebHandler,WebRuntimeService,make_server
    source_sha=os.environ['AIOA_FIXTURE_SOURCE_HEAD']
    host=OfflineMetaComposition('/tmp/core-state',delay_seconds=.45,
                                source_probe=lambda:(source_sha,current_source()[1]))
    service=WebRuntimeService(runtime=host.runtime,meta_missions=host.missions,meta_owner=host)
    class Handler(AOIAWebHandler):
        def do_GET(self):
            if self.path=='/p03-local-clock':
                if not self._check_local_request():return
                # The test browser advances virtual timers faster than the Core
                # fixture's wall-clock cancellation delay. Synchronize the test
                # actor over this namespace-local endpoint, not production API.
                time.sleep(.03)
                self.send_response(204);self.send_header('Content-Length','0');self.end_headers()
                return
            if self.path in ('/','/p03-local-probe.js'):
                if not self._check_local_request():return
                body=(ROOT/'web/index.html').read_bytes().replace(b'</body>',
                    b'<script type="module" src="/p03-local-probe.js"></script></body>') if self.path=='/' else Path('/app/probe.js').read_bytes()
                self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8' if self.path=='/' else 'text/javascript')
                self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            else:super().do_GET()
    server=make_server('127.0.0.1',0,service);server.RequestHandlerClass=partial(Handler,service=service)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    profile=Path('/tmp/chrome-profile');profile.mkdir(mode=0o700)
    url='http://127.0.0.1:'+str(server.server_port)+'/'
    chrome=['/opt/google/chrome/chrome','--headless','--disable-gpu','--disable-dev-shm-usage',
        '--no-first-run','--no-default-browser-check','--disable-background-networking',
        '--disable-sync','--disable-extensions','--disable-component-update','--user-data-dir='+str(profile),
        '--window-size='+str(width)+','+str(height),'--force-device-scale-factor=1',
        '--timeout=10000','--virtual-time-budget=6500','--screenshot=/out/ui.png','--dump-dom',url]
    try:
        status,dom,err=run_bounded(chrome,CancellationToken(),12)
        require(status==0,'CHROME_LOCAL_EXIT_UNKNOWN')
        parser=_ProofParser();parser.feed(dom.decode('utf-8'))
        proof=json.loads(''.join(parser.parts))
        Path('/out/UI_TEST_RESULT.json').write_text(json.dumps(proof,indent=2)+'\n')
        Path('/out/CHROME.stderr').write_bytes(err)
        require(proof.get('passed') is True,'CHROME_UI_PROBE_FAILED')
        screenshot=Path('/out/ui.png');info=screenshot.lstat()
        require(stat.S_ISREG(info.st_mode) and 32<info.st_size<=2097152)
        png=screenshot.read_bytes();require(png[:8]==b'\x89PNG\r\n\x1a\n')
        dimensions=struct.unpack('>II',png[16:24]);require(min(dimensions)>200)
        record={'schema':'aioa.meta.p03.local-chrome.v1','scope':'LOCAL_UI_BROWSER_TESTED',
            'source_sha':source_sha,'capsule_digest':current_source()[1],
            'captured_at_utc':datetime.now(timezone.utc).isoformat(), 'final_url':url,
            'external_network':False,'network_namespace':namespace,'host_home_mounted':False,
            'chrome_sandbox_disabled':False,'profile_mode':oct(stat.S_IMODE(profile.stat().st_mode)),
            'screenshot_sha256':hashlib.sha256(png).hexdigest(),'screenshot_dimensions':dimensions,
            'visible_text_sha256':proof['visible_text_sha256'],'ui':proof,
            'actual_meta_calls':0,'public_browser_reads':0}
        Path('/out/CHROME_UI_PROOF.json').write_text(json.dumps(record,indent=2)+'\n')
        print(json.dumps(record))
    finally:
        server.shutdown();server.server_close();thread.join(2);service.close()


if __name__=='__main__':
    import sys
    require(len(sys.argv)==4 and sys.argv[1]=='--worker')
    _worker(int(sys.argv[2]),int(sys.argv[3]))
