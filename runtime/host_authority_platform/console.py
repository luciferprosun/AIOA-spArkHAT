"""Inherited VT candidate and dedicated PolicyKit invocation data."""

from dataclasses import dataclass
import fcntl
import os
import re
import select
import stat
from threading import RLock

from . import PlatformHeld
from .linux import FileIdentity, ProcessPin, boottime_ns, inherited_fd, wait_fd
from .review import decode_offer, render_review
from .transport import PacketChannel
from .wire import encode_packet, require, uint


ACTION = 'org.aioa.sparkhat.owner-mission-go'
_SESSIONS = '/run/systemd/sessions'
_READ = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
_MAX_SESSION_BYTES = 8192
_INPUT_BYTES = 72
_SESSION_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,31}')


@dataclass(frozen=True, slots=True)
class SessionPin:
    session_id: str
    seat: str
    vt: int
    metadata_identity: FileIdentity

    def __post_init__(self):
        require(type(self.session_id) is str and _SESSION_ID.fullmatch(self.session_id)
                and type(self.seat) is str and _SESSION_ID.fullmatch(self.seat)
                and uint(self.vt, 1, 63) and type(self.metadata_identity) is FileIdentity, 'SESSION_PIN_DENIED')


def check_session_record(raw, session, process):
    require(type(session) is SessionPin and type(process) is ProcessPin
            and type(raw) is bytes and 0 < len(raw) <= _MAX_SESSION_BYTES, 'SESSION_RECORD_DENIED')
    expected = {'UID': str(process.peer.uid), 'SEAT': session.seat, 'VTNR': str(session.vt),
                'ACTIVE': '1', 'REMOTE': '0', 'TYPE': 'tty', 'SCOPE': f'session-{session.session_id}.scope'}
    values = {}
    try:
        for line in raw.decode('utf-8').splitlines():
            key, _, value = line.partition('=')
            if key in expected:
                require(key not in values, 'SESSION_RECORD_AMBIGUOUS')
                values[key] = value
    except UnicodeError:
        raise PlatformHeld('SESSION_RECORD_DENIED') from None
    require(values == expected and expected['SCOPE'] in process.cgroup.split('/'), 'LOCAL_TTY_SESSION_REQUIRED')


def _session_file(info, session):
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
            and FileIdentity.from_stat(info) == session.metadata_identity, 'SESSION_FILE_CHANGED')
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def observe_local_session(session, process):
    """Read logind's protected runtime metadata without D-Bus or an interactive probe."""
    require(type(session) is SessionPin and type(process) is ProcessPin
            and _SESSION_ID.fullmatch(session.session_id), 'SESSION_PIN_DENIED')
    directory = os.open(_SESSIONS, _READ | os.O_DIRECTORY)
    try:
        info = os.fstat(directory)
        require(info.st_uid == 0 and not info.st_mode & 0o022, 'SESSION_DIRECTORY_UNPINNED')
        fd = os.open(session.session_id, _READ | os.O_NONBLOCK, dir_fd=directory)
        try:
            stamp = _session_file(os.fstat(fd), session)
            raw = bytearray()
            while chunk := os.read(fd, _MAX_SESSION_BYTES + 1 - len(raw)):
                raw.extend(chunk)
                require(len(raw) <= _MAX_SESSION_BYTES, 'SESSION_RECORD_DENIED')
            require(_session_file(os.fstat(fd), session) == stamp
                    and _session_file(os.stat(session.session_id, dir_fd=directory, follow_symlinks=False), session)
                    == stamp, 'SESSION_FILE_CHANGED')
        finally:
            os.close(fd)
    finally:
        os.close(directory)
    check_session_record(bytes(raw), session, process)


def _check_terminal(fd, identity, vt):
    info = inherited_fd(fd)
    require(stat.S_ISCHR(info.st_mode) and FileIdentity.from_stat(info) == identity
            and (os.major(info.st_rdev), os.minor(info.st_rdev)) == (4, vt)
            and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
            and os.isatty(fd) and not os.get_blocking(fd), 'INHERITED_VT_PROFILE_DENIED')


@dataclass(frozen=True, slots=True, repr=False)
class PolicyKitIntent:
    argv: tuple[str, ...]
    offer_sha256: str
    go_boottime_ns: int
    expires_ns: int

    @property
    def effect_authority(self):
        return False


@dataclass(frozen=True, slots=True, repr=False)
class ConsoleIntent:
    choice: str
    policykit: PolicyKitIntent | None

    @property
    def effect_authority(self):
        return False


def _session_check(channel, session):
    endpoint = getattr(channel, '_supervisor', None)
    if endpoint is not None:
        from .supervisor import _SupervisorEndpoint

        require(type(endpoint) is _SupervisorEndpoint and endpoint._owns_channel(channel)
                and endpoint._launch.get('schema') == 'aioa.direct-chat.launch.v2', 'HOST_CONSOLE_BOOTSTRAP_REQUIRED')
        # The channel's supervisor has checked the distinct enrolled human
        # subject and console custody. The console role has a service UID.
        return
    observe_local_session(session, channel.local_pin)


def open_candidate_console(channel, inherited_vt, identity, session):
    require(type(channel) is PacketChannel and channel.roles == ('console', 'broker')
            and type(identity) is FileIdentity and type(session) is SessionPin, 'CONSOLE_BOOTSTRAP_DENIED')
    fd = None
    try:
        channel.assert_current(channel.expires_ns)
        _check_terminal(inherited_vt, identity, session.vt)
        fd = os.dup(inherited_vt)
        _check_terminal(fd, identity, session.vt)
        _session_check(channel, session)
        return VTReviewConsole(channel, fd, identity, session)
    except (PlatformHeld, OSError) as error:
        if fd is not None:
            os.close(fd)
        channel.stop()
        if type(error) is PlatformHeld:
            raise
        raise PlatformHeld('VT_BOOTSTRAP_UNAVAILABLE') from None


class VTReviewConsole:
    """One visible review and local intent on an inherited nonblocking descriptor."""

    def __init__(self, channel, fd, identity, session):
        self._channel, self._fd, self._identity, self._session = channel, fd, identity, session
        self._lock = RLock()
        self._closed = False
        self._offered = False
        self._collected = False
        self._offer = None

    def _check(self, deadline_ns):
        require(not self._closed and boottime_ns() < deadline_ns, 'CONSOLE_CLOSED_OR_EXPIRED')
        self._channel.assert_current(deadline_ns)
        _check_terminal(self._fd, self._identity, self._session.vt)
        _session_check(self._channel, self._session)
        require(boottime_ns() < deadline_ns, 'CONSOLE_CLOSED_OR_EXPIRED')

    def stop(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                os.close(self._fd)
            finally:
                self._channel.stop()

    def _io(self, deadline_ns, *, data=None, size=0):
        while True:
            with self._lock:
                self._check(deadline_ns)
                try:
                    if data is not None:
                        return os.write(self._fd, data)
                    return os.read(self._fd, size)
                except BlockingIOError:
                    pass
            wait_fd(self._fd, select.POLLIN if data is None else select.POLLOUT, deadline_ns)

    def present(self, deadline_ns):
        try:
            with self._lock:
                require(not self._offered, 'CONSOLE_OFFER_CONSUMED')
                self._offered = True
                self._check(deadline_ns)
            kind, body = self._channel.receive(deadline_ns)
            offer = decode_offer(encode_packet(kind, body))
            require(offer.console_instance == self._channel.local_pin.instance_sha256
                    and offer.broker_instance == self._channel.peer_pin.instance_sha256,
                    'CONSOLE_OFFER_INSTANCE_CHANGED')
            offer.check_time()
            deadline_ns = min(deadline_ns, offer.expires_ns)
            display = render_review(offer)
            while display:
                count = self._io(deadline_ns, data=display)
                require(0 < count <= len(display), 'CONSOLE_DISPLAY_LOST')
                display = display[count:]
            with self._lock:
                self._check(deadline_ns)
                self._offer = offer
        except (PlatformHeld, OSError) as error:
            self.stop()
            if type(error) is PlatformHeld:
                raise
            raise PlatformHeld('CONSOLE_IO_FAILED') from None

    def collect(self):
        try:
            with self._lock:
                offer = self._offer
                require(offer is not None and not self._collected, 'CONSOLE_DECISION_NOT_PENDING')
                self._collected = True
            line = b''
            while b'\n' not in line:
                chunk = self._io(offer.expires_ns, size=_INPUT_BYTES + 1 - len(line))
                require(chunk, 'CONSOLE_INPUT_LOST')
                line += chunk
                require(len(line) <= _INPUT_BYTES, 'CONSOLE_INPUT_DENIED')
            with self._lock:
                self._check(offer.expires_ns)
                if line == b'CANCEL\n':
                    return ConsoleIntent('CANCEL', None)
                require(line == b'GO ' + offer.challenge.encode('ascii') + b'\n', 'CONSOLE_INPUT_DENIED')
                pin = self._channel.local_pin
                go_ns = boottime_ns()
                require(offer.issued_ns <= go_ns < offer.expires_ns, 'REVIEW_DEADLINE')
                if getattr(self._channel, '_supervisor', None) is not None:
                    # The root publisher binds the pending attempt to the
                    # human subject. No policy check runs under this role UID.
                    return ConsoleIntent('GO', PolicyKitIntent((), offer.sha256, go_ns, offer.expires_ns))
                subject = f'{pin.peer.pid},{pin.start_ticks},{pin.peer.uid}'
                argv = ('/usr/bin/pkcheck', '--action-id', ACTION, '--process', subject,
                        '--detail', 'aioa.offer_sha256', offer.sha256,
                        '--detail', 'aioa.challenge', offer.challenge,
                        '--detail', 'aioa.console_instance', offer.console_instance,
                        '--detail', 'aioa.policy_sha256', offer.plan.policy_sha256,
                        '--detail', 'aioa.enrollment_revision', str(offer.plan.enrollment_revision),
                        '--detail', 'aioa.go_boottime_ns', str(go_ns),
                        '--allow-user-interaction')
                return ConsoleIntent('GO', PolicyKitIntent(argv, offer.sha256, go_ns, offer.expires_ns))
        except (PlatformHeld, OSError) as error:
            self.stop()
            if type(error) is PlatformHeld:
                raise
            raise PlatformHeld('CONSOLE_IO_FAILED') from None
