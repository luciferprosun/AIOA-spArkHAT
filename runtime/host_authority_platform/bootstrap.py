"""Root supervisor and fixed role entrypoints for the existing Direct Chat."""

from contextlib import ExitStack
from dataclasses import asdict
import os
import secrets
import select
import signal
import socket
import stat

from . import PlatformHeld
from .authentication import AuthenticationWindow, SignatureVerifier
from .guardian_startup import (check_credential, check_guardian_metadata, check_initial_history,
                               open_guardian_directory, prepare_guardian)
from .host_state import HostSeat, Publication
from .image_manifest import NativeInventory, policy_inventory, python_inventory, verify_image_inventory
from .launch_channel import ControlLink, RoleControl, fd_numbers, install_descriptors, new_pair, validate_socket
from .launch_contract import (CONTROL_FD, ENTRY_FDS, ENV, ETC, FD_LAYOUT, HOST, PEERS, QUESTION, ROLES, RUN, SEC,
                              STORE_NAMES, SUPERVISOR_PIDFD, Barrier, build_launch, check_activation, check_enrollment,
                              check_fd_numbers, check_launch, check_qualification, nonzero_hash, stage_layout,
                              store_bindings)
from .linux import FileIdentity, _check_pidfd, boot_id, boottime_ns, inherited_fd
from .process_launch import (check_role_hardening, confine_role, fork_role, initial_namespaces, observed_fds,
                             observed_info, open_exec, parent_filter_count, pin_role, process_start,
                             supervisor_profile, terminate_children, verify_pidfd)
from .supervisor import _check_source_image, _root_directory, _root_json, _stamp
from .wire import digest, encode_packet, fields, require


_QUALIFICATION_DOMAIN = 'aioa.direct-chat.host-qualification.v1'
_AUTH_DOMAIN = 'aioa.direct-chat.polkit-receipt.v1'
_CONTROL = None


def _identity(fd):
    return asdict(FileIdentity.from_stat(inherited_fd(fd)))


def sequence(host):
    """Run the same one-shot barrier for Linux and inert acceptance tests."""
    barrier = Barrier()
    try:
        host.fork_all()
        for role in ROLES:
            host.hello(role)
            barrier.hello(role)
        host.prepare()
        barrier.prepared('core')
        host.publish()
        barrier.publish()
        for role in ROLES:
            host.install(role)
        for role in ROLES:
            host.ready(role)
            barrier.ready(role)
        host.verify_ready()
        barrier.start()
        host.activate()
        host.monitor()
    finally:
        barrier.stop()
        host.revoke()


class LinuxLaunch:
    def __init__(self, stack, stopped):
        require(os.getuid() == os.geteuid() == 0 and dict(os.environ) == ENV, 'HOST_ROOT_SUPERVISOR_REQUIRED')
        self.stack, self.stopped = stack, stopped
        self.boot = boot_id()
        self.enrollment = _root_json(ETC / 'enrollment.json')
        check_enrollment(self.enrollment)
        self.activation = _root_json(ETC / 'activation.json')
        check_activation(self.activation, self.enrollment, self.boot, boottime_ns())
        supervisor_profile(self.enrollment)
        self.namespaces = initial_namespaces(supervisor=True)
        self.filters = parent_filter_count()

        self.verifier = SignatureVerifier(self.enrollment)
        envelope = _root_json(ETC / 'qualification.json')
        check_qualification(self.verifier.open(_QUALIFICATION_DOMAIN, envelope, self.enrollment['assessor_public_key']),
                            self.enrollment, self.activation)
        self.static = {ETC / name: _stamp((ETC / name).lstat()) for name in
                       ('enrollment.json', 'activation.json', 'qualification.json')}
        self.static.update(policy_inventory(self.enrollment))
        _check_source_image(self.enrollment)
        verify_image_inventory(self.enrollment)
        python_inventory(self.enrollment, full=True)
        self.native = NativeInventory(self.enrollment)
        self.native.check(os.getpid())
        self.seat = HostSeat(self.enrollment, self.activation, stack, self.namespaces)
        self.publication = Publication()
        stack.callback(self.publication.close)
        self.directory = self._own(open_guardian_directory(self.enrollment, fresh=True))
        # Open the exact credential inode without reading it. Its fs-verity
        # measurement is checked by the kernel on both sides of the transfer.
        config = _root_directory(ETC / 'credential')
        try:
            require(stat.S_IMODE(os.fstat(config).st_mode) == 0o700, 'HOST_CREDENTIAL_DIRECTORY_CHANGED')
            self.credential = self._own(os.open('openrouter', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                               dir_fd=config))
            self.static[ETC / 'credential'] = _stamp(os.fstat(config))
            self.static[ETC / 'credential' / 'openrouter'] = _stamp(os.fstat(self.credential))
        finally:
            os.close(config)
        check_credential(self.credential, self.activation['credential'])
        self.exec_fd, self.executable = open_exec(self.enrollment)
        self._own(self.exec_fd)
        self.root_pidfd = self._own(os.pidfd_open(os.getpid(), 0))
        self.null_fd = self._own(os.open('/dev/null', os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW))
        info = os.fstat(self.null_fd)
        require(stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(1, 3), 'HOST_DEV_NULL_CHANGED')
        self.children, self.roles, self.links, self.pins = {}, {}, {}, {}
        self.control_ids = {}
        self.data = {role: {} for role in ROLES}
        self.retained = {role: {} for role in ROLES}
        self.generation = secrets.randbelow((1 << 63) - 1) + 1
        self.deadline = min(self.activation['expires_ns'], boottime_ns() + 30 * SEC)
        self.active_deadline = self.activation['expires_ns']
        self.store = None
        self.auth = None

    def _own(self, fd):
        self.stack.callback(os.close, fd)
        return fd

    def _pair(self):
        pair = new_pair()
        for endpoint in pair:
            self.stack.callback(endpoint.close)
        return pair

    def _current(self, *, active=False):
        cutoff = self.active_deadline if active else self.deadline
        require(not self.stopped() and boottime_ns() < cutoff, 'HOST_LAUNCH_REVOKED')
        self.publication.check()
        self.seat.check()
        # The future operator must keep all enclosing policy inputs sealed for
        # the launch. A changed inode, mode or timestamp fences this launch.
        require(all(_stamp(path.lstat()) == expected for path, expected in self.static.items()),
                'HOST_POLICY_OR_ENROLLMENT_REVOKED')
        for role, handle in self.pins.items():
            handle.check()
            check_role_hardening(handle.pin.peer.pid, self.filters)
            self.native.check(handle.pin.peer.pid)
        if self.store is not None:
            identities = check_guardian_metadata(self.directory, self.store, self.enrollment)
            require(identities == self.store_ids, 'HOST_STORE_IDENTITY_CHANGED')

    def fork_all(self):
        self._current()
        self.publication.publish('attempt.json', {'activation_sha256': digest(self.activation),
                                                  'boot': self.boot, 'generation': self.generation})
        for role in ROLES:
            left, right = self._pair()
            self.control_ids[role] = _identity(right.fileno())
            ids = self.enrollment['roles'][role]
            pid = fork_role(role, ids, self.exec_fd, right.fileno(), self.root_pidfd, self.null_fd)
            self.children[pid] = None
            right.close()
            pidfd = self.children[pid] = self._own(os.pidfd_open(pid, 0))
            self.roles[role] = (pid, pidfd, process_start(pid))
            self.links[role] = ControlLink(left, (pid, ids['uid'], ids['gid']), pidfd)

    def _fixed_descriptors(self, role, observed):
        for fd in range(3):
            require(os.path.samestat(observed[fd], os.fstat(self.null_fd)), 'HOST_STDIO_CHANGED')
        require(asdict(FileIdentity.from_stat(observed[CONTROL_FD])) == self.control_ids[role],
                'HOST_CONTROL_DESCRIPTOR_CHANGED')
        pid = self.roles[role][0]
        verify_pidfd(observed_info(pid, SUPERVISOR_PIDFD), os.getpid())

    def hello(self, role):
        _, body, _ = self.links[role].receive(self.deadline, kind='hello')
        require(body == {'role': role}, 'HOST_ROLE_HELLO_CHANGED')
        pid, pidfd, start = self.roles[role]
        self.pins[role] = pin_role(pid, pidfd, start, self.enrollment['roles'][role], self.boot, self.generation,
                                   self.namespaces, self.executable, self.enrollment['python_sha256'], self.filters)
        observed = observed_fds(pid)
        require(observed.keys() == ENTRY_FDS, 'HOST_PREEXEC_DESCRIPTOR_LEAK')
        self._fixed_descriptors(role, observed)
        self._current()

    def prepare(self):
        self._current()
        core = self.links['core']
        core.send('prepare', {'enrollment_sha256': digest(self.enrollment)}, self.deadline)
        _, body, _ = core.receive(self.deadline, kind='prepared')
        fields(body, ('bindings', 'identities', 'core_session', 'readback_history', 'effect_authority'))
        require(body['bindings'] == store_bindings(self.enrollment)
                and nonzero_hash(body['core_session']) and body['effect_authority'] is False, 'HOST_CORE_PREPARATION_CHANGED')
        check_initial_history(body['readback_history'], self.enrollment['governor_policy_sha256'], 1)
        self.guardian_readiness = {name: body[name] for name in ('core_session', 'readback_history')}
        self.store = {'directory': self.directory}
        for name in ('records', 'provisioning'):
            self.store[name] = self._own(os.open(STORE_NAMES[name], os.O_CLOEXEC | os.O_PATH | os.O_NOFOLLOW,
                                                 dir_fd=self.directory))
        self.store_ids = check_guardian_metadata(self.directory, self.store, self.enrollment)
        require(self.store_ids == body['identities'], 'HOST_CORE_PREPARATION_CHANGED')
        self._verify_prepared_fds()
        self._current()

    def _verify_prepared_fds(self):
        pid = self.roles['core'][0]
        observed = observed_fds(pid)
        self._fixed_descriptors('core', observed)
        gate = QUESTION / 'native-stop-cas.lock'
        gate_dir, gate_file = QUESTION.lstat(), gate.lstat()
        core_uid = self.enrollment['roles']['core']['uid']
        require(stat.S_ISDIR(gate_dir.st_mode) and stat.S_ISREG(gate_file.st_mode)
                and gate_dir.st_uid == gate_file.st_uid == core_uid
                and stat.S_IMODE(gate_dir.st_mode) == 0o700 and stat.S_IMODE(gate_file.st_mode) == 0o600
                and gate_file.st_nlink == 1, 'HOST_STARTUP_GATE_CHANGED')
        permitted = {FileIdentity.from_stat(info) for info in (gate_dir, gate_file)}
        permitted.update(FileIdentity(**self.store_ids[key]) for key in ('directory', 'records'))
        retained = {fd: FileIdentity.from_stat(info) for fd, info in observed.items() if fd not in ENTRY_FDS}
        require(set(retained.values()) == permitted and len(retained) <= 6
                and not (set(retained) & set(FD_LAYOUT['core'].values())), 'HOST_PREPARATION_EFFECT_DESCRIPTOR')
        self.retained['core'] = retained

    def publish(self):
        self._current()
        for role in ('core', 'console'):
            left, right = self._pair()
            self.data[role]['broker'] = left
            self.data['broker'][role] = right
        socket_ids = {role: {peer: _identity(sock.fileno()) for peer, sock in channels.items()}
                      for role, channels in self.data.items()}
        self.launch = build_launch(self.enrollment, self.activation, self.generation, os.getpid(),
                                   {role: handle.pin for role, handle in self.pins.items()}, socket_ids,
                                   self.control_ids, self.store_ids, digest(self.guardian_readiness))
        check_launch(self.launch, self.enrollment, self.activation, self.boot, boottime_ns())
        self.launch_sha = digest(self.launch)
        self.auth = AuthenticationWindow(self.launch, self.enrollment)
        self.publication.publish('launch.json', self.launch)
        self.publication.publish('core-readiness.json', {'launch_sha256': self.launch_sha,
                                                        'effect_authority': False, **self.guardian_readiness})

    def install(self, role):
        inputs = {'local_pidfd': self.roles[role][1]}
        for peer, sock in self.data[role].items():
            inputs[peer + '_socket'] = sock.fileno()
            inputs[peer + '_pidfd'] = self.roles[peer][1]
        inputs.update({'vt': self.seat.terminal} if role == 'console' else self.store)
        names = list(stage_layout(role))
        require(inputs.keys() == set(names), 'HOST_DESCRIPTOR_ALLOWLIST_CHANGED')
        self.links[role].send('install', {'launch_sha256': self.launch_sha, 'names': names}, self.deadline,
                              [inputs[name] for name in names])
        for endpoint in self.data[role].values():
            endpoint.close()

    def ready(self, role):
        _, value, _ = self.links[role].receive(self.deadline, kind='ready')
        require(value == {'launch_sha256': self.launch_sha, 'role': role}, 'HOST_ROLE_READINESS_CHANGED')

    def verify_ready(self):
        self._current()
        for role in ROLES:
            pid = self.roles[role][0]
            observed = observed_fds(pid)
            check_fd_numbers(role, observed.keys(), self.retained[role], staged=True)
            self._fixed_descriptors(role, observed)
            for fd, identity in self.retained[role].items():
                require(FileIdentity.from_stat(observed[fd]) == identity, 'HOST_CORE_PREPARATION_CHANGED')
            layout = stage_layout(role)
            for peer in (role, *PEERS[role]):
                fd = layout['local_pidfd' if peer == role else peer + '_pidfd']
                verify_pidfd(observed_info(pid, fd), self.roles[peer][0])
            identities = {row['socket_fd']: row['socket_identity'] for row in self.launch['channels'][role]}
            identities.update({layout[name]: self.store_ids[name] for name in STORE_NAMES} if role != 'console'
                              else {layout['vt']: self.enrollment['terminal']})
            for fd, identity in identities.items():
                require(asdict(FileIdentity.from_stat(observed[fd])) == identity, 'HOST_DESCRIPTOR_IDENTITY_CHANGED')

    def activate(self):
        self._current()
        check_credential(self.credential, self.activation['credential'])
        payload = {'launch_sha256': self.launch_sha}
        self.publication.publish('active.json', payload)
        for role in ('console', 'broker', 'core'):
            self.links[role].send('start', payload, self.deadline, [self.credential] if role == 'core' else [])

    def _request(self, role, kind, value):
        fields(value, ('launch_sha256', 'request'))
        require(value['launch_sha256'] == self.launch_sha, 'HOST_CONTROL_LAUNCH_CHANGED')
        body = value['request']
        if kind == 'check':
            fields(body, ())
            return {}
        if kind == 'offer' and role == 'broker':
            self.auth.register(encode_packet('offer', body), boottime_ns())
            return {}
        if kind == 'go' and role == 'console':
            pending = self.auth.go(body, boottime_ns())
            self.publication.publish('pending-go.json', pending)
            return {'pending_sha256': digest(pending)}
        if kind == 'auth':
            fields(body, ('offer_sha256',))
            pending = self.auth.pending
            require(pending is not None and body['offer_sha256'] == pending['offer_sha256']
                    and boottime_ns() < pending['deadline_ns'], 'HOST_AUTHENTICATION_NOT_PENDING')
            if self.auth.result is None:
                try:
                    envelope = _root_json(HOST / 'polkit-receipt.json', 8192)
                except FileNotFoundError:
                    return {'result_sha256': None}
                proof = self.verifier.open(_AUTH_DOMAIN, envelope, self.enrollment['auth_public_key'])
                self._current(active=True)
                result = self.auth.approve(proof, digest(envelope), boottime_ns())
                self.publication.publish('auth-result.json', result)
            return {'result_sha256': digest(self.auth.result)}
        raise PlatformHeld('HOST_CONTROL_OPERATION_DENIED')

    def monitor(self):
        poll = select.poll()
        controls = {link.sock.fileno(): role for role, link in self.links.items()}
        for fd in controls:
            poll.register(fd, select.POLLIN | select.POLLRDHUP)
        for _, pidfd, _ in self.roles.values():
            poll.register(pidfd, select.POLLIN)
        while True:
            self._current(active=True)
            for fd, events in poll.poll(50):
                require(fd in controls and events == select.POLLIN, 'HOST_ROLE_EXITED')
                self._current(active=True)
                role = controls[fd]
                link = self.links[role]
                cut = min(self.active_deadline, boottime_ns() + SEC // 2)
                kind, value, _ = link.receive(cut)
                response = self._request(role, kind, value)
                self._current(active=True)
                link.send(kind, {'launch_sha256': self.launch_sha, 'response': response}, cut)

    def revoke(self):
        try:
            self.publication.revoke()
        finally:
            try:
                for link in self.links.values():
                    link.close()
            finally:
                require(terminate_children(self.children, grace=32 if self.auth else 2), 'HOST_CHILD_REAP_HELD')


def supervisor_main():
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    os.umask(0o077)
    with ExitStack() as stack:
        sequence(LinuxLaunch(stack, lambda: stopped))


def _check_installed(role, control, launch, before):
    from .console import _check_terminal
    from .guardian_startup import describe_store_descriptor
    from .supervisor import _inherited_channel, _process_pin

    layout = stage_layout(role)
    check_fd_numbers(role, fd_numbers(), before - ENTRY_FDS, staged=True)
    require(_identity(CONTROL_FD) == launch['controls'][role]
            and os.getppid() == launch['supervisor_pid'] == control.link.peer[0], 'HOST_CONTROL_PARENT_CHANGED')
    local = _process_pin(launch['processes'][role])
    require((os.getpid(), os.getuid(), os.getgid()) == (local.peer.pid, local.peer.uid, local.peer.gid),
            'HOST_ROLE_IDENTITY_CHANGED')
    _check_pidfd(layout['local_pidfd'], local.peer.pid)
    for row in launch['channels'][role]:
        spec = _inherited_channel(row)
        _check_pidfd(spec.peer_pidfd, spec.peer_process.peer.pid)
        with socket.socket(fileno=os.dup(spec.socket_fd)) as sock:
            require(validate_socket(sock) == spec.socket_identity, 'HOST_CHANNEL_DESCRIPTOR_CHANGED')
    if role == 'console':
        from .launch_contract import VT

        _check_terminal(layout['vt'], FileIdentity(**launch['console']['identity']), VT)
    else:
        metadata = launch['stores'][role]['metadata']
        dev = metadata['directory']['identity']['device']
        for name, row in metadata.items():
            require(describe_store_descriptor(layout[name], name, local.peer.uid if role == 'core' else row['owner_uid'],
                                              dev) == row['identity'], 'HOST_STORE_IDENTITY_CHANGED')


def _role_barrier(role, control, enrollment, activation, before, deadline):
    layout = stage_layout(role)
    _, body, rights = control.link.receive(deadline, kind='install', count=len(layout))
    try:
        fields(body, ('launch_sha256', 'names'))
        launch = _root_json(RUN / 'launch.json')
        check_launch(launch, enrollment, activation, boot_id(), boottime_ns())
        require(body['names'] == list(layout) and digest(launch) == body['launch_sha256'],
                'HOST_INSTALL_MANIFEST_CHANGED')
    except BaseException:
        for fd in rights:
            os.close(fd)
        raise
    install_descriptors(layout, rights, before)
    _check_installed(role, control, launch, before)
    control.launch_sha256 = body['launch_sha256']
    control.link.send('ready', {'launch_sha256': control.launch_sha256, 'role': role}, deadline)
    payload = {'launch_sha256': control.launch_sha256}
    _, start, rights = control.link.receive(deadline, kind='start', count=int(role == 'core'))
    try:
        require(start == payload == _root_json(RUN / 'active.json'), 'HOST_ACTIVATION_HELD')
    except BaseException:
        for fd in rights:
            os.close(fd)
        raise
    if role == 'core':
        install_descriptors({'credential': FD_LAYOUT['core']['credential']}, rights, fd_numbers() - set(rights))
        check_credential(FD_LAYOUT['core']['credential'], activation['credential'])
    check_fd_numbers(role, fd_numbers(), before - ENTRY_FDS)


def take_role_control(role):
    """The protected endpoint can only be opened once in each fixed role."""
    global _CONTROL
    require(_CONTROL is not None and _CONTROL[0] == role, 'HOST_FIXED_ROLE_BOOTSTRAP_REQUIRED')
    _, control = _CONTROL
    _CONTROL = None
    return control


def role_main(role):
    global _CONTROL
    from . import open_protected_endpoint
    from .process_launch import _prctl, _PR_SET_PDEATHSIG

    def stop(signum, frame):
        raise SystemExit(78)

    require(role in ROLES and dict(os.environ) == ENV and os.getuid() == os.geteuid() != 0
            and fd_numbers() == ENTRY_FDS, 'HOST_FIXED_ROLE_BOOTSTRAP_REQUIRED')
    initial_namespaces()
    signal.signal(signal.SIGTERM, stop)
    os.set_inheritable(CONTROL_FD, False)
    os.set_inheritable(SUPERVISOR_PIDFD, False)
    _prctl(_PR_SET_PDEATHSIG, signal.SIGTERM)
    confine_role(role)
    deadline = boottime_ns() + 30 * SEC
    parent = os.getppid()
    require(parent > 1, 'HOST_CONTROL_PARENT_CHANGED')
    control = RoleControl(parent)
    try:
        enrollment = _root_json(ETC / 'enrollment.json')
        activation = _root_json(ETC / 'activation.json')
        check_enrollment(enrollment)
        check_activation(activation, enrollment, boot_id(), boottime_ns())
        deadline = min(deadline, activation['expires_ns'])
        control.link.send('hello', {'role': role}, deadline)
        with ExitStack() as stack:
            governor = None
            if role == 'core':
                _, prep, _ = control.link.receive(deadline, kind='prepare')
                require(prep == {'enrollment_sha256': digest(enrollment)}, 'HOST_CORE_PREPARATION_CHANGED')
                governor, body = stack.enter_context(prepare_guardian(enrollment))
                control.link.send('prepared', body, deadline)
            _role_barrier(role, control, enrollment, activation, fd_numbers(), deadline)
            _CONTROL = (role, control)
            if role == 'core':
                from runtime.webapp import _serve_protected_question

                _serve_protected_question(governor)
            else:
                endpoint = open_protected_endpoint(role)
                try:
                    if role == 'broker':
                        endpoint._serve_broker()
                    else:
                        endpoint._serve_console()
                finally:
                    endpoint.close()
    finally:
        _CONTROL = None
        control.close()
