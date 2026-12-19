"""Exercise the production admission logic over inert Linux and auth observations."""

from copy import deepcopy
from dataclasses import asdict
import errno
import hashlib
import os
import socket
import stat
import struct
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform import authentication, bootstrap, launch_channel as channel, launch_contract as contract
from runtime.host_authority_platform.linux import FileIdentity, PeerCredentials, ProcessPin
from runtime.host_authority_platform.wire import canonical_bytes, digest


BOOT = '00000000-0000-0000-0000-000000000001'
NOW = 10 * contract.SEC


@pytest.fixture
def enrolled():
    def sha(value):
        return digest(['fixture', value])

    def identity(inode):
        return asdict(FileIdentity(123, inode))

    roles = {role: dict(uid=3000 + count, gid=4000 + count, label='aioa (enforce)')
             for count, role in enumerate(contract.ROLES)}
    namespaces = tuple(FileIdentity(100, n) for n in (1, 2, 3))
    owner = ProcessPin(PeerCredentials(440, 1000, 1000), BOOT, 777, 1, namespaces,
                       FileIdentity(123, 10), sha('owner-exe'), 'owner-tty (enforce)', '/user.slice/session-c8.scope')
    session = dict(session_id='c8', seat='seat0', vt=12, metadata_identity=identity(11))
    enrollment = {
        'schema': 'aioa.direct-chat.enrollment.v2', 'scope': ['local', 'owner', 'private', 'direct'],
        'deployment': 'fixture', 'revision': 4, 'assignment_revision': 2, 'source_head': '1' * 40,
        'source_tree': '2' * 40, 'roles': roles, 'supervisor_label': 'aioa (enforce)', 'session': session,
        'human': {'uid': 1000, 'gid': 1000, 'user': 'owner', 'account_generation': sha('generation'),
                  'process': asdict(owner)},
        'terminal': identity(12), 'store': {'directory_identity': identity(13), 'generation': 1,
                                            'format': 1, 'mode': 'NEW_ONLY'},
        'limits': {key: {'money_nano': 5, 'risk_units': 1} for key in ('task', 'owner_provider', 'global')},
        'assessor_public_key': sha('assessor'), 'auth_public_key': sha('issuer'),
        **{name: sha(name) for name in (*contract.QUALIFICATION, *contract.SOURCE_HASHES)},
    }
    enrollment.update(account_sha256=digest(['owner', 1000, 1000, sha('generation')]),
                      console_session_sha256=digest(session))
    activation = {
        'schema': 'aioa.direct-chat.activation.v1', 'enrollment_sha256': digest(enrollment), 'boot': BOOT,
        'issued_ns': NOW - 1, 'expires_ns': NOW + 80 * contract.SEC, 'qualification_grant_sha256': sha('grant'),
        'mode': 'OWNER_SCOPED_ONE_LAUNCH', 'credential': {'identity': identity(14), 'size': 43,
                                                        'verity_sha256': sha('verity')},
    }
    qualification = {
        'schema': 'aioa.direct-chat.host-qualification.v1', 'enrollment_sha256': digest(enrollment),
        'activation_sha256': digest(activation), 'checks': {
            name: {'state': 'OS_PATH_PASS', 'receipt_sha256': enrollment[name]} for name in contract.QUALIFICATION},
    }
    pins = {
        role: ProcessPin(PeerCredentials(500 + i, profile['uid'], profile['gid']), BOOT, 200 + i, 33, namespaces,
                         FileIdentity(123, 15), enrollment['python_sha256'], profile['label'], contract.UNIT_CGROUP)
        for i, (role, profile) in enumerate(roles.items())
    }
    sockets = {role: {peer: identity(20 + i * 2 + j) for j, peer in enumerate(peers)}
               for i, (role, peers) in enumerate(contract.PEERS.items())}
    controls = {role: identity(40 + i) for i, role in enumerate(roles)}
    store = {'directory': identity(13), 'records': identity(16), 'provisioning': identity(17)}
    launch = contract.build_launch(enrollment, activation, 33, 470, pins, sockets, controls, store, sha('readiness'))
    return SimpleNamespace(enrollment=enrollment, activation=activation, qualification=qualification,
                           launch=launch, pins=pins, sha=sha)


@pytest.mark.parametrize('fault', ('missing', 'unknown', 'null', 'wrong-uid', 'wrong-seat', 'unqualified',
                                   'tampered-activation', 'stale-boot', 'expiry', 'wrong-record'))
def test_strict_enrollment_and_activation(enrolled, fault):
    e, a, q = enrolled.enrollment, enrolled.activation, enrolled.qualification
    contract.check_enrollment(e)
    contract.check_activation(a, e, BOOT, NOW)
    contract.check_qualification(q, e, a)
    if fault == 'missing':
        del e['store']
    if fault == 'unknown':
        e['question_port'] = 40917
    if fault == 'null':
        e['exclusive_physical_vt_sha256'] = None
    if fault == 'wrong-uid':
        e['roles']['core']['uid'] = e['human']['uid']
    if fault == 'wrong-seat':
        e['session']['seat'] = 'seat1'
    if fault == 'unqualified':
        q['checks']['fresh_auth_self_sha256']['state'] = 'OFFLINE_TEST_PASS'
    if fault == 'tampered-activation':
        a['issued_ns'] -= 1
    if fault == 'stale-boot':
        a['boot'] = 'foreign'
    if fault == 'expiry':
        a['expires_ns'] = NOW
    if fault == 'wrong-record':
        q['checks']['guardian_provisioning_sha256']['receipt_sha256'] = enrolled.sha('substituted')
    with pytest.raises(PlatformHeld):
        contract.check_enrollment(e)
        contract.check_activation(a, e, BOOT, NOW)
        contract.check_qualification(q, e, a)


@pytest.mark.parametrize('field,value', [
    ('peer', {'pid': 870, 'uid': 3000, 'gid': 4000}),
    ('peer', {'pid': 500, 'uid': 1000, 'gid': 4000}),
    ('start_ticks', 10), ('executable_sha256', '3' * 64), ('security_label', 'unconfined'),
    ('cgroup', '/other'), ('namespaces', [{'device': 123, 'inode': 42}] * 3),
])
def test_full_role_and_descriptor_manifest_binds_peer_identity(enrolled, field, value):
    launch, e, a = enrolled.launch, enrolled.enrollment, enrolled.activation
    contract.check_launch(launch, e, a, BOOT, NOW)
    launch['processes']['core'][field] = value
    with pytest.raises(PlatformHeld):
        contract.check_launch(launch, e, a, BOOT, NOW)


def test_descriptor_number_error_even_with_valid_inode(enrolled):
    launch, e, a = enrolled.launch, enrolled.enrollment, enrolled.activation
    launch['channels']['core'][0]['socket_fd'] += 1
    with pytest.raises(PlatformHeld, match='HOST_LAUNCH_RECORD_CHANGED'):
        contract.check_launch(launch, e, a, BOOT, NOW)


@pytest.mark.parametrize('fault', (None, 'hello', 'prepare', 'ready', 'verify_ready', 'monitor'))
def test_actual_sequence_revokes_on_partial_start_and_role_loss(fault):
    events = []
    staged = set()
    published = active = False

    class InertHost:
        def __getattr__(self, step):
            def do(role=None):
                nonlocal published, active
                events.append((step, role))
                if fault == step:
                    raise PlatformHeld('FIXTURE_REVOKED')
                if step == 'publish':
                    published = True
                if step == 'install':
                    assert published and not active
                    assert 'credential' not in contract.stage_layout(role)
                    staged.add(role)
                if step == 'ready':
                    assert role in staged and not active
                if step == 'activate':
                    assert staged == set(contract.ROLES)
                    assert {r for name, r in events if name == 'ready'} == set(contract.ROLES)
                    active = True
                if step == 'revoke':
                    published = active = False
            return do

    if fault:
        with pytest.raises(PlatformHeld, match='FIXTURE_REVOKED'):
            bootstrap.sequence(InertHost())
    else:
        bootstrap.sequence(InertHost())
    assert events[-1] == ('revoke', None) and not published and not active
    assert sum(step == 'activate' for step, _ in events) == int(fault in (None, 'monitor'))


@pytest.mark.parametrize('loss', ('boot/seat', 'role', 'publication', 'stop', 'expiry'))
def test_running_supervisor_rechecks_and_revokes_at_each_observation(monkeypatch, loss):
    launch = object.__new__(bootstrap.LinuxLaunch)
    launch.deadline = launch.active_deadline = NOW + 1
    launch.stopped = lambda: loss == 'stop'
    launch.publication, launch.seat, peer = Mock(), Mock(), Mock()
    launch.static, launch.pins, launch.store = {}, {'core': peer}, None
    launch.filters, launch.native = 2, Mock()
    monkeypatch.setattr(bootstrap, 'boottime_ns', lambda: NOW + int(loss == 'expiry'))
    monkeypatch.setattr(bootstrap, 'check_role_hardening', Mock())
    if loss in ('boot/seat', 'role', 'publication'):
        boundary = {'boot/seat': launch.seat, 'role': peer, 'publication': launch.publication}[loss]
        boundary.check.side_effect = PlatformHeld('OBSERVATION_REVOKED')
    with pytest.raises(PlatformHeld):
        launch._current(active=True)


def test_wrong_scm_peer_and_extra_rights_close_every_received_fd(monkeypatch):
    link = object.__new__(channel.ControlLink)
    link._check, link.sock = Mock(), Mock()
    link.peer = (440, 0, 0)
    close = Mock()
    monkeypatch.setattr(channel.os, 'close', close)
    raw = contract.control_frame('hello', {'role': 'core'})
    link.sock.recvmsg.return_value = (raw, [
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack('=iII', 441, 0, 0)),
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('=ii', 95, 96)),
    ], 0, None)
    with pytest.raises(PlatformHeld, match='HOST_CONTROL_PEER_OR_DESCRIPTORS_CHANGED'):
        link.receive(NOW, kind='hello', count=1)
    assert [call.args[0] for call in close.call_args_list] == [95, 96]


@pytest.fixture
def offered(enrolled):
    from runtime.host_authority_platform.review import MODEL, Offer, ReviewPlan
    from runtime.mission.direct_chat import DirectChatTurn, DirectModelBinding

    e, launch = enrolled.enrollment, enrolled.launch
    model = DirectModelBinding(MODEL, 'alibaba', 'fixture revision', enrolled.sha('catalog model'),
                               enrolled.sha('route'), '0.01')
    turn = DirectChatTurn(model, enrolled.sha('session'), 'LIVE', 'Test prompt', '{}', ())
    plan_json = canonical_bytes({'run_id': 'cpl-' + '1' * 32, **turn.plan_fields()}).decode('ascii')
    review = ReviewPlan(plan_json, hashlib.sha256(plan_json.encode()).hexdigest(), e['source_head'], e['source_tree'],
                        tuple(e['scope']), e['deployment'], e['revision'], e['source_sha256'], enrolled.sha('readiness'),
                        e['policy_sha256'], e['catalog_sha256'], enrolled.sha('quote'), enrolled.sha('readback'), 1, '{}')
    pins = launch['instances']
    offer = Offer(review, enrolled.sha('challenge'), pins['broker'], pins['core'], pins['console'],
                  NOW - 1, NOW + contract.SEC)
    return offer, authentication.AuthenticationWindow(launch, e)


def _go(offer):
    return {'offer_sha256': offer.sha256, 'display_sha256': authentication.display_hash(offer), 'go_ns': NOW}


def _proof(pending):
    return {'schema': 'aioa.direct-chat.polkit-receipt.v1', 'pending_sha256': digest(pending),
            'action': pending['action'], 'authentication': 'fresh_auth_self', 'subject': pending['subject'],
            'identity_user': pending['user'], 'pam_service': 'polkit-1', 'cached': False, 'fallback_admin': False,
            'polkit_cookie_sha256': 'c' * 64, 'authenticated_ns': NOW + 1}


def test_exact_offer_and_separate_human_identity_are_required_once(offered, enrolled, monkeypatch):
    from runtime.host_authority_platform import direct

    offer, auth = offered
    auth.register(offer.packet, NOW)
    pending = auth.go(_go(offer), NOW)
    with pytest.raises(PlatformHeld):
        auth.register(offer.packet, NOW)
    with pytest.raises(PlatformHeld):
        auth.go(_go(offer), NOW)
    args = ('440', 'owner', 'c8', 'seat0', *authentication.detail_values(pending))
    authentication.verify_subject(pending, auth.launch, auth.enrollment, args, NOW)
    with pytest.raises(PlatformHeld):
        authentication.verify_subject(pending, auth.launch, auth.enrollment, ('502', *args[1:]), NOW)
    argv = authentication.pkcheck_argv(pending)
    assert argv[0] == '/usr/bin/pkcheck' and '440,777,1000' in argv and '--enable-internal-agent' not in argv
    proof = _proof(pending)
    result = auth.approve(proof, enrolled.sha('signed receipt fixture'), NOW + 1)
    monkeypatch.setattr(direct, 'boottime_ns', lambda: NOW + 1)
    binding = {**enrolled.enrollment, 'boot': BOOT, 'host_binding': authentication.auth_binding(auth.launch,
                                                                                                 auth.enrollment)}
    direct._check_authentication(result, offer, binding)
    with pytest.raises(PlatformHeld):
        auth.approve(proof, enrolled.sha('signed receipt fixture'), NOW + 1)
    with pytest.raises(PlatformHeld):
        direct._check_authentication({**result, 'launch_sha256': enrolled.sha('other launch')}, offer, binding)


@pytest.mark.parametrize('changed', ('cookie', 'uid', 'pid', 'ticks', 'actor', 'cache', 'admin', 'stale', 'other-attempt'))
def test_reject_wrong_or_stale_authenticated_subject(offered, enrolled, changed):
    offer, auth = offered
    auth.register(offer.packet, NOW)
    pending = auth.go(_go(offer), NOW)
    proof = deepcopy(_proof(pending))
    if changed in ('uid', 'pid', 'ticks'):
        proof['subject'][{'uid': 'uid', 'pid': 'pid', 'ticks': 'start_ticks'}[changed]] += 1
    else:
        field, value = {'cookie': ('polkit_cookie_sha256', '0' * 64), 'actor': ('identity_user', 'console-role'),
                        'cache': ('cached', True), 'admin': ('fallback_admin', True), 'stale': ('authenticated_ns', NOW),
                        'other-attempt': ('pending_sha256', enrolled.sha('other'))}[changed]
        proof[field] = value
    with pytest.raises(PlatformHeld):
        auth.approve(proof, enrolled.sha('signed receipt fixture'), NOW + 1)


def test_stale_offer_and_wrong_display_are_denied(offered):
    offer, auth = offered
    with pytest.raises(PlatformHeld):
        auth.register(offer.packet, offer.expires_ns)
    auth.register(offer.packet, NOW)
    with pytest.raises(PlatformHeld):
        auth.go({**_go(offer), 'display_sha256': '1' * 64}, NOW)


def test_qualification_checks_read_only_fs_verity_metadata_without_secret_reads(enrolled, monkeypatch):
    from runtime.host_authority_platform import guardian_startup

    spec = enrolled.activation['credential']
    monkeypatch.setattr(guardian_startup, 'inherited_fd', lambda _fd: SimpleNamespace(
        st_mode=stat.S_IFREG | 0o400, st_uid=0, st_nlink=1, st_size=spec['size'],
        st_dev=spec['identity']['device'], st_ino=spec['identity']['inode']))
    access = Mock(return_value=os.O_RDONLY)
    monkeypatch.setattr(guardian_startup.fcntl, 'fcntl', access)
    monkeypatch.setattr(guardian_startup.os, 'pread', Mock(side_effect=AssertionError('secret read')))
    def measure(fd, op, result, mutable):
        assert op == guardian_startup._FS_IOC_MEASURE_VERITY and mutable is True
        result[:] = struct.pack('=HH', 1, 32) + bytes.fromhex(spec['verity_sha256'])

    monkeypatch.setattr(guardian_startup.fcntl, 'ioctl', measure)
    guardian_startup.check_credential(22, spec)
    access.return_value = os.O_RDWR
    with pytest.raises(PlatformHeld):
        guardian_startup.check_credential(22, spec)
    access.return_value = os.O_RDONLY
    def unsealed(*_):
        raise OSError(errno.ENODATA, 'synthetic unsealed inode')

    monkeypatch.setattr(guardian_startup.fcntl, 'ioctl', unsealed)
    with pytest.raises(OSError):
        guardian_startup.check_credential(22, spec)


def test_real_startup_adapter_selects_one_guardian_and_preserves_latch(enrolled, tmp_path, monkeypatch):
    from runtime.core_admission import Capability
    from runtime.host_authority_platform import guardian_startup, supervisor
    from runtime.memory_patch.persistence._guardian_store import GuardianSQLite
    from runtime.mission.governor import GovernorPolicy, Limits
    from runtime.core_admission import OwnerScope

    directory = tmp_path / 'fixture-guardian'
    question = tmp_path / 'fixture-question'
    for path in (directory, question):
        path.mkdir(mode=0o700)
    e = enrolled.enrollment
    e['store']['directory_identity'] = asdict(FileIdentity.from_stat(directory.stat()))
    e['roles']['core']['uid'] = os.getuid()
    scope = OwnerScope(*e['scope'])
    limit = Limits(5, 1)
    e['governor_policy_sha256'] = GovernorPolicy(scope, e['deployment'], limit, limit, limit).digest
    monkeypatch.setattr(guardian_startup, 'STORE', directory)
    monkeypatch.setattr(guardian_startup, 'QUESTION', question)
    monkeypatch.setattr(supervisor, '_root_directory', lambda path: os.open(path, os.O_DIRECTORY | os.O_CLOEXEC))
    for forbidden in ('socket.socket', 'socket.getaddrinfo', 'subprocess.Popen'):
        monkeypatch.setattr(forbidden, Mock(side_effect=AssertionError('unexpected OS effect')))
    with guardian_startup.prepare_guardian(e) as (governor, report):
        core = governor.core
        factory = governor.runner._factory
        assert factory._guardian_binding.governor is governor and factory._guardian_binding.ledger.core is core
        assert type(factory._guardian_store) is GuardianSQLite and governor.runner.execution_gate is core.execution_gate
        assert report['effect_authority'] is False
        reader = core.local_operator(Capability.READ)
        assert report['core_session'] == reader.actor_session_id
        assert report['readback_history'] == governor.inspect(reader)
        assert report['readback_history']['epoch'] == 1
        assert {k: FileIdentity(**v).inode for k, v in report['identities'].items()} == {
            'directory': directory.stat().st_ino, 'records': factory.path.stat().st_ino,
            'provisioning': (directory / '.guardian-provisioned').stat().st_ino,
        }
    with pytest.raises(PlatformHeld, match='HOST_NEW_ONLY_ALREADY_CONSUMED'):
        with guardian_startup.prepare_guardian(e):
            pytest.fail('previous generation was re-opened for effect')


def test_changed_governor_policy_fails_before_guardian_open(enrolled, monkeypatch):
    from runtime.host_authority_platform import guardian_startup

    untouched = Mock(side_effect=AssertionError('store was opened'))
    monkeypatch.setattr(guardian_startup, 'open_guardian_directory', untouched)
    with pytest.raises(PlatformHeld, match='HOST_GOVERNOR_POLICY_CHANGED'):
        with guardian_startup.prepare_guardian(enrolled.enrollment):
            pytest.fail('changed policy passed')
    untouched.assert_not_called()


def test_launch_cleanup_preserves_the_attempt_and_foreign_inode(tmp_path, monkeypatch):
    from runtime.host_authority_platform import host_state as state
    from runtime.host_authority_platform.supervisor import _stamp

    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    launch = object.__new__(state.Publication)
    launch.directory, launch.records, launch.revoked = directory, {}, False
    try:
        for name in ('attempt.json', 'launch.json', 'active.json', 'pending-go.json', 'auth-result.json'):
            path = tmp_path / name
            path.write_text('{}')
            launch.records[name] = (_stamp(path.lstat()), digest({}))
        foreign = tmp_path / 'auth-result.json'
        foreign.write_text('{"substitution":true}')
        launch.revoke()
        assert launch.revoked is True
        assert {path.name for path in tmp_path.iterdir()} == {'attempt.json', 'auth-result.json'}
        assert foreign.read_text() == '{"substitution":true}'
        launch.revoke()
    finally:
        os.close(directory)


def test_full_numeric_id_maps_do_not_substitute_nested_namespace(monkeypatch):
    from runtime.host_authority_platform import process_launch

    monkeypatch.setattr(process_launch, '_read_at', lambda *_: b'0 0 4294967295\n')
    def identity(_directory, path):
        return FileIdentity(123, 0xeffffffc if path.endswith('/pid') else 777)

    monkeypatch.setattr(process_launch, '_identity_at', identity)
    with pytest.raises(PlatformHeld, match='HOST_INITIAL_USER_NAMESPACE_REQUIRED'):
        process_launch.initial_namespaces()


def test_supervisor_requires_signed_issuer_before_any_publication(offered, enrolled, monkeypatch):
    offer, auth = offered
    auth.register(offer.packet, NOW)
    pending = auth.go(_go(offer), NOW)
    launch = object.__new__(bootstrap.LinuxLaunch)
    launch.auth, launch.launch_sha, launch.enrollment = auth, digest(enrolled.launch), enrolled.enrollment
    launch.verifier, launch.publication, launch._current = Mock(), Mock(), Mock()
    launch.verifier.open.side_effect = PlatformHeld('HOST_SIGNATURE_DENIED')
    envelope = {'body': _proof(pending), 'signature': 'b' * 128}
    monkeypatch.setattr(bootstrap, '_root_json', lambda *_: envelope)
    monkeypatch.setattr(bootstrap, 'boottime_ns', lambda: NOW + 1)
    request = {'launch_sha256': launch.launch_sha, 'request': {'offer_sha256': offer.sha256}}
    with pytest.raises(PlatformHeld, match='HOST_SIGNATURE_DENIED'):
        launch._request('console', 'auth', request)
    launch.publication.publish.assert_not_called()
    launch.verifier.open.assert_called_once_with(bootstrap._AUTH_DOMAIN, envelope, enrolled.enrollment['auth_public_key'])


def test_review_cannot_substitute_fresh_core_session_or_history(enrolled, monkeypatch):
    from runtime.host_authority_platform import supervisor

    e = object.__new__(supervisor._SupervisorEndpoint)
    e._launch = enrolled.launch
    ready = {'core_session': enrolled.sha('same Core'), 'readback_history': {'version': 1}}
    e._launch['guardian_readiness_sha256'] = digest(ready)
    monkeypatch.setattr(supervisor, 'boottime_ns', lambda: NOW)
    record = {**ready, 'plan': {}, 'materials': {}, 'expires_ns': NOW + 100, 'trace_sha256': enrolled.sha('trace')}
    for changed in ({'core_session': enrolled.sha('other Core')}, {'readback_history': {'version': 2}}):
        monkeypatch.setattr(supervisor, '_root_json', lambda *_: {**record, **changed})
        with pytest.raises(PlatformHeld, match='HOST_CORE_READINESS_CHANGED'):
            e._review()
