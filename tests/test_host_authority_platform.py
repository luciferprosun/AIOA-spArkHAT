"""Offline invariants for the platform adapter. All descriptors are synthetic."""

import errno
import json
import os
import socket
import stat
import struct
import threading
from contextlib import ExitStack
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest


NOW = 10_000_000_000
SECOND = 1_000_000_000
BOOT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
H = 'a' * 64
MODEL = 'qwen/qwen4-35b-a3b'


def test_platform_production_boundary_has_no_enable_or_descriptor_side_effect():
    from runtime import host_authority_platform as platform

    probe = Mock(side_effect=AssertionError('caller-supplied authority was used'))
    with patch('socket.socket', side_effect=AssertionError('socket creation')), patch('os.open', probe):
        assert platform.status()['effect_authority'] is False
        with pytest.raises(platform.PlatformHeld, match='HOST_AUTHORITY_BLOCKED_AUTH'):
            platform.open_protected_endpoint('broker', qualified=True, bootstrap=probe)
    probe.assert_not_called()


def test_platform_packets_are_canonical_bounded_and_exclude_legacy_test_frames():
    from runtime.host_authority_platform import PlatformHeld, wire

    packet = wire.encode_packet('read-request', {'value': 'α\n\x1b'})
    assert wire.decode_packet(packet, {'read-request'}) == ('read-request', {'value': 'α\n\x1b'})
    for bad in (
        b' ' + packet, packet[:-1], b'x' * (wire.MAX_PACKET_BYTES + 1),
        packet.replace(b'"value":', b'"value":"other","value":'),
        packet.replace(b'"value":', b'"effect_authority":true,"value":', 1)[:-1] + b',"scope":"LIVE"}',
        b'{"kind":"read-request","mode":"TEST","payload":{},"schema":"aioa.host-authority.v1"}',
        b'{"kind":"read-request","payload":{"number":1e2},"version":1}',
    ):
        with pytest.raises(PlatformHeld):
            wire.decode_packet(bad, {'read-request'})
    with pytest.raises(PlatformHeld):
        wire.decode_packet(packet, {'decision'})


def _pin(linux, pid, uid, generation=4):
    return linux.ProcessPin(linux.PeerCredentials(pid, uid, uid), BOOT, 550, generation,
                            tuple(linux.FileIdentity(1, n) for n in (41, 42, 43)),
                            linux.FileIdentity(3, pid), H, 'profile (enforce)', '/system.slice/aioa')


def test_platform_process_observation_detects_restart_namespace_and_executable_substitution():
    from runtime.host_authority_platform import PlatformHeld, linux

    pin = _pin(linux, 123, 1000)
    # Kernel stat comm may include spaces and closing parentheses.
    stat_line = b'123 (a ) broker) S ' + b'0 ' * 18 + b'550 0\n'
    status = (b'Name:\tfixture\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n')
    kernel = {'stat': stat_line, 'status': status, 'attr/current': b'profile (enforce)\n',
              'cgroup': b'0::/system.slice/aioa\n'}
    namespaces = dict(zip(linux.NAMESPACES, pin.namespaces, strict=True))
    stamp = (3, 123, 15, 20, 30)
    with (patch.object(linux, 'boot_id', return_value=BOOT),
          patch.object(linux, '_check_pidfd') as liveness,
          patch.object(linux.os, 'open', return_value=10), patch.object(linux.os, 'close'),
          patch.object(linux, '_read_at', side_effect=lambda fd, name, size: kernel[name]),
          patch.object(linux, '_identity_at', side_effect=lambda fd, name: namespaces[name]),
          patch.object(linux, '_exe_at', return_value=(pin.executable, stamp, H)) as exe):
        process = linux.pin_process(pin, 7)
        assert process.pin.instance_sha256 == pin.instance_sha256
        assert liveness.call_count == 2
        kernel['stat'] = stat_line.replace(b'550', b'551')
        with pytest.raises(PlatformHeld):
            process.check()
        kernel['stat'] = stat_line
        namespaces[linux.NAMESPACES[1]] = linux.FileIdentity(1, 999)
        with pytest.raises(PlatformHeld):
            process.check()
        namespaces[linux.NAMESPACES[1]] = pin.namespaces[1]
        exe.return_value = (pin.executable, (3, 123, 15, 21, 31), H)
        with pytest.raises(PlatformHeld):
            process.check()
        liveness.side_effect = PlatformHeld('PEER_EXITED')
        with pytest.raises(PlatformHeld, match='PEER_EXITED'):
            process.check()


def test_platform_pidfd_observation_rejects_non_pidfd_wrong_pid_and_exit():
    from runtime.host_authority_platform import PlatformHeld, linux

    poll = Mock()
    poll.poll.return_value = []
    with (patch.object(linux, 'inherited_fd'), patch.object(linux.os, 'readlink', return_value='anon_inode:[pidfd]') as link,
          patch.object(linux, '_read_at', return_value=b'pos:\t0\nPid:\t123\nNSpid:\t123\n') as info,
          patch.object(linux.select, 'poll', return_value=poll)):
        linux._check_pidfd(7, 123)
        with pytest.raises(PlatformHeld, match='PIDFD_PROCESS_CHANGED'):
            linux._check_pidfd(7, 124)
        info.return_value = b'Pid:\t123\nPid:\t123\n'
        with pytest.raises(PlatformHeld, match='PIDFD_PROCESS_CHANGED'):
            linux._check_pidfd(7, 123)
        info.return_value = b'Pid:\t123\n'
        poll.poll.return_value = [(7, 1)]
        with pytest.raises(PlatformHeld, match='PEER_EXITED'):
            linux._check_pidfd(7, 123)
        link.return_value = '/synthetic/regular-file'
        with pytest.raises(PlatformHeld, match='PIDFD_REQUIRED'):
            linux._check_pidfd(7, 123)


def _channel(stack, roles=('broker', 'console'), **overrides):
    from runtime.host_authority_platform import linux, transport

    sock = Mock()
    dup_fds = iter((24, 25, 26))
    local, peer = _pin(linux, 101, 1000), _pin(linux, 200, 2000)
    spec = transport.InheritedChannel(*roles, 4, linux.FileIdentity(7, 42), local, 5, peer, 6, NOW + 5 * SECOND)
    spec = replace(spec, **overrides)
    sock.family = socket.AF_UNIX
    sock.getsockname.return_value = sock.getpeername.return_value = ''
    sock.fileno.return_value = 24
    sock.getsockopt.side_effect = lambda level, option: {
        socket.SO_TYPE: socket.SOCK_SEQPACKET, socket.SO_PASSCRED: 1, socket.SO_ACCEPTCONN: 0,
    }[option]
    stack.enter_context(patch.object(transport.os, 'dup', side_effect=lambda fd: next(dup_fds)))
    closed = stack.enter_context(patch.object(transport.os, 'close'))
    stack.enter_context(patch.object(transport.os, 'getpid', return_value=101))
    stack.enter_context(patch.object(transport.os, 'get_inheritable', return_value=False))
    stack.enter_context(patch.object(transport.os, 'get_blocking', return_value=False))
    stack.enter_context(patch.object(transport.os, 'fstat', return_value=SimpleNamespace(
        st_mode=stat.S_IFSOCK, st_dev=7, st_ino=42)))
    wrapping = stack.enter_context(patch.object(transport.socket, 'socket', return_value=sock))
    stack.enter_context(patch.object(transport, '_channel_alive'))
    stack.enter_context(patch.object(transport, 'pin_process', side_effect=lambda pin, fd: Mock(pin=pin)))
    clock = stack.enter_context(patch.object(transport, 'boottime_ns', return_value=NOW))
    return spec, sock, closed, wrapping, clock


def _cred(pid=200, uid=2000):
    return (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack('=iII', pid, uid, uid))


def test_platform_transport_rejects_replaced_descriptor_before_wrapping():
    from runtime.host_authority_platform import PlatformHeld, linux, transport

    with ExitStack() as stack:
        spec, _, _, wrapping, _ = _channel(stack, socket_identity=linux.FileIdentity(7, 99))
        with pytest.raises(PlatformHeld):
            transport.open_candidate_channel(spec)
        wrapping.assert_not_called()


@pytest.mark.parametrize('controls,flags', (
    ([_cred(pid=201)], 0), ([_cred(uid=1000)], 0), ([], 0), ([_cred(), _cred()], 0),
    ([_cred()], socket.MSG_TRUNC), ([_cred()], socket.MSG_CTRUNC),
    ([_cred(), (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('=i', 91))], 0),
))
def test_platform_transport_fences_forged_peer_truncation_or_ancillary_data(controls, flags):
    from runtime.host_authority_platform import PlatformHeld, transport, wire

    with ExitStack() as stack:
        spec, sock, closed, wrapping, _ = _channel(stack)
        channel = transport.open_candidate_channel(spec)
        wrapping.assert_called_once_with(fileno=24)
        sock.recvmsg.return_value = (wire.encode_packet('decision', {}), controls, flags, None)
        with pytest.raises(PlatformHeld):
            channel.receive(NOW + SECOND)
        assert channel.closed
        sock.close.assert_called_once()
        if any(kind == socket.SCM_RIGHTS for _, kind, _ in controls):
            closed.assert_any_call(91)


def test_platform_transport_delivers_only_bound_packets_and_closes_on_stop():
    from runtime.host_authority_platform import PlatformHeld, transport, wire

    with ExitStack() as stack:
        spec, sock, _, _, _ = _channel(stack)
        channel = transport.open_candidate_channel(spec)
        sock.recvmsg.side_effect = [(wire.encode_packet(kind, {}), [_cred()], 0, None)
                                    for kind in ('decision', 'stop')]
        assert channel.receive(NOW + SECOND) == ('decision', {})
        with pytest.raises(PlatformHeld):
            channel.receive(NOW + SECOND)
        assert channel.closed
        sock.send.side_effect = AssertionError('STOP allowed another send')
        with pytest.raises(PlatformHeld):
            channel.send('offer', {}, NOW + SECOND)


def test_platform_outgoing_stop_closes_even_if_the_fence_cannot_be_sent():
    from runtime.host_authority_platform import PlatformHeld, transport

    with ExitStack() as stack:
        spec, sock, _, _, _ = _channel(stack)
        channel = transport.open_candidate_channel(spec)
        sock.send.side_effect = BlockingIOError(errno.EAGAIN, 'synthetic backpressure')
        with pytest.raises(PlatformHeld, match='FENCE_DELIVERY_FAILED'):
            channel.send('stop', {}, NOW + SECOND)
        with pytest.raises(PlatformHeld):
            channel.send('offer', {}, NOW + SECOND)
        assert channel.closed and sock.send.call_count == 1


def test_platform_channel_stop_wins_while_the_receiver_waits():
    from runtime.host_authority_platform import PlatformHeld, transport

    waiting, resume = threading.Barrier(2), threading.Barrier(2)
    result = []
    with ExitStack() as stack:
        spec, sock, _, _, _ = _channel(stack)
        channel = transport.open_candidate_channel(spec)
        sock.recvmsg.side_effect = BlockingIOError(errno.EAGAIN, 'synthetic empty queue')

        def wait(*args):
            waiting.wait(timeout=3)
            resume.wait(timeout=3)

        def receive():
            try:
                result.append(channel.receive(NOW + SECOND))
            except Exception as error:
                result.append(error)

        with patch.object(transport, 'wait_fd', side_effect=wait):
            worker = threading.Thread(target=receive, daemon=True)
            worker.start()
            waiting.wait(timeout=3)
            channel.stop()
            resume.wait(timeout=3)
            worker.join(timeout=3)
        assert not worker.is_alive()
        assert len(result) == 1 and isinstance(result[0], PlatformHeld)
        assert channel.closed and sock.recvmsg.call_count == 1


def _review(review):
    import hashlib

    plan = json.dumps({'provider_connection_id': 'openrouter', 'models': [MODEL] * 4,
                       'expected_generation_requests': 5, 'prompt': 'Ω\n\u202e',
                       'run_id': 'cpl-' + 'd' * 32, 'scope': 'TEST'},
                      ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return review.ReviewPlan(plan, hashlib.sha256(plan.encode()).hexdigest(), 'a' * 40, 'b' * 40,
                             ('local', 'owner', 'question', 'slot'), 'deployment', 2, H, H, H, H, H, H, 900_000)


def _window(review):
    return review.ReviewWindow(_review(review), broker_instance='b' * 64, core_instance='c' * 64,
                               console_instance='d' * 64, bound_until_ns=NOW + 5 * SECOND)


def test_platform_review_preserves_exact_text_rejects_drift_replay_and_expiry():
    from runtime.host_authority_platform import PlatformHeld, review, wire

    with (patch.object(review, 'boottime_ns', return_value=NOW) as clock,
          patch.object(review.os, 'getrandom', return_value=b'r' * 32) as rng):
        window = _window(review)
        offer = review.decode_offer(window.packet)
        assert json.loads(offer.plan.plan_json)['prompt'] == 'Ω\n\u202e'
        assert b'\x1b' not in review.render_review(offer)
        rng.assert_called_once_with(32, os.GRND_NONBLOCK)
        decision = review.encode_decision(offer, 'GO')
        observed = window.match(decision, observed_console_instance='d' * 64)
        assert observed.effect_authority is False
        with pytest.raises(PlatformHeld):
            window.match(decision, observed_console_instance='d' * 64)

        for field in ('plan_sha256', 'core_instance', 'console_instance', 'challenge'):
            window = _window(review)
            offer = review.decode_offer(window.packet)
            _, body = wire.decode_packet(review.encode_decision(offer, 'GO'), {'decision'})
            with pytest.raises(PlatformHeld):
                window.match(wire.encode_packet('decision', {**body, field: '9' * 64}),
                             observed_console_instance='d' * 64)
            with pytest.raises(PlatformHeld):
                window.match(review.encode_decision(offer, 'GO'), observed_console_instance='d' * 64)

        window = _window(review)
        decision = review.encode_decision(review.decode_offer(window.packet), 'GO')
        with pytest.raises(PlatformHeld):
            window.match(decision, observed_console_instance='e' * 64)
        window = _window(review)
        decision = review.encode_decision(review.decode_offer(window.packet), 'GO')
        clock.return_value = NOW + 5 * SECOND
        with pytest.raises(PlatformHeld):
            window.match(decision, observed_console_instance='d' * 64)


def test_platform_stop_wins_while_pending_decision_is_being_decoded():
    from runtime.host_authority_platform import PlatformHeld, review

    entered, finish = threading.Barrier(2), threading.Barrier(2)
    result = []
    with patch.object(review, 'boottime_ns', return_value=NOW):
        window = _window(review)
        packet = review.encode_decision(review.decode_offer(window.packet), 'GO')
        decode = review.decode_packet

        def delayed(*args):
            entered.wait(timeout=3)
            finish.wait(timeout=3)
            return decode(*args)

        def consume():
            try:
                result.append(window.match(packet, observed_console_instance='d' * 64))
            except Exception as error:
                result.append(error)

        with patch.object(review, 'decode_packet', side_effect=delayed):
            worker = threading.Thread(target=consume, daemon=True)
            worker.start()
            entered.wait(timeout=3)
            window.stop()
            finish.wait(timeout=3)
            worker.join(timeout=3)
        assert not worker.is_alive()
        assert len(result) == 1 and isinstance(result[0], PlatformHeld)


def test_platform_session_readback_rejects_remote_x11_and_other_session_data():
    from runtime.host_authority_platform import PlatformHeld, console, linux

    pin = console.SessionPin('c7', 'seat0', 7, linux.FileIdentity(10, 55))
    process = replace(_pin(linux, 123, 1000), cgroup='/user.slice/user-1000.slice/session-c7.scope')
    raw = b'UID=1000\nSEAT=seat0\nVTNR=7\nACTIVE=1\nREMOTE=0\nTYPE=tty\nSCOPE=session-c7.scope\n'
    console.check_session_record(raw, pin, process)
    for changed in (raw.replace(b'tty', b'x11'), raw.replace(b'REMOTE=0', b'REMOTE=1'),
                    raw.replace(b'UID=1000', b'UID=1001'), raw.replace(b'VTNR=7', b'VTNR=8'),
                    raw + b'ACTIVE=0\n', raw.replace(b'seat0', b'seat1')):
        with pytest.raises(PlatformHeld):
            console.check_session_record(changed, pin, process)
    with pytest.raises(PlatformHeld):
        console.check_session_record(raw, pin, replace(process, cgroup='/system.slice/elsewhere.service'))


@pytest.mark.parametrize('loses_input', (False, True))
def test_platform_console_uses_inherited_vt_and_prepares_only_dedicated_policykit_intent(loses_input):
    from runtime.host_authority_platform import PlatformHeld, console, linux, review, transport

    with ExitStack() as stack:
        spec, sock, _, _, _ = _channel(stack, ('console', 'broker'))
        channel = transport.open_candidate_channel(spec)
        stack.enter_context(patch.object(review, 'boottime_ns', return_value=NOW))
        stack.enter_context(patch.object(console, 'boottime_ns', return_value=NOW))
        window = review.ReviewWindow(_review(review), broker_instance=channel.peer_pin.instance_sha256,
                                     core_instance='c' * 64, console_instance=channel.local_pin.instance_sha256,
                                     bound_until_ns=NOW + 4 * SECOND)
        offer = review.decode_offer(window.packet)
        sock.recvmsg.return_value = (window.packet, [_cred()], 0, None)
        stack.enter_context(patch.object(console.os, 'dup', return_value=29))
        stack.enter_context(patch.object(console.os, 'isatty', return_value=True))
        stack.enter_context(patch.object(console.fcntl, 'fcntl', return_value=os.O_RDWR))
        stack.enter_context(patch.object(console, 'observe_local_session'))
        def stat_fd(fd):
            if fd in (8, 29):
                return SimpleNamespace(st_mode=stat.S_IFCHR, st_dev=11, st_ino=12, st_rdev=os.makedev(4, 7))
            return SimpleNamespace(st_mode=stat.S_IFSOCK, st_dev=7, st_ino=42)
        stack.enter_context(patch.object(console.os, 'fstat', side_effect=stat_fd))
        write = stack.enter_context(patch.object(console.os, 'write', side_effect=lambda fd, data: len(data)))
        terminal_input = b'' if loses_input else b'GO ' + offer.challenge.encode('ascii') + b'\n'
        stack.enter_context(patch.object(console.os, 'read', return_value=terminal_input))
        session = console.SessionPin('c7', 'seat0', 7, linux.FileIdentity(10, 55))
        terminal = console.open_candidate_console(channel, 8, linux.FileIdentity(11, 12), session)
        terminal.present(NOW + 4 * SECOND)
        assert write.call_args.args[0] == 29 and offer.packet in write.call_args.args[1]
        if loses_input:
            with pytest.raises(PlatformHeld, match='CONSOLE_INPUT_LOST'):
                terminal.collect()
            assert channel.closed
        else:
            intent = terminal.collect()
            assert intent.effect_authority is False
            auth = intent.policykit
            assert auth.argv[:5] == ('/usr/bin/pkcheck', '--action-id', 'org.aioa.sparkhat.owner-mission-go',
                                    '--process', '101,550,1000')
            assert auth.offer_sha256 == offer.sha256 and offer.challenge in auth.argv
            assert auth.effect_authority is False
            terminal.stop()
        sock.send.assert_not_called()


def test_platform_core_read_is_from_existing_cpl_and_governor_and_handoff_stays_held(tmp_path):
    from nv03_support import DurableFactory
    from runtime.core_admission import Capability
    from runtime.host_authority_platform import PlatformHeld, core, transport, wire
    from runtime.memory_patch.persistence.ports import TransactionRunner
    from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits
    from runtime.mission.question import QuestionMission

    operator = tmp_path / 'operator.env'
    operator.write_text('AIOA_QUESTION_TOKEN=' + '1' * 64 + '\n')
    operator.chmod(0o600)
    with ExitStack() as stack:
        stack.enter_context(patch('critical_loop.fixture.LocalCPLFixture', return_value=Mock(
            base_url='http://127.0.0.1:8123/api/v1')))
        mission = QuestionMission(tmp_path, fixture=True)
        stack.callback(mission.close)
        planned = mission.loop.plan({'prompt': 'Fixture question.', 'models': [MODEL] * 4})
        factory = DurableFactory(tmp_path / 'existing-governor.json')
        runner = TransactionRunner(mission.core, factory)
        stack.callback(runner.close)
        limit = Limits(1_000_000, 10)
        governor = CoreDualGovernor(mission.core, runner, GovernorPolicy(mission.scope, 'offline', limit, limit, limit))
        reader = mission.core.local_operator(Capability.READ)
        adapter = core.CoreReadAdapter(mission, governor, reader, planned['run_id'], planned['plan_hash'])
        spec, sock, _, _, _ = _channel(stack, ('core', 'broker'))
        stack.enter_context(patch.object(core, 'boottime_ns', return_value=NOW))
        channel = transport.open_candidate_channel(spec)
        query = {'read_challenge': 'e' * 64, 'run_id': planned['run_id'], 'plan_sha256': planned['plan_hash'],
                 'core_session': reader.actor_session_id, 'core_instance': channel.local_pin.instance_sha256,
                 'broker_instance': channel.peer_pin.instance_sha256, 'expires_ns': NOW + SECOND}
        sock.recvmsg.return_value = (wire.encode_packet('read-request', query), [_cred()], 0, None)
        sock.send.side_effect = lambda raw, flags: len(raw)
        with patch.object(governor, 'inspect', wraps=governor.inspect) as inspect:
            adapter.serve_read(channel, NOW + SECOND)
        assert inspect.call_count >= 1 and inspect.call_args.args == (reader,)
        _, response = wire.decode_packet(sock.send.call_args.args[0], {'core-readback'})
        assert response['binding'] == query and response['effect_authority'] is False
        assert response['observation']['phase'] == 'PLANNED'
        assert response['observation']['epoch'] == 0
        assert response['observation']['core_launch_generation'] == channel.local_pin.launch_generation
        assert response['observation']['core_assignment_revision'] == reader.assignment_revision
        assert response['observation']['global_exposure'] == {'money_nano': 0, 'risk_units': 0}
        with pytest.raises(PlatformHeld, match='PROTECTED_CORE_HANDOFF_HELD'):
            adapter.accept_handoff({'effect_authority': True})
        sock.recvmsg.return_value = (wire.encode_packet('read-request', {**query, 'plan_sha256': '0' * 64}),
                                    [_cred()], 0, None)
        with pytest.raises(PlatformHeld):
            adapter.serve_read(channel, NOW + SECOND)
        assert sock.send.call_count == 1 and channel.closed


@pytest.mark.parametrize('changed', (None, 'core_session', 'core_instance', 'launch_generation', 'replay_challenge'))
def test_platform_broker_reads_only_a_correlated_current_reply(changed):
    from runtime.host_authority_platform import PlatformHeld, core, transport, wire

    with ExitStack() as stack:
        spec, sock, _, _, _ = _channel(stack, ('broker', 'core'))
        channel = transport.open_candidate_channel(spec)
        stack.enter_context(patch.object(core, 'boottime_ns', return_value=NOW))
        stack.enter_context(patch.object(core, 'challenge', return_value='e' * 64))

        def sent(raw, flags):
            _, query = wire.decode_packet(raw, {'read-request'})
            reply = {'binding': dict(query), 'effect_authority': False, 'observation': {
                'phase': 'PLANNED', 'scope': 'TEST', 'trace_sha256': H, 'generation_requests': 0,
                'epoch': 1, 'state_version': 2, 'kill': False, 'global_exposure': {'money_nano': 0, 'risk_units': 0},
                'reservations_sha256': H, 'held_history': False, 'governor_policy_sha256': H,
                'readiness': 'PROPOSAL_ONLY', 'core_assignment_revision': 1,
                'core_launch_generation': channel.peer_pin.launch_generation,
            }}
            if changed == 'launch_generation':
                reply['observation']['core_launch_generation'] -= 1
            elif changed == 'replay_challenge':
                reply['binding']['read_challenge'] = 'f' * 64
            elif changed:
                reply['binding'][changed] = 'f' * 64
            sock.recvmsg.return_value = (wire.encode_packet('core-readback', reply), [_cred()], 0, None)
            return len(raw)

        sock.send.side_effect = sent
        args = {'run_id': 'cpl-' + 'd' * 32, 'plan_sha256': H, 'core_session': '9' * 64, 'deadline_ns': NOW + SECOND}
        if changed is None:
            assert core.request_readback(channel, **args)['effect_authority'] is False
        else:
            with pytest.raises(PlatformHeld):
                core.request_readback(channel, **args)
            assert channel.closed
        assert sock.send.call_count == 1
