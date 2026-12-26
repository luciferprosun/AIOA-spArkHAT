"""TEST only. In-memory host, identity observations, packet doubles, DNS, HTTP and renderer.

No positive decision document, key, credential or enrollment is produced.
"""
from contextlib import contextmanager
import os
from types import SimpleNamespace

import pytest

from providers.exact import ExactCallError
from runtime import webapp
from runtime.meta_hackathon import runtime_adapter
from test_owner_search_scoped import (
    ASK, READ, READ_APPROVAL, STOP, commander, digest, forbidden, live, local_proposal,
    offline_inputs, request, review_inputs, run, submit,
)


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    wire, process, credentials = offline_inputs(tmp_path, monkeypatch)
    directory = tmp_path / 'decisions'
    directory.mkdir(mode=0o700)
    version = live.release(natural=True)
    pins, rows = review_inputs({'release': version})
    h = SimpleNamespace(wire=wire, worker=process, credential_checks=credentials, reviews=[],
                        q=None, target=None, dialog_roles=[], directory=directory, inputs=rows, pins=pins,
                        version=version, fault=lambda title: None, during=lambda: None, after=forbidden, pumps=0)

    def packet(path, pin):
        assert path.parent == directory and path.suffix == '.json'
        if pin != pins[list(rows).index(path.stem)]:
            raise ExactCallError(live.REVIEW)
        return rows[path.stem]

    def step():
        h.pumps += 1
        assert h.pumps < 20, 'unexpected additional dispatch'
        if h.target is None:
            assert h.dialog_roles == ['independent_review']
            assert submit(h, READ_APPROVAL, auth=False)[0] == 401
            assert submit(h, READ_APPROVAL) == (200, {'state': 'IDLE'})
            h.target = local_proposal(h)
            _, proposed = review_inputs(h.target)
            for role in ('platform', 'owner'):
                rows[role] = proposed[role]
            return
        profile = h.q.owner_public_read
        if not profile.live_search:
            assert not h.wire.calls and not h.credential_checks
            h.during()
            return
        h.ports = profile.ports
        h.after()

    @contextmanager
    def server(host, port, service):
        assert (host, port) == ('127.0.0.1', 0) and h.q is None
        h.q = service.question
        h.host = h.q.modular.read_host
        h.token = request(h.q, '/api/session')[1]['token']
        assert service.runtime is h.q.runtime and h.q.modular.writer is not None
        listener = SimpleNamespace(server_address=(host, 54321), handle_request=step)
        try:
            yield listener
        finally:
            assert h.q._closed and not h.q._sessions and not listener.daemon_threads
            assert h.q.modular.writer is not None

    def dialog(title, text, poll):
        if title == 'Pytanie':
            assert 'http://127.0.0.1:54321/' in text
            poll()
            return b''
        i = list(rows).index(title)
        if text is not None:
            assert digest(version if not i else h.target) in text and rows[title]['decision'] in text
            assert all(p in text for p in pins[:i]) and pins[i] not in text
            assert rows[title]['principal_sha256'] not in text
            assert h.dialog_roles == list(rows)[:i]
            return b''
        h.dialog_roles.append(title)
        reply = f"{rows[title]['principal_sha256']}|{pins[i]}\n".encode()
        response = h.fault(title)
        return reply if response is None else response

    monkeypatch.setattr(webapp, 'make_server', server)
    monkeypatch.setattr(live, '_operator_dialog', dialog)
    monkeypatch.setattr(live, '_packet', packet)
    h.start = lambda: live.serve_reviewed_search(tmp_path, release_sha256=digest(version))
    yield h
    if h.q is not None:
        assert not h.q.core.configured and h.q.modular.writer is None and not h.q.modular.pending
        assert not h.host.pending and not wire.open_sockets and not commander._browser_slot.locked()
        process.assert_closed()
    assert not list(directory.glob('*.json'))


def test_handoff_same_core_no_dispatch_before_individual_consent(desktop):
    h = desktop

    def check_core():
        assert h.dialog_roles == ['independent_review', 'platform', 'owner']
        assert h.ports.verified_pins == h.pins and h.ports.bound == h.target
        assert h.q.owner_public_read.session is None and not h.wire.resolved and not h.credential_checks
        assert submit(h, READ_APPROVAL) == (200, {'state': 'IDLE'})
        code, binding = submit(h, READ)
        assert code == 200 and binding['state'] == 'REVIEW_REQUIRED'
        assert binding['subject_sha256'] == digest(h.target)
        other = request(h.q, '/api/session')[1]['token']
        assert 'scope_digest' not in request(h.q, READ, token=other)[1]
        assert submit(h, READ_APPROVAL, body={'action': 'approve', 'verified_pins': h.pins})[0] >= 400
        assert not h.wire.resolved
        code, answer = run(h)
        assert code == 200 and answer['subject_sha256'] == digest(h.target)
        assert len(h.reviews) == 3 and all(r['subject_sha256'] == digest(h.target) for r in h.reviews)
        assert len(answer['sources']) == 2 and len(h.wire.calls) == 9
        with pytest.raises(ExactCallError):
            h.q.owner_public_read.attach_review(subject_sha256=digest(h.target),
                                                decisions=h.directory, verified_pins=h.pins)

    h.after = check_core
    h.start()
    assert h.ports.finished.is_set() and h.ports.used.is_set()


@pytest.mark.parametrize('fault', [
    'missing', 'wrong-actor', 'same-actor', 'wrong-pin', 'prior', 'release', 'old-turn', 'expired',
    'denied', 'logged-out', 'stop', 'withdrawn', 'uid', 'test-extra', 'switched-directory',
])
def test_invalid_or_interrupted_handoff_keeps_core_closed(desktop, monkeypatch, fault):
    h = desktop

    def change(role):
        if role == 'independent_review' and fault == 'release':
            h.inputs[role]['subject_sha256'] = digest(live.release())
        if role != 'platform':
            return
        row = h.inputs[role]
        if fault == 'missing':
            return b''
        if fault == 'wrong-actor':
            row['principal_sha256'] = digest('other-test-principal')
        if fault == 'same-actor':
            actor = h.inputs['independent_review']['principal_sha256']
            row['principal_sha256'] = actor
            return f'{actor}|{h.pins[1]}\n'.encode()
        if fault == 'wrong-pin':
            return f"{row['principal_sha256']}|{digest('wrong-test-pin')}\n".encode()
        if fault == 'prior':
            row['prior'] = []
        if fault == 'old-turn':
            row['subject_sha256'] = digest(dict(h.target, turn='a' * 32))
        if fault == 'expired':
            row['expires'] = 1
        if fault == 'denied':
            row['decision'] = 'TEST_DENIED'
        if fault == 'logged-out':
            del h.q._sessions[h.token]
        if fault == 'stop':
            assert submit(h, STOP, body={})[0] == 200
        if fault == 'withdrawn':
            (h.directory / 'REVOKE').touch()
        if fault == 'uid':
            monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', lambda: (os.getuid() + 1, {}))
        if fault == 'test-extra':
            row['test'] = True
        if fault == 'switched-directory':
            h.directory.rename(h.directory.with_name('old'))
            h.directory.mkdir(mode=0o700)

    h.fault = change
    with pytest.raises(ExactCallError):
        h.start()
    assert not h.q.owner_public_read.live_search
    assert not h.wire.calls and not h.wire.resolved and not h.credential_checks


def test_revocation_after_attachment_stops_without_dns(desktop):
    h = desktop

    def revoke():
        assert submit(h, READ_APPROVAL, body={'action': 'revoke', 'profile': live.PROFILE})[0] == 200

    h.after = revoke
    with pytest.raises(ExactCallError):
        h.start()
    assert h.ports.stopped.is_set() and not h.wire.resolved and not h.credential_checks


def test_wrong_release_or_shared_directory_never_opens_ui(desktop, tmp_path, monkeypatch):
    monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', forbidden)
    with pytest.raises(ExactCallError):
        live.serve_reviewed_search(tmp_path, release_sha256=digest(live.release()))
    desktop.directory.chmod(0o750)
    with pytest.raises(ExactCallError):
        desktop.start()
    assert desktop.q is None and not desktop.dialog_roles


@pytest.mark.parametrize('marker', ['STOP', 'REVOKE', 'STOP_REQUESTED', 'STOP.json', 'stop.json'])
def test_operator_checks_withdrawal_before_starting_core(tmp_path, monkeypatch, marker):
    root = tmp_path / 'decisions'
    root.mkdir(mode=0o700)
    (root / marker).touch()
    monkeypatch.setattr(live.QuestionIntake, 'web_host', forbidden)
    monkeypatch.setattr(live, 'release', lambda *, natural: {'test': natural})
    with pytest.raises(ExactCallError, match=live.REVIEW):
        live.serve_reviewed_search(tmp_path, release_sha256=digest({'test': True}))
    assert not (tmp_path / 'modular-read.sqlite3').exists()


def test_operator_rejects_test_bytes_even_with_matching_hash(tmp_path, monkeypatch):
    import hashlib

    path = tmp_path / 'independent_review.json'
    blob = b'{"transport_scope":"TEST","decision":"NONE"}'
    path.write_bytes(blob)
    path.chmod(0o600)
    inputs = iter((b'', (digest('test-only') + '|' + hashlib.sha256(blob).hexdigest()).encode()))
    monkeypatch.setattr(live, '_operator_dialog', lambda *args: next(inputs))
    pins, actors = [], set()
    with pytest.raises(ExactCallError, match=live.REVIEW):
        live._confirmed_decision(tmp_path, 'independent_review', 'ACCEPT_SECURITY_REVIEW',
                                 {'test': True}, pins, actors, lambda: None)
    assert not pins and not actors


def test_stop_during_desktop_recheck_cannot_attach(desktop, monkeypatch):
    import threading

    h = desktop
    entered, release = threading.Event(), threading.Event()

    def recheck():
        entered.set()
        assert release.wait(5)
        return os.getuid(), {'uid': os.getuid()}

    def trigger(role):
        if role == 'owner':
            monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', recheck)

    def interrupt():
        if entered.is_set() and not release.is_set():
            assert submit(h, STOP, body={})[0] == 200
            release.set()

    h.fault = trigger
    h.during = interrupt
    with pytest.raises(ExactCallError):
        h.start()
    assert release.is_set() and not h.q.owner_public_read.live_search and not h.wire.calls


@pytest.mark.parametrize('point', ['ui', 'cancel', 'stop', 'remote', 'unsafe-tool'])
def test_operator_dialog_is_local_bounded_to_its_process_and_cancellable(monkeypatch, point):
    import stat
    import subprocess

    calls = []
    text = 'TEST question, no CLI or environment exposure'

    class Dialog:
        def __init__(self, args, **opts):
            assert args[0] == '/usr/bin/zenity' and '--text-info' in args
            assert text not in str(args) and text not in str(opts['env'])
            assert opts['stdin'] is subprocess.PIPE and opts['stdout'] is subprocess.PIPE
            assert not opts.get('shell')
            self.returncode = None

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            assert self.returncode is not None

        def communicate(self, data, timeout):
            if not calls:
                assert data == text.encode()
                calls.append('wait')
                raise subprocess.TimeoutExpired('test', timeout)
            assert data is None
            self.returncode = int(point == 'cancel')
            return b'', None

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = -1
            calls.append('terminate')

        def wait(self, timeout):
            assert timeout == 2

    def poll():
        calls.append('poll')
        if point == 'stop':
            raise ExactCallError('TEST_STOP')

    info = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=int(point == 'unsafe-tool'))
    env = {'DISPLAY': 'remote:0' if point == 'remote' else ':0.0', 'SENSITIVE_TEST': text}
    monkeypatch.setattr(live, 'os', SimpleNamespace(lstat=lambda _: info, environ=env))
    monkeypatch.setattr(subprocess, 'Popen', Dialog)
    if point == 'ui':
        assert live._operator_dialog('TEST', text, poll) == b''
    else:
        with pytest.raises(ExactCallError):
            live._operator_dialog('TEST', text, poll)
    expected = [] if point in ('remote', 'unsafe-tool') else ['wait', 'poll']
    assert calls == (expected + ['terminate'] if point == 'stop' else expected)


def test_operator_loopback_login_reads_idle_and_stop_closes_listener(tmp_path, monkeypatch):
    """Actual local HTTP handler. Test-only review in memory. Never reach the platform decision."""
    from http.client import HTTPConnection
    import json
    import socket

    from test_owner_search_scoped import SECRET

    real_socket, make_server = socket.socket, webapp.make_server
    wire, _, credentials = offline_inputs(tmp_path, monkeypatch)
    monkeypatch.setattr(socket, 'socket', real_socket)
    monkeypatch.setattr(socket, 'getfqdn', lambda host: host)
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    (tmp_path / 'decisions').mkdir(mode=0o700)
    version = live.release(natural=True)
    pins, rows = review_inputs({'release': version})
    servers = []

    def listener(host, port, service):
        assert (host, port) == ('127.0.0.1', 0)
        servers.append(make_server(host, port, service))
        return servers[0]

    def packet(path, pin):
        assert path.name == 'independent_review.json' and pin == pins[0]
        return rows['independent_review']

    def dialog(title, text, poll):
        if title == 'independent_review':
            actor = rows[title]['principal_sha256']
            return b'' if text else f'{actor}|{pins[0]}'.encode()
        assert title == 'Pytanie'
        host, port = servers[0].server_address
        assert host == '127.0.0.1' and port not in (40917, 40920)
        origin = f'http://127.0.0.1:{port}'
        assert origin in text
        headers = {'Origin': origin, 'Sec-Fetch-Site': 'same-origin'}

        def exchange(path, body=None):
            client = HTTPConnection('127.0.0.1', port)
            try:
                client.sock = real_socket()
                client.sock.settimeout(10)
                client.sock.connect(('127.0.0.1', port))
                client.request('GET' if body is None else 'POST', path, body=body, headers=headers)
                poll()
                with client.getresponse() as response:
                    data = response.read()
                    if path == '/login':
                        assert response.status == 303
                        headers['Cookie'] = response.getheader('Set-Cookie').split(';', 1)[0]
                        return
                    return response.status, json.loads(data)
            finally:
                client.close()

        assert exchange(READ_APPROVAL)[0] == 401
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
        exchange('/login', 'username=operator&password=' + SECRET)
        headers['Content-Type'] = 'application/json'
        headers['X-AIOA-Session-Token'] = exchange('/api/session')[1]['token']
        assert exchange(READ_APPROVAL) == (200, {'state': 'IDLE'})
        code, result = exchange('/api/mod/chat', json.dumps(dict(prompt=ASK, model=live.MODEL)))
        assert code == 202 and result['state'] == 'AWAITING_AUTHORIZATION'
        assert exchange(READ_APPROVAL, json.dumps({'verified_pins': pins}))[0] >= 400
        assert exchange(STOP, '{}') == (200, {'state': 'STOP_REQUESTED'})
        return b''

    monkeypatch.setattr(webapp, 'make_server', listener)
    monkeypatch.setattr(live, '_operator_dialog', dialog)
    monkeypatch.setattr(live, '_packet', packet)
    with pytest.raises(ExactCallError, match='OWNER_READ_REVOKED'):
        live.serve_reviewed_search(tmp_path, release_sha256=digest(version))
    assert len(servers) == 1 and servers[0].fileno() == -1
    assert not credentials and not wire.calls and not wire.resolved
