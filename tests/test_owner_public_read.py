"""OWNER_PUBLIC_READ_V1. Local HTTP parser, real READ journal, no external traffic."""
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import os
import socket
import sys
import threading
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from providers.exact import ExactCallError
from runtime import webapp
from runtime.browser_agent import agent_preview_worker as worker, public_navigation as nav
from runtime.browser_agent.chrome_process_read import agent_preview_blocker
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256 as digest
from runtime.meta_hackathon import runtime_adapter
from runtime.mission import modular_commander as commander, owner_public_read as owner
from runtime.mission.modular_chat import CHAT, CONNECTIONS, READ, READ_APPROVAL, SPARK_P1
from runtime.mission.question import modular_read_question
from runtime.tools import public_web
from test_spark_browser_pdf import MODEL, SECRET, request
from test_spark_chromium_document import DOCUMENT, ProcessFixture
from test_spark_public_navigation import ORIGIN, PUBLIC_IP, WireFixture

PROFILE = 'OWNER_PUBLIC_READ_V1'
STOP = '/api/mod/stop'
REVOKE = {'action': 'revoke', 'profile': PROFILE}
URL = ORIGIN + '/start'


def forbidden(*args, **kwargs):
    pytest.fail('Offline owner read attempted a real network, model or unauthorized browser call')


class OwnerWire(WireFixture):
    def resolve(self, host, port, *, type):
        assert port in (80, 443) and type == socket.SOCK_STREAM
        self.resolved.append((host, port))
        return [(socket.AF_INET6 if ':' in address else socket.AF_INET, type, 6, '', (address, port))
                for address in self.answers.pop(0)]


def counts(ack):
    ack['lengths'] = {field: len(ack[field]) for field in ('title', 'text', 'full_text')}
    return ack


@contextmanager
def local(tmp_path, monkeypatch, *, enabled=True, real_worker=False):
    """Inject fixture ports into this test composition, never through an HTTP field."""
    tmp_path.chmod(0o700)
    for name, value in (('operator.env', f'AIOA_QUESTION_TOKEN={SECRET}\n'),
                        ('read-host.env', f'MODEL_ID={MODEL}\nTASK_RISK_UNITS=2\n'
                                          'PROVIDER_RISK_UNITS=3\nGLOBAL_RISK_UNITS=4\n')):
        path = tmp_path / name
        path.write_text(value)
        path.chmod(0o600)
    monkeypatch.setenv('AIOA_AGENT_LOOP', '1')
    monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', lambda: (os.getuid(), {'uid': os.getuid()}))
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    monkeypatch.setattr(socket, 'socket', forbidden)
    monkeypatch.setattr(public_web, 'search_pages', forbidden)
    wire = OwnerWire()
    wire.responses = [wire.ok(DOCUMENT)]
    process = ProcessFixture(wire)
    process.edit_ack = counts
    init = nav.PublicNavigationBroker.__init__

    def offline(broker):
        if real_worker:
            init(broker, offline_wire=wire)
        else:
            def runner(argv, *args, **kwargs):
                process.argv = argv
                return process.run(argv, *args, **kwargs)
            init(broker, chromium=True, offline_fixture=nav.OfflineChromiumFixture(wire, runner))

    monkeypatch.setattr(nav.PublicNavigationBroker, '__init__', offline)
    if not real_worker:
        monkeypatch.setattr('runtime.browser_agent.chrome_process_read.run_bounded', forbidden)
    with modular_read_question(tmp_path, owner_public_read=enabled) as q:
        for method in ('catalog', 'generate', 'generate_agent'):
            monkeypatch.setattr(type(q.modular.live), method, forbidden)
        token = request(q, '/api/session')[1]['token']
        yield SimpleNamespace(q=q, token=token, wire=wire, process=process, host=q.modular.read_host,
                              broker=q.modular.connect.browser_broker)
        assert not q.modular.pending and not wire.open_sockets and not commander._browser_slot.locked()
        assert not q.modular.read_host.pending and q.modular.read_host._releasing is None
        process.assert_closed()
    assert q.modular.writer is None and not q.core.configured


@pytest.fixture
def hub(tmp_path, monkeypatch):
    with local(tmp_path, monkeypatch) as scoped:
        yield scoped


def submit(hub, path=CHAT, **kwargs):
    return request(hub.q, path, token=hub.token, **kwargs)


def payload(**updates):
    return {'profile': PROFILE, 'id': uuid4().hex, 'url': URL, 'model': MODEL, **updates}


def reviewed(hub, body, *, action='approve', on_review=None):
    results = []
    thread = threading.Thread(target=lambda: results.append(submit(hub, body=body)))
    thread.start()
    try:
        until = time.monotonic() + 10
        while not hub.host.pending and thread.is_alive() and time.monotonic() < until:
            thread.join(.01)
        assert hub.host.pending, results
        _, view = submit(hub, READ_APPROVAL)
        assert view['state'] == 'REVIEW_REQUIRED' and view['lane'] == PROFILE
        assert view['target'] == view['arguments']['url'] == body['url']
        assert view['route'] == 'networkless-chromium' and view['model_calls'] == 0
        assert view['nominal_usd'] == '0' and view['risk_units'] == 1 and not view['formal_live44']
        assert view['method'] == 'GET' and view['redirects'] == 0
        assert view['source'] == hub.host.source and not hub.wire.resolved
        if on_review:
            on_review(view)
        if action:
            decision = {'action': action, 'review_digest': view['review_digest']}
            assert submit(hub, READ_APPROVAL, body=decision)[0] == 200
        thread.join(12)
        assert not thread.is_alive() and len(results) == 1
        return (*results[0], view)
    finally:
        if thread.is_alive():
            submit(hub, STOP, body={})
            thread.join(3)


def evidence(hub, body):
    return json.loads((hub.q.modular.state / ('connect-' + body['id'] + '.json')).read_bytes())


def test_approved_private_read_has_one_claim_and_separate_evidence(hub):
    body = payload()
    code, result, view = reviewed(hub, body)
    assert code == 200, result
    assert result['profile'] == PROFILE and result['model_calls'] == 0
    assert view['transport'] == 'HTTPS'
    receipt, observation = result['receipt'], result['observation']
    assert receipt['receipt_sha256'] == digest(receipt, exclude_fields={'receipt_sha256'})
    assert receipt['state'] == 'OBSERVED' and receipt['formal_live44'] == 'HELD'
    assert receipt['operation'] == 'owner_public_read' and receipt['review_sha256'] == view['review_digest']
    assert receipt['transport_mode'] == 'OFFLINE_FIXTURE' and receipt['render_mode'] == 'OFFLINE_FIXTURE'
    assert receipt['profile_cleanup'] == 'SIMULATED' and not receipt['chromium_launched']
    assert observation['content_is_untrusted'] and not observation['can_authorize_effects']
    assert observation['authority'] == 'ADVISORY_ONLY' and observation['final_url'] == URL
    assert observation['truncated'] is receipt['truncated'] is False
    assert receipt['document_sha256'] == hashlib.sha256(DOCUMENT).hexdigest()
    assert evidence(hub, body) == {'receipt': receipt, 'read': result['read'],
                                   'observation_sha256': digest(observation)}
    assert all(value not in json.dumps(evidence(hub, body)) for value in (URL, SECRET, hub.token, observation['text']))
    assert hub.wire.endpoints == [(PUBLIC_IP, 443)] and hub.wire.sni == ['example.org']
    assert len(hub.wire.requests) == len(hub.process.fds) == 1
    sent, = hub.wire.requests
    assert sent.startswith(b'GET /start HTTP/1.1\r\n') and b'Cookie:' not in sent and b'Authorization:' not in sent
    assert all(key not in hub.process.markup for key in ('<form', '<script', '<img ', 'onclick', '<iframe'))
    assert submit(hub, body=body)[1]['error'] == 'CONNECT_NO_REPLAY'
    assert len(hub.wire.requests) == 1
    assert not hub.broker.spark_enabled and hub.q.modular.spark_p1 is None
    state = hub.host.journal.governor.inspect(hub.q.core.local_operator(Capability.READ))
    assert len(state['reservations']) == 1
    assert next(iter(state['reservations'].values()))['state'] != 'UNKNOWN'


def test_default_profile_and_legacy_transports_are_closed(tmp_path, monkeypatch):
    with local(tmp_path, monkeypatch, enabled=False) as h:
        assert h.q.owner_public_read is None
        assert submit(h, body=payload())[1]['error'] == 'OWNER_READ_PROFILE_DISABLED'
        assert submit(h, READ_APPROVAL, body=REVOKE)[0] != 200
        assert not h.wire.resolved
        assert nav.LIVE_BLOCKER == 'CHROME_LIVE_BLOCKED_CONTAINMENT'
        with pytest.raises(ExactCallError, match='P1_RECEIPT_UNVERIFIED'):
            h.broker.qualified_egress('1' * 64)
        with pytest.raises(ExactCallError, match='WEB_URL_DENIED'):
            public_web.page_url('http://example.org/')


def test_cli_excludes_spark_and_unattached_web_agent(monkeypatch):
    base = ['webapp', '--owner-public-read', '--modular-question', 'LIVE', '--modular-web-agent']
    for extra in ([], ['--modular-read-host', '--spark-p1-site-sha256', '1' * 64]):
        monkeypatch.setattr(sys, 'argv', [*base, *extra])
        monkeypatch.setattr(webapp, 'make_server', forbidden)
        with pytest.raises(SystemExit, match='OWNER_READ_PROFILE_DENIED'):
            webapp.main()


def test_authentication_scope_and_owner_only_paths(hub):
    assert submit(hub, body=payload(), auth=False)[0] == 401
    assert request(hub.q, CHAT, token='foreign', body=payload())[0] == 403
    assert request(hub.q, CHAT, body=payload())[0] == 403
    assert request(hub.q, READ_APPROVAL, body=REVOKE, token='foreign')[0] == 403
    assert submit(hub, READ)[1]['profile'] == PROFILE
    for extra in ({'profile': 'SPARK'}, {'prompt': 'Get an address via the model'}, {'method': 'POST'},
                  {'download': True}, {'id': '0' * 32}, {'id': 42}, {'headers': {}}, {'browser_lab': True},
                  {'navigation': 'spark_p2'}, {'commander': ['shell']}, {'model': 'wrong/model'}):
        assert submit(hub, body=payload(**extra))[0] != 200
    for path in (SPARK_P1, CONNECTIONS, '/api/mod/coding', '/api/mod/models', '/api/mod/files'):
        assert submit(hub, path)[1]['error'] == 'OWNER_READ_PROFILE_DENIED'
    assert not hub.wire.resolved and not hub.host.pending and not hub.process.fds


def test_forbidden_targets_are_denied_before_review_and_dns(hub):
    for url in (None, {}, False, 'file:///tmp/owner', 'ftp://example.org/file', 'https://localhost/',
                'data:text/html,test', 'https://evil.local/', 'https://internal.invalid/', 'http://login.example.org/',
                'http://[::1]/', 'https://0x7f000001/', 'https://127.0.0.1/', 'https://169.254.169.254/',
                'https://user:pass@example.org', ORIGIN + ':8443/', URL + '?key=123', URL + '#x',
                URL + '/%2e%2e/', URL + '/..', URL + '/a//b', URL + '/%252fsecret', URL + '/a\\b',
                URL + '/callback', URL + '/upload', URL + '/session/abc', URL + '/token', URL + '/.env',
                URL + '/' + SECRET, URL + '/' + hub.token, URL + '/sk-' + 'X' * 20,
                URL + '\r\nX-Test: 1', URL + '/' + 'u' * 1100, 'https://accounts.google.com/'):
        body = payload(url=url)
        assert submit(hub, body=body)[0] != 200
        assert not hub.q.modular.connect._claim_path(body['id']).exists()
    assert not hub.wire.resolved and not hub.host.pending and not hub.process.fds


def test_exact_review_is_session_scoped_single_use_and_deniable(hub):
    other = request(hub.q, '/api/session')[1]['token']
    body = payload()

    def inspect(view):
        assert submit(hub, body=payload())[1]['error'] == 'MOD_BROWSER_BUSY'
        assert request(hub.q, READ_APPROVAL, token=other)[1] == {'state': 'IDLE'}
        exact = {'action': 'approve', 'review_digest': view['review_digest']}
        assert request(hub.q, READ_APPROVAL, token=other, body=exact)[0] != 200
        assert submit(hub, READ_APPROVAL, body=dict(exact, review_digest='1' * 64))[0] != 200

    code, error, view = reviewed(hub, body, action='deny', on_review=inspect)
    assert code != 200 and error['error'] == 'READ_OWNER_DENIED'
    assert evidence(hub, body)['receipt']['state'] == 'DENIED'
    assert submit(hub, READ_APPROVAL, body={'action': 'approve', 'review_digest': view['review_digest']})[0] != 200
    assert submit(hub, body=body)[1]['error'] == 'CONNECT_NO_REPLAY'
    assert not hub.wire.resolved and not hub.process.fds


@pytest.mark.parametrize('fault', ['revoked', 'stopped', 'logout'])
def test_withdraw_before_approval_prevents_io(hub, fault):
    body = payload()

    def withdraw(view):
        if fault == 'revoked':
            assert submit(hub, READ_APPROVAL, body=REVOKE)[1]['state'] == 'REVOKED'
        elif fault == 'stopped':
            assert submit(hub, STOP, body={})[1]['state'] == 'STOP_REQUESTED'
        else:
            hub.q.revoke_browser_session(cookie, ORIGIN)

    if fault == 'logout':
        cookie, _ = hub.q.create_browser_session('operator', SECRET, ORIGIN)
        hub.token = hub.q.browser_session(cookie, ORIGIN)
    assert reviewed(hub, body, action=None, on_review=withdraw)[0] != 200
    if fault == 'revoked':
        assert submit(hub, body=payload())[1]['error'] == 'OWNER_READ_REVOKED'
        assert submit(hub, READ)[1]['state'] == 'REVOKED'
    assert not hub.wire.resolved and not hub.process.fds


def test_plain_http_requires_explicit_target_and_review(hub):
    code, result, view = reviewed(hub, payload(url='http://docs.example.org/page'))
    assert code == 200, result
    assert view['transport'] == result['receipt']['transport'].removeprefix('BROKER_') == 'HTTP_PLAINTEXT'
    assert hub.wire.resolved == [('docs.example.org.', 80)] and not hub.wire.sni
    assert hub.wire.endpoints == [(PUBLIC_IP, 80)]
    assert hub.wire.requests[0].startswith(b'GET /page HTTP/1.1\r\nHost: docs.example.org\r\n')


@pytest.mark.parametrize('location', [b'http://example.org/weak', b'//127.0.0.1/x', b'/elsewhere',
                                       b'https://docs.example.org/docs', b'/page?secret=hidden'])
def test_redirect_does_not_inherit_grant(hub, location):
    hub.wire.responses[:] = [hub.wire.redirect(location)]
    code, error, _ = reviewed(hub, payload())
    assert code != 200 and error['error'] == 'WEB_REDIRECT_DENIED'
    assert len(hub.wire.requests) == 1 and hub.wire.resolved == [('example.org.', 443)]
    assert not hub.process.fds


@pytest.mark.parametrize('addresses', [('10.0.0.1',), (PUBLIC_IP, '127.0.0.1'),
                                       (PUBLIC_IP, '::ffff:127.0.0.1'), ('169.254.169.254',)])
def test_resolver_rejects_all_if_any_address_is_unsafe(hub, addresses):
    hub.wire.answers = [addresses]
    assert reviewed(hub, payload())[1]['error'] == 'WEB_DNS_DENIED'
    assert not hub.wire.endpoints and not hub.wire.requests and not hub.process.fds


def test_bound_socket_peer_and_no_retry_on_uncertain_result(hub):
    hub.wire.peer = ('127.0.0.1', 443)
    body = payload()
    assert reviewed(hub, body)[1]['error'] == 'WEB_PEER_DENIED'
    assert not hub.wire.requests and not hub.process.fds
    assert evidence(hub, body)['receipt']['state'] == 'UNKNOWN_HELD'
    assert submit(hub, body=body)[1]['error'] == 'CONNECT_NO_REPLAY'
    assert len(hub.wire.resolved) == 1
    assert submit(hub, body=payload())[1]['error'] == 'OWNER_READ_RECONCILIATION_REQUIRED'


@pytest.mark.parametrize(('body', 'headers', 'code'), [
    (b'<h1>attachment</h1>', b'Content-Type: text/html\r\nContent-Disposition: attachment\r\n', 'WEB_CONTENT_UNSUPPORTED'),
    (b'<h1>inline</h1>', b'Content-Type: text/html\r\nContent-Disposition: inline\r\n', 'WEB_CONTENT_UNSUPPORTED'),
    (b'raw', b'Content-Type: application/octet-stream\r\n', 'WEB_CONTENT_UNSUPPORTED'),
    (b'raw', b'Content-Type: broken\r\n', 'WEB_CONTENT_UNSUPPORTED'),
    (b'X' * (512 * 1024 + 1), b'Content-Type: text/plain\r\n', 'WEB_DOCUMENT_TOO_LARGE'),
], ids=['attachment', 'disposition', 'binary', 'malformed', 'too-large'])
def test_only_bounded_public_documents(hub, body, headers, code):
    hub.wire.responses[:] = [hub.wire.ok(body=body, headers=headers)]
    assert reviewed(hub, payload())[1]['error'] == code
    assert not hub.process.fds


@pytest.mark.parametrize('fault', ['stop-at-reply', 'revoke-at-reply', 'stop-at-ack', 'revoke-at-ack',
                                   'kill-switch', 'cleanup', 'deadline', 'tamper', 'secret'])
def test_stop_revocation_and_worker_failures_never_publish_content(hub, monkeypatch, fault):
    body = payload()

    def cancel():
        if fault.startswith('stop-'):
            assert submit(hub, STOP, body={})[0] == 200
        elif fault.startswith('revoke-'):
            assert submit(hub, READ_APPROVAL, body=REVOKE)[0] == 200
        elif fault == 'kill-switch':
            runtime = hub.q.runtime
            monkeypatch.setattr(runtime, 'safeguards', replace(runtime.safeguards, kill_switch=True))

    if fault.endswith('-reply'):
        hub.wire.before_response = cancel
    elif fault == 'cleanup':
        hub.process.cleanup = 'UNKNOWN'
    elif fault == 'deadline':
        monkeypatch.setattr(owner, 'READ_SECONDS', 0)
    elif fault == 'tamper':
        original = hub.broker.render_owner

        def forged(*args, **kwargs):
            result = original(*args, **kwargs)
            return replace(result, document=replace(result.document, text='Forged observation'))

        monkeypatch.setattr(hub.broker, 'render_owner', forged)
    elif fault == 'secret':
        hub.process.edit_ack = lambda ack: counts(dict(ack, full_text=SECRET))
    else:
        hub.process.before_ack = lambda _: cancel()
    status, result, _ = reviewed(hub, body)
    assert status != 200 and 'observation' not in result, result
    assert evidence(hub, body)['receipt']['state'] in ('STOPPED', 'UNKNOWN_HELD', 'HELD')
    if fault in ('stop-at-reply', 'revoke-at-reply', 'deadline'):
        assert not hub.process.fds
    if fault == 'deadline':
        assert not hub.wire.resolved
    if fault == 'tamper':
        assert result['error'] == 'BROWSER_READBACK_DENIED'
    if fault == 'cleanup':
        assert result['error'] == 'CHROME_CLEANUP_UNKNOWN'
    if fault == 'secret':
        assert result['error'] == 'WEB_PROTECTED_VALUE'
    assert SECRET not in json.dumps(result) and hub.token not in json.dumps(result)


def test_lost_receipt_preserves_exclusive_claim(hub, monkeypatch):
    def fail(*_):
        raise OSError('synthetic receipt error')

    monkeypatch.setattr(hub.q.modular.connect, 'write_atomic', fail)
    body = payload()
    assert reviewed(hub, body)[1]['error'] == 'BROWSER_RECEIPT_WRITE_UNKNOWN'
    assert evidence(hub, body)['state'] == 'CLAIMED'
    assert submit(hub, body=body)[1]['error'] == 'CONNECT_NO_REPLAY'
    assert len(hub.wire.requests) == 1


@pytest.mark.parametrize('fault', ['missing', 'boolean', 'clipped', 'inconsistent', 'overlong', 'binding'])
def test_inconsistent_dom_ack_is_rejected(hub, fault):
    def alter(ack):
        if fault == 'missing':
            return ack
        counts(ack)
        if fault == 'boolean':
            ack['lengths']['title'] = True
        elif fault == 'clipped':
            ack['truncated'] = True
        elif fault == 'inconsistent':
            ack['lengths']['text'] += 1
        elif fault == 'overlong':
            ack['lengths']['full_text'] = 1 << 29
        else:
            ack['binding'] = '0' * 64
        return ack

    hub.process.edit_ack = alter
    assert reviewed(hub, payload())[1]['error'] == 'CHROME_DOCUMENT_READBACK_UNKNOWN'


@pytest.mark.parametrize('part', ['title', 'text', 'full_text'])
def test_truncation_is_bound_to_the_actual_excerpt(hub, part):
    limit = worker.TITLE_LIMIT if part == 'title' else worker.TEXT_LIMIT

    def clip(ack):
        ack[part] = 'ą' * limit
        counts(ack)
        ack['lengths'][part] += 12
        ack['truncated'] = part != 'full_text'
        return ack

    hub.process.edit_ack = clip
    code, result, _ = reviewed(hub, payload())
    assert code == 200, result
    observation, receipt = result['observation'], result['receipt']
    assert observation['truncated'] is receipt['truncated'] is (part != 'full_text')
    assert receipt['guard_truncated'] is (part == 'full_text')
    assert receipt['dom_codepoints'][part] == limit + 12
    assert 'full_text' not in observation
    if part != 'full_text':
        assert len(observation[part]) == limit


def test_private_profile_never_binds_personal_chrome_or_secrets(hub):
    assert reviewed(hub, payload())[0] == 200
    argv = hub.process.argv
    assert '--clearenv' in argv and '--unshare-all' in argv and '--share-net' not in argv
    assert argv[argv.index('--size') + 1] == str(128 << 20)
    assert not any('/.config/' in item or '/home/' in item or SECRET in item or hub.token in item for item in argv)
    assert '--user-data-dir=/tmp/ph09-profile' in worker._CHROME_PIPE
    assert '--no-sandbox' not in worker._CHROME_PIPE and '--disable-extensions' in worker._CHROME_PIPE
    assert '--remote-debugging-pipe' in worker._CHROME_PIPE


@pytest.mark.skipif(os.environ.get('AIOA_OPR_OFFLINE_CHROMIUM') != '1',
                    reason='Opt-in host test with an offline wire and a real isolated Chromium')
def test_real_networkless_chromium_with_offline_wire(tmp_path, monkeypatch):
    from runtime.browser_agent import chrome_process_read as chrome

    original = chrome._cleanup_chromium
    closed = []

    def observe_cleanup(process, initfd, proof):
        result = original(process, initfd, proof)
        closed.append((result, dict(proof)))
        return result

    monkeypatch.setattr(chrome, '_cleanup_chromium', observe_cleanup)
    assert agent_preview_blocker() is None
    with local(tmp_path, monkeypatch, real_worker=True) as real:
        real.wire.responses[:] = [real.wire.ok(
            b'<title>Owner read fixture</title><script>document.title="bad"</script>'
            b'<main>Juniper 37. <img src="https://invalid.invalid/pixel">'
            b'<form action="/post"><button>Hidden submit</button></form></main>')]
        code, result, _ = reviewed(real, payload())
        assert code == 200, (result, closed)
        doc, receipt = result['observation'], result['receipt']
        assert doc['title'] == 'Owner read fixture' and doc['text'] == 'Juniper 37.'
        assert receipt['transport_mode'] == 'OFFLINE_FIXTURE'
        assert receipt['render_mode'] == 'OFFLINE_NETWORKLESS_CHROMIUM'
        assert receipt['profile_cleanup'] == 'VERIFIED' and receipt['chromium_launched'] is True
        assert receipt['formal_live44'] == 'HELD' and len(real.wire.requests) == 1
        (verified, proof), = closed
        assert verified and proof['namespace_exited'] and proof['group_empty'] and proof['command_released']
        print(json.dumps({'receipt': receipt, 'namespace_exited': True, 'group_empty': True,
                          'isolated_worker': True, 'fixture_title': doc['title'], 'fixture_text': doc['text']}))


def test_tls_failure_cannot_retry_over_http(hub, monkeypatch):
    def reject(*args, **kwargs):
        raise OSError('synthetic TLS refusal')

    monkeypatch.setattr(hub.wire, 'wrap_socket', reject)
    assert reviewed(hub, payload())[1]['error'] == 'WEB_TRANSPORT_UNAVAILABLE'
    assert hub.wire.resolved == [('example.org.', 443)] and hub.wire.endpoints == [(PUBLIC_IP, 443)]
    assert not hub.wire.requests and not hub.process.fds


def test_grant_cannot_be_used_twice_or_by_another_thread(hub, monkeypatch):
    original = public_web.fetch_origin_document

    def once(*args, **kwargs):
        result = original(*args, **kwargs)
        with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
            original(*args, **kwargs)
        failures = []

        def attempt():
            try:
                kwargs['owner_grant'].admit('GET', URL)
            except ExactCallError as error:
                failures.append(error.code)

        thread = threading.Thread(target=attempt)
        thread.start()
        thread.join(1)
        assert not thread.is_alive() and failures == ['OWNER_READ_SCOPE_DENIED']
        return result

    monkeypatch.setattr(public_web, 'fetch_origin_document', once)
    assert reviewed(hub, payload())[0] == 200
    assert len(hub.wire.requests) == 1


def test_broker_cannot_change_after_composition(hub, monkeypatch):
    monkeypatch.setattr(hub.broker, '_wire', None)
    assert submit(hub, body=payload())[1]['error'] == 'OWNER_READ_PROFILE_DENIED'
    assert not hub.wire.resolved and not hub.process.fds


def test_cli_owner_profile_requires_host_authentication_and_cannot_start_spark(tmp_path, monkeypatch):
    from runtime.core_admission import AdmissionError

    tmp_path.chmod(0o700)
    for name, value in (('operator.env', f'AIOA_QUESTION_TOKEN={SECRET}\n'),
                        ('read-host.env', f'MODEL_ID={MODEL}\nTASK_RISK_UNITS=2\n'
                                          'PROVIDER_RISK_UNITS=3\nGLOBAL_RISK_UNITS=4\n')):
        path = tmp_path / name
        path.write_text(value)
        path.chmod(0o600)
    monkeypatch.setenv('AIOA_AGENT_LOOP', '1')
    monkeypatch.setattr(socket, 'socket', forbidden)
    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)

    def rejected():
        raise AdmissionError()

    monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', rejected)
    parser = webapp._parser()
    args = parser.parse_args(['--modular-question', 'LIVE', '--modular-web-agent',
                              '--modular-read-host', '--owner-public-read', '--state-dir', str(tmp_path)])
    with pytest.raises(ExactCallError, match='READ_OWNER_ADMISSION_REQUIRED'):
        with webapp._modular_question(args):
            pytest.fail('A non-owner was admitted')
    monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', lambda: (os.getuid(), {'uid': os.getuid()}))
    with webapp._modular_question(args) as q:
        assert q.owner_public_read.status()['model'] == MODEL
        assert q.modular.read_only and q.modular.spark_p1 is None and not q.modular.coding
        assert q.runtime.executor is None and q.modular.swarm is None
        assert not q.modular.connect.chromium_available and q.modular.connect.browser_broker._wire is None
        assert q.owner_public_read.host.core is q.core is q.runtime._memory_patch_admission
        assert q.owner_public_read.host.gate is q.core.execution_gate
        with pytest.raises(ExactCallError, match=nav.LIVE_BLOCKER):
            q.modular.connect.document_readers(nav.CHROMIUM_TRANSPORT)
    assert q.modular.writer is None


@pytest.mark.parametrize('api', ['memfd_create', 'pidfd_open', 'pidfd_send_signal', 'F_ADD_SEALS'])
def test_unavailable_linux_apis_deny_before_dns_or_claim(hub, monkeypatch, api):
    from runtime.browser_agent import chrome_process_read as chrome

    module = {'pidfd_send_signal': chrome.signal, 'F_ADD_SEALS': chrome.fcntl}.get(api, os)
    monkeypatch.delattr(module, api, raising=False)
    body = payload()
    code, state = submit(hub, READ)
    assert code == 200 and state['state'] == 'HELD' and state['blocker'] == 'CHROME_LOCAL_PRIMITIVES_UNAVAILABLE'
    assert submit(hub, body=body)[1]['error'] == state['blocker']
    assert not hub.q.modular.connect._claim_path(body['id']).exists()
    assert not hub.host.pending and not hub.wire.resolved and not hub.process.fds
    assert submit(hub, READ_APPROVAL, body=REVOKE)[1]['state'] == 'REVOKED'


def test_resource_stop_before_claim_and_after_review(hub, monkeypatch):
    from runtime.browser_agent.sparkhat_browser import p1_broker

    monkeypatch.setattr(p1_broker, 'memory_readback', lambda: (399 * 1024, 0))
    body = payload()
    assert submit(hub, body=body)[1]['error'] == 'OWNER_READ_RESOURCE_STOP'
    assert not hub.q.modular.connect._claim_path(body['id']).exists()
    monkeypatch.setattr(p1_broker, 'memory_readback', lambda: (900 * 1024, 0))

    def swap_pressure(view):
        monkeypatch.setattr(p1_broker, 'memory_readback', lambda: (600 * 1024, 301 * 1024))

    assert reviewed(hub, payload(), on_review=swap_pressure)[1]['error'] == 'OWNER_READ_RESOURCE_STOP'
    assert not hub.wire.resolved and not hub.process.fds


def test_loopback_rejects_forwarded_cross_site_and_foreign_host(hub, monkeypatch):
    import test_spark_browser_pdf as parser

    original = parser.AOIAWebHandler

    def send(client, field):
        def handler(stream, address, server, *, service):
            read = stream.makefile

            def request_file(*args):
                from io import BytesIO

                head, body = read(*args).read().split(b'\r\n\r\n', 1)
                return BytesIO(head + b'\r\n' + field + b'\r\n\r\n' + body)

            stream.makefile = request_file
            original(stream, (client, address[1]), server, service=service)

        monkeypatch.setattr(parser, 'AOIAWebHandler', handler)
        return submit(hub, READ)

    assert send('192.0.2.1', b'Sec-Fetch-Site: same-origin')[0] == 403
    for header in (b'Host: example.org', b'Forwarded: for=192.0.2.1',
                   b'Origin: https://example.org', b'Sec-Fetch-Site: cross-site'):
        assert send('127.0.0.1', header)[0] == 403
    assert not hub.wire.resolved
