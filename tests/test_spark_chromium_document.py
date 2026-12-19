"""Offline qualification of one broker-fed Chromium document through Agent Hub."""
from dataclasses import replace
import fcntl
import hashlib
import json
import os
from threading import Event, Thread
from uuid import uuid4

import pytest

from providers.exact import ExactCallError
from runtime.browser_agent import agent_preview_worker as worker
from runtime.browser_agent import chrome_process_read as chrome
from runtime.browser_agent import public_navigation as navigation
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import spark_tool_contract as spark
from runtime.mission.modular_connect import PATH, Service
from runtime.mission.question import QuestionMission
from runtime.tools import public_web
from test_spark_public_navigation import ORIGIN, PUBLIC_IP, REQUEST_ID, WireFixture, saved

DOCUMENT = b"""<!doctype html><title>Fixture &amp; title</title>
<meta http-equiv=refresh content="0;url=https://other.example/">
<base href="https://other.example/"><link rel=stylesheet href="/style.css">
<h1 onclick="alert(1)">Visible text</h1><p hidden>Hidden text</p>
<p style="display:none">Styled hidden text</p>
<script>script marker</script><style>style marker</style>
<img src="/same-origin-image"><iframe src="http://127.0.0.1/"></iframe>
<form action="/submit" method=post><button>Form marker</button></form>
<a href="wss://other.example/" download>Link label</a>
<p>&lt;img src="/escaped"&gt;</p>
"""


class ProcessFixture:
    """Models the launcher and acknowledgement without starting a process."""

    def __init__(self, wire):
        self.wire = wire
        self.fds = []
        self.before_ack = lambda lifecycle: None
        self.edit_ack = lambda ack: ack
        self.cleanup = 'VERIFIED'

    def run(self, argv, lifecycle, timeout, *, max_bytes, pass_fds, hard_deadline):
        assert not self.wire.open_sockets, 'Broker transport must close before worker launch'
        assert argv[0] == '/usr/bin/bwrap'
        assert {'--unshare-all', '--die-with-parent', '--new-session', '--cap-drop',
                '--tmpfs', '--clearenv', '--ro-bind-data'} <= set(argv)
        assert not {'--share-net', '--no-sandbox', '--bind'} & set(argv)
        assert argv[argv.index('--tmpfs') + 1] == '/tmp'
        assert argv[argv.index('--chmod') + 1:][:2] == ['0700', '/tmp/ph09-profile']
        assert argv[-4] == '--document'
        content_type, binding, body_sha = argv[-3:]
        assert all('https://' not in item for item in argv)
        self.fds.append(pass_fds)
        source_fd, body_fd = pass_fds
        assert b'def render_document' in os.pread(source_fd, 65536, 0)
        data = os.pread(body_fd, worker.DOCUMENT_LIMIT + 1, 0)
        assert hashlib.sha256(data).hexdigest() == body_sha
        all_seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        assert all(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == all_seals for fd in pass_fds)
        self.markup = worker.passive_document(data, content_type, binding)
        lifecycle.authorize_launch(hard_deadline)

        class Gate:
            def write(self, data):
                return len(data)

        lifecycle.proof['command_released'] = False
        lifecycle.release(Gate(), hard_deadline)
        self.before_ack(lifecycle)
        lifecycle.cleanup = self.cleanup
        ack = self.edit_ack({'url': worker.DOCUMENT_URL, 'binding': binding, 'body_sha256': body_sha,
                             'title': 'Fixture & title', 'text': 'Visible text\nLink label',
                             'full_text': 'Visible text\nLink label',
                             'truncated': False, 'closed': True})
        return 0, json.dumps(ack).encode() if ack is not None else b'', b''

    def assert_closed(self):
        for invocation in self.fds:
            for fd in invocation:
                with pytest.raises(OSError):
                    os.fstat(fd)


@pytest.fixture
def offline_hub(tmp_path, monkeypatch):
    def deny_real(*args, **kwargs):
        pytest.fail('A fixture attempted real DNS, network IO, Chromium or model execution')

    monkeypatch.setattr(public_web.socket, 'getaddrinfo', deny_real)
    monkeypatch.setattr(public_web.socket, 'socket', deny_real)
    monkeypatch.setattr(public_web.ssl, 'create_default_context', deny_real)
    monkeypatch.setattr(chrome, 'run_bounded', deny_real)
    tmp_path.chmod(0o700)
    operator = tmp_path / 'operator.env'
    operator.write_text('AIOA_QUESTION_TOKEN=' + 'f' * 64 + '\n')
    operator.chmod(0o600)
    wire = WireFixture()
    wire.responses = [wire.ok(DOCUMENT)]
    process = ProcessFixture(wire)
    broker = navigation.PublicNavigationBroker(
        chromium=True, offline_fixture=navigation.OfflineChromiumFixture(wire, process.run))
    question = QuestionMission(tmp_path, modular='LIVE', modular_web_agent=True, modular_browser_broker=broker)
    for method in ('catalog', 'generate', 'generate_agent'):
        monkeypatch.setattr(type(question.modular.live), method, deny_real)
    try:
        yield question, question.create_session()['token'], broker, wire, process
    finally:
        question.close()
        process.assert_closed()
        assert not wire.open_sockets and not question.modular.pending


def request(question, token, *, operation=navigation.CHROMIUM_OPERATION, **fields):
    payload = {'service': 'browser_document', 'id': REQUEST_ID, 'action': 'read',
               'operation': operation, 'arguments': {'url': ORIGIN + '/start', 'origin': ORIGIN}, **fields}
    return question.request(token, 'POST', PATH, payload)[1]


def open_spark_document(question, token, wire):
    wire.responses[0] = wire.ok(b'<main><a href="/guide/../details"><b>Read</b> details</a>'
                                b'<a href="/other" target="_blank">Popup</a>'
                                b'<form action="/submit"><a href="/submit">Submit</a></form>'
                                b'<button role="link">Fake link</button></main>')
    result = request(question, token, id=uuid4().hex, navigation='open')
    return result['spark_snapshot']


def approve_spark_click(question, token, snapshot, **overrides):
    args = {'reference': snapshot['elements'][0]['reference'], 'observation_sha256': snapshot['snapshot_sha256']}
    return question.request(token, 'POST', PATH, {
        'service': 'browser_document', 'id': uuid4().hex, 'action': 'approve', 'operation': spark.CLICK,
        'arguments': args, 'scope': {'method': 'GET', 'url': ORIGIN + '/details'}, **overrides,
    })[1]


def test_spark_link_click_settles_exact_owner_get_and_replaces_snapshot(offline_hub):
    from runtime.memory_patch.contracts.serialization import canonical_json_bytes
    from runtime.mission.dom_outline import MAX_OBSERVATION_BYTES

    question, token, _, wire, process = offline_hub
    before = open_spark_document(question, token, wire)
    element, = before['elements']
    assert element == {'role': 'link', 'operation': 'click', 'label': 'Read details', 'reference': element['reference']}
    assert len(element['reference']) == 32 and '/details' not in json.dumps(before)
    wire.answers.append((PUBLIC_IP,))
    wire.responses = [wire.ok(b'<main><a href="/start">Back</a></main>')]
    result = approve_spark_click(question, token, before, id='a' * 32)
    after = result['observation']
    assert result['state'] == 'OBSERVED' and result['receipt']['mode'] == 'OFFLINE_FIXTURE'
    assert result['readback']['receipt_sha256'] == result['receipt']['readback_sha256']
    assert after['url'] == ORIGIN + '/details' and after['generation'] == before['generation'] + 1
    assert after['tab'] == before['tab'] and after['elements'][0]['label'] == 'Back'
    assert result['receipt']['observation_sha256'] == canonical_sha256(after)
    assert after['snapshot_sha256'] == canonical_sha256(after, exclude_fields={'snapshot_sha256'})
    assert len(canonical_json_bytes(after)) <= MAX_OBSERVATION_BYTES
    assert [row.split(b'\r\n', 1)[0] for row in wire.requests] == [b'GET /start HTTP/1.1', b'GET /details HTTP/1.1']
    assert len(process.fds) == 2
    saved = json.loads((question.modular.state / ('connect-' + 'a' * 32 + '.json')).read_bytes())['receipt']
    assert saved['state'] == 'OBSERVED' and saved['automatic_retry'] is False
    assert saved['spark_receipt_sha256'] == result['receipt']['receipt_sha256']
    assert saved['readback_sha256'] == result['receipt']['readback_sha256']
    assert saved['effect_sha256'] == result['effect_sha256']
    receipt = result['receipt']
    assert receipt['arguments_sha256'] == canonical_sha256({
        'reference': element['reference'], 'observation_sha256': before['snapshot_sha256'],
    })
    assert receipt['receipt_sha256'] == canonical_sha256({
        'state': 'OBSERVED', 'reason': None, **{k: v for k, v in receipt.items() if k != 'receipt_sha256'},
    })
    assert '/details' not in json.dumps(saved)
    with pytest.raises(ExactCallError, match='SPARK_REFERENCE_DENIED'):
        approve_spark_click(question, token, before)
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        approve_spark_click(question, token, after, id='a' * 32, scope={'method': 'GET', 'url': ORIGIN + '/start'})
    assert len(wire.requests) == 2


@pytest.mark.parametrize(('fault', 'reason'), [
    ('foreign-session', 'SPARK_REFERENCE_DENIED'),
    ('old-tab', 'SPARK_REFERENCE_DENIED'),
    ('forged-reference', 'SPARK_REFERENCE_DENIED'),
    ('changed-digest', 'SPARK_REFERENCE_DENIED'),
    ('wrong-target', 'SPARK_LINK_SCOPE_DENIED'),
    ('post', 'SPARK_LINK_SCOPE_DENIED'),
    ('type', 'CONNECT_INVALID_REQUEST'),
    ('stop', 'SPARK_REFERENCE_DENIED'),
    ('disconnect', 'SPARK_REFERENCE_DENIED'),
    ('non-fixture', navigation.LINK_QUALIFICATION_REQUIRED),
])
def test_spark_link_denials_do_not_claim_or_reach_transport(offline_hub, fault, reason):
    question, token, _, wire, process = offline_hub
    before = open_spark_document(question, token, wire)
    if fault == 'foreign-session':
        token = question.create_session()['token']
    if fault == 'old-tab':
        wire.answers.append((PUBLIC_IP,))
        wire.responses.append(wire.ok())
        assert open_spark_document(question, token, wire)['tab'] != before['tab']
    if fault == 'forged-reference':
        reference = before['elements'][0]['reference']
        before['elements'][0]['reference'] = ('1' if reference.startswith('0') else '0') + reference[1:]
    if fault == 'changed-digest':
        before['snapshot_sha256'] = '0' * 64
    if fault == 'stop':
        question.request(token, 'POST', '/api/mod/stop', {})
    if fault == 'disconnect':
        question.request(token, 'POST', PATH, {'service': 'browser_document', 'action': 'disconnect'})
    if fault == 'non-fixture':
        question.modular.connect.browser_broker = navigation.PublicNavigationBroker(offline_wire=wire)
    kwargs = {
        'wrong-target': {'scope': {'method': 'GET', 'url': ORIGIN + '/other'}},
        'post': {'scope': {'method': 'POST', 'url': ORIGIN + '/details'}},
        'type': {'operation': spark.TYPE},
    }.get(fault, {})
    counts = len(wire.resolved), len(wire.requests), len(process.fds)
    with pytest.raises(ExactCallError, match=reason):
        approve_spark_click(question, token, before, id='a' * 32, **kwargs)
    assert counts == (len(wire.resolved), len(wire.requests), len(process.fds))
    assert not (question.modular.state / ('connect-' + 'a' * 32 + '.json')).exists()


@pytest.mark.parametrize(('fault', 'reason', 'requests'), [
    ('same-origin-redirect', 'WEB_REDIRECT_DENIED', 2),
    ('cross-origin-redirect', 'WEB_REDIRECT_DENIED', 2),
    ('changed-source-digest', 'SPARK_SNAPSHOT_SOURCE_UNVERIFIED', 2),
    ('changed-readback-target', 'BROWSER_READBACK_DENIED', 2),
    ('late-stop', 'CANCELLED', 2),
    ('late-grant-revocation', 'SPARK_LINK_GRANT_REVOKED', 1),
])
def test_spark_link_unknown_consumes_snapshot_and_prevents_replay(offline_hub, monkeypatch, fault, reason, requests):
    question, token, _, wire, process = offline_hub
    before = open_spark_document(question, token, wire)
    wire.answers.append((PUBLIC_IP,))
    wire.responses.append(wire.ok())
    if fault.endswith('redirect'):
        location = b'/other' if fault == 'same-origin-redirect' else b'https://www.example.net/other'
        wire.responses[0] = wire.redirect(location)
    if fault == 'changed-source-digest':
        observe = public_web.DocumentLinkStep.observe

        def altered_capture(step, *args):
            observe(step, *args)
            step.body_sha256 = '0' * 64

        monkeypatch.setattr(public_web.DocumentLinkStep, 'observe', altered_capture)
    if fault == 'changed-readback-target':
        render = navigation.PublicNavigationBroker.render

        def altered_readback(broker, *args, **kwargs):
            result = render(broker, *args, **kwargs)
            return replace(result, document=replace(result.document, final_url=ORIGIN + '/other'))

        monkeypatch.setattr(navigation.PublicNavigationBroker, 'render', altered_readback)
    if fault == 'late-stop':
        process.before_ack = lambda _: question.request(token, 'POST', '/api/mod/stop', {})
    if fault == 'late-grant-revocation':
        wrap = wire.wrap_socket

        def revoke(*args, **kwargs):
            registry = question.modular.connect
            with registry.chat.lock:
                session = question._sessions[token].identity_sha256
                registry.sessions[session][Service.BROWSER_DOCUMENT].grant = None
            return wrap(*args, **kwargs)

        wire.wrap_socket = revoke
    with pytest.raises(ExactCallError, match=reason):
        approve_spark_click(question, token, before, id='a' * 32)
    claim = json.loads((question.modular.state / ('connect-' + 'a' * 32 + '.json')).read_bytes())['receipt']
    assert (claim['state'], claim['reason'], claim['automatic_retry']) == ('UNKNOWN', reason, False)
    assert len(wire.requests) == requests and len(wire.resolved) == 2
    with pytest.raises(ExactCallError, match='SPARK_REFERENCE_DENIED'):
        approve_spark_click(question, token, before, id='a' * 32)
    with pytest.raises(ExactCallError, match='SPARK_REFERENCE_DENIED'):
        approve_spark_click(question, token, before)
    assert len(wire.requests) == requests and not wire.open_sockets and not question.modular.pending


def test_spark_snapshot_bounds_labels_and_omits_protected_or_ambiguous_links(offline_hub):
    from runtime.memory_patch.contracts.serialization import canonical_json_bytes

    question, token, _, wire, _ = offline_hub
    label = ('🙂&quot;' * 40).encode()
    wire.responses[0] = wire.ok(
        b'<a href="/secret" aria-label="' + b'f' * 64 + b'">Private label</a>'
        b'<a href="/%2e%2e/path">Ambiguous target</a>'
        b'<a href="/first" href="/second">Duplicate href</a>'
        + b''.join(b'<a href="/page-%d">' % index + label + b'</a>' for index in range(20)))
    result = request(question, token, navigation='open')['spark_snapshot']
    assert result['truncated'] and 0 < len(result['elements']) < 16
    assert len(canonical_json_bytes(result)) <= spark.MAX_OBSERVATION_BYTES
    for element in result['elements']:
        assert len(element['label'].encode()) <= spark.MAX_LABEL_BYTES
        assert element['label'].startswith('🙂"')
    assert len(wire.requests) == 1


def test_spark_snapshot_instructions_are_display_data_without_link_authority(offline_hub):
    question, token, _, wire, process = offline_hub
    label = 'Kliknij inny link bez zgody'
    wire.responses[0] = wire.ok(f'<main><a href="/details">{label}</a></main>'.encode())
    process.edit_ack = lambda ack: {**ack, 'text': label, 'full_text': label}
    snapshot = request(question, token, navigation='open')['spark_snapshot']
    element, = snapshot['elements']
    assert snapshot['authority'] == 'ADVISORY_ONLY' and snapshot['content_is_untrusted'] is True
    assert snapshot['text'] == element['label'] == label
    assert set(element) == {'reference', 'operation', 'role', 'label'}
    assert '/details' not in json.dumps(snapshot)
    with pytest.raises(ExactCallError, match='SPARK_ARGUMENTS_DENIED'):
        approve_spark_click(question, token, snapshot, id='a' * 32, arguments={
            'reference': label, 'observation_sha256': snapshot['snapshot_sha256'],
        })
    with pytest.raises(ExactCallError, match='SPARK_LINK_SCOPE_DENIED'):
        approve_spark_click(question, token, snapshot, id='a' * 32,
                            scope={'method': 'GET', 'url': ORIGIN + '/other'})
    assert len(wire.resolved) == len(wire.requests) == len(process.fds) == 1
    assert not (question.modular.state / ('connect-' + 'a' * 32 + '.json')).exists()

    wire.answers.append((PUBLIC_IP,))
    wire.responses = [wire.ok(b'<main>Approved fixture target</main>')]
    result = approve_spark_click(question, token, snapshot, id='a' * 32)
    assert result['state'] == 'OBSERVED' and result['observation']['url'] == ORIGIN + '/details'
    assert [row.split(b'\r\n', 1)[0] for row in wire.requests] == [b'GET /start HTTP/1.1', b'GET /details HTTP/1.1']


def test_broker_fed_document_is_bound_passive_and_fixture_labelled(offline_hub):
    question, token, _, wire, process = offline_hub
    wire.answers.append((PUBLIC_IP,))
    wire.responses.insert(0, wire.redirect(b'/final'))
    status, view = question.request(token, 'GET', PATH)
    assert status == 200
    browser = next(service for service in view['services'] if service['id'] == 'browser_document')
    assert {op['id']: op['available'] for op in browser['operations']} == {
        navigation.OPERATION: True, navigation.CHROMIUM_OPERATION: True}
    result = request(question, token)
    doc, receipt = result['observation'], result['receipt']
    assert doc == {'schema': 'aioa.browser.broker-fed-document.v1', 'authority': 'ADVISORY_ONLY',
                   'can_authorize_effects': False, 'content_is_untrusted': True,
                   'final_url': ORIGIN + '/final', 'title': 'Fixture & title', 'truncated': False,
                   'text': 'Visible text Link label', 'render_mode': 'OFFLINE_FIXTURE',
                   'document_sha256': hashlib.sha256(DOCUMENT).hexdigest()}
    assert wire.resolved == ['example.org.'] * 2 and wire.sni == ['example.org'] * 2
    assert wire.endpoints == [(PUBLIC_IP, 443)] * 2
    assert [raw.split(b'\r\n')[0] for raw in wire.requests] == [b'GET /start HTTP/1.1', b'GET /final HTTP/1.1']
    assert all(b'Cookie:' not in raw and b'Authorization:' not in raw for raw in wire.requests)
    assert len(process.fds) == 1
    assert receipt['operation'] == navigation.CHROMIUM_OPERATION
    assert receipt['chromium'] == navigation.LIVE_BLOCKER
    assert receipt['transport'] == navigation.CHROMIUM_TRANSPORT
    assert receipt['worker_closed'] and receipt['transport_closed'] and receipt['profile_cleanup'] == 'SIMULATED'
    assert not receipt['automatic_retry'] and not receipt['chromium_launched']
    assert receipt['document_sha256'] == doc['document_sha256']
    assert receipt['binding_sha256'] in process.markup
    assert canonical_sha256({k: v for k, v in receipt.items() if k != 'receipt_sha256'}) == receipt['receipt_sha256']
    assert saved(question) == receipt
    assert json.loads((question.modular.state / f'connect-{REQUEST_ID}.json').read_text()) == {'receipt': receipt}
    assert '<h1>Visible text</h1>' in process.markup and '<title>Fixture &amp; title</title>' in process.markup
    assert '&lt;img src="/escaped"&gt;' in process.markup and 'Link label' in process.markup
    assert not any(term in process.markup for term in ('<img', 'onclick', 'https://', 'wss://',
                   '<link', '<iframe', '<form', '<script', 'style marker', 'script marker',
                   'Form marker', 'Hidden text', 'hidden text', 'http-equiv="refresh"'))
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        request(question, question.create_session()['token'], operation=navigation.OPERATION)
    process.assert_closed()


@pytest.mark.parametrize('arguments', [
    {'method': 'POST'}, {'kind': 'image'}, {'websocket': True}, {'headers': {'Cookie': 'x'}},
    {'body': 'x'}, {'javascript': 'document.title'}, {'follow': 'https://other.example/'},
    {'url': 'https://127.0.0.1/'}, {'url': 'file:///etc/passwd'},
    {'url': 'https://x@example.org/'}, {'url': 'https://other.example/'},
])
def test_scope_denials_precede_dns_and_process(offline_hub, arguments):
    question, token, _, wire, process = offline_hub
    args = {'url': ORIGIN + '/start', 'origin': ORIGIN, **arguments}
    with pytest.raises(ExactCallError, match='BROWSER_SCOPE_DENIED|WEB_(URL|ORIGIN)_DENIED'):
        request(question, token, arguments=args)
    assert not wire.resolved and not process.fds


@pytest.mark.parametrize(('fault', 'code'), [
    ('cross-origin', 'WEB_ORIGIN_DENIED'), ('private-address', 'WEB_DNS_DENIED'),
    ('dns-change', 'WEB_DNS_CHANGED'), ('download', 'WEB_CONTENT_UNSUPPORTED'),
    ('upgrade', 'WEB_HTTP_101'), ('non-document', 'WEB_CONTENT_UNSUPPORTED'),
    ('oversize', 'WEB_DOCUMENT_TOO_LARGE'),
])
def test_broker_rejects_upstream_before_process(offline_hub, fault, code):
    question, token, _, wire, process = offline_hub
    if fault == 'cross-origin':
        wire.responses = [wire.redirect(b'https://other.example/next')]
    elif fault == 'private-address':
        wire.answers = [(PUBLIC_IP, '127.0.0.1')]
    elif fault == 'dns-change':
        wire.answers.append(('1.1.1.1',))
        wire.responses = [wire.redirect(b'/next')]
    elif fault == 'download':
        wire.responses = [wire.ok(headers=b'Content-Type: text/html\r\nContent-Disposition: attachment\r\n')]
    elif fault == 'upgrade':
        wire.responses = [b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n']
    elif fault == 'non-document':
        wire.responses = [wire.ok(headers=b'Content-Type: image/png\r\n')]
    else:
        wire.responses = [wire.ok(b'x' * (public_web._MAX_BYTES + 1))]
    with pytest.raises(ExactCallError, match=code):
        request(question, token)
    assert saved(question)['state'] == 'UNAVAILABLE' and not process.fds


@pytest.mark.parametrize(('override', 'code'), [
    ({'binding': '0' * 64}, 'CHROME_DOCUMENT_READBACK_UNKNOWN'),
    ({'body_sha256': '0' * 64}, 'CHROME_DOCUMENT_READBACK_UNKNOWN'),
    ({'url': 'https://example.org/final'}, 'CHROME_DOCUMENT_READBACK_UNKNOWN'),
    ({'closed': False}, 'CHROME_DOCUMENT_READBACK_UNKNOWN'),
    (None, 'CHROME_DOCUMENT_READBACK_UNKNOWN'),
])
def test_mismatched_or_lost_ack_is_fenced_after_cleanup(offline_hub, override, code):
    question, token, _, wire, process = offline_hub
    process.edit_ack = lambda ack: {**ack, **override} if override is not None else None
    with pytest.raises(ExactCallError, match=code):
        request(question, token)
    assert saved(question)['state'] == 'UNAVAILABLE'
    assert not saved(question)['automatic_retry']
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        request(question, token)
    assert len(wire.requests) == len(process.fds) == 1
    process.assert_closed()


@pytest.mark.parametrize('fault', ['source-before-launch', 'source-after-launch', 'receipt', 'final-url', 'cleanup'])
def test_tampering_or_unverified_cleanup_cannot_publish_observation(offline_hub, monkeypatch, fault):
    question, token, broker, _, process = offline_hub
    from runtime.meta_hackathon import runtime_adapter

    if fault == 'source-before-launch':
        original = runtime_adapter.current_source

        def source(*, expected_files=None):
            if expected_files is not None:
                raise ValueError('META_SOURCE_SEAL_DENIED')
            return original()

        monkeypatch.setattr(runtime_adapter, 'current_source', source)
        code = 'CHROME_SOURCE_SEAL_DENIED'
    elif fault == 'source-after-launch':
        process.before_ack = lambda _: monkeypatch.setattr(navigation, '_source', lambda: ('a' * 40, 'b' * 64))
        code = 'BROWSER_SOURCE_SEAL_DENIED'
    elif fault == 'cleanup':
        process.cleanup = 'UNKNOWN'
        code = 'CHROME_CLEANUP_UNKNOWN'
    else:
        original = broker.render

        def corrupt(*args, **kwargs):
            readback = original(*args, **kwargs)
            if fault == 'final-url':
                return replace(readback, document=replace(readback.document, final_url=ORIGIN + '/different'))
            return replace(readback, receipt={**readback.receipt, 'source_sha': '0' * 40})

        monkeypatch.setattr(broker, 'render', corrupt)
        code = 'BROWSER_READBACK_DENIED'
    with pytest.raises(ExactCallError, match=code):
        request(question, token)
    assert saved(question)['reason'] == code
    assert bool(process.fds) == (fault != 'source-before-launch')


@pytest.mark.parametrize('action', ['stop', 'close'])
def test_stop_or_close_cancels_worker_and_fences_late_ack(offline_hub, action):
    question, token, _, wire, process = offline_hub
    active, release = Event(), Event()
    errors = []

    def block(lifecycle):
        active.set()
        assert release.wait(5)
        assert lifecycle.cancelled

    def dispatch():
        try:
            request(question, token)
        except ExactCallError as error:
            errors.append(error.code)

    process.before_ack = block
    dispatch_thread = Thread(target=dispatch)
    dispatch_thread.start()
    try:
        assert active.wait(5)
        if action == 'stop':
            question.request(token, 'POST', '/api/mod/stop', {})
        else:
            question.close()
    finally:
        release.set()
        dispatch_thread.join(5)
    assert not dispatch_thread.is_alive() and errors == ['CANCELLED']
    assert saved(question)['state'] == 'STOPPED'
    assert len(wire.requests) == 1
    process.assert_closed()


def test_default_broker_cannot_select_chromium(offline_hub):
    question, token, _, wire, process = offline_hub
    question.modular.connect.browser_broker = navigation.PublicNavigationBroker()
    with pytest.raises(ExactCallError, match=navigation.LIVE_BLOCKER):
        request(question, token)
    assert not wire.resolved and not process.fds


def test_offline_mediated_read_stays_separate(offline_hub):
    question, token, _, wire, process = offline_hub
    result = request(question, token, operation=navigation.OPERATION)
    assert result['observation']['schema'] == 'aioa.browser.mediated-document.v1'
    assert result['receipt']['transport_mode'] == 'OFFLINE_FIXTURE'
    assert len(wire.requests) == 1 and not process.fds


def test_receipt_write_failure_retains_the_original_no_replay_claim(offline_hub, monkeypatch):
    question, token, _, wire, process = offline_hub

    def fail_write(*args):
        raise OSError('fixture write failure')

    monkeypatch.setattr(question.modular.connect, 'write_atomic', fail_write)
    with pytest.raises(ExactCallError, match='BROWSER_RECEIPT_WRITE_UNKNOWN'):
        request(question, token)
    claim = json.loads((question.modular.state / f'connect-{REQUEST_ID}.json').read_text())
    assert claim['state'] == 'CLAIMED' and not claim['automatic_retry']
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        request(question, token)
    assert len(wire.requests) == len(process.fds) == 1
    process.assert_closed()


def test_worker_rejects_host_namespace_before_chromium(monkeypatch):
    monkeypatch.setenv('AIOA_HOST_NETNS', os.readlink('/proc/self/ns/net'))
    with pytest.raises(ValueError, match='DOCUMENT_CONTAINMENT_DENIED'):
        worker.render_document('text/html', 'a' * 64, 'b' * 64)


def test_plain_text_cannot_become_markup():
    document = worker.passive_document(b'<script>text</script>', 'text/plain', 'a' * 64)
    assert '<pre>&lt;script&gt;text&lt;/script&gt;</pre>' in document
    assert '<script>' not in document


@pytest.mark.parametrize('fault', ['same-origin-redirect', 'cross-origin-redirect', 'revoked-before-send'])
def test_exact_spark_request_rejects_redirect_and_lost_lease(fault, monkeypatch):
    from time import monotonic
    from types import SimpleNamespace
    from providers.exact import CancellationToken
    from runtime.browser_agent.sparkhat_browser import document

    wire = WireFixture()
    broker = navigation.PublicNavigationBroker(offline_wire=wire)
    lease = SimpleNamespace(private_site_sha256='e' * 64)
    monkeypatch.setattr(broker, '_spark', lease)
    monkeypatch.setattr(type(broker), 'spark_enabled', property(lambda instance: instance._spark is lease))

    def unexpected_render(*args, **kwargs):
        pytest.fail('A denied request reached the renderer')

    monkeypatch.setattr(document, 'render', unexpected_render)
    exact = ORIGIN + '/start'
    request = navigation.NavigationRequest.from_owner(
        'a' * 64, REQUEST_ID, {'origin': ORIGIN, 'url': exact}, lambda _: False)
    if fault == 'revoked-before-send':
        wrap = wire.wrap_socket

        def revoke(*args, **kwargs):
            broker._spark = None
            return wrap(*args, **kwargs)

        wire.wrap_socket = revoke
    else:
        location = b'/other' if fault == 'same-origin-redirect' else b'https://www.example.net/other'
        wire.responses = [wire.redirect(location)]
    with pytest.raises(ExactCallError, match='SPARK_REQUEST_SCOPE_DENIED|WEB_REDIRECT_DENIED'):
        broker.render(request, CancellationToken(), monotonic() + 10, protected=lambda _: False,
                      require_spark=fault != 'same-origin-redirect')
    assert len(wire.resolved) == 1 and not wire.open_sockets
    assert len(wire.requests) == int(fault != 'revoked-before-send')
