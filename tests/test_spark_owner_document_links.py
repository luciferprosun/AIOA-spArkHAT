"""Owner-selected document links through the normal Agent Hub route."""
from dataclasses import replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import ssl
import subprocess
from threading import Thread
from uuid import uuid4

import pytest

from providers.exact import ExactCallError
from runtime.browser_agent import public_navigation as navigation
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.modular_connect import PATH, Service
from runtime.mission.question import QuestionMission
from test_spark_chromium_document import offline_hub
from test_spark_public_navigation import ORIGIN, PUBLIC_IP


START = b"""<html><title>Synthetic index</title><h1>Public catalogue</h1>
    <a href="jump">Details</a><a href="/jump">Duplicate</a><a href="//other.example/">Foreign</a>
    <img src="/image"><a href="?q=private">Query</a><a ping="/track" href="/ping">Tracker</a>
    <template><a href="/hidden">Hidden</a></template><div hidden><a href="/hidden2">Inert</a></div>
    <form method="post" action="/submit"><input type="password" value="dummy-form-value">
    <a href="/submit">Submit link</a></form></html>"""
DETAILS = b'<title>Details</title><p>Result 42</p><a href="/start">Index</a>'


class LocalTLSWire:
    """Only transport mapping in the fixture. The OS socket always connects to the private test server."""
    def __init__(self, address, certificate):
        self.address = address
        self.ip = PUBLIC_IP
        self.tls = ssl.create_default_context(cafile=str(certificate))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.connections = 0

    def resolve(self, host, port, *, type):
        if (host, port, type) != ('example.org.', 443, socket.SOCK_STREAM):
            return ()
        return [(socket.AF_INET, type, 6, '', (self.ip, port))]

    def socket(self, family, kind, protocol):
        wire = self

        class MappedPeer(socket.socket):
            def connect(self, address):
                assert address == (PUBLIC_IP, 443)
                super().connect(wire.address)
                wire.connections += 1

            def getpeername(self):
                assert super().getpeername() == wire.address
                return PUBLIC_IP, 443

        return MappedPeer(family, kind, protocol)

    def wrap_socket(self, peer, *, server_hostname, do_handshake_on_connect):
        assert server_hostname == 'example.org' and not do_handshake_on_connect
        return self.tls.wrap_socket(peer, server_hostname=server_hostname, do_handshake_on_connect=False)


@pytest.fixture
def local_site(tmp_path):
    seen = []

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path, self.headers['Cookie'], self.headers['Authorization']))
            if self.path == '/jump':
                self.send_response(302)
                self.send_header('Location', '/details')
                self.end_headers()
                return
            body = {'/start': START, '/details': DETAILS, '/partial': DETAILS}.get(self.path)
            if body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(body) + (5 if self.path == '/partial' else 0)))
            self.send_header('Set-Cookie', 'demo=synthetic; Secure; HttpOnly')
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    tmp_path.chmod(0o700)
    certificate, key = tmp_path / 'test.crt', tmp_path / 'test.key'
    subprocess.run(['/usr/bin/openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-noenc',
                    '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-subj', '/CN=example.org',
                    '-addext', 'subjectAltName=DNS:example.org', '-days', '1',
                    '-out', str(certificate), '-keyout', str(key)], check=True, capture_output=True, timeout=10)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(certificate, key)
    with HTTPServer(('127.0.0.1', 0), Site) as site:
        site.socket = tls.wrap_socket(site.socket, server_side=True)
        wire = LocalTLSWire(site.server_address, certificate)
        broker = navigation.PublicNavigationBroker(offline_wire=wire)
        private = tmp_path / 'mission'
        private.mkdir(mode=0o700)
        operator = private / 'operator.env'
        operator.write_text('AIOA_QUESTION_TOKEN=' + 'f' * 64 + '\n')
        operator.chmod(0o600)
        question = QuestionMission(private, modular='LIVE', modular_web_agent=True, modular_browser_broker=broker)
        worker = Thread(target=site.serve_forever, kwargs={'poll_interval': .02})
        worker.start()
        try:
            yield question, question.create_session()['token'], seen, wire
        finally:
            site.shutdown()
            worker.join(timeout=3)
            question.close()
            assert not worker.is_alive()


def visit(question, owner, path='/start', predecessor='open', operation=navigation.OPERATION):
    request = {'service': 'browser_document', 'id': uuid4().hex, 'action': 'read', 'operation': operation,
               'arguments': {'origin': ORIGIN, 'url': ORIGIN + path}, 'navigation': predecessor}
    return question.request(owner, 'POST', PATH, request)[1]


def test_real_local_tls_owner_follows_only_offered_link_then_disconnects(local_site):
    question, token, seen, wire = local_site
    opened = visit(question, token)
    head = opened['navigation']
    assert head['links'] == [ORIGIN + '/jump'] and head['parent_sha256'] is None
    assert head['links_sha256'] == canonical_sha256(head['links'])
    assert head['document_receipt_sha256'] == opened['receipt']['receipt_sha256']
    assert head['receipt_sha256'] == canonical_sha256(head, exclude_fields={'receipt_sha256', 'links'})
    assert opened['receipt']['transport_mode'] == 'OFFLINE_FIXTURE'
    assert seen == [('GET', '/start', None, None)]
    with pytest.raises(ExactCallError, match='BROWSER_LINK_SCOPE_DENIED'):
        visit(question, question.create_session()['token'], '/jump', head['receipt_sha256'])
    with pytest.raises(ExactCallError, match='BROWSER_LINK_SCOPE_DENIED'):
        visit(question, token, '/unlisted', head['receipt_sha256'])
    assert wire.connections == 1
    result = visit(question, token, '/jump', head['receipt_sha256'])
    assert result['observation']['final_url'] == ORIGIN + '/details'
    assert result['observation']['document_sha256'] == sha256(DETAILS).hexdigest()
    assert 'Result 42' in result['observation']['text']
    assert result['navigation']['parent_sha256'] == head['receipt_sha256']
    assert result['navigation']['links'] == [ORIGIN + '/start']
    receipt_file = question.modular.state / ('connect-' + result['receipt']['request_id'] + '.json')
    saved = json.loads(receipt_file.read_bytes())
    assert saved['navigation'] == {k: v for k, v in result['navigation'].items() if k != 'links'}
    assert all(value not in receipt_file.read_text() for value in ('"/start"', 'dummy-form-value', 'demo='))
    with pytest.raises(ExactCallError, match='BROWSER_LINK_SCOPE_DENIED'):
        visit(question, token, '/jump', head['receipt_sha256'])
    question.request(token, 'POST', PATH, {'service': 'browser_document', 'action': 'disconnect'})
    with pytest.raises(ExactCallError, match='BROWSER_LINK_SCOPE_DENIED'):
        visit(question, token, '/start', result['navigation']['receipt_sha256'])
    assert seen == [('GET', path, None, None) for path in ('/start', '/jump', '/details')]


def test_cross_click_dns_change_is_fenced_before_connect(local_site):
    question, token, seen, wire = local_site
    opened = visit(question, token)['navigation']['receipt_sha256']
    wire.ip = '1.1.1.1'
    with pytest.raises(ExactCallError, match='WEB_DNS_CHANGED'):
        visit(question, token, '/jump', opened)
    with pytest.raises(ExactCallError, match='BROWSER_LINK_SCOPE_DENIED'):
        visit(question, token, '/jump', opened)
    assert wire.connections == len(seen) == 1


def test_close_with_missing_declared_bytes_still_denies_navigation(local_site):
    question, token, seen, _ = local_site
    with pytest.raises(ExactCallError, match='WEB_INCOMPLETE_RESPONSE'):
        visit(question, token, '/partial')
    assert seen == [('GET', '/partial', None, None)]


@pytest.mark.parametrize('boundary', ['stop', 'expiry', 'broker'])
def test_session_ends_on_original_boundaries(local_site, boundary):
    question, token, seen, wire = local_site
    opened = visit(question, token)['navigation']['receipt_sha256']
    registry = question.modular.connect
    if boundary == 'stop':
        question.request(token, 'POST', '/api/mod/stop', {})
    elif boundary == 'expiry':
        connection = next(s[Service.BROWSER_DOCUMENT] for s in registry.sessions.values() if Service.BROWSER_DOCUMENT in s)
        connection.page = replace(connection.page, expires=0)
    else:
        registry.browser_broker = navigation.PublicNavigationBroker(offline_wire=wire)
    with pytest.raises(ExactCallError, match='BROWSER_LINK_SCOPE_DENIED'):
        visit(question, token, '/jump', opened)
    assert wire.connections == len(seen) == 1


def test_render_mode_remains_bound_across_owner_clicks(offline_hub):
    question, owner, _, wire, process = offline_hub
    wire.answers *= 2
    wire.responses = [wire.ok(START), wire.ok(DETAILS)]
    first = visit(question, owner, operation=navigation.CHROMIUM_OPERATION)
    link = first['navigation']['receipt_sha256']
    assert first['navigation']['links'] == [ORIGIN + '/jump']
    with pytest.raises(ExactCallError, match='BROWSER_LINK_SCOPE_DENIED'):
        visit(question, owner, '/jump', link)
    second = visit(question, owner, '/jump', link, navigation.CHROMIUM_OPERATION)
    assert len(process.fds) == len(wire.requests) == 2
    assert second['navigation']['transport'] == navigation.CHROMIUM_TRANSPORT
    assert second['receipt']['render_mode'] == 'OFFLINE_FIXTURE'
    assert second['receipt']['worker_closed'] and not second['receipt']['chromium_launched']
