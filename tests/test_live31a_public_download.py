"""Broker fixtures through guarded HTTPS framing and the normal private agent route."""
import base64
from dataclasses import replace
import hashlib
from io import BytesIO
import json
import time

import pytest

from providers.exact import CancellationToken, ExactCallError
from providers.tool_calling import ToolCall
from runtime.browser_agent.sparkhat_browser.download_sink import DownloadRejected, DownloadSink
from runtime.browser_agent.sparkhat_browser.download_stream import DownloadWireBudget
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import modular_chat
from runtime.mission.modular_chat import CHAT, DOCUMENTS
from runtime.mission.question import QuestionMission
from runtime.tools import public_web
from test_spark_public_navigation import ORIGIN, PUBLIC_IP, WireFixture

URL = ORIGIN + '/paper.pdf'
NAME = 'paper.pdf'
OP = 'd' * 32
PDF = b'%PDF-1.7\nSynthetic broker document\n%%EOF\n'


class FileWire(WireFixture):
    def __init__(self):
        super().__init__()
        self.responses = [self.ok(PDF, b'Content-Type: application/pdf\r\nConnection: close\r\n')]
        self.reads = []
        self.after_read = lambda: None

    def socket(self, *args):
        peer = super().socket(*args)

        def makefile(mode, buffering=None):
            assert mode == 'rb'
            if buffering is None:
                return BytesIO()
            assert buffering == 0
            fixture = self

            class Frame(BytesIO):
                def read(self, size):
                    result = super().read(size)
                    fixture.reads.append((size, len(result)))
                    fixture.after_read()
                    return result

            return Frame(self.responses.pop(0))

        peer.makefile = makefile
        return peer


@pytest.fixture
def ports(tmp_path):
    destination = tmp_path / 'broker'
    destination.mkdir(mode=0o700)
    return destination, DownloadSink(destination)


def fetch(wire, sink, *, cancel=None, urls=frozenset({URL}), budget=None, name=NAME):
    try:
        return public_web.download_public(
            URL, name, OP, sink, budget or DownloadWireBudget(attempts=3, wire_bytes=80, seconds=10),
            cancel or CancellationToken(), time.monotonic() + 10, offline_wire=wire,
            allowed_urls=urls, protected=lambda text, **_: 'owner-only-fixture' in text)
    finally:
        assert not wire.open_sockets


def test_failed_transport_spends_attempt_before_any_response(ports, monkeypatch):
    destination, sink = ports
    budget = DownloadWireBudget(attempts=1, wire_bytes=80, seconds=10)
    calls = []

    def fail_transport(*args, **kwargs):
        calls.append(args[0])
        with pytest.raises(DownloadRejected, match='DOWNLOAD_BUSY'):
            with budget.reserve(lambda: True):
                pytest.fail('A second transfer acquired the reservation')
        raise ExactCallError('WEB_DNS_UNAVAILABLE')

    monkeypatch.setattr(public_web, '_get', fail_transport)
    target = 'https://example.org/data.txt'
    for error in ('WEB_DNS_UNAVAILABLE', 'DOWNLOAD_QUOTA'):
        with pytest.raises(ExactCallError, match=error):
            public_web.download_public(
                target, 'data.txt', 'e' * 32, sink, budget, CancellationToken(),
                time.monotonic() + 10, allowed_urls={target}, protected=lambda value: False)
    assert calls == [target]
    assert not list(destination.iterdir())


def test_exact_redirect_receipt_readback_and_refuse_overwrite(ports):
    directory, sink = ports
    wire = FileWire()
    final = ORIGIN + '/final.pdf'
    wire.answers.append((PUBLIC_IP,))
    wire.responses.insert(0, wire.redirect(b'/final.pdf'))
    receipt = fetch(wire, sink, urls={URL, final})
    assert (receipt.operation_id, receipt.origin, receipt.requested_url, receipt.source_url, receipt.redirects) == (
        OP, 'broker', URL, final, (final,))
    assert receipt.mime == 'application/pdf'
    assert receipt.sha256 == hashlib.sha256((directory / NAME).read_bytes()).hexdigest()
    assert receipt.size == (directory / NAME).stat().st_size == len(PDF)
    assert sink.read_broker(receipt) == PDF
    assert len(wire.requests) == 2 and all(b'cookie:' not in request.lower()
                                         and b'authorization:' not in request.lower() for request in wire.requests)
    with pytest.raises(ExactCallError, match='DOWNLOAD_EXISTS'):
        fetch(wire, sink)
    assert len(wire.requests) == 2
    assert (directory / NAME).read_bytes() == PDF


@pytest.mark.parametrize('location', [b'/unapproved.pdf', b'https://www.example.net/paper.pdf', b'https://example.org:444/a'])
def test_redirect_refused_before_dns(ports, location):
    directory, sink = ports
    wire = FileWire()
    wire.responses = [wire.redirect(location)]
    with pytest.raises(ExactCallError, match='WEB_REDIRECT_DENIED'):
        fetch(wire, sink)
    assert len(wire.requests) == len(wire.resolved) == 1
    assert wire.reads == [] and list(directory.iterdir()) == []


def test_denied_destination_and_malformed_framing_leave_no_file(ports):
    directory, sink = ports
    wire = FileWire()
    with pytest.raises(ExactCallError, match='DOWNLOAD_NAME'):
        fetch(wire, sink, name='../paper.pdf')
    assert not wire.requests
    wire.responses = [wire.ok(PDF, b'Content-Type: application/pdf\r\nTransfer-Encoding: chunked\r\n')]
    with pytest.raises(ExactCallError, match='DOWNLOAD_FRAMING'):
        fetch(wire, sink)
    assert wire.reads == [] and list(directory.iterdir()) == []


def test_chunked_overflow_consumes_only_bounded_wire_bytes(ports):
    directory, sink = ports
    wire = FileWire()
    wire.responses = [b'HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n'
                      b'Transfer-Encoding: chunked\r\n\r\n8\r\n%PDF-1.7\r\n100000\r\n']
    budget = DownloadWireBudget(attempts=2, wire_bytes=22, seconds=10)
    with pytest.raises(ExactCallError, match='DOWNLOAD_SIZE'):
        fetch(wire, sink, budget=budget)
    assert sum(count for _, count in wire.reads) == 21
    assert list(directory.iterdir()) == []


def test_aggregate_and_stop_close_before_receipt(ports):
    directory, sink = ports
    wire = FileWire()
    budget = DownloadWireBudget(attempts=3, wire_bytes=len(PDF), seconds=10)
    token = CancellationToken()
    wire.after_read = token.cancel
    with pytest.raises(ExactCallError, match='CANCELLED'):
        fetch(wire, sink, budget=budget, cancel=token)
    assert wire.interrupted.is_set() and wire.reads == [(len(PDF), len(PDF))]
    assert list(directory.iterdir()) == []
    with pytest.raises(ExactCallError, match='DOWNLOAD_QUOTA'):
        fetch(wire, sink, budget=budget)
    assert len(wire.requests) == 1


def test_unscoped_request_and_protected_content_do_not_publish(ports):
    directory, sink = ports
    wire = FileWire()
    budget = DownloadWireBudget(attempts=1, wire_bytes=80, seconds=10)
    with pytest.raises(ExactCallError, match='^DOWNLOAD_SCOPE$'):
        fetch(wire, sink, urls={ORIGIN + '/different.pdf'}, budget=budget)
    assert not wire.resolved and not wire.requests

    content = PDF.replace(b'Synthetic broker document', b'owner-only-fixture')
    wire.responses[0] = wire.ok(content, b'Content-Type: application/pdf\r\n')
    with pytest.raises(ExactCallError, match='^DOWNLOAD_PROTECTED_VALUE$'):
        fetch(wire, sink, budget=budget)
    with pytest.raises(ExactCallError, match='^DOWNLOAD_QUOTA$'):
        fetch(wire, sink, budget=budget)
    assert len(wire.resolved) == len(wire.requests) == 1
    assert not list(directory.iterdir())


def test_broker_readback_requires_receipt_for_the_exact_operation(ports):
    _, sink = ports
    original = fetch(FileWire(), sink)
    with pytest.raises(DownloadRejected, match='^DOWNLOAD_RECEIPT_UNAVAILABLE$'):
        sink.read_broker(replace(original, operation_id='e' * 32))
    assert sink.read_broker(original) == PDF


@pytest.fixture
def download_hub(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    wire = FileWire()
    monkeypatch.setattr(public_web.socket, 'getaddrinfo', wire.resolve)
    monkeypatch.setattr(public_web.socket, 'socket', wire.socket)
    monkeypatch.setattr(public_web.ssl, 'create_default_context', lambda: wire)
    operator = tmp_path / 'operator.env'
    operator.write_text('AIOA_QUESTION_TOKEN=' + 'f' * 64 + '\n')
    operator.chmod(0o600)
    question = QuestionMission(tmp_path, modular='LIVE', modular_web_agent=True)

    class Model:
        def catalog(self):
            return [{'id': 'example/model'}], None

        def supports_agent(self, model):
            return True

        def generate_agent(self, request, observations, tools, cancel, deadline, *, final, observe, **controls):
            observe('fixture-second' if final else 'fixture-first', '0', None)
            assert 'Synthetic broker document' not in repr(observations)
            if final:
                assert tools == []
                observed = json.loads(observations[-1].content)['untrusted_web_data']
                receipt, spark_receipt = observed['receipt'], observed['spark_receipt']
                assert receipt['origin'] == 'broker'
                assert spark_receipt['tool'] == 'spark_browser.download'
                assert spark_receipt['mode'] == 'BROKERED_HTTPS_DOWNLOAD'
                assert spark_receipt['readback_sha256'] == canonical_sha256(receipt)
                assert spark_receipt['arguments_sha256'] == canonical_sha256({'url': URL, 'name': NAME})
                assert spark_receipt['observation_sha256'] == canonical_sha256({
                    'operation_id': OP, 'name': NAME, 'bytes': len(PDF), 'mime': 'application/pdf',
                    'sha256': hashlib.sha256(PDF).hexdigest(),
                })
                assert spark_receipt['receipt_sha256'] == canonical_sha256({
                    'state': 'OBSERVED', 'reason': None,
                    **{k: v for k, v in spark_receipt.items() if k != 'receipt_sha256'},
                })
                return 'The broker verified the file.', 'stop', None
            assert controls['required'] and controls['guard']
            fn = tools[0]['function']
            assert len(tools) == 1 and fn['name'] == 'web_download'
            assert fn['parameters']['properties'] == {
                'url': {'type': 'string', 'const': URL}, 'filename': {'type': 'string', 'const': NAME}}
            return None, 'tool_calls', ToolCall('fixture-call', fn['name'], json.dumps({'url': URL, 'filename': NAME}))

    question.modular.live = Model()
    try:
        token = question.create_session()['token']
        body = {'id': OP, 'prompt': f'Download {URL} as {NAME}', 'model': 'example/model', 'mode': 'AUTO'}
        yield question, token, body, wire
    finally:
        try:
            assert not wire.open_sockets and not question.modular.pending
        finally:
            question.close()


@pytest.mark.parametrize('mismatch', ['missing-file', 'missing-receipt', 'mismatched-bytes', 'mismatched-receipt'])
def test_typed_model_dispatch_and_receipt_gated_workspace(download_hub, mismatch):
    question, token, body, _ = download_hub
    _, result = question.request(token, 'POST', CHAT, body)
    assert result['agent_state'] == 'BROKER_DOWNLOAD_VERIFIED'
    assert result['artifact_draft']['operation_id'] == OP and 'data' not in result['artifact_draft']
    assert result['artifact_receipt']['sha256'] == hashlib.sha256(PDF).hexdigest()
    assert base64.b64decode(question.request(token, 'POST', DOCUMENTS, {'download': OP})[1]['data']) == PDF
    with pytest.raises(ExactCallError, match='DOWNLOAD_RECEIPT_UNAVAILABLE'):
        question.request(question.create_session()['token'], 'POST', DOCUMENTS, {'download': OP})
    workspace = next(row for row in question.modular.documents.values() if OP in row.downloads)
    directory = workspace.root / '.broker'
    source = directory / NAME
    receipt = directory / f'.{NAME}.receipt.json'
    if mismatch == 'missing-file':
        source.unlink()
    elif mismatch == 'missing-receipt':
        receipt.unlink()
    elif mismatch == 'mismatched-bytes':
        source.write_bytes(PDF.replace(b'document', b'contents'))
    else:
        receipt.write_bytes(b'{}')
    with pytest.raises(ExactCallError, match='DOWNLOAD_RECEIPT_UNAVAILABLE'):
        question.request(token, 'POST', DOCUMENTS, {'download': OP})
    assert list(directory.glob('.quarantine-*'))
    assert not source.exists() and not receipt.exists()


def test_uncertain_download_settlement_quarantines_pair_and_blocks_replay(download_hub, monkeypatch):
    question, token, body, wire = download_hub
    write = modular_chat.write_atomic
    interrupted = []

    def interrupt_settlement(path, value):
        if 'artifact_receipt' in value:
            assert value['artifact_receipt']['operation_id'] == OP
            directory, = question.modular.state.glob('documents-*/.broker')
            assert (directory / NAME).read_bytes() == PDF
            assert (directory / f'.{NAME}.receipt.json').is_file()
            interrupted.append((path, directory))
            raise OSError('fixture settlement interrupted')
        write(path, value)

    monkeypatch.setattr(modular_chat, 'write_atomic', interrupt_settlement)
    with pytest.raises(ExactCallError, match='^MOD_OUTCOME_UNKNOWN$'):
        question.request(token, 'POST', CHAT, body)
    (claim, directory), = interrupted
    saved = json.loads(claim.read_bytes())
    assert saved['state'] == 'UNKNOWN' and saved['automatic_retry'] is False
    assert 'artifact_receipt' not in saved and 'artifact_draft' not in saved
    assert not (directory / NAME).exists() and not (directory / f'.{NAME}.receipt.json').exists()
    assert {path.name for path in directory.glob('.quarantine-*/*')} == {NAME, f'.{NAME}.receipt.json'}
    with pytest.raises(ExactCallError, match='^DOWNLOAD_RECEIPT_UNAVAILABLE$'):
        question.request(token, 'POST', DOCUMENTS, {'download': OP})
    with pytest.raises(ExactCallError, match='^MOD_NO_REPLAY$'):
        question.request(token, 'POST', CHAT, body)
    assert len(wire.resolved) == len(wire.requests) == 1


@pytest.mark.parametrize(('name', 'content', 'media', 'reason'), [
    ('rfc.txt', b'Page one\n\x0cPage two\n', 'text/plain', 'CONTROL_CHARACTERS'),
    ('rfc.txt', b'Bad UTF-8 \xff', 'text/plain', 'ENCODING'),
    ('rfc.txt', b' \n', 'text/plain', 'EMPTY'),
    ('rfc.txt', b'MZnot allowed', 'text/plain', 'FORBIDDEN_SIGNATURE'),
    ('rfc.txt', b'<html>not text</html>', 'text/plain', 'CONTENT_SIGNATURE'),
    ('rfc.txt', b'Ordinary text\n', 'application/pdf', 'HEADER_MISMATCH'),
    ('rfc.json', b'{bad json', 'application/json', 'STRUCTURE'),
    ('rfc.exe', b'Ordinary text', 'application/octet-stream', 'EXTENSION'),
])
def test_broker_type_diagnostics_do_not_relax_validation(ports, name, content, media, reason):
    directory, sink = ports
    with pytest.raises(DownloadRejected, match='^DOWNLOAD_TYPE_' + reason + '$'):
        sink.capture_broker(name, BytesIO(content), operation_id=OP, requested_url=URL,
                            source_url=URL, redirects=(), content_type=media,
                            protected=lambda *_a, **_kw: False, allowed=lambda: True)
    assert list(directory.iterdir()) == []


def test_native_type_diagnostic_unchanged(ports):
    directory, sink = ports
    with pytest.raises(DownloadRejected, match='^DOWNLOAD_TYPE$'):
        sink.capture('rfc.txt', BytesIO(b'Page one\n\x0cPage two\n'))
    assert list(directory.iterdir()) == []


@pytest.mark.parametrize('header', [b'', b'Content-Type: broken\r\n',
                                  b'Content-Type: application/pdf\r\nContent-Type: text/plain\r\n',
                                  b'Content-Type: application/pdf\r\nContent-Type: application/pdf\r\n'])
def test_broker_invalid_media_header_is_distinct(ports, header):
    directory, sink = ports
    wire = FileWire()
    wire.responses = [wire.ok(PDF, header)]
    with pytest.raises(ExactCallError, match='^DOWNLOAD_TYPE_HEADER_INVALID$'):
        fetch(wire, sink)
    assert not list(directory.iterdir())


@pytest.mark.parametrize(('second_type', 'expected_size', 'error'), [
    ('application/octet-stream', len(PDF), None),
    ('text/plain', len(PDF), 'DOWNLOAD_TYPE_HEADER_INVALID'),
    ('application/octet-stream', len(PDF) + 1, 'ZENODO_PDF_METADATA_MISMATCH'),
])
def test_metadata_bound_zenodo_pdf_requires_unambiguous_type_and_exact_size(
        ports, second_type, expected_size, error):
    directory, sink = ports
    url = 'https://zenodo.org/api/records/42/files/paper.pdf/content'
    wire = FileWire()
    wire.responses = [wire.ok(
        PDF, f'Content-Type: application/octet-stream\r\nContent-Type: {second_type}\r\n'.encode())]

    def retrieve():
        return public_web.download_public(
            url, NAME, OP, sink, DownloadWireBudget(attempts=3, wire_bytes=80, seconds=10),
            CancellationToken(), time.monotonic() + 10, offline_wire=wire,
            allowed_urls={url}, protected=lambda *_, **_kw: False,
            expected_zenodo_size=expected_size)

    if error is None:
        assert sink.read_broker(retrieve()) == PDF
    else:
        with pytest.raises(ExactCallError, match=error):
            retrieve()
        assert not (directory / NAME).exists()
        assert not (directory / f'.{NAME}.receipt.json').exists()


def test_abandoned_broker_quarantines_only_unverified_private_pairs(tmp_path):
    from runtime.mission.modular_documents import recover_abandoned_brokers

    workspace = tmp_path / 'documents-fixture0'
    workspace.mkdir(mode=0o700)
    broker = workspace / '.broker'
    broker.mkdir(mode=0o700)
    sink = DownloadSink(broker)
    receipt = fetch(FileWire(), sink)
    other = workspace / 'unrelated.txt'
    other.write_text('leave this intact')
    (broker / 'symlink.pdf').symlink_to(other)
    for path in ('orphan.pdf', '.missing.pdf.receipt.json'):
        fd = (broker / path)
        fd.write_bytes(PDF)
        fd.chmod(0o600)

    assert recover_abandoned_brokers(tmp_path) == {'verified': 1, 'quarantined': 2, 'held': 1}
    assert sink.read_broker(receipt) == PDF
    assert not (broker / 'orphan.pdf').exists() and not (broker / '.missing.pdf.receipt.json').exists()
    assert len(list(broker.glob('.quarantine-*/*'))) == 2
    assert (broker / 'symlink.pdf').is_symlink() and other.read_text() == 'leave this intact'
    assert recover_abandoned_brokers(tmp_path) == {'verified': 1, 'quarantined': 0, 'held': 1}


def test_exact_spark_download_rejects_even_same_url_redirect(ports):
    directory, sink = ports
    wire = FileWire()
    wire.responses.insert(0, wire.redirect(URL.encode()))
    budget = DownloadWireBudget(attempts=1, wire_bytes=80, seconds=10)
    with pytest.raises(ExactCallError, match='WEB_REDIRECT_DENIED'):
        public_web.download_public(
            URL, NAME, OP, sink, budget, CancellationToken(), time.monotonic() + 10,
            allowed_urls={URL}, protected=lambda _: False, offline_wire=wire, exact=True)
    assert len(wire.requests) == len(wire.resolved) == 1
    assert not wire.reads and not wire.open_sockets and not list(directory.iterdir())
