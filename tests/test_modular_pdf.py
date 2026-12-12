import base64
import hashlib
import json
import shutil
import subprocess
import threading

import pytest

from providers.exact import ExactCallError
from providers.tool_calling import ToolCall
from runtime.mission import modular_pdf
from runtime.mission.modular_chat import ModularChat, PROGRESS
from runtime.tools import public_web


URL = 'https://www.iana.org/help/example-domains'
POLISH = 'Zażółć gęślą jaźń. Żółte źdźbło.'


@pytest.fixture
def poppler():
    pytest.importorskip('cairo')
    pytest.importorskip('gi')
    if not shutil.which('pdfinfo') or not shutil.which('pdftotext'):
        pytest.skip('Poppler is required for independent PDF validation')

    def run(program, path, *options):
        args = [program, *options, str(path)]
        if program == 'pdftotext':
            args.append('-')
        return subprocess.check_output(args, text=True, timeout=5)

    return run


class Provider:
    def __init__(self, tool, arguments, reply=POLISH, finish='stop'):
        self.tool = tool
        self.arguments = arguments
        self.reply = reply
        self.finish = finish

    def catalog(self):
        return [{'id': 'example/model'}], None

    def supports_agent(self, model):
        return True

    def generate_agent(self, request, turns, tools, cancel, deadline, *, final, observe):
        observe(f'gen-{len(turns)}', '0.01', {'total_tokens': 100})
        if not turns:
            assert self.tool in [row['function']['name'] for row in tools]
            return None, 'tool_calls', ToolCall('call_a', self.tool, json.dumps(self.arguments))
        return self.reply, self.finish, None


def payload(url=URL, prompt=None, **extra):
    return {'id': 'a' * 32, 'prompt': prompt or f'Summarize {url} and give me a downloadable PDF.',
            'model': 'example/model', 'mode': 'AGENT', **extra}


@pytest.fixture
def page(monkeypatch):
    def fetch(url, cancel, deadline, *, protected):
        public_web.page_url(url)
        return {'url': url, 'text': 'IANA reserves example domains for documentation.', 'truncated': False}

    monkeypatch.setattr(public_web, 'fetch_page', fetch)


@pytest.fixture
def chat(tmp_path):
    instances = []

    def create(provider):
        instance = ModularChat(tmp_path, manager=None, live=provider, web_agent=True)
        instances.append(instance)
        return instance

    yield create
    for instance in instances:
        instance.close()


def test_agent_pdf_readback_and_session_isolation(chat, page, poppler, tmp_path):
    agent = chat(Provider('web_fetch', {'url': URL}))
    request = payload(workspace={'files': [], 'memory': None, 'draft': True})
    status, result = agent.request('owner', '/api/mod/chat', request)
    assert status == 200 and result['state'] == 'LIVE'
    assert result['page_reads'][0]['http_status'] == 200 and result['sources'] == [URL]
    artifact = result['artifact_draft']
    raw = base64.b64decode(artifact['data'], validate=True)
    assert artifact['name'] == 'agent-report.pdf' and artifact['media_type'] == 'application/pdf'
    assert artifact['bytes'] == len(raw) and artifact['sha256'] == hashlib.sha256(raw).hexdigest()
    path = tmp_path / 'readback.pdf'
    path.write_bytes(raw)
    assert POLISH in poppler('pdftotext', path) and URL in poppler('pdftotext', path)
    assert 'JavaScript:      no' in poppler('pdfinfo', path)
    assert agent.request('other', PROGRESS, None)[1] == {'task_id': None, 'events': []}
    with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
        agent.request('other', '/api/mod/chat', request)
    record = (tmp_path / f"turn-{request['id']}.json").read_text()
    assert artifact['sha256'] in record and artifact['data'] not in record


def test_plain_text_render_wraps_urls_and_paginates(poppler, tmp_path):
    url = 'https://example.org/' + 'long-source-path-' * 36 + 'tail'
    text = '\n'.join(f'{index:03d} {POLISH}' for index in range(110))
    text += '\n<script>alert(1)</script>\n' + url
    raw = modular_pdf.render_pdf(text, lambda: None)
    assert raw == modular_pdf.render_pdf(text, lambda: None)
    path = tmp_path / 'report.pdf'
    path.write_bytes(raw)
    assert int(next(line.split()[1] for line in poppler('pdfinfo', path).splitlines()
                    if line.startswith('Pages:'))) >= 3
    extracted = poppler('pdftotext', path)
    assert POLISH in extracted and '109' in extracted and '<script>alert(1)</script>' in extracted
    assert url in ''.join(poppler('pdftotext', path, '-layout').split())


@pytest.mark.parametrize(('url', 'upstream', 'event'), [
    ('https://localhost/', None, 'WEB_URL_DENIED'),
    (URL, 'WEB_HTTP_404', 'WEB_HTTP_404'),
])
def test_failed_https_read_cannot_create_pdf(chat, page, monkeypatch, url, upstream, event):
    if upstream:
        def fail(*args, **kwargs):
            raise ExactCallError(upstream)
        monkeypatch.setattr(public_web, 'fetch_page', fail)
    agent = chat(Provider('web_fetch', {'url': url}))
    _, result = agent.request('owner', '/api/mod/chat', payload(url))
    assert result['artifact_error'] == 'MOD_PDF_SOURCE_REQUIRED'
    assert result['page_reads'] == [] and 'artifact_draft' not in result
    assert any(row['detail'] == event for row in result['events'])


@pytest.mark.parametrize(('reply', 'finish', 'broken_renderer', 'code'), [
    (POLISH, 'length', False, 'MOD_PDF_REPORT_INCOMPLETE'),
    ('---\n***', 'stop', False, 'MOD_PDF_REPORT_INCOMPLETE'),
    (POLISH, 'stop', True, 'MOD_PDF_RENDER_FAILED'),
])
def test_incomplete_or_failed_generation_publishes_no_artifact(
        chat, page, monkeypatch, reply, finish, broken_renderer, code):
    if broken_renderer:
        monkeypatch.setattr(modular_pdf, 'render_pdf', lambda text, check: b'invalid')
    agent = chat(Provider('web_fetch', {'url': URL}, reply=reply, finish=finish))
    _, result = agent.request('owner', '/api/mod/chat', payload())
    assert result['artifact_error'] == code
    assert 'artifact_draft' not in result and 'artifact_receipt' not in result


def test_stop_fences_pdf_publication(chat, page, monkeypatch, tmp_path):
    started, release = threading.Event(), threading.Event()
    errors = []

    def render(text, check):
        started.set()
        assert release.wait(5)
        check()
        return b'%PDF-1.7\n%%EOF\n'

    monkeypatch.setattr(modular_pdf, 'render_pdf', render)
    agent = chat(Provider('web_fetch', {'url': URL}))
    request = payload()

    def send():
        try:
            agent.request('owner', '/api/mod/chat', request)
        except ExactCallError as error:
            errors.append(error.code)

    worker = threading.Thread(target=send)
    worker.start()
    try:
        assert started.wait(5)
        assert agent.request('owner', '/api/mod/stop', {})[1]['state'] == 'STOP_REQUESTED'
    finally:
        release.set()
        worker.join(timeout=5)
    assert errors == ['MOD_STOPPED']
    record = json.loads((tmp_path / f"turn-{request['id']}.json").read_text())
    assert record['state'] == 'UNKNOWN' and len(record['generations']) == 2
    assert 'artifact_receipt' not in record


def test_markdown_draft_keeps_existing_format(chat):
    agent = chat(Provider('draft_report', {'path': 'report.md', 'content': '# Existing report'}))
    request = payload(prompt='Draft a downloadable Markdown summary.',
                      workspace={'files': [], 'memory': None, 'draft': True})
    _, result = agent.request('owner', '/api/mod/chat', request)
    assert result['artifact_draft']['name'] == 'report.md'
    assert result['artifact_draft']['text'] == '# Existing report'
    assert 'data' not in result['artifact_draft']


def test_plain_web_reply_does_not_create_artifact(chat, page):
    agent = chat(Provider('web_fetch', {'url': URL}))
    _, result = agent.request('owner', '/api/mod/chat', payload(prompt=f'Summarize {URL}.'))
    assert result['sources'] == [URL] and result['reply'] == POLISH
    assert 'artifact_draft' not in result and 'page_reads' not in result
