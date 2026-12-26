import shutil
from threading import Event, Thread
import time
from types import SimpleNamespace

import pytest

from providers.exact import ExactCallError
from providers.tool_calling import ToolCall
from runtime.browser_agent.public_navigation import PublicNavigationBroker
from runtime.mission.modular_chat import CHAT, ModularChat
from runtime.mission.modular_intent import Skill, classify, public_urls
from runtime.tools import public_web
from test_live40_native_auto import hub


@pytest.mark.parametrize('prompt', [
    'Czy możesz otwierać linki?', 'Czy mozesz korzystac z internetu?',
    'Can you access the internet?', 'Can you open links?',
    'Czy jesteś agentem AIOA?', 'Czy mozesz otwierac strony internetowe?',
    'Jaki masz dostęp do GitHuba?',
])
def test_capability_questions_are_conversation_without_network(prompt):
    intent = classify(prompt)
    assert intent.skill == Skill.CHAT and intent.capability_question


@pytest.mark.parametrize(('prompt', 'url'), [
    ('Możesz otworzyć https://example.com/?', 'https://example.com/?'),
    ('Mozesz otworzyc https://example.com/?X=ABC;.', 'https://example.com/?X=ABC;.'),
    ('Sprawdzic (https://example.com/Item).', 'https://example.com/Item'),
    ('Could you open <https://example.com/Item?q=MixedCase.>?', 'https://example.com/Item?q=MixedCase.'),
    ('Co jest pod tym linkiem? https://example.com/artykul', 'https://example.com/artykul'),
    ('Co tam jest? https://example.com/', 'https://example.com/'),
    ('Co znajduje się pod tym linkiem? <https://example.com/Item?q=MixedCase.>',
     'https://example.com/Item?q=MixedCase.'),
    ('What is on this page? https://example.com/', 'https://example.com/'),
    ('Co znajduje sie pod tym linkiem? https://example.com/', 'https://example.com/'),
])
def test_exact_url_is_preserved(prompt, url):
    intent = classify(prompt)
    assert intent.skill == Skill.WEB and intent.exact_read == url and not intent.issue
    assert public_urls(prompt) == {url}


@pytest.mark.parametrize('prompt', [
    'Nie szukaj na Zenodo', "Don't open https://example.com/",
    'Wyjasnij, jak otworzyc https://example.com/',
    '„Otwórz https://example.com/” to przykładowe polecenie',
    'Please do not open https://example.com/; research in Wikipedia instead.',
    'Co jest stolicą Polski? https://example.com/',
    '„Co jest pod tym linkiem?” https://example.com/',
    'Co jest pod tym linkiem? https://example.com/ i opublikuj wynik.',
])
def test_no_action_from_negation_discussion_or_quotation(prompt):
    intent = classify(prompt)
    assert intent.skill == Skill.CHAT and not intent.issue


def test_multiple_explicit_read_targets_request_scope():
    intent = classify('Open https://example.com/ or https://example.org/.')
    assert intent.skill == Skill.WEB and intent.issue == 'MOD_EXACT_SOURCE_REQUIRED'
    intent = classify('Co jest pod tym linkiem? https://example.com/ albo https://example.org/.')
    assert intent.skill == Skill.WEB and intent.issue == 'MOD_EXACT_SOURCE_REQUIRED'


class Provider:
    def __init__(self):
        self.requests = []

    def catalog(self):
        return [{'id': 'example/chat'}, {'id': 'example/tools'}], None

    def supports_agent(self, model):
        return model['id'] == 'example/tools'

    def generate(self, request, cancel):
        self.requests.append(request)
        return SimpleNamespace(request_id='fixture', content='Fixture greeting.', cost_usd='0',
                               usage=None, finish_reason='stop')

    def generate_agent(self, *args, **kwargs):
        pytest.fail('A provider tool turn was dispatched')


@pytest.fixture
def core(tmp_path):
    provider = Provider()
    broker = PublicNavigationBroker()
    chat = ModularChat(tmp_path, manager=None, live=provider, web_agent=True, browser_broker=broker)

    def ask(text, id_, *, session='a' * 64, **fields):
        return chat.request(
            session, CHAT, {'id': id_ * 32, 'prompt': text, 'model': 'example/chat', 'mode': 'AUTO', **fields},
            session_expires=time.monotonic() + 60, document_guard=lambda: None,
        )[1]

    yield chat, provider, ask
    chat.close()


def test_real_projection_distinguishes_app_and_this_turn(core, monkeypatch):
    _, provider, ask = core
    monkeypatch.setattr(public_web, 'fetch_origin_document', lambda *args, **kwargs: pytest.fail('network used'))
    status = ask('Czy możesz otwierać linki?', 'c')
    assert status['generation_state'] == 'NOT_REQUESTED' and status['cost_usd'] == '0'
    assert 'publiczną stronę' in status['reply'] and status['capability']['operations'] == ()
    inventory = {row['id']: row for row in status['application_capabilities']}
    assert inventory['public_https']['readiness'] == 'READY'
    assert inventory['native_chrome']['readiness'] == inventory['github_write']['readiness'] == 'HELD'
    assert dict(inventory['public_download']['limits']) == {
        'attempts': 10, 'wire_bytes': 10 * 1024 * 1024, 'seconds': 60,
    }
    assert not provider.requests
    hello = ask('Dzień dobry', 'd')
    assert hello['task_execution_state'] == 'NO_EXTERNAL_TASK'
    system = provider.requests[0].messages[0].content
    assert 'public_https READY' in system and 'native_chrome HELD' in system
    assert 'Admitted operations this invocation: none' in system


def test_read_without_tools_keeps_bound_url_and_ignores_stale_diagnostics(core, monkeypatch):
    _, provider, ask = core
    url = 'https://example.com/Item?q=MixedCase.'
    observed = []

    def fetch(target, origin, cancel, deadline, *, protected, offline_wire, exact_query):
        observed.append(target)
        assert origin == 'https://example.com' and exact_query
        return target, 'text/html', b'<title>Fixture title</title><p>Verified body</p>'

    monkeypatch.setattr(public_web, 'fetch_origin_document', fetch)
    result = ask('Co znajduje sie pod tym linkiem? <' + url + '>', 'b',
                 commander=['browser_preview', 'mcp_git_status'])
    assert result['state'] == 'WEB_USED' and result['generation_state'] == 'NOT_REQUESTED'
    assert result['capability']['operations'] == ('web_fetch',)
    assert result['execution']['readback']['requested_url'] == url
    assert result['execution']['readback']['receipt']['state'] == 'OBSERVED'
    assert 'Fixture title' in result['reply'] and not provider.requests
    assert ask('Read that page', 'd', session='d' * 64)['reason'] == 'MOD_EXACT_SOURCE_REQUIRED'
    assert ask('Read that page', 'e')['state'] == 'WEB_USED' and observed == [url, url]
    with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
        ask('Open ' + url, 'b')
    with pytest.raises(ExactCallError, match='MOD_DIAGNOSTIC_SCOPE_CONFLICT'):
        ask('Use Browser Lab to open ' + url, 'c', commander=['browser_preview'])
    assert observed == [url, url]


def test_link_read_failure_is_not_an_observation(core, monkeypatch):
    _, provider, ask = core

    def unavailable(*args, **kwargs):
        raise ExactCallError('WEB_HTTP_404')

    monkeypatch.setattr(public_web, 'fetch_origin_document', unavailable)
    result = ask('What is on this page? https://example.com/', 'e')
    assert result['state'] == result['task_execution_state'] == 'WEB_UNAVAILABLE'
    assert result['generation_state'] == 'NOT_REQUESTED' and result['cost_usd'] == '0'
    assert result['execution']['reason'] == 'WEB_HTTP_404'
    assert 'readback' not in result['execution'] and not result.get('page_reads')
    assert not provider.requests


def test_github_capability_question_reports_actual_public_access(core):
    _, provider, ask = core
    result = ask('Jaki masz dostęp do GitHuba?', 'e')
    assert result['state'] == 'CAPABILITY_STATUS' and 'publiczne' in result['reply']
    assert 'zapis GitHub HELD' in result['reply'] and not provider.requests


def test_stop_fences_exact_read_and_replay(core, monkeypatch):
    chat, provider, ask = core
    started, release = Event(), Event()
    failures = []

    def fetch(target, origin, cancel, deadline, **kwargs):
        started.set()
        assert release.wait(5)
        cancel.check(deadline)

    def run():
        try:
            ask('What is on this page? https://example.com/', 'f')
        except ExactCallError as error:
            failures.append(error.code)

    monkeypatch.setattr(public_web, 'fetch_origin_document', fetch)
    thread = Thread(target=run)
    thread.start()
    try:
        assert started.wait(5)
        chat.request('a' * 64, '/api/mod/stop', {})
    finally:
        release.set()
        thread.join(5)
    assert failures == ['MOD_STOPPED'] and not provider.requests
    with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
        ask('Open https://example.com/', 'f')


def _license_model(provider, monkeypatch):
    calls = []

    def generate(request, turns, definitions, cancel, deadline, *, final, observe, guard, **_):
        cancel.check(deadline)
        guard()
        assert [row['function']['name'] for row in definitions] == ['mcp_public_license']
        calls.append(final)
        observe('fixture-' + str(final), '0', None)
        if final:
            assert turns and 'untrusted_commander_data' in turns[-1].content
            return 'Diagnostic complete.', 'stop', None
        return None, 'tool_calls', ToolCall('mcp-fixture', 'mcp_public_license', '{}')

    monkeypatch.setattr(provider, 'generate_agent', generate)
    return calls


def test_explicit_mcp_scope_supplies_only_its_registered_tool(hub, monkeypatch):
    calls = _license_model(hub.question.modular.live, monkeypatch)
    status, result = hub.ask('Read the public LICENSE through MCP.', ident='d', commander=['mcp_public_license'])
    assert status == 200 and calls == [False, True]
    assert result['capability']['operations'] == ['mcp_public_license']
    assert result['agent_state'] == 'COMMANDER_TURN'
    receipt, = result['tool_receipts']
    (review, view, _), = hub.reviews
    assert view['target'] == 'LICENSE' and receipt['transport'] == 'LOCAL_PUBLIC_FILE_READ'
    assert receipt['tool'] == 'mcp_public_license' and receipt['state'] == 'OBSERVED'
    assert receipt['operation_sha256'] == review.warrant.operation_hash
    assert receipt['warrant_sha256'] == review.warrant.digest() and receipt['readback_sha256']


def test_commander_lost_license_ack_is_unknown_without_redispatch(hub, monkeypatch):
    from runtime.mission import modular_commander as commander

    model = _license_model(hub.question.modular.live, monkeypatch)
    read = commander.bounded_public_license
    attempts = []

    def lost_ack(root, *, maximum):
        attempts.append(root)
        assert read(root, maximum=maximum)['text']
        raise OSError('fixture response lost after reading LICENSE')

    monkeypatch.setattr(commander, 'bounded_public_license', lost_ack)
    scope = ['mcp_public_license']
    status, result = hub.ask('Read the public LICENSE through MCP.', ident='7', commander=scope)
    assert status == 200 and result['state'] == result['agent_state'] == 'UNKNOWN'
    assert result['execution']['status'] == 'UNKNOWN'
    assert result['execution']['reason'] == 'MOD_MCP_READ_UNKNOWN'
    receipt, = result['tool_receipts']
    assert receipt['state'] == 'UNKNOWN' and receipt['automatic_retry'] is False
    assert not result.get('commander_results') and len(hub.reviews) == 1
    code, rejected = hub.ask('Read the public LICENSE through MCP.', ident='7', commander=scope)
    assert code != 200 and rejected['error'] == 'MOD_NO_REPLAY'
    assert attempts == [commander.ROOT] and model == [False]


def test_explicit_mcp_scope_without_a_read_host_stays_held(core, monkeypatch):
    _, provider, ask = core
    calls = _license_model(provider, monkeypatch)
    result = ask('Read the public LICENSE through MCP.', 'd', model='example/tools',
                 commander=['mcp_public_license'])
    assert calls == [False] and not result['tool_receipts']
    assert result['state'] == result['agent_state'] == result['execution']['status'] == 'HELD'
    assert result['execution']['reason'] == 'READ_HOST_REQUIRED'
    assert not result['execution']['automatic_retry']
    with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
        ask('Read the public LICENSE through MCP.', 'd', model='example/tools', commander=['mcp_public_license'])
    assert calls == [False]


def test_capability_report_is_held_without_document_binding(core):
    chat, provider, ask = core
    chat.connect.browser_broker = None
    result = ask('Czy możesz korzystać z internetu?', 'd')
    https = next(row for row in result['application_capabilities'] if row['id'] == 'public_https')
    assert https['readiness'] == 'HELD' and https['blocker'] == 'BROWSER_DOCUMENT_BROKER_UNBOUND'
    assert 'wstrzymany' in result['reply'] and not provider.requests


def test_current_renderer_extracts_polish_text():
    pytest.importorskip('cairo')
    pytest.importorskip('gi')
    if not shutil.which('pdftotext'):
        pytest.skip('Poppler not installed')
    from runtime.mission.modular_documents import pdf_text
    from runtime.mission.modular_pdf import render_pdf

    text = 'Zażółć gęślą jaźń'
    assert text in pdf_text(render_pdf(text, lambda: None)).decode()
