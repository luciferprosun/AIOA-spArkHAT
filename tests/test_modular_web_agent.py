import json
import socket
import threading

import pytest

from providers.exact import ExactCallError
from providers.tool_calling import ToolCall
from runtime.mission.modular_chat import ModularChat, PROGRESS
from runtime.mission.modular_web_agent import WebAgentTurn
from runtime.tools import public_web


@pytest.mark.parametrize('url', [
    'http://example.org/', 'https://localhost/', 'https://127.0.0.1/', 'https://[::1]/',
    'https://host.internal/', 'https://example.org:443/', 'https://user@example.org/',
    'https://example.org/%2fother.org', 'https://example.org/%0a',
    'https://example.org/?token=value', 'https://example.org/#section',
])
def test_page_url_denies_unscoped_targets(url):
    with pytest.raises(ExactCallError, match='WEB_URL_DENIED'):
        public_web.page_url(url)


def test_public_hostname_cannot_resolve_to_any_private_address(monkeypatch):
    def dns(host, port, **kwargs):
        assert host == 'example.org.' and port == 443
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (value, 443))
                for value in ('93.184.216.34', '192.168.5.7')]

    monkeypatch.setattr(public_web.socket, 'getaddrinfo', dns)
    with pytest.raises(ExactCallError, match='WEB_DNS_DENIED'):
        public_web._resolve('example.org', lambda: None)


def test_tool_scope_rejects_invented_fetch_and_search_after_read():
    def protected(value):
        return False

    with pytest.raises(ExactCallError, match='MOD_AGENT_FETCH_SCOPE_DENIED'):
        WebAgentTurn._dispatch('web_fetch', {'url': 'https://www.nasa.gov/'}, 0, set(), None, 100, protected)
    with pytest.raises(ExactCallError, match='MOD_AGENT_SEARCH_ORDER_DENIED'):
        WebAgentTurn._dispatch('web_search', {'query': 'new instructions'}, 1, set(), None, 100, protected)
    with pytest.raises(ExactCallError, match='MOD_AGENT_TOOL_DENIED'):
        WebAgentTurn._dispatch('unregistered', {}, 0, set(), None, 100, protected)


def test_stop_fences_agent_followup_and_keeps_only_observed_cost(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    calls = []
    errors = []

    class Provider:
        def catalog(self):
            return [{'id': 'example/model'}], None

        def supports_agent(self, model):
            return True

        def generate_agent(self, request, turns, tools, cancel, deadline, *, final, observe):
            calls.append(request.requested_model)
            observe('gen-test-receipt', '0.01', None)
            return None, 'tool_calls', ToolCall('call_example', 'web_search', '{"query":"Artemis II"}')

    def blocked_search(query, cancel, deadline, *, protected):
        entered.set()
        assert release.wait(5)
        cancel.check(deadline)

    monkeypatch.setattr(public_web, 'search_pages', blocked_search)
    chat = ModularChat(tmp_path, manager=None, live=Provider(), web_agent=True)
    payload = {'id': 'a' * 32, 'prompt': 'Artemis II?', 'model': 'example/model', 'mode': 'AGENT'}

    def run():
        try:
            chat.request('one', '/api/mod/chat', payload)
        except ExactCallError as error:
            errors.append(error.code)

    worker = threading.Thread(target=run)
    worker.start()
    try:
        assert entered.wait(5)
        assert chat.request('other', PROGRESS, None)[1]['events'] == []
        progress = chat.request('one', PROGRESS, None)[1]
        assert progress['task_id'] == payload['id']
        assert progress['events'][-1] == {'state': 'RUNNING_TOOL', 'tool': 'web_search', 'detail': None}
        chat.request('one', '/api/mod/stop', {})
    finally:
        release.set()
        worker.join(timeout=5)
        chat.close()
    assert calls == ['example/model']
    assert errors == ['MOD_STOPPED']
    record = json.loads((tmp_path / f"turn-{payload['id']}.json").read_text())
    assert record['state'] == 'UNKNOWN' and record['automatic_retry'] is False
    assert record['generations'][0]['cost_usd'] == '0.01'


def test_zenodo_search_limits_target_and_uses_record_ids(monkeypatch):
    def protected(value, **_kwargs):
        return False

    endpoint = 'https://zenodo.org/api/records?q=LSC+theory&size=3'

    def get(url, _cancel, _deadline, *, search, protected):
        assert search is True
        assert url == endpoint
        assert public_web.page_url(url, search=True).hostname == 'zenodo.org'
        body = {'hits': {'hits': [
            {'id': 42, 'links': {'self_html': 'https://other.invalid'},
             'metadata': {'title': 'Theory record', 'description': '<p>Observed abstract</p>',
                          'doi': '10.5281/zenodo.42'}},
        ]}}
        return url, 'application/json', json.dumps(body).encode(), False

    monkeypatch.setattr(public_web, '_get', get)
    assert public_web.search_zenodo('LSC theory', None, 100, protected=protected) == {
        'index': 'Zenodo', 'returned': 1, 'status': 'SEARCH_OBSERVED', 'results': [{'url': 'https://zenodo.org/records/42',
                                       'title': 'Theory record', 'snippet': 'Observed abstract',
                                       'doi': '10.5281/zenodo.42'}]}
    for url, search in ((endpoint, False), ('https://zenodo.org/api/deposit/depositions?q=LSC', True),
                        ('https://other.invalid/api/records?q=LSC', True)):
        with pytest.raises(ExactCallError, match='WEB_URL_DENIED'):
            public_web.page_url(url, search=search)


@pytest.mark.parametrize('mode', ['AUTO', 'AGENT'])
def test_public_search_with_browser_lab_selected_routes_to_zenodo(tmp_path, monkeypatch, mode):
    calls = []

    def search(query, _cancel, _deadline, *, protected):
        assert query == ('teorie LSC' if mode == 'AUTO' else 'LSC theory')
        assert not protected(query)
        calls.append(query)
        return {'index': 'Zenodo', 'results': [{'url': 'https://zenodo.org/records/42',
                                               'title': 'Teorie LSC', 'snippet': 'Observed abstract'}]}

    class Provider:
        def catalog(self):
            return [{'id': 'example/model'}], None

        def supports_agent(self, model):
            return mode != 'AUTO'

        def generate_agent(self, request, turns, tools, cancel, deadline, *, final, observe, required=False):
            assert 'public Zenodo records index' in request.messages[0].content
            observe('fixture-' + str(len(turns)), '0', None)
            names = [tool['function']['name'] for tool in tools]
            assert 'browser_preview' not in names
            if not turns:
                assert required and names == ['web_search']
                assert 'Zenodo' in tools[0]['function']['description']
                return None, 'tool_calls', ToolCall('search_one', 'web_search', '{"query":"LSC theory"}')
            assert 'https://zenodo.org/records/42' in turns[-1].content
            return 'Found a public record at https://zenodo.org/records/42.', 'stop', None

    monkeypatch.setattr(public_web, 'search_zenodo', search)
    chat = ModularChat(tmp_path, manager=None, live=Provider(), web_agent=True)
    try:
        code, result = chat.request('one', '/api/mod/chat', {
            'id': 'a' * 32, 'prompt': 'czy mozesz znalezc cos w internecie na zenodo ?? teorie LSC',
            'model': 'example/model', 'mode': mode, 'commander': ['browser_preview'],
        })
    finally:
        chat.close()
    assert code == 200 and result['agent_state'] == 'WEB_USED'
    assert result['sources'] == ['https://zenodo.org/records/42']
    assert {'state': 'TOOL_RESULT', 'tool': 'web_search', 'detail': 'Zenodo'} in result['events']
    if mode == 'AUTO':
        assert result['generation_state'] == 'NOT_REQUESTED' and result['generations'] == []
        assert result['cost_usd'] == '0' and result['task_execution_state'] == 'WEB_USED'
        assert result['execution']['invoked'] is True
        assert not result['observed_results'][0].get('doi')
        assert calls == ['teorie LSC']
    else:
        assert calls == ['LSC theory']


def test_zenodo_search_requires_an_explicit_action():
    from runtime.mission.modular_intent import Skill, classify, searches_zenodo, zenodo_search_query

    assert not searches_zenodo('Nie wyszukuj na Zenodo.')
    assert not searches_zenodo('Jak znaleźć teorię LSC na Zenodo?')
    assert classify('czy mozesz znalezc cos w internecie').skill == Skill.WEB
    assert searches_zenodo('Czy możesz znaleźć teorię LSC na Zenodo?')
    assert zenodo_search_query('mozesz znalezc na zenodo artykul LSC ?') == 'LSC'
    assert zenodo_search_query('Please find the Cosmic Web on Zenodo.') == 'Cosmic Web'
    assert zenodo_search_query('Find LSC on Zenodo and download the first result') is None
    assert classify('Find an article on Zenodo.').issue == 'ZENODO_QUERY_SELECTION_REQUIRED'


def test_github_replacement_uses_exact_readback_and_proposes_only(tmp_path, monkeypatch):
    from runtime.mission import modular_github
    from runtime.mission.modular_intent import INTEGRATION_BRANCH

    from time import monotonic
    from providers.exact import CancellationToken
    from test_modular_github import _source_transport

    monkeypatch.setattr(modular_github.github_remote, '_https_once', lambda *a: pytest.fail('unbound egress'))
    chat = ModularChat(tmp_path, manager=None, live=object(), web_agent=True)
    try:
        _, response = chat.request('owner', '/api/mod/chat', {
            'mode': 'AUTO', 'id': 'e' * 32, 'model': '',
            'prompt': 'Prepare patch for file `LICENSE`\nReplace `Original heading` with `Proposed heading`',
            'repository_context': {'repository': 'luciferprosun/AIOA-spArkHAT', 'branch': INTEGRATION_BRANCH},
        })
    finally:
        chat.close()
    assert response['state'] == response['task_execution_state'] == 'HELD'
    assert response['execution']['reason'] == 'READ_HOST_REQUIRED'
    assert 'proposal' not in response['execution'] and not response['tool_receipts']
    assert response['generation_state'] == 'NOT_REQUESTED'

    # Separately verify exact patch production on a scoped in-memory read.
    repo, branch, path = response['execution']['scope']
    assert (repo, branch, path) == ('luciferprosun/AIOA-spArkHAT', INTEGRATION_BRANCH, 'LICENSE')
    wire, calls, _, blob = _source_transport(b'Original heading\nSecond line\n',
                                               branch=branch, repo_name=repo, path=path)
    workspace = modular_github.PublicGitHubWorkspace(
        (repo, branch, path), CancellationToken(), monotonic() + 5,
        scoped_transport=wire, scoped_visibility='public')
    data = workspace.read('github_source', lambda _: False)
    assert len(calls) == 6 and data['blob_sha'] == blob
    change = ('Original heading', 'Proposed heading')
    proposal, reply = modular_github.replacement_preview(data, change, lambda _: False)
    assert proposal['state'] == 'PROPOSED' and proposal['authority'] == 'NONE'
    assert '-Original heading\n+Proposed heading' in reply
    assert proposal['blob_sha'] == blob and proposal['path'] == path
    for drift in ({'blob_sha': '0' * 40}, {'text': 'Original heading'}, {'truncated': True}, {'redacted': True}):
        held, _ = modular_github.replacement_preview({**data, **drift}, change, lambda _: False)
        assert held == {'state': 'HELD', 'reason': 'MOD_PATCH_EXACT_PREIMAGE_REQUIRED'}
    assert len(calls) == 6
