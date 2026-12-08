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
