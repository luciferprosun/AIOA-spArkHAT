"""LIVE38 contracts. No external traffic or model account required."""
import json
from types import SimpleNamespace
import time

import pytest

from providers.exact import CancellationToken, ExactCallError
from providers.tool_calling import ToolCall
from runtime.mission import modular_github
from runtime.mission.intent_planner import owner_constraints, qualified_subject
from runtime.mission.modular_web_agent import WebAgentTurn
from runtime.mission.modular_intent import classify
from runtime.tools import public_web


def safe(*args, **kwargs):
    return False


def test_key_missing_never_reaches_transport(monkeypatch):
    monkeypatch.delenv('BRAVE_SEARCH_API_KEY', raising=False)
    monkeypatch.setattr(public_web, '_get', lambda *a, **k: pytest.fail('unexpected egress'))
    with pytest.raises(ExactCallError, match='BRAVE_SEARCH_KEY_REQUIRED'):
        public_web.search_pages('trees', None, 100, protected=safe)


@pytest.mark.parametrize('mode,expected', [
    ('ok', 'TASK_COMPLETED'), ('none', 'NO_RESULTS'), ('unrelated', 'NO_RELEVANT_RESULTS'),
    ('invalid', 'TOOL_ERROR'), ('refusal', 'TOOL_ERROR'), ('timeout', 'TOOL_ERROR'),
    ('promise', 'PAGE_READ_VERIFIED'), ('invented', 'PAGE_READ_VERIFIED'),
])
def test_one_search_then_exact_page_before_synthesis(monkeypatch, mode, expected):
    key = 'x' * 24
    monkeypatch.setenv('BRAVE_SEARCH_API_KEY', key)
    urls = []
    url = 'https://example.org/research'
    row = {'title': 'AIOA sparkhat', 'url': url, 'description': 'Article'}
    rows = [row, {**row, 'url': 'https://127.0.0.1/'}, {**row, 'url': 'https://other.example/', 'title': key}]
    if mode == 'none':
        rows = []
    if mode == 'unrelated':
        rows = [{**row, 'title': 'AIOA only'}]

    def get(target, cancel, deadline, *, protected, search=False, **kw):
        assert key not in target
        urls.append(target)
        if search:
            assert target.startswith('https://api.search.brave.com/res/v1/web/search?q=aioa+sparkhat&')
            if mode == 'invalid':
                return target, 'application/json', b'{}', False
            return target, 'application/json', json.dumps({'web': {'results': rows}}).encode(), False
        assert target == url and kw['allowed_urls'](url) and not kw['allowed_urls'](url + '/other')
        if mode == 'timeout':
            raise ExactCallError('WEB_TRANSPORT_UNAVAILABLE')
        return target, 'text/plain', b'Observed publication.', False

    class Model:
        def generate_agent(self, request, turns, tools, cancel, deadline, *, final, observe, required=False):
            assert key not in str(turns)
            observe('response-' + str(len(turns)), '0', {})
            if final:
                assert not tools and 'Observed publication.' in turns[-1].content
                return {'promise': 'I will search for that. Please wait.',
                        'invented': 'https://other.example/'}.get(mode, 'Observed publication.'), 'stop', None
            assert required
            names = [entry['function']['name'] for entry in tools]
            if not turns:
                assert names == ['web_search']
                return None, 'tool_calls', ToolCall('q', 'web_search', '{"query":"aioa sparkhat"}')
            assert names == ['web_fetch'] and url in turns[-1].content
            if mode == 'refusal':
                return 'Done.', 'stop', None
            return None, 'tool_calls', ToolCall('r', 'web_fetch', json.dumps({'url': url}))

    monkeypatch.setattr(public_web, '_get', get)
    turn = WebAgentTurn(require_read=True)
    request = SimpleNamespace(messages=[SimpleNamespace(role='user', content='find aioa sparkhat')])
    reply, _, status = turn.run(Model(), request, CancellationToken(), (), lambda *args: None)
    assert status == expected and turn.execution['status'] == status
    assert len(urls) == (2 if mode in ('ok', 'promise', 'invented', 'timeout') else 1)
    assert key not in str(turn.execution) and 'Please wait' not in reply
    if mode == 'ok':
        assert len(turn.page_reads) == 1 and turn.execution['page_receipts_sha256']
        assert turn.execution['search_status'] == 'SEARCH_OBSERVED'
        assert turn.execution['read_status'] == 'PAGE_READ_VERIFIED'


def test_topic_preserved_and_negations():
    prompt = 'find lsc on zenodo about neutrino'
    assert qualified_subject(prompt, 'lsc') == ('lsc neutrino', ('lsc', 'neutrino'))
    assert qualified_subject(prompt, 'unrelated') == ('unrelated', ())
    assert owner_constraints('Do not download or use GitHub. Do not write files.') == {
        'no_github', 'no_files', 'no_download'}


def test_codeql_bound_to_exact_head(monkeypatch):
    repository = next(iter(modular_github.REPOSITORIES))
    intent = classify('Show CodeQL for repository ' + repository)
    assert intent.github_tools == ('github_codeql',)
    workspace = modular_github.PublicGitHubWorkspace((repository, 'main', ''), CancellationToken(),
                                                      time.monotonic() + 10)
    head = 'a' * 40
    row = {'id': 42, 'name': 'CodeQL', 'status': 'completed', 'conclusion': 'success', 'head_sha': head,
           'app': {'slug': 'github-advanced-security'},
           'url': 'https://api.github.com/repos/' + repository + '/check-runs/42'}
    monkeypatch.setattr(workspace, '_get', lambda path: {'total_count': 1, 'check_runs': [row]})
    assert workspace._codeql(head)['items'][0]['state'] == 'PASS'
    with pytest.raises(ExactCallError):
        workspace._codeql('b' * 40)
    row['app']['slug'] = 'another-app'
    with pytest.raises(ExactCallError):
        workspace._codeql(head)


def test_directory_rejects_symlink_traversal(monkeypatch):
    repo = next(iter(modular_github.REPOSITORIES))
    intent = classify('Show directory runtime/mission in repository ' + repo)
    assert intent.github == (repo, 'main', 'runtime/mission')
    assert intent.github_tools == ('github_directory',)
    workspace = modular_github.PublicGitHubWorkspace(intent.github, CancellationToken(), time.monotonic() + 8)
    monkeypatch.setattr(workspace, '_tree', lambda sha: [{'path': 'runtime', 'mode': '120000', 'type': 'blob'}])
    with pytest.raises(ExactCallError, match='MOD_GITHUB_DIRECTORY_REQUIRED'):
        workspace._directory('a' * 40, safe)
