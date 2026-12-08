import base64
import hashlib
import json
import time

import pytest

from providers.exact import CancellationToken, ExactCallError
from runtime.mission import modular_github as github
from runtime.mission.modular_commander import CommanderTurn


REPO = next(iter(github.REPOSITORIES))
REPO_ID = github.REPOSITORIES[REPO]
SCOPE = {'repository': REPO, 'branch': 'main', 'path': 'src/sample.py'}


@pytest.mark.parametrize('bad_scope', [
    {'repository': 'unrelated/private'},
    {'branch': 'unreviewed'},
    {'path': '../private'},
    {'path': 'src/.env'},
    {'path': 'src/%2e%2e/key.py'},
    {'path': ''},
])
def test_owner_scope_rejects_unregistered_targets(bad_scope):
    with pytest.raises(ExactCallError, match='MOD_GITHUB_SCOPE_DENIED'):
        CommanderTurn(['github_source'], 'inspect', 'a' * 32, github={**SCOPE, **bad_scope})


def test_file_read_binds_public_repository_tree_and_blob(monkeypatch):
    raw = b'VALUE = 60\n'
    blob = hashlib.sha1(b'blob 11\0' + raw).hexdigest()
    head, tree, subtree = 'a' * 40, 'b' * 40, 'c' * 40
    root = '/repos/' + REPO
    commit_url = f'https://api.github.com{root}/git/commits/{head}'
    repo = {'id': REPO_ID, 'full_name': REPO, 'visibility': 'public',
            'private': False, 'html_url': 'https://github.com/' + REPO}
    responses = {
        root: repo,
        root + '/branches/main': {'name': 'main', 'protected': False, 'commit': {'sha': head}},
        root + '/git/commits/' + head: {'sha': head, 'url': commit_url, 'message': 'Sample',
                                       'tree': {'sha': tree}, 'parents': []},
        root + '/git/trees/' + tree: {'sha': tree, 'truncated': False, 'tree': [
            {'path': 'src', 'sha': subtree, 'mode': '040000', 'type': 'tree'},
        ]},
        root + '/git/trees/' + subtree: {'sha': subtree, 'truncated': False, 'tree': [
            {'path': 'sample.py', 'sha': blob, 'mode': '100644', 'type': 'blob'},
        ]},
        root + '/git/blobs/' + blob: {'size': len(raw), 'sha': blob, 'encoding': 'base64',
                                     'content': base64.b64encode(raw).decode()},
    }
    paths = []

    def transport(method, path, payload, bearer, cancel, timeout):
        assert method == 'GET' and payload is bearer is None and 0 < timeout <= 8
        paths.append(path)
        return 200, json.dumps(responses[path]).encode()

    monkeypatch.setattr(github.github_remote, '_https_once', transport)
    cancel = CancellationToken()
    deadline = time.monotonic() + 5

    def turn():
        return CommanderTurn(['github_source'], 'inspect', 'a' * 32, github=SCOPE)

    with pytest.raises(ExactCallError, match='MOD_AGENT_ARGUMENTS_DENIED'):
        turn().dispatch('github_source', {'path': 'src/other.py'}, lambda _: False, cancel, deadline)
    assert not paths
    bound = turn()
    result = bound.dispatch('github_source', {}, lambda _: False, cancel, deadline)
    result_data = result['observation']['metadata']['data']
    assert result['receipt']['transport'] == 'LIVE_GITHUB_PUBLIC_GET'
    assert result_data['text'] == raw.decode() and result_data['sha256'] == hashlib.sha256(raw).hexdigest()
    assert result_data['file_url'].endswith('/' + head + '/src/sample.py')
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
        bound.dispatch('github_source', {}, lambda _: False, cancel, deadline)
    with pytest.raises(ExactCallError, match='MOD_GITHUB_PROTECTED_OR_OVERSIZED'):
        turn().dispatch('github_source', {}, lambda text: 'VALUE' in text, cancel, deadline)
    paths.clear()
    repo.update(private=True, visibility='private')
    with pytest.raises(ExactCallError, match='MOD_GITHUB_PUBLIC_REPOSITORY_REQUIRED'):
        turn().dispatch('github_source', {}, lambda _: False, cancel, deadline)
    assert paths == [root]


def test_stop_prevents_observation_and_replay(monkeypatch):
    cancel = CancellationToken()

    def transport(*args):
        cancel.cancel()
        return 200, b'{}'

    monkeypatch.setattr(github.github_remote, '_https_once', transport)
    turn = CommanderTurn(['github_repository'], 'inspect', 'a' * 32, github=SCOPE)
    deadline = time.monotonic() + 5
    with pytest.raises(ExactCallError, match='CANCELLED'):
        turn.dispatch('github_repository', {}, lambda _: False, cancel, deadline)
    assert turn.results == []
    assert turn.receipts[0]['state'] == 'UNAVAILABLE'
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
        turn.dispatch('github_repository', {}, lambda _: False, CancellationToken(), deadline)


def test_publication_preview_is_inert_and_newline_diff_is_exact():
    preview = github.publication_preview({'sample.py': 'VALUE = 60\n'}, 'a' * 64,
                                         'Add sample', 'Synthetic source for review.', lambda _: False)
    assert preview['state'] == 'HELD' and preview['base_sha'] is None
    assert preview['diff'].endswith('+VALUE = 60\n')
    assert preview['diff'].startswith('--- /dev/null\n+++ b/agent-demo/sample.py\n')
    assert preview['branch'].startswith('aioa/muse-')
    assert github.file_diff('sample.py', 'x', 'x\n').endswith('-x\n\\ No newline at end of file\n+x\n')
