import base64
import hashlib
import json
import time
from urllib.parse import quote

import pytest

from providers.exact import CancellationToken, ExactCallError
from runtime.mission import modular_github as github
from runtime.mission.modular_commander import CommanderTurn


REPO = next(iter(github.REPOSITORIES))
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


def _source_transport(raw, *, branch='main', repo_name=REPO, path='src/sample.py'):
    blob = hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw, usedforsecurity=False).hexdigest()
    head, tree, subtree = 'a' * 40, 'b' * 40, 'c' * 40
    root = '/repos/' + repo_name
    commit_url = f'https://api.github.com{root}/git/commits/{head}'
    repo = {'id': github.REPOSITORIES[repo_name], 'full_name': repo_name, 'visibility': 'public',
            'private': False, 'html_url': 'https://github.com/' + repo_name}
    responses = {
        root: repo,
        root + '/branches/' + quote(branch, safe=''): {'name': branch, 'protected': False, 'commit': {'sha': head}},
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
    if '/' not in path:
        responses[root + '/git/trees/' + tree]['tree'] = [
            {'path': path, 'sha': blob, 'mode': '100644', 'type': 'blob'}]
    paths = []

    def transport(method, path, payload, bearer, cancel, timeout):
        assert method == 'GET' and payload is bearer is None and 0 < timeout <= 8
        paths.append(path)
        return 200, json.dumps(responses[path]).encode()

    return transport, paths, repo, blob


def test_file_read_binds_public_repository_tree_and_blob(monkeypatch):
    raw = b'VALUE = 60\n'
    transport, paths, repo, blob = _source_transport(raw)
    monkeypatch.setattr(github.github_remote, '_https_once', lambda *a: pytest.fail('unbound egress'))
    cancel = CancellationToken()
    deadline = time.monotonic() + 5

    def turn():
        return CommanderTurn(['github_source'], 'inspect', 'a' * 32, github=SCOPE)

    with pytest.raises(ExactCallError, match='MOD_AGENT_ARGUMENTS_DENIED'):
        turn().dispatch('github_source', {'path': 'src/other.py'}, lambda _: False, cancel, deadline)
    bound = turn()
    with pytest.raises(ExactCallError, match='READ_HOST_REQUIRED'):
        bound.dispatch('github_source', {}, lambda _: False, cancel, deadline)
    assert not paths and not bound.results and not bound.receipts
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
        bound.dispatch('github_source', {}, lambda _: False, cancel, deadline)

    # Exercise the adapter independently with a fixed, in-memory transport.
    def read(protected):
        workspace = github.PublicGitHubWorkspace(
            turn().github, cancel, deadline, scoped_transport=transport, scoped_visibility='public')
        return workspace.read('github_source', protected)

    data = read(lambda _: False)
    assert data['text'] == raw.decode() and data['sha256'] == hashlib.sha256(raw).hexdigest()
    assert data['file_url'].endswith('/' + 'a' * 40 + '/src/sample.py')
    assert (data['head_sha'], data['tree_sha'], data['blob_sha']) == ('a' * 40, 'b' * 40, blob)
    assert len(paths) == 7 and paths[-1] == '/repos/' + REPO + '/git/blobs/' + blob
    with pytest.raises(ExactCallError, match='MOD_GITHUB_PROTECTED_OR_OVERSIZED'):
        read(lambda text: 'VALUE' in text)
    paths.clear()
    repo.update(private=True, visibility='private')
    with pytest.raises(ExactCallError, match='MOD_GITHUB_PUBLIC_REPOSITORY_REQUIRED'):
        read(lambda _: False)
    assert paths == ['/repos/' + REPO]


def test_stop_prevents_observation_and_replay(monkeypatch):
    cancel = CancellationToken()
    calls = []

    def transport(method, path, payload, bearer, token, timeout):
        assert token is cancel and payload is bearer is None
        calls.append((method, path))
        cancel.cancel()
        return 200, b'{}'

    monkeypatch.setattr(github.github_remote, '_https_once', lambda *a: pytest.fail('unbound egress'))
    turn = CommanderTurn(['github_repository'], 'inspect', 'a' * 32, github=SCOPE)
    deadline = time.monotonic() + 5
    with pytest.raises(ExactCallError, match='READ_HOST_REQUIRED'):
        turn.dispatch('github_repository', {}, lambda _: False, cancel, deadline)
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
        turn.dispatch('github_repository', {}, lambda _: False, CancellationToken(), deadline)
    assert not turn.results and not turn.receipts and not calls
    workspace = github.PublicGitHubWorkspace(
        github.selection(SCOPE, {'github_repository'}), cancel, deadline,
        scoped_transport=transport, scoped_visibility='public')
    with pytest.raises(ExactCallError, match='CANCELLED'):
        workspace.read('github_repository', lambda _: False)
    assert calls == [('GET', '/repos/' + REPO)] and workspace.requests == 1
    with pytest.raises(ExactCallError, match='CANCELLED'):
        workspace.read('github_repository', lambda _: False)
    assert workspace.requests == 1


def test_publication_preview_is_inert_and_newline_diff_is_exact():
    preview = github.publication_preview({'sample.py': 'VALUE = 60\n'}, 'a' * 64,
                                         'Add sample', 'Synthetic source for review.', lambda _: False)
    assert preview['state'] == 'HELD' and preview['base_sha'] is None
    assert preview['diff'].endswith('+VALUE = 60\n')
    assert preview['diff'].startswith('--- /dev/null\n+++ b/agent-demo/sample.py\n')
    assert preview['branch'].startswith('aioa/muse-')
    assert github.file_diff('sample.py', 'x', 'x\n').endswith('-x\n\\ No newline at end of file\n+x\n')
