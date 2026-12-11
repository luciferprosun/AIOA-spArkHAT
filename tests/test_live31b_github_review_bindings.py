"""Existing Core, exact public read ports and review-only model plan."""
import base64
import hashlib
import json
from types import SimpleNamespace
import time

from providers.exact import CancellationToken
from runtime.core_admission import Capability
from runtime.mission import github_model_tools as tools
from runtime.mission.git_publish import AIOA_REPOSITORY_ID, GitTreeSnapshot
from runtime.mission.git_objects import git_object
from runtime.service_guard.service import CoreServiceGuard
from runtime.service_guard.contracts import ServicePolicy
from test_guardian_protected_store import SCOPE, new_core
from runtime.memory_patch.persistence.ports import TransactionRunner

BASE = 'a' * 40
OP = 'b' * 32
PATH = 'docs/sample.md'
INITIAL = b'# Original\n'


def test_scoped_blob_and_selected_review_without_effect_authority():
    core = new_core()
    principal = core.local_operator(Capability.READ)
    # The binding uses only Core admission and the fixed anonymous GET transport.
    target = SimpleNamespace(scope=SCOPE, target_id='fixture', read=lambda: None,
                             receipt=lambda: None, dispatch=lambda: None)
    guard = CoreServiceGuard(core, TransactionRunner(core, None), ServicePolicy(SCOPE, 'fixture'), target)
    blob = git_object('blob', INITIAL)
    tree = GitTreeSnapshot.from_regular_blobs({PATH: blob})
    repo = tools.REPOSITORY
    requests = []
    objects = {
        '': {'id': AIOA_REPOSITORY_ID, 'full_name': repo, 'default_branch': 'main',
             'private': False, 'archived': False, 'disabled': False},
        '/git/ref/heads/main': {'ref': 'refs/heads/main', 'object': {'type': 'commit', 'sha': BASE}},
        '/branches/main': {'name': 'main', 'protected': True, 'commit': {'sha': BASE}},
        '/git/commits/' + BASE: {'sha': BASE, 'tree': {'sha': tree.sha}},
        '/git/trees/' + tree.sha + '?recursive=1': {
            'sha': tree.sha, 'truncated': False,
            'tree': [{'path': path, 'mode': mode, 'type': kind, 'sha': oid}
                     for path, (mode, kind, oid) in tree.entries.items()],
        },
        '/git/blobs/' + blob: {'sha': blob, 'size': len(INITIAL), 'encoding': 'base64',
                               'content': base64.b64encode(INITIAL).decode()},
    }

    def send(method, url, payload, bearer, cancel, timeout):
        assert method == 'GET' and payload is bearer is None and 0 < timeout <= 10
        requests.append(url)
        prefix = '/repos/' + repo
        assert url.startswith(prefix)
        return 200, json.dumps(objects[url[len(prefix):]]).encode()

    def dispatch(name, fields):
        return tools.dispatch(session, name, fields)

    try:
        session = tools.ModelToolSession(
            chain=tools.bind_v1_chain(guard=guard, principal=principal, paths=(PATH,),
                                      cancel=CancellationToken(), deadline=time.monotonic() + 10,
                                      fixture_transport=send))
        request = {'repository': repo, 'paths': [PATH]}
        assert dispatch('github_read', {**request, 'ref': 'refs/heads/unapproved'}).status == 'HELD'
        assert dispatch('github_read', {**request, 'paths': ['docs/elsewhere.md']}).status == 'HELD'
        assert not requests
        edit = {'operation_id': OP, 'base_sha': BASE, 'base_tree_sha': tree.sha,
                'title': 'Review synthetic file', 'body': 'Synthetic review proposal.',
                'files': [{'path': PATH, 'operation': 'MODIFY', 'content': '# Updated\n'}]}
        assert dispatch('github_edit_create', edit).status == 'HELD'
        read = dispatch('github_read', request)
        assert read.status == 'ok' and read.data['files'] == [{
            'path': PATH, 'blob_sha': blob, 'mode': '100644', 'size_bytes': len(INITIAL),
            'sha256': hashlib.sha256(INITIAL).hexdigest(), 'content_utf8': INITIAL.decode(),
        }]
        assert dispatch('github_edit_create', {**edit, 'base_sha': 'f' * 40}).status == 'HELD'
        assert dispatch('github_edit_create', {**edit, 'files': [
            {**edit['files'][0], 'operation': 'ADD'}]}).status == 'HELD'
        proposed = dispatch('github_edit_create', edit)
        assert proposed.status == 'ok'
        digest = proposed.data['plan_digest']
        assert dispatch('github_review', {'operation_id': OP, 'plan_digest': '1' * 64}).status == 'HELD'
        reviewed = dispatch('github_review', {'operation_id': OP, 'plan_digest': digest})
        assert reviewed.status == 'ok' and len(reviewed.data['review']['review_digest']) == 64
        session.register_warrant(tools.Warrant('fixture-warrant', OP, digest, session.now() + 10))
        session.v1_qualified = True
        effect = dispatch('github_commit_push_pr', {'operation_id': OP, 'plan_digest': digest,
                                                    'warrant_id': 'fixture-warrant'})
        assert effect.status == 'HELD' and effect.reason == 'QUALIFICATION_REQUIRED'
        assert len(requests) == 6
        session.stop()
        assert dispatch('github_read', request).reason == 'STOP'
    finally:
        core.close()
