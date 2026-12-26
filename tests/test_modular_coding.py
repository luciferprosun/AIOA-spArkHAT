import hashlib
import json
import threading

import pytest

from providers.exact import ExactCallError
from providers.tool_calling import ToolCall
from runtime.mission.modular_chat import CODING, ModularChat

MODEL = 'example/coding'
CHAT = '/api/mod/chat'
SOURCE = 'print("inert source")\n'


class Provider:
    def __init__(self, actions):
        self.actions = iter(actions)
        self.calls = 0

    def catalog(self):
        return [{'id': MODEL}], None

    def supports_agent(self, model):
        return True

    def generate_agent(self, request, turns, tools, cancel, deadline, *, final, observe):
        assert request.requested_model == MODEL
        assert 'web_fetch' not in {row['function']['name'] for row in tools}
        self.calls += 1
        observe(f'example-{self.calls}', '0.0001', None)
        action = next(self.actions)
        if callable(action):
            return action(turns)
        if action is None:
            return 'Source staged for review.', 'stop', None
        name, fields = action
        return None, 'tool_calls', ToolCall(f'call_{self.calls}', name, json.dumps(fields))


def ask(chat, identity):
    return chat.request('owner', CHAT, {
        'id': identity * 32, 'prompt': 'Build a local test project.', 'model': MODEL, 'mode': 'CODING',
    })[1]


def test_draft_bytes_revision_scoping_and_exact_held_proposal(tmp_path):
    source_sha = hashlib.sha256(SOURCE.encode()).hexdigest()
    provider = Provider([
        ('record_plan', {'plan': 'Stage a source file and propose tests.'}),
        ('create_file', {'path': '../../outside.py', 'text': SOURCE}),
        ('create_file', {'path': 'project.py', 'text': SOURCE}),
        ('run_tests', {}),
        None,
        ('read_file', {'path': 'project.py'}),
        ('write_file', {'path': 'project.py', 'expected_sha256': source_sha, 'text': SOURCE + '# edit\n'}),
        None,
    ])
    chat = ModularChat(tmp_path, manager=None, live=provider, web_agent=True, coding=True)
    try:
        assert chat.request('owner', '/api/mod/mode', {'mode': 'CODING'})[1]['modes']['CODING'] == 'READY'
        result = ask(chat, 'a')
        assert result['cost_usd'] == '0.0005'
        assert [row['detail'] for row in result['events'] if row['state'] == 'TOOL_UNAVAILABLE'] == [
            'CODING_PATH_DENIED',
        ]
        view = result['coding']
        assert view['files'][0]['sha256'] == source_sha
        assert view['files'][0]['text'] == SOURCE
        assert next(tmp_path.glob('coding-project-*/project.py')).read_bytes() == SOURCE.encode()
        assert chat.request('different-session', CODING, None)[1]['files'] == []
        terminal = view['terminal']
        assert terminal['state'] == 'HELD' and terminal['evidence'] is None and terminal['exit_code'] is None
        assert terminal['proposals'][0]['operation'] == 'run_tests'
        assert terminal['proposals'][0]['authority'] == 'NONE'
        effect = {'operation': 'run_python', 'candidate_sha256': terminal['candidate_sha256']}
        assert len(chat.request('owner', CODING, effect)[1]['terminal']['proposals']) == 2
        with pytest.raises(ExactCallError, match='CODING_PREIMAGE_CHANGED'):
            chat.request('different-session', CODING, effect)
        revised = ask(chat, 'b')['coding']
        assert revised['files'][0]['text'] == SOURCE + '# edit\n'
        assert revised['terminal']['proposals'] == []
        with pytest.raises(ExactCallError, match='CODING_PREIMAGE_CHANGED'):
            chat.request('owner', CODING, effect)
        with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
            ask(chat, 'a')
    finally:
        chat.close()


def test_stop_after_staging_prevents_publication_and_keeps_realized_receipts(tmp_path):
    staged = threading.Event()
    release = threading.Event()

    def await_stop(turns):
        assert 'STAGED' in turns[-1].content
        staged.set()
        assert release.wait(5)
        return 'Draft staged.', 'stop', None

    provider = Provider([('create_file', {'path': 'project.py', 'text': SOURCE}), await_stop])
    chat = ModularChat(tmp_path, manager=None, live=provider, web_agent=True, coding=True)
    errors = []

    def run():
        try:
            ask(chat, 'c')
        except ExactCallError as error:
            errors.append(error.code)

    thread = threading.Thread(target=run)
    thread.start()
    try:
        assert staged.wait(5)
        chat.request('different-session', '/api/mod/stop', {})
        assert chat.request('owner', CODING, None)[1]['files'] == []
        chat.request('owner', '/api/mod/stop', {})
    finally:
        release.set()
        thread.join(5)
        chat.close()
    assert errors == ['MOD_STOPPED']
    assert list(tmp_path.glob('coding-project-*')) == []
    receipt = json.loads((tmp_path / ('turn-' + 'c' * 32 + '.json')).read_text())
    assert receipt['state'] == 'UNKNOWN' and not receipt['automatic_retry']
    assert len(receipt['generations']) == 2


def test_private_disk_requires_exact_owner_review_and_independent_readback(tmp_path):
    import time

    from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
    from runtime.mission.modular_coding_effects import CodingEffects, PrivateCodingWorkspace

    state, project_root = tmp_path / 'state', tmp_path / 'project'
    state.mkdir(mode=0o700)
    project_root.mkdir(mode=0o700)
    scope = OwnerScope('local', 'operator', 'question', 'assistant')
    core = CoreAdmission(LocalOwnerAssignment(
        scope, frozenset({Capability.READ, Capability.PROPOSE, Capability.OWNER_APPROVAL, Capability.COMMIT}),
        frozenset({'research'}), frozenset({MODEL}), operator_approved=True))
    chat = ModularChat(state, manager=None, live=Provider([('create_file', {'path': 'project.py', 'text': SOURCE}), None]),
                       web_agent=True, coding=True)
    workspace = PrivateCodingWorkspace(project_root, state)
    chat.coding_effects = CodingEffects(core, scope, state, disk=workspace, guard=lambda: None)

    def send(body, *, session='owner', purpose=Capability.OWNER_APPROVAL):
        return chat.request(session, CODING, body, owner=core.local_operator(purpose),
                            session_expires=time.monotonic() + 10)[1]

    def prepare():
        view = chat.request('owner', CODING, None)[1]
        return send({'action': 'prepare', 'operation': 'save', 'destination': workspace.fingerprint,
                     'candidate_sha256': view['terminal']['candidate_sha256']})['effect']

    def approve(review, **kwargs):
        return send({'action': 'approve', 'review_digest': review['review_digest']}, **kwargs)['effect']

    try:
        ask(chat, 'a')
        review = prepare()
        assert review['state'] == 'APPROVAL_REQUIRED' and not list(project_root.iterdir())
        assert review['action']['diff'] == ('--- /dev/null\n+++ b/project.py\n@@ -0,0 +1 @@\n+' + SOURCE)
        with pytest.raises(ExactCallError, match='CODING_APPROVAL_REQUIRED'):
            approve(review, session='other')
        with pytest.raises(ExactCallError, match='CODING_OWNER_APPROVAL_REQUIRED'):
            approve(review, purpose=Capability.PROPOSE)
        assert not list(project_root.iterdir())
        result = approve(review)
        assert result['state'] == 'COMPLETED'
        readback = send({'action': 'readback', 'destination': workspace.fingerprint})['readback']
        saved = project_root / readback['receipt']['revision'] / 'project.py'
        assert saved.read_bytes() == SOURCE.encode()
        assert readback['receipt'] == result['result']['receipt']
        with pytest.raises(ExactCallError, match='CODING_APPROVAL_REQUIRED'):
            approve(review)
        view = chat.request('owner', CODING, None)[1]
        edit = {'action': 'edit', 'candidate_sha256': view['terminal']['candidate_sha256'], 'path': 'project.py',
                'expected_sha256': readback['files'][0]['sha256'], 'text': SOURCE + '# revised\n'}
        send(edit)
        revision = prepare()
        assert revision['action']['diff'].endswith('+' + '# revised\n')
        elsewhere = tmp_path / 'outside.py'
        elsewhere.write_bytes(b'outside')
        saved.unlink()
        saved.symlink_to(elsewhere)
        with pytest.raises(ExactCallError, match='CODING_EFFECT_DENIED'):
            approve(revision)
        assert elsewhere.read_bytes() == b'outside'
        assert len(list(project_root.iterdir())) == 1
        chat.request('owner', '/api/mod/stop', {})
        assert chat.request('owner', CODING, None)[1]['effect']['state'] == 'HELD'
    finally:
        chat.close()
        core.close()


@pytest.mark.parametrize("with_selection", [False, True])
def test_local_git_ui_uses_saved_bytes_and_exact_core_approval(tmp_path, with_selection):
    import time
    from types import SimpleNamespace
    from unittest.mock import Mock

    from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
    from runtime.mission.modular_coding_effects import CodingEffects, PrivateCodingWorkspace

    state, root = tmp_path / 'state', tmp_path / 'project'
    state.mkdir(mode=0o700)
    root.mkdir(mode=0o700)
    scope = OwnerScope('local', 'operator', 'question', 'assistant')
    core = CoreAdmission(LocalOwnerAssignment(
        scope, frozenset({Capability.READ, Capability.OWNER_APPROVAL, Capability.COMMIT}),
        frozenset({'research'}), frozenset({MODEL}), operator_approved=True))
    chat = ModularChat(state, manager=None, live=Provider([('create_file', {'path': 'project.py', 'text': SOURCE}), None]),
                       web_agent=True, coding=True)
    workspace = PrivateCodingWorkspace(root, state)
    chat.coding_effects = CodingEffects(core, scope, state, disk=workspace, guard=lambda: None)
    # Stub only the host Git port. The draft, disk warrant and disk readback are real.
    exact = {'task_id': 'example', 'capsule_digest': '1' * 64, 'operation_digest': '2' * 64}
    git = chat.local_git = Mock()
    git.binding.tasks = SimpleNamespace(closed=False, scope=scope)
    selection = {'task_id': exact['task_id'], 'repository_id': 'example', 'base_blobs': {'project.py': None}}
    git.edit_context.return_value = selection
    git.review.return_value = {**exact, 'operation': {'operation_class': 'GIT_COMMIT'}, 'diff': 'exact diff'}
    entered, release = threading.Event(), threading.Event()

    def request(action, purpose, payload, **kwargs):
        assert payload == exact
        if action == 'approve':
            assert purpose is Capability.OWNER_APPROVAL and kwargs['principal'] is owner
            return {'state': 'APPROVED'}
        assert action == 'apply' and purpose is Capability.COMMIT
        entered.set()
        assert release.wait(5)
        return {'state': 'UNKNOWN'}

    git.request.side_effect = request
    git.stop.side_effect = release.set
    git.readback.return_value = {'state': 'UNKNOWN'}
    owner = core.local_operator(Capability.OWNER_APPROVAL)

    def send(action, **fields):
        return chat.request('owner', CODING, {'action': action, **fields}, owner=owner,
                            session_expires=time.monotonic() + 10)[1]

    try:
        ask(chat, 'a')
        candidate = chat.request('owner', CODING, None)[1]['terminal']['candidate_sha256']
        with pytest.raises(ExactCallError, match='CODING_LOCAL_GIT_SAVE_REQUIRED'):
            send('review_local_git', candidate_sha256=candidate)
        review = send('prepare', operation='save', destination=workspace.fingerprint, candidate_sha256=candidate)
        send('approve', review_digest=review['effect']['review_digest'])
        args = {'selection': selection} if with_selection else {}
        review = send('review_local_git', candidate_sha256=candidate, **args)
        git.review.assert_called_once_with({'project.py': SOURCE}, **args)
        assert review['effect']['action']['diff'] == 'exact diff'
        with pytest.raises(ExactCallError, match='CODING_PREIMAGE_CHANGED'):
            send('approve_local_git', review_digest='0' * 64)
        git.request.assert_not_called()
        assert send('approve_local_git', review_digest=exact['operation_digest'])['effect']['state'] == 'RUNNING'
        assert entered.wait(5)
        thread = chat.coding_thread
        chat.request('other', '/api/mod/stop', {})
        git.stop.assert_not_called()
        chat.request('owner', '/api/mod/stop', {})
        thread.join(5)
        git.stop.assert_called_once()
        assert chat.request('owner', CODING, None)[1]['effect']['state'] == 'UNKNOWN'
    finally:
        release.set()
        chat.close()
        core.close()
