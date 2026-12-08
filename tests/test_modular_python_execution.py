"""Unified Chat adapter tests. Only the opt-in acceptance uses the Linux broker."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import shutil
from threading import Event
from types import SimpleNamespace

import pytest

from critical_loop.live_budget import LiveMissionBudget
from nz11_kernel_acceptance import fixture_core
from providers.exact import ExactCallError
from runtime.mission.modular_chat import CODING
from runtime.mission.modular_coding import digest
from runtime.mission.modular_intent import Skill, classify
from runtime.mission.patchset import BoundedPatchSetPolicy, SourceIdentity
from runtime.mission.question import QuestionMission
from runtime.mission.rapid_coding import LivePythonEnrollment
from runtime.mission.repair_validation import CoreRepositoryMaterializer
from runtime.mission.worker import Task
from runtime.memory_patch.contracts.serialization import canonical_sha256
import test_nz11_general_recipe as source_fixture
from test_modular_coding import CHAT, MODEL, Provider
from test_rapid_coding import bound_workspace

PROMPT = 'Build a small Python text utility that turns whitespace-separated words into a lowercase slug and run its tests.'
PATH = 'src/textutil.py'
CODE = 'def slug(text):\n    return "-".join(text.lower().split())\n'
TURN = {'id': 'a' * 32, 'prompt': PROMPT, 'model': MODEL, 'mode': 'AUTO'}
STOP = '/api/mod/stop'


@pytest.fixture
def open_chat(tmp_path, monkeypatch):
    resources = []

    def make(actions, *, enrolled=True, preparer=None):
        state = tmp_path / 'owner'
        state.mkdir(mode=0o700)
        key = state / 'operator.env'
        key.write_text('AIOA_QUESTION_TOKEN=' + 'a' * 64 + '\n')
        key.chmod(0o600)
        provider = Provider(actions)
        monkeypatch.setattr('providers.modular_openrouter.ModularOpenRouter', lambda: provider)
        monkeypatch.setenv('AIOA_MODULAR_CODING', '1')
        binding = None
        if enrolled:
            case = source_fixture.GeneralRecipeTests()
            case.setUp()
            resources.append(case.doCleanups)
            snapshot = case.source()
            task = Task('agent10-python', 'agent10-run', snapshot.workspace_id, snapshot.repository_id,
                        snapshot.source_base_sha, PROMPT, 2**31)
            profile = replace(case.profile(), execution_profile='ISOLATED_PYTHON_FUNCTIONS_V1')
            source = SourceIdentity(snapshot.repository_id, snapshot.workspace_id,
                                    snapshot.source_base_sha, snapshot.export_tree_sha256)
            now = datetime.now(timezone.utc)
            budget = LiveMissionBudget(
                owner_evidence_sha256=digest('Offline fixture owner evidence'),
                credential_binding='pbkdf2-sha256-v1:' + digest('unused-fixture-credential'), max_turns=2,
                reviewed_utc=now.isoformat(), expires_utc=(now + timedelta(minutes=5)).isoformat(),
            )

            def factory(core, scope, root):
                with monkeypatch.context() as pins:
                    pins.setattr('q09_support.core', lambda: core)
                    pins.setattr('q09_support.SCOPE', scope)
                    fixture = fixture_core()
                resources.append(fixture.doCleanups)
                options = preparer(fixture, root) if preparer else {}
                return bound_workspace(case, fixture, root / 'task', function_profile=True,
                                       source_snapshot=snapshot, task=task, **options)

            binding = LivePythonEnrollment(
                task_sha256=task.digest,
                workspace_sha256=canonical_sha256({'source': source, 'task': task.digest, 'profile': profile.digest}),
                budget=budget, workspace_factory=factory,
            )
        question = QuestionMission(state, modular='LIVE', modular_web_agent=True, live_coding=binding)
        resources.append(question.close)
        return question, provider

    yield make
    for cleanup in reversed(resources):
        cleanup()


def stage(bad=False):
    old = 'def slug(text):\n    return text.strip()\n'
    edits = [('apply_patch', {'changes': [{
        'path': PATH, 'text': CODE, 'expected_sha256': hashlib.sha256(old.encode()).hexdigest(),
    }]})]
    if bad:
        edits = [('read_file', {'path': '../../outside.py'}),
                 ('create_file', {'path': 'src/unpinned.py', 'text': CODE}),
                 *edits, ('run_tests', {'argv': ['python3'], 'cwd': '..'})]
    else:
        edits += [('run_tests', {})]
    return [*edits, None]


def request(question, token, path, body=None):
    return question.request(token, 'GET' if body is None else 'POST', path, body)[1]


def settled(question, token):
    thread = question.modular.coding_thread
    if thread is not None:
        thread.join(10)
        assert not thread.is_alive()
    return request(question, token, CODING)['effect']


def test_python_intent_preserves_drafts_and_existing_effect_denials():
    assert classify('Build a small Python application to normalize text.').python_execution
    assert classify(PROMPT).python_execution
    assert not classify('Draft a Python application for review.').python_execution
    assert classify('Run Python from /tmp/example.py').issue == 'MOD_UNIFIED_EFFECT_HELD'
    assert not classify('Build a Python app in GitHub org/project').python_execution
    assert classify('Read https://www.iana.org/ and make a downloadable PDF').skill == Skill.PDF


def test_missing_enrollment_labels_draft_and_never_approves(open_chat):
    question, provider = open_chat([('create_file', {'path': 'utility.py', 'text': CODE}),
                                    ('run_tests', {}), None], enrolled=False)
    token = question.create_session()['token']
    result = request(question, token, CHAT, TURN)
    assert result['coding']['files'][0]['path'] == 'utility.py'
    assert result['coding']['effect'] is None
    assert result['coding']['terminal']['blockers'][0] == 'EXISTING_CORE_CODING_BINDING_REQUIRED'
    assert result['coding']['terminal']['exit_code'] is None
    assert result['coding']['terminal']['evidence'] is None
    assert result['finish_reason'] == 'stop' and result['cost_usd'] == '0.0003'
    assert provider.calls == 3


def test_unified_python_rejects_unpinned_paths_and_model_command_arguments(open_chat, monkeypatch):
    calls = []
    monkeypatch.setattr(CoreRepositoryMaterializer, 'materialize', lambda *args: calls.append(args))
    question, provider = open_chat(stage(bad=True))
    token = question.create_session()['token']
    result = request(question, token, CHAT, TURN)
    assert [row['detail'] for row in result['events'] if row['state'] == 'TOOL_UNAVAILABLE'] == [
        'CODING_PATH_DENIED', 'CODING_PATH_DENIED', 'CODING_ARGUMENTS_INVALID',
    ]
    assert [row['path'] for row in result['coding']['files']] == [PATH]
    assert result['coding']['effect'] is None
    assert not calls and provider.calls == 5


def test_stop_pending_python_review_prevents_dispatch(open_chat, monkeypatch):
    question, _ = open_chat(stage())
    token = question.create_session()['token']
    review = request(question, token, CHAT, TURN)['coding']['effect']
    calls = []
    monkeypatch.setattr(question.modular.coding_effects, 'dispatch', lambda *args: calls.append(args))
    request(question, token, STOP, {})
    assert request(question, token, CODING)['effect']['state'] == 'HELD'
    with pytest.raises(ExactCallError, match='CODING_APPROVAL_REQUIRED'):
        request(question, token, CODING, {'action': 'approve', 'review_digest': review['review_digest']})
    assert not calls


@pytest.mark.parametrize('status', ['PASS', 'FAIL', 'DRIFT'])
def test_python_report_reads_actual_source_after_worker_observation(open_chat, monkeypatch, status):
    question, _ = open_chat(stage())
    workspace = question.modular.coding_effects.enrolled
    token = question.create_session()['token']
    read = request(question, token, CHAT, TURN)
    review = read['coding']['effect']
    original_exec = workspace.execute
    stage_id = 'FAST_TESTS'
    verdict = 'PASS' if status == 'DRIFT' else status
    step = {'stage': stage_id, 'status': verdict, 'exit_code': 0 if verdict == 'PASS' else 1,
            'evidence_sha256': 'c' * 64}

    def observe(operation, arguments, *, check):
        if operation != 'run_tests':
            return original_exec(operation, arguments, check=check)
        check()
        materializer = workspace.run.producer.materializer
        root = materializer.output_root / 'fixture-readback'
        shutil.copytree(workspace.run.base_root, root)
        (root / PATH).write_text(CODE)
        patchset = BoundedPatchSetPolicy().evaluate(
            workspace.run.base_root, root, source=workspace.run.source,
            task=workspace.task, worker_session_id='fixture-readback')
        if status == 'DRIFT':
            (root / PATH).write_text(CODE + '\n# changed after observation\n')
        validation = SimpleNamespace(closed=True, observed_terminals={
            stage_id: {'evidence_sha256': step['evidence_sha256'], 'stdout': 'fixture stdout',
                       'stderr': '', 'worker_exit_code': 0, 'termination_reason': 'EXITED'},
        })
        workspace._active = SimpleNamespace(root=root, patch=patchset, validation=validation)
        return {'status': verdict, 'steps': [step], 'artifact': None}

    monkeypatch.setattr(workspace, 'execute', observe)
    request(question, token, CODING, {'action': 'approve', 'review_digest': review['review_digest']})
    final = settled(question, token)
    if status == 'DRIFT':
        assert final['state'] == 'UNKNOWN' and final['error'] == 'CODING_CANDIDATE_READBACK'
        assert 'result' not in final and workspace._held
        return
    assert final['state'] == ('COMPLETED' if status == 'PASS' else 'FAILED')
    assert final['result']['steps'][0]['stdout'] == 'fixture stdout'
    assert final['result']['readback']['files'] == [
        {'path': PATH, 'sha256': digest(CODE), 'bytes': len(CODE.encode())},
    ]


@pytest.mark.parametrize('termination', ['stop', 'timeout'])
def test_unified_python_review_replay_and_dispatch_fencing(open_chat, monkeypatch, termination):
    question, provider = open_chat(stage())
    token, other = (question.create_session()['token'] for _ in range(2))
    read = request(question, token, CHAT, TURN)
    review = read['coding']['effect']
    approval = {'action': 'approve', 'review_digest': review['review_digest']}
    assert read['model'] == MODEL
    assert review['state'] == 'APPROVAL_REQUIRED'
    assert review['action']['files'][0]['sha256'] == digest(CODE)
    assert next(question.modular.state.glob('coding-project-*/' + PATH)).read_text() == CODE
    assert not request(question, other, CODING)['files']
    with pytest.raises(ExactCallError, match='CODING_APPROVAL_REQUIRED'):
        request(question, other, CODING, approval)
    with pytest.raises(ExactCallError, match='CODING_APPROVAL_MISMATCH'):
        request(question, token, CODING, {**approval, 'review_digest': '1' * 64})
    with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
        request(question, token, CHAT, TURN)
    assert provider.calls == 3

    entered, terminated = Event(), Event()
    calls = []
    workspace = question.modular.coding_effects.enrolled
    original_stop = workspace.stop

    def stop():
        original_stop()
        terminated.set()

    def attempt(operation, files, reviewed, *, check):
        calls.append((operation, files, reviewed))
        entered.set()
        assert terminated.wait(5)
        check()
        pytest.fail('A stopped job must not continue.')

    monkeypatch.setattr(workspace, 'stop', stop)
    monkeypatch.setattr(workspace, 'execute_candidate', attempt)
    if termination == 'timeout':
        monkeypatch.setattr(workspace, 'remaining_seconds', lambda: 0.45)

    assert request(question, token, CODING, approval)['effect']['state'] == 'RUNNING'
    assert entered.wait(5)
    request(question, other, STOP, {})
    if termination == 'stop':
        assert not workspace.cancel.cancelled
        request(question, token, STOP, {})
    final = settled(question, token)
    assert final['state'] == 'UNKNOWN' and final['error'] == 'CODING_STOPPED'
    assert final[termination + '_requested'] is True
    assert 'result' not in final
    assert len(calls) == 1
    with pytest.raises(ExactCallError, match='CODING_APPROVAL_REQUIRED'):
        request(question, token, CODING, approval)
    claim = json.loads((question.modular.state / ('turn-' + TURN['id'] + '.json')).read_text())
    assert claim['python_execution'] == final
    assert claim['cost_usd'] == '0.0003' and claim['finish_reason'] == 'stop'
