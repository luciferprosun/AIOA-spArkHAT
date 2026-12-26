"""Private composition contracts using an offline HTTPS double and real Core readback."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
from io import BytesIO
import json
from pathlib import Path
from threading import Event
import time
import unittest
from unittest.mock import patch

from nz11_kernel_acceptance import fixture_core
import test_nz11_general_recipe as source_fixture
from test_rapid_coding import bound_workspace

from critical_loop.live_budget import LiveMissionBudget, MODEL, credential_binding
from critical_loop.review import canonical_sha256
from providers.exact import ExactCallError
from runtime.core_admission import Capability, OwnerScope
from runtime.memory_patch.contracts.serialization import canonical_sha256 as source_sha256
from runtime.mission.patchset import SourceIdentity
from runtime.mission.question import QuestionMission
from runtime.mission.rapid_coding import LivePythonEnrollment
from runtime.mission.read_agent import LiveReadEnrollment, MISSIONS_PATH, _Workspace
from runtime.mission.worker import Task
from tools.admission import PublicFileReads
from tools.memory_hats import MemoryHatStore


_FIXTURE_KEY = 'disposable-offline-composition-key'


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _decision(action, arguments=None, *, answer='', receipts=()):
    return json.dumps({'action': action, 'arguments': json.dumps(arguments or {}), 'answer': answer,
                       'receipts': list(receipts)})


class _Reply:
    chunked = False

    def __init__(self, value):
        raw = json.dumps(value).encode()
        self.stream = BytesIO(raw)
        self.length = len(raw)
        self.status = 200

    def getheader(self, name):
        return str(self.length) if name == 'Content-Length' else None

    def isclosed(self):
        return self.stream.tell() == self.length

    def read1(self, maximum):
        return self.stream.read(maximum)

    read = read1


class _OfflineProvider:
    def __init__(self, test, planner, *, settlement_failure=None, wait_for_stop=False):
        self.test, self.planner = test, planner
        self.settlement_failure = settlement_failure
        self.wait_for_stop = wait_for_stop
        self.first_request, self.release = Event(), Event()
        self.posts, self.readbacks = [], []

    def connect(self, host, port=None, **_kwargs):
        self.test.assertEqual((host, port), ('openrouter.ai', None))
        provider = self

        class Connection:
            sock = None

            def connect(self):
                pass

            def close(self):
                provider.release.set()

            def request(self, method, path, body=None, headers=None):
                self.reply = _Reply(provider.respond(method, path, body, headers))

            def getresponse(self):
                if provider.wait_for_stop and not provider.release.wait(15):
                    raise TimeoutError('Offline test release missing.')
                return self.reply

        return Connection()

    def respond(self, method, path, body, headers):
        test = self.test
        test.assertTrue(headers.get('Authorization') == 'Bearer ' + _FIXTURE_KEY)
        if method == 'GET':
            request_id = path.removeprefix('/api/v1/generation?id=')
            test.assertEqual(request_id, self.posts[-1])
            self.readbacks.append(request_id)
            return {'data': {'id': request_id, 'model': MODEL, 'provider_name': 'Liquid',
                             'api_type': 'completions', 'upstream_inference_cost': None,
                             'native_tokens_reasoning': 0, 'native_tokens_prompt': 31,
                             'native_tokens_completion': 20, 'tokens_prompt': 31, 'tokens_completion': 20,
                             'is_byok': False, 'cancelled': False, 'streamed': False, 'finish_reason': 'stop',
                             'preset_id': None, 'total_cost': 1 if request_id == self.settlement_failure else 0,
                             'usage': 0}}
        test.assertEqual((method, path), ('POST', '/api/v1/chat/completions'))
        test.assertEqual(self.posts, self.readbacks)
        request = json.loads(body)
        test.assertEqual(request['model'], MODEL)
        test.assertFalse(request['provider']['allow_fallbacks'])
        material = json.loads(request['messages'][-1]['content'])
        if 'observer_role' in material:
            content = json.dumps({'summary': 'Check the source facts and the admitted operation.',
                                  'findings': [], 'uncertainty': [], 'evidence_conflicts': []})
        elif 'initial_draft' in material:
            content = self.planner(material)
        else:
            content = 'Inspect the approved Python workspace.'
        request_id = 'gen-offline-coding-' + str(len(self.posts) + 1)
        self.posts.append(request_id)
        self.first_request.set()
        return {'model': MODEL, 'provider': 'Liquid', 'id': request_id,
                'usage': {'cost': 0, 'prompt_tokens': 31, 'completion_tokens': 20, 'total_tokens': 51},
                'choices': [{'finish_reason': 'stop', 'message': {'content': content}}]}


class RapidLiveCodingTests(unittest.TestCase):
    def setUp(self):
        self.case = source_fixture.GeneralRecipeTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.state = self.case.root / 'owner'
        self.state.mkdir(mode=0o700)
        operator = self.state / 'operator.env'
        operator.write_text('AIOA_QUESTION_TOKEN=' + '2' * 64 + '\n')
        operator.chmod(0o600)
        provider = self.state / 'provider.env'
        provider.write_text(f'OPENROUTER_API_KEY={_FIXTURE_KEY}\nAIOA_OPENROUTER_ZERO_COST_SCOPE=VERIFIED\n')
        provider.chmod(0o600)
        self.enterContext(patch('runtime.mission.question.read_openrouter_api_key', return_value=_FIXTURE_KEY))
        workspace = self.case.root / 'read-root'
        workspace.mkdir()
        (workspace / 'readme').write_bytes(b'Private composition transport regression.')
        self.reads = PublicFileReads(workspace, {'readme': _sha(b'Private composition transport regression.')})
        self.snapshot = self.case.source()
        self.task = Task('private-rapid', 'private-rapid-run', self.snapshot.workspace_id,
                         self.snapshot.repository_id, self.snapshot.source_base_sha,
                         'Inspect and normalize this Python source in the enrolled workspace.', 2**31)
        profile = replace(self.case.profile(), execution_profile='ISOLATED_PYTHON_FUNCTIONS_V1')
        source = SourceIdentity(self.snapshot.repository_id, self.snapshot.workspace_id,
                                self.snapshot.source_base_sha, self.snapshot.export_tree_sha256)
        source_digest = source_sha256({'source': source, 'task': self.task.digest, 'profile': profile.digest})
        now = datetime.now(timezone.utc)
        self.budget = LiveMissionBudget(owner_evidence_sha256=_sha(b'Synthetic owner evidence'),
                                       credential_binding=credential_binding(_FIXTURE_KEY, _sha(b'Synthetic owner evidence')), max_turns=2,
                                       reviewed_utc=(now - timedelta(minutes=5)).isoformat(),
                                       expires_utc=(now + timedelta(minutes=5)).isoformat())
        self.enrollment = LivePythonEnrollment(task_sha256=self.task.digest, workspace_sha256=source_digest,
                                               budget=self.budget, workspace_factory=self.enroll)
        self.connections = self.enterContext(patch('http.client.HTTPSConnection',
                                                  side_effect=AssertionError('External I/O is forbidden.')))
        self.enterContext(patch('socket.create_connection', side_effect=AssertionError('Network is forbidden.')))

    def enroll(self, core, scope, workspace):
        with patch('q09_support.core', return_value=core), patch('q09_support.SCOPE', scope):
            fixture = fixture_core()
        self.addCleanup(fixture.doCleanups)
        base = workspace / 'task' / 'source'
        return bound_workspace(self.case, fixture, base.parent, function_profile=True,
                               source_snapshot=self.snapshot, task=self.task,
                               base=base if base.exists() else None)

    def open(self, **kwargs):
        options = {'free_openrouter': True, 'read_workspace': self.reads, 'live_coding': self.enrollment}
        question = QuestionMission(self.state, **{**options, **kwargs})
        self.addCleanup(question.close)
        self.question = question
        self.session = question.create_session()['token']
        return question

    def plan(self, **kwargs):
        payload = {'profile': 'PYTHON_LIVE', 'goal': self.task.instruction, 'request_id': 'a' * 32}
        return self.question.request(self.session, 'POST', MISSIONS_PATH, {**payload, **kwargs})[1]

    def start(self, plan, **kwargs):
        approval = {key: plan[key] for key in ('review_digest', 'nonce')}
        return self.question.request(self.session, 'POST', self.path(plan, '/start'), {**approval, **kwargs})[1]

    @staticmethod
    def path(plan, suffix=''):
        return f"{MISSIONS_PATH}/{plan['run_id']}{suffix}"

    def finish(self, plan):
        # Five generations per turn with real credential checks and independent
        # settlements make this an integration test. Give each enrolled turn its
        # own watchdog. Only the first settled turn can start the second window.
        per_turn = 15
        started = time.monotonic()
        expires = started + per_turn
        second_window = False
        while time.monotonic() < expires:
            _, view = self.question.request(self.session, 'GET', self.path(plan))
            if view['status'] in {'COMPLETED', 'STOPPED', 'FAILED', 'BLOCKED', 'HELD'}:
                return view
            if not second_window and len(view['turns']) == 1 and plan['plan']['turn_limit'] == 2:
                first, = view['turns']
                self.assertEqual(len(first['request_ids']), 5)
                self.assertEqual(first['provider_settlement']['actual_cost_usd'], '0')
                second_window = True
                expires = min(started + 2 * per_turn, time.monotonic() + per_turn)
            time.sleep(.025)
        self.fail(f'Mission stalled during turn {2 if second_window else 1}.')

    def test_invalid_or_expired_host_enrollment_precedes_provider_file_read(self):
        now = datetime.now(timezone.utc)
        expired = replace(self.budget, reviewed_utc=(now - timedelta(hours=1)).isoformat(),
                          expires_utc=(now - timedelta(minutes=1)).isoformat())
        with patch('runtime.mission.question._exact_manager') as credentials:
            for options, code in (
                ({'live_coding': None, 'coding_factory': self.enroll}, 'CODING_TEST_READ_COMPOSITION_REQUIRED'),
                ({'live_coding': {'owner_allowed': True}}, 'CODING_LIVE_ENROLLMENT_REQUIRED'),
                ({'free_openrouter': False}, 'CODING_LIVE_ENROLLMENT_REQUIRED'),
                ({'live_coding': replace(self.enrollment, budget=expired)}, 'LIVE_MISSION_BILLING_EVIDENCE_STALE'),
                ({'live_coding': replace(self.enrollment, task_sha256='1' * 64)}, 'CODING_LIVE_WORKSPACE_MISMATCH'),
            ):
                with self.subTest(code=code), self.assertRaisesRegex(ExactCallError, code):
                    self.open(**options)
            credentials.assert_not_called()
        wrong_key = replace(self.budget, credential_binding='pbkdf2-sha256-v1:' + '1' * 64)
        with self.assertRaisesRegex(ExactCallError, 'LIVE_MISSION_EXACT_PROVIDER_REQUIRED'):
            self.open(live_coding=replace(self.enrollment, budget=wrong_key))
        self.connections.assert_not_called()

    def test_private_status_and_plan_bind_exact_task_workspace_and_cost_before_start(self):
        question = self.open()
        self.assertIs(question.runtime._memory_patch_admission, question._coding.core)
        self.assertIsNone(question.alpha)
        status = question.request(self.session, 'GET', '/api/status')[1]
        self.assertIsNone(status['coding_test'])
        self.assertEqual(status['coding_live']['mode'], 'LIVE')
        self.assertEqual(status['coding_live']['artifact_evidence_scope'], 'TEST')
        self.assertFalse(status['coding_live']['public'])
        self.assertTrue(all(tool['qualification'] == 'TEST' for tool in status['coding_live']['capabilities']))
        with self.assertRaisesRegex(ExactCallError, 'ALPHA_TEST_READ_COMPOSITION_REQUIRED'):
            question.alpha_request(self.session, 'GET', '/api/alpha/status', '')
        with self.assertRaisesRegex(ExactCallError, 'MISSION_GUEST_SCOPE_DENIED'):
            question.agent.prepare(self.session, question.core.local_operator(Capability.PROPOSE), {}, guest=object())
        for request in ({'profile': 'PYTHON_TEST'}, {'goal': 'Something unrelated.'}):
            with self.assertRaisesRegex(ExactCallError, 'CODING_EXACT_TASK_ENROLLMENT_REQUIRED'):
                self.plan(**request)
        plan = self.plan()
        review = plan['plan']
        self.assertEqual(canonical_sha256(review), plan['review_digest'])
        self.assertEqual(review['coding_task_sha256'], self.task.digest)
        self.assertEqual(review['workspace_sha256'], self.enrollment.workspace_sha256)
        self.assertEqual(review['hat_sha256'], canonical_sha256(question.agent._workspace.hat))
        self.assertEqual((review['turn_limit'], review['generation_limit']), (2, 10))
        self.assertEqual(review['live_budget']['input_units_per_call'], 32768)
        self.assertEqual(review['live_budget']['output_tokens_by_stage'], [1024, 512, 512, 512, 1024])
        self.assertEqual(review['live_budget']['max_total_output_tokens'], 7168)
        with self.assertRaisesRegex(ExactCallError, 'MISSION_APPROVAL_INVALID'):
            self.start(plan, review_digest='1' * 64)
        with self.assertRaisesRegex(ExactCallError, 'MISSION_APPROVAL_INVALID'):
            self.start(plan, nonce='changed')
        (question._coding.run.base_root / 'src/textutil.py').write_text('drifted')
        with self.assertRaisesRegex(ExactCallError, 'CODING_SOURCE_DRIFT'):
            self.start(plan)
        self.assertEqual(question.loop.status()['run_ids'], [])
        self.connections.assert_not_called()

    def test_offline_provider_contract_feeds_settled_local_observation_into_next_turn(self):
        question = self.open()

        def planner(material):
            observations = json.loads(material['knowledge_evidence'])['observations']
            if not observations:
                return _decision('read_file', {'path': 'src/textutil.py'})
            receipt, = observations
            candidate = json.loads(receipt['data'])
            self.assertEqual(candidate['text'], 'def slug(text):\n    return text.strip()\n')
            self.assertEqual(candidate['scope'], 'TEST')
            return _decision('complete', answer='The source inspection is sufficient.', receipts=[receipt['receipt']])

        provider = _OfflineProvider(self, planner)
        self.connections.side_effect = provider.connect
        plan = self.plan()
        self.connections.assert_not_called()
        self.start(plan)
        view = self.finish(plan)
        self.assertEqual((view['status'], view['error']), ('BLOCKED', 'CODING_ARTIFACT_UNAVAILABLE'), view)
        self.assertEqual(len(view['receipts']), 1)
        self.assertEqual(len(provider.posts), 10)
        self.assertEqual(provider.readbacks, provider.posts)
        self.assertEqual([turn['request_ids'] for turn in view['turns']], [provider.posts[:5], provider.posts[5:]])
        for turn in view['turns']:
            self.assertEqual(turn['provider_settlement']['actual_cost_usd'], '0')
            self.assertEqual(turn['mode'], 'LIVE')  # Wire contract under a test double; no actual LIVE evidence.
            trace = question.loop.get(turn['run_id'])
            self.assertTrue(question.loop.verify(turn['run_id'])['ok'])
            self.assertEqual(trace['plan']['live_mission']['mission_digest'], plan['review_digest'])
        with self.assertRaisesRegex(ExactCallError, 'MISSION_ARTIFACT_UNAVAILABLE'):
            question.request(self.session, 'GET', self.path(plan, '/artifact'))
        with self.assertRaisesRegex(ExactCallError, 'CODING_STOPPED_OR_EXPIRED'):
            self.start(plan)
        self.assertEqual(len(provider.posts), 10)

    def test_exact_private_read_grant_completes_after_one_real_local_read(self):
        goal = 'Read the exact phrase from the enrolled file.'
        scope = OwnerScope('local', 'operator', 'question', 'assistant')
        workspace = _Workspace.enroll(scope, self.reads, {})
        grant = LiveReadEnrollment(goal_sha256=_sha(goal.encode()), workspace_sha256=workspace.digest,
                                   budget=self.budget)
        with patch('runtime.mission.question._exact_manager') as credentials:
            with self.assertRaisesRegex(ExactCallError, 'LIVE_READ_WORKSPACE_MISMATCH'):
                self.open(live_coding=None, live_read=replace(grant, workspace_sha256='1' * 64))
            credentials.assert_not_called()
        question = self.open(live_coding=None, live_read=grant)

        def planner(material):
            observations = json.loads(material['knowledge_evidence'])['observations']
            if not observations:
                return json.dumps({'action': 'read_file', 'path': 'readme', 'query': '', 'answer': '', 'receipts': []})
            receipt, = observations
            data = json.loads(receipt['data'])
            self.assertEqual(data['path'], 'readme')
            return json.dumps({'action': 'complete', 'path': '', 'query': '', 'answer': data['content'],
                               'receipts': [receipt['receipt']]})

        offline = _OfflineProvider(self, planner)
        self.connections.side_effect = offline.connect

        def propose(text=goal, request='a' * 32):
            return question.request(self.session, 'POST', MISSIONS_PATH, {'goal': text, 'request_id': request})[1]

        with self.assertRaisesRegex(ExactCallError, 'LIVE_READ_EXACT_GOAL_REQUIRED'):
            propose('Read a different fact.')
        plan = propose()
        self.assertEqual(plan['plan']['generation_limit'], 10)
        self.assertEqual(plan['plan']['live_budget']['input_units_per_call'], 16384)
        self.connections.assert_not_called()
        self.start(plan)
        view = self.finish(plan)
        self.assertEqual((view['status'], view['verification']), ('COMPLETED', 'OBSERVATIONS_VERIFIED'), view)
        self.assertEqual(view['answer'], 'Private composition transport regression.')
        self.assertEqual(len(view['receipts']), 1)
        self.assertEqual(len(offline.posts), 10)
        self.assertEqual(offline.readbacks, offline.posts)
        self.assertEqual([turn['provider_settlement']['actual_cost_usd'] for turn in view['turns']], ['0', '0'])
        with self.assertRaisesRegex(ExactCallError, 'MISSION_DUPLICATE_OR_CLOSED'):
            propose(request='b' * 32)

    def test_strict_read_start_refuses_drift_and_retains_identity_across_restart(self):
        goal = 'Read the exact phrase from the enrolled file.'
        scope = OwnerScope('local', 'operator', 'question', 'assistant')
        grant = LiveReadEnrollment(goal_sha256=_sha(goal.encode()), budget=self.budget,
                                   workspace_sha256=_Workspace.enroll(scope, self.reads, {}).digest)
        question = self.open(live_coding=None, live_read=grant)
        payload = {'goal': goal, 'request_id': 'a' * 32}
        plan = question.request(self.session, 'POST', MISSIONS_PATH, payload)[1]
        source = self.reads.root / 'readme'
        original = source.read_bytes()
        source.write_bytes(b'changed after the owner reviewed the plan')
        with self.assertRaisesRegex(ExactCallError, 'LIVE_READ_WORKSPACE_MISMATCH'):
            self.start(plan)
        source.write_bytes(original)
        self.assertEqual(question.loop.status()['run_ids'], [])

        # Simulate the durable START state left by an interrupted controller
        # before it creates any CPL turn. No execution is involved.
        run = question.agent._sessions[plan['run_id']]
        question.agent._record(run, 'RUNNING', approved=True)
        question.close()
        recovered = self.open(live_coding=None, live_read=grant)
        self.assertEqual(recovered.agent.trace.reopen(plan['run_id'])['status'], 'HELD')
        with self.assertRaisesRegex(ExactCallError, 'MISSION_DUPLICATE_OR_CLOSED'):
            recovered.request(self.session, 'POST', MISSIONS_PATH, {**payload, 'request_id': 'b' * 32})
        self.connections.assert_not_called()

    def test_nondefault_memory_hat_is_rejected_before_provider_configuration(self):
        state = self.state / 'question-live'
        state.mkdir(mode=0o700)
        MemoryHatStore(state, state_dir=state).save_hat('research', 'private context', 'Local custom instructions.')
        with (patch('runtime.mission.question._exact_manager') as credentials,
              self.assertRaisesRegex(ExactCallError, 'LIVE_MISSION_DEFAULT_HAT_REQUIRED')):
            self.open()
        credentials.assert_not_called()
        self.connections.assert_not_called()

    def test_unsettled_turn_is_held_before_worker_and_restart_never_replays(self):
        question = self.open()
        provider = _OfflineProvider(self, lambda _: _decision('read_file', {'path': 'src/textutil.py'}),
                                    settlement_failure='gen-offline-coding-5')
        self.connections.side_effect = provider.connect
        plan = self.plan()
        self.start(plan)
        view = self.finish(plan)
        self.assertEqual((view['status'], view['error'], view['outcome']),
                         ('HELD', 'CODING_LIVE_SETTLEMENT_HELD', 'UNKNOWN'), view)
        self.assertEqual((view['receipts'], view['turns']), ([], []))
        self.assertEqual(len(provider.posts), 5)
        self.assertEqual(provider.readbacks, provider.posts)
        original_turn, = question.loop.status()['run_ids']
        self.assertEqual(question.loop.get(original_turn)['provider_results'][-1]['request_id'], provider.posts[-1])
        question.close()
        count = self.connections.call_count
        self.open()
        with self.assertRaisesRegex(ExactCallError, 'MISSION_DUPLICATE_OR_CLOSED'):
            self.plan(request_id='b' * 32)
        self.assertEqual(self.connections.call_count, count)

    def test_stop_after_first_post_holds_original_without_a_second_dispatch(self):
        question = self.open()
        provider = _OfflineProvider(self, lambda _: _decision('read_file', {'path': 'src/textutil.py'}),
                                    wait_for_stop=True)
        self.addCleanup(provider.release.set)
        self.connections.side_effect = provider.connect
        plan = self.plan()
        self.start(plan)
        self.assertTrue(provider.first_request.wait(15))
        stopped = question.request(self.session, 'POST', self.path(plan, '/stop'), {})[1]
        self.assertEqual((stopped['status'], stopped['error'], stopped['outcome']),
                         ('HELD', 'PROVIDER_STOP_RECONCILIATION_REQUIRED', 'UNKNOWN'))
        question.agent._thread.join(5)
        self.assertFalse(question.agent._thread.is_alive())
        self.assertEqual(len(provider.posts), 1)
        self.assertEqual(provider.readbacks, [])
        self.assertEqual(self.finish(plan)['receipts'], [])
