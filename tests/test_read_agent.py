"""Networkless Core loop regressions with real enrolled reads and TEST inference."""

import base64
from dataclasses import replace
from decimal import Decimal
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from critical_loop.policy import CostPolicy
from critical_loop.review import canonical_sha256
from critical_loop.service import CriticalPromptLoopService
from providers.config import FREE_READ_MODEL, ProviderManager
from providers.exact import CancellationToken, ExactCallError, ExactRequest, decode_response, exact_request_body
from providers.messages import ChatMessage
from providers.openai_compatible import OpenAICompatibleProvider
from runtime.mission.question import QuestionMission
from runtime.mission.read_agent import MISSIONS_PATH
from tools.admission import PublicFileReads
from webapp import WebRuntimeService, make_server
from question_operator_fixture import operator_fixture


def decision(action, path='', query='', answer='', receipts=()):
    return json.dumps({'action': action, 'path': path, 'query': query,
                       'answer': answer, 'receipts': list(receipts)})


_BROWSER_ERRORS = {
    'BROWSER_STOPPED', 'BROWSER_TIMEOUT_UNKNOWN', 'BROWSER_OUTPUT_LIMIT_UNKNOWN',
    'CHROME_FIXTURE_DENIED', 'CHROME_CLEANUP_UNKNOWN', 'CHROME_LOCAL_LAUNCH_UNKNOWN',
    'CHROME_LOCAL_PROCESS_UNKNOWN', 'CHROME_LOCAL_READBACK_UNKNOWN',
    'CHROME_LOCAL_NET_NAMESPACE_DENIED', 'CHROME_NAMESPACE_IDENTITY_UNKNOWN',
}


def _cleanup_diagnostic(result):
    """Fixed test failure fields only. Never serialize the response or infer success."""
    result = result if type(result) is dict else {}
    process = result.get('browser_process', {})
    proof = process if type(process) is dict else {}

    def field(source, key, allowed=None):
        if key not in source:
            return 'MISSING'
        value = source[key]
        if allowed is not None:
            valid = type(value) is str and len(value) <= 64 and value in allowed
        elif key == 'launcher_exit':
            valid = type(value) is int and -64 <= value <= 255
        else:
            valid = type(value) is bool
        return value if valid else 'UNKNOWN'

    return json.dumps({
        'browser_cleanup': field(result, 'browser_cleanup', {'NOT_LAUNCHED', 'PENDING', 'VERIFIED', 'UNKNOWN'}),
        'browser_error': field(result, 'browser_error', _BROWSER_ERRORS),
        'command_released': field(proof, 'command_released'),
        'init_signal': field(proof, 'init_signal', {'SIGKILL_DELIVERED', 'EXIT_RACE', 'ALREADY_EXITED', 'UNKNOWN'}),
        'namespace_exited': field(proof, 'namespace_exited'),
        'launcher_exit': field(proof, 'launcher_exit'),
        'group_empty': field(proof, 'group_empty'),
    }, separators=(',', ':'))


class ReadAgentTests(unittest.TestCase):
    def setUp(self):
        state = self.enterContext(tempfile.TemporaryDirectory())
        approved = self.enterContext(tempfile.TemporaryDirectory())
        self.state = Path(state)
        self.workspace = Path(approved)
        password = secrets.token_hex(32)
        self.auth = 'Basic ' + base64.b64encode(f'operator:{password}'.encode()).decode()
        self.enterContext(operator_fixture(self.state, password))
        self.destination = 'page-' + secrets.token_hex(3) + '.txt'
        self.random_fact = 'project-color-' + secrets.token_hex(5)
        self.files = {'index.txt': self.destination, self.destination: self.random_fact}
        for path, content in self.files.items():
            (self.workspace / path).write_text(content)
        self.reads = PublicFileReads(self.workspace, {
            path: hashlib.sha256(content.encode()).hexdigest() for path, content in self.files.items()
        })

    def start_server(self, planner, **profile):
        question = QuestionMission(self.state, fixture=True, read_workspace=self.reads, **profile)
        question._fixture.atomic_claim = planner
        server = self.enterContext(make_server('127.0.0.1', 0, WebRuntimeService(question=question)))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(question.close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self.question = question
        self.port = server.server_port
        return self.call('GET', '/api/session')[1]['token']

    def call(self, method, path, token=None, body=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        headers = {'Authorization': self.auth, 'Content-Type': 'application/json'}
        if token is not None:
            headers['X-AIOA-Session-Token'] = token
        try:
            connection.request(method, path, body=None if body is None else json.dumps(body), headers=headers)
            reply = connection.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            connection.close()

    def plan(self, token, goal, request_id=None):
        status, plan = self.call('POST', MISSIONS_PATH, token, {
            'goal': goal, 'request_id': request_id or secrets.token_hex(16),
        })
        self.assertEqual(status, 201, plan)
        return plan

    def start(self, token, plan):
        return self.call('POST', MISSIONS_PATH + '/' + plan['run_id'] + '/start', token,
                         {key: plan[key] for key in ('review_digest', 'nonce')})

    def view(self, token, plan, suffix=''):
        return self.call('GET', MISSIONS_PATH + '/' + plan['run_id'] + suffix, token)

    def result(self, token, plan, *, browser=False):
        result = {}
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status, result = self.view(token, plan)
            self.assertEqual(status, 200, _cleanup_diagnostic(result) if browser else result)
            if browser and (type(result) is not dict or type(result.get('status')) is not str):
                self.fail(_cleanup_diagnostic(result))
            if result['status'] in {'COMPLETED', 'BLOCKED', 'HELD', 'FAILED', 'STOPPED'}:
                return result
            time.sleep(.025)
        self.fail(_cleanup_diagnostic(result) if browser else 'No terminal mission status')

    def test_chromium_mission_requires_real_readback(self):
        def planner(packet):
            rows = json.loads(packet['knowledge_evidence'])['observations']
            if not rows:
                return decision('read_browser_fixture')
            text = json.loads(rows[0]['data'])['text']
            return decision('complete', answer=text, receipts=[rows[0]['receipt']])

        token = self.start_server(planner, chromium_fixture=True)
        request_id = secrets.token_hex(16)
        goal = 'What does the synthetic greenhouse sensor read?'
        plan = self.plan(token, goal, request_id)
        self.assertEqual(plan['plan']['tools'], ['read_browser_fixture'])
        self.assertEqual(plan['plan']['profile'], 'LOCAL_CHROMIUM_TEST')
        self.assertEqual(plan['plan']['mode'], 'TEST')
        self.assertEqual(plan['plan']['upper_bound_usd'], '0')
        self.assertEqual(self.question._fixture.requests, [])
        self.assertEqual(self.start(token, plan)[0], 202)
        result = self.result(token, plan, browser=True)
        self._check_browser_result(token, plan, result, goal, request_id)

    def _check_browser_result(self, token, plan, result, goal, request_id):
        # Snapshot before any comparison, duplicate-start check or teardown.
        diagnostic = _cleanup_diagnostic(result)
        try:
            self._assert_browser_result(token, plan, result, goal, request_id)
        except unittest.SkipTest:
            raise
        except AssertionError:
            raise self.failureException(diagnostic) from None
        except Exception:
            raise RuntimeError(diagnostic) from None

    def _assert_browser_result(self, token, plan, result, goal, request_id):
        self.assertEqual(result['run_id'], plan['run_id'])
        self.assertEqual(result['review_digest'], plan['review_digest'])
        self.assertEqual(self.start(token, plan)[0], 400)
        self.assertEqual(self.call('POST', MISSIONS_PATH, token, {'goal': goal, 'request_id': request_id})[0], 400)
        if result.get('browser_error') == 'CHROME_LOCAL_NET_NAMESPACE_DENIED':
            self.assertEqual(result['status'], 'HELD')
            self.assertEqual(result['browser_cleanup'], 'UNKNOWN')
            self.assertEqual(result['receipts'], [])
            self.assertEqual(len(result['turns']), 1)
            self.assertEqual(len(self.question._fixture.requests), 5)
            self.assertNotEqual(self.view(token, plan, '/artifact')[0], 200)
            self.skipTest('Actual isolated launch blocked: Bubblewrap NETLINK_ROUTE socket EPERM; zero READ receipts')
        self.assertEqual(result['status'], 'COMPLETED', result['error'])
        self.assertEqual(result['browser_cleanup'], 'VERIFIED')
        self.assertTrue(result['browser_process']['namespace_exited'])
        self.assertTrue(result['browser_process']['group_empty'])
        self.assertEqual(len(result['turns']), 2)
        self.assertEqual(len(self.question._fixture.requests), 10)
        receipt, = result['receipts']
        data = json.loads(receipt['data'])
        self.assertEqual(data['environment'], 'LOCAL_CHROMIUM_TEST')
        self.assertEqual(data['fixture_sha256'], plan['plan']['fixture_sha256'])
        self.assertEqual(data['url'], 'file:///fixture.html')
        self.assertEqual(result['answer'], 'The synthetic greenhouse sensor reads 27 degrees.')
        self.assertEqual(receipt['run_id'], plan['run_id'])
        first = result['turns'][0]
        self.assertEqual(receipt['operation_sha256'], canonical_sha256({
            'operation': 'read_browser_fixture', 'mission': plan['run_id'], 'review': plan['review_digest'],
            'cpl_turn': first['run_id'], 'cpl_receipt': first['receipt'],
        }))
        self.assertEqual(data['invocation_sha256'], receipt['operation_sha256'])
        self.assertEqual(hashlib.sha256(data['raw_dom'].encode('ascii')).hexdigest(), data['dom_sha256'])
        self.assertEqual(receipt['receipt'], canonical_sha256({k: v for k, v in receipt.items() if k != 'receipt'}))
        self.assertEqual(result['cited_receipts'], [receipt['receipt']])
        status, artifact = self.view(token, plan, '/artifact')
        self.assertEqual(status, 200)
        self.assertTrue(artifact['integrity']['ok'])
        self.assertEqual(artifact['result']['receipts'], [receipt])

    def test_cleanup_diagnostic_is_typed_bounded_and_redacted(self):
        marker = '/private/fixture/DO_NOT_EMIT'
        result = dict(browser_cleanup='UNKNOWN', browser_error='BROWSER_TIMEOUT_UNKNOWN',
                      error='CHROME_CLEANUP_UNKNOWN', auth=marker, receipts=[marker],
                      browser_process=dict(command_released=False, init_signal='EXIT_RACE',
                                           namespace_exited=True, launcher_exit=0,
                                           raw_dom=marker, stderr=marker, launcher_pid=321))
        expected = dict(browser_cleanup='UNKNOWN', browser_error='BROWSER_TIMEOUT_UNKNOWN',
                        command_released=False, init_signal='EXIT_RACE', namespace_exited=True,
                        launcher_exit=0, group_empty='MISSING')
        actual = json.loads(_cleanup_diagnostic(result))
        self.assertEqual(actual, expected)
        self.assertIs(actual['command_released'], False)
        self.assertIs(actual['namespace_exited'], True)
        self.assertIs(type(actual['launcher_exit']), int)
        for code in (-9, 137, 255):
            result['browser_process']['launcher_exit'] = code
            self.assertEqual(json.loads(_cleanup_diagnostic(result))['launcher_exit'], code)
        for code in (False, 1.0, -65, 256, None, marker):
            invalid = dict(browser_cleanup=marker, browser_error=marker * 1000,
                           browser_process=dict(command_released=0, init_signal=[marker],
                                                namespace_exited=1, launcher_exit=code, group_empty='False'))
            self.assertEqual(json.loads(_cleanup_diagnostic(invalid)), dict.fromkeys(expected, 'UNKNOWN'))
        self.assertEqual(json.loads(_cleanup_diagnostic({})), dict.fromkeys(expected, 'MISSING'))
        self.assertEqual(json.loads(_cleanup_diagnostic({'browser_process': marker})),
                         dict.fromkeys(expected, 'MISSING'))

        # The very first comparison fails. Its raw values must not enter the message.
        result['run_id'] = marker
        with self.assertRaises(AssertionError) as failure:
            self._check_browser_result(None, {'run_id': 'other'}, result, 'goal', 'id')
        message = str(failure.exception)
        self.assertEqual(message, _cleanup_diagnostic(result))
        self.assertLess(len(message), 320)
        self.assertNotIn(marker, message)
        self.assertTrue(failure.exception.__suppress_context__)

    def test_chromium_scope_denies_arguments_and_other_operations_before_launch(self):
        decisions = [
            decision('read_browser_fixture', 'https://example.invalid/'),
            decision('read_browser_fixture', query='script'),
            decision('read_file', 'index.txt'),
            decision('complete', answer='Unsupported.', receipts=['0' * 64]),
        ]
        token = self.start_server(lambda _: decisions.pop(0), chromium_fixture=True)
        for _ in range(len(decisions)):
            plan = self.plan(token, 'Read the approved synthetic fixture.')
            self.assertEqual(self.start(token, plan)[0], 202)
            result = self.result(token, plan)
            self.assertEqual(result['status'], 'BLOCKED')
            self.assertEqual(result['receipts'], [])
            self.assertNotIn('EXECUTING', {event['state'] for event in result['events']})

    def test_chromium_stop_cancels_active_read_without_receipt(self):
        from runtime.browser_agent.chrome_read_adapter import BrowserReadError

        entered, cleanup = threading.Event(), threading.Event()

        def wait_for_stop(invocation, *, cancel, deadline):
            cancel.authorize_launch(deadline)
            entered.set()
            self.assertTrue(cleanup.wait(3))
            self.assertTrue(cancel.cancelled)
            cancel.cleanup = 'VERIFIED'
            raise BrowserReadError('BROWSER_STOPPED')

        token = self.start_server(lambda _: decision('read_browser_fixture'), chromium_fixture=True)
        plan = self.plan(token, 'Read the approved synthetic fixture.')
        next_plan = self.plan(token, 'Read another approved synthetic fixture.')
        with patch('runtime.browser_agent.chrome_process_read.read_mission_fixture', side_effect=wait_for_stop) as read:
            self.assertEqual(self.start(token, plan)[0], 202)
            try:
                self.assertTrue(entered.wait(3))
                status, pending = self.call('POST', MISSIONS_PATH + '/' + plan['run_id'] + '/stop', token, {})
                self.assertEqual(status, 200)
                self.assertEqual(pending['status'], 'EXECUTING')
                self.assertTrue(pending['stop_pending'])
                self.assertEqual(pending['browser_cleanup'], 'PENDING')
                self.assertEqual(self.question.agent._active, plan['run_id'])
                self.assertEqual(self.start(token, next_plan)[1]['error'], 'AGENT_BUSY')
            finally:
                cleanup.set()
            self.question.agent._thread.join(3)
            self.assertFalse(self.question.agent._thread.is_alive())
            self.assertTrue(read.call_args.kwargs['cancel'].cancelled)
            self.assertEqual(self.start(token, plan)[0], 400)
            self.assertEqual(read.call_count, 1)
        stopped = self.result(token, plan)
        self.assertEqual(stopped['status'], 'STOPPED')
        self.assertEqual(stopped['browser_cleanup'], 'VERIFIED')
        self.assertFalse(stopped['stop_pending'])
        self.assertEqual(stopped['operation_sha256'], pending['operation_sha256'])
        self.assertEqual(stopped['receipts'], [])
        self.assertIsNone(self.question.agent._active)
        self.assertEqual(len(self.question._fixture.requests), 5)

    def test_chromium_stop_during_result_processing_fences_receipt(self):
        from runtime.browser_agent import chrome_process_read as chrome

        verifying, proceed = threading.Event(), threading.Event()
        token = self.start_server(lambda _: decision('read_browser_fixture'), chromium_fixture=True)
        plan = self.plan(token, 'Read the approved synthetic fixture.')
        observe = self.question.agent._observe

        def verified(invocation, *, cancel, deadline):
            cancel.authorize_launch(deadline)
            cancel.cleanup = 'VERIFIED'
            return chrome._verify_mission_dom(chrome._expected_mission_dom(invocation), invocation)

        def delayed(*args, **kwargs):
            verifying.set()
            self.assertTrue(proceed.wait(3))
            return observe(*args, **kwargs)

        with (
            patch.object(chrome, 'read_mission_fixture', side_effect=verified),
            patch.object(self.question.agent, '_observe', side_effect=delayed),
        ):
            self.assertEqual(self.start(token, plan)[0], 202)
            try:
                self.assertTrue(verifying.wait(3))
                status, pending = self.call('POST', f"{MISSIONS_PATH}/{plan['run_id']}/stop", token, {})
                self.assertEqual(status, 200)
                self.assertTrue(pending['stop_pending'])
            finally:
                proceed.set()
            stopped = self.result(token, plan)
        self.assertEqual(stopped['status'], 'STOPPED')
        self.assertEqual(stopped['browser_cleanup'], 'VERIFIED')
        self.assertFalse(stopped['receipts'])
        self.assertNotEqual(self.view(token, plan, '/artifact')[0], 200)
        self.assertEqual(len(self.question._fixture.requests), 5)

    def test_chromium_unknown_cleanup_holds_original_operation_and_blocks_restart(self):
        from runtime.browser_agent.chrome_read_adapter import BrowserReadError

        def unknown(invocation, *, cancel, deadline):
            cancel.authorize_launch(deadline)
            cancel.proof.update(command_released=False, launcher_exit=0, group_empty=False)
            raise BrowserReadError('BROWSER_TIMEOUT_UNKNOWN')

        token = self.start_server(lambda _: decision('read_browser_fixture'), chromium_fixture=True)
        plan = self.plan(token, 'Read the approved synthetic fixture.')
        second_plan = self.plan(token, 'Read a different approved synthetic fixture.')
        with patch('runtime.browser_agent.chrome_process_read.read_mission_fixture', side_effect=unknown) as read:
            self.assertEqual(self.start(token, plan)[0], 202)
            held = self.result(token, plan)
            self.assertEqual(held['status'], 'HELD')
            self.assertEqual(held['browser_cleanup'], 'UNKNOWN')
            self.assertEqual(held['browser_error'], 'BROWSER_TIMEOUT_UNKNOWN')
            self.assertEqual(held['receipts'], [])
            self.assertEqual(self.question.agent._active, plan['run_id'])
            self.assertEqual(self.start(token, second_plan)[1]['error'], 'MISSION_EVIDENCE_WRITE_HELD')
        self.assertEqual(read.call_count, 1)
        self.question.close()
        second = self.start_server(lambda _: decision('read_browser_fixture'), chromium_fixture=True)
        retained = self.question.agent.trace.reopen(plan['run_id'])
        self.assertEqual(retained['operation_sha256'], held['operation_sha256'])
        self.assertEqual(retained['browser_cleanup'], 'UNKNOWN')
        self.assertEqual(retained['receipts'], [])
        self.assertEqual(_cleanup_diagnostic(retained), _cleanup_diagnostic(held))
        proof = json.loads(_cleanup_diagnostic(retained))
        self.assertEqual(proof['browser_error'], 'BROWSER_TIMEOUT_UNKNOWN')
        self.assertIs(proof['command_released'], False)
        self.assertIs(proof['group_empty'], False)
        self.assertEqual(proof['launcher_exit'], 0)
        self.assertTrue(self.question.agent._evidence_held)
        status, _ = self.call('POST', MISSIONS_PATH, second, {
            'goal': 'A fresh candidate.', 'request_id': secrets.token_hex(16),
        })
        self.assertNotEqual(status, 201)
        self.assertEqual(self.question._fixture.requests, [])

    def test_followup_uses_real_observation_and_two_goals_choose_different_tools(self):
        def planner(packet):
            context = json.loads(packet['knowledge_evidence'])
            goal = json.loads(packet['original_prompt'])['goal']
            observations = context['observations']
            if 'enrolled filenames' in goal:
                if not observations:
                    return decision('list_files')
            elif not observations:
                return decision('read_file', 'index.txt')
            elif len(observations) == 1:
                return decision('read_file', json.loads(observations[0]['data'])['content'])
            last = observations[-1]
            return decision('complete', answer=last['data'], receipts=[last['receipt']])

        token = self.start_server(planner)
        self.assertEqual(self.call('GET', '/api/status', token)[1]['assistant']['default_mode'], 'agent_read')
        plan = self.plan(token, 'Find the value identified by the index file.')
        self.assertEqual(self.question._fixture.requests, [])
        self.assertEqual(self.start(token, plan)[0], 202)
        result = self.result(token, plan)
        self.assertEqual(result['verification'], 'OBSERVATIONS_VERIFIED', result)
        self.assertEqual([row['operation'] for row in result['receipts']], ['read_file', 'read_file'])
        self.assertIn(self.random_fact, result['answer'])
        self.assertEqual(sum(turn['reviews'] for turn in result['turns']), 9)
        self.assertEqual(sum(turn['provider_calls'] for turn in result['turns']), 15)
        self.assertEqual(self.view(token, plan, '/artifact')[1]['integrity']['ok'], True)
        events = self.view(token, plan, '/events')[1]
        self.assertEqual(events['events'][-1]['state'], 'COMPLETED')
        self.assertEqual(self.view(token, plan, '/events?after=' + str(events['next_cursor']))[1]['events'], [])
        other = self.plan(token, 'What are the enrolled filenames?')
        self.assertEqual(self.start(token, other)[0], 202)
        inventory = self.result(token, other)
        self.assertEqual([row['operation'] for row in inventory['receipts']], ['list_files'])
        self.assertEqual(inventory['status'], 'COMPLETED')
        self.assertEqual(len(self.question._fixture.requests), 25)

    def test_foreign_tool_and_fabricated_completion_are_blocked(self):
        blocked = [
            decision('run_python', 'other.py'),
            decision('read_file', '../../other.txt'),
            decision('complete', answer='Unsupported.', receipts=['0' * 64]),
        ]
        token = self.start_server(lambda _: blocked.pop(0))
        for index in range(3):
            with self.subTest(index=index):
                plan = self.plan(token, 'Process an operator request.')
                self.assertEqual(self.start(token, plan)[0], 202)
                result = self.result(token, plan)
                self.assertEqual(result['status'], 'BLOCKED', result)
                self.assertEqual(result['receipts'], [])
                self.assertNotIn('EXECUTING', {event['state'] for event in result['events']})

    def test_stop_active_cpl_and_isolate_the_session(self):
        token = self.start_server(lambda _: decision('list_files'))
        self.question._fixture.faults[1] = 'delay'
        second = self.call('GET', '/api/session')[1]['token']
        plan = self.plan(token, 'Find the source file.')
        self.assertEqual(self.view(second, plan)[0], 404)
        self.assertEqual(self.start(second, plan)[0], 404)
        self.assertEqual(self.start(token, {**plan, 'review_digest': '1' * 64})[0], 400)
        self.assertEqual(self.question._fixture.requests, [])
        self.assertEqual(self.start(token, plan)[0], 202)
        self.assertTrue(self.question._fixture.entered.wait(2))
        status, stopped = self.call('POST', MISSIONS_PATH + '/' + plan['run_id'] + '/stop', token, {})
        self.assertEqual(status, 200)
        self.assertEqual(stopped['status'], 'STOPPED')
        self.question._fixture.release.set()
        self.question.agent._thread.join(2)
        self.assertEqual(len(self.question._fixture.requests), 1)
        self.assertEqual(self.result(token, plan)['receipts'], [])
        self.assertEqual(self.start(token, plan)[0], 400)

    def test_restart_retains_the_original_request_and_forbids_replay(self):
        request_id = secrets.token_hex(16)
        token = self.start_server(lambda _: decision('list_files'))
        plan = self.plan(token, 'Inspect the workspace.', request_id)
        self.question.close()
        second = self.start_server(lambda _: decision('list_files'))
        retained = self.question.agent.trace.reopen(plan['run_id'])
        self.assertEqual(retained['status'], 'HELD')
        self.assertEqual(retained['error'], 'PROCESS_RESTART_NO_REDISPATCH')
        status, result = self.call('POST', MISSIONS_PATH, second, {
            'goal': 'Inspect the workspace.', 'request_id': request_id,
        })
        self.assertEqual(status, 400)
        self.assertEqual(result['error'], 'MISSION_DUPLICATE_OR_CLOSED')
        self.assertEqual(self.question._fixture.requests, [])

    def test_iteration_limit_fences_the_fourth_tool(self):
        choices = iter([decision('list_files'), decision('read_file', 'index.txt'),
                        decision('search_files', '.', self.random_fact), decision('read_file', self.destination)])
        token = self.start_server(lambda _: next(choices))
        plan = self.plan(token, 'Check the enrolled material.')
        self.assertEqual(self.start(token, plan)[0], 202)
        result = self.result(token, plan)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['error'], 'MISSION_ITERATION_LIMIT')
        self.assertEqual(len(result['receipts']), 3)
        self.assertEqual(len(self.question._fixture.requests), 20)

    def test_modified_file_never_becomes_an_observation(self):
        token = self.start_server(lambda _: decision('read_file', 'index.txt'))
        (self.workspace / 'index.txt').write_text('drifted file')
        plan = self.plan(token, 'Read the enrolled index.')
        self.assertEqual(self.start(token, plan)[0], 202)
        result = self.result(token, plan)
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertEqual(result['receipts'], [])

    def test_malformed_decision_is_terminal_without_a_tool_dispatch(self):
        token = self.start_server(lambda _: '{"action":"list_files","action":"read_file"}')
        plan = self.plan(token, 'Inspect the workspace.')
        self.assertEqual(self.start(token, plan)[0], 202)
        result = self.result(token, plan)
        self.assertEqual(result['error'], 'MISSION_DECISION_INVALID')
        self.assertFalse(result['receipts'])
        self.assertEqual(len(self.question._fixture.requests), 5)

    def test_source_drift_blocks_start_before_any_provider_request(self):
        token = self.start_server(lambda _: decision('list_files'))
        plan = self.plan(token, 'Inspect the workspace.')
        with patch('runtime.mission.read_agent._implementation_sha256', return_value='0' * 64):
            status, result = self.start(token, plan)
        self.assertEqual(status, 400)
        self.assertEqual(result['error'], 'MISSION_SOURCE_CHANGED')
        self.assertEqual(self.question._fixture.requests, [])

    def test_completion_requires_a_durable_receipt(self):
        def planner(packet):
            observations = json.loads(packet['knowledge_evidence'])['observations']
            if not observations:
                return decision('list_files')
            return decision('complete', answer='The files are listed.',
                            receipts=[observations[0]['receipt']])

        token = self.start_server(planner)
        plan = self.plan(token, 'Inspect the workspace.')
        trace = self.question.agent.trace
        append = trace.append

        def fail_final(run_id, status, view):
            if status == 'COMPLETED':
                raise OSError('fixture storage fault')
            return append(run_id, status, view)

        with patch.object(trace, 'append', side_effect=fail_final):
            self.assertEqual(self.start(token, plan)[0], 202)
            held = self.result(token, plan)
        self.assertEqual(held['status'], 'HELD')
        self.assertIsNone(held['answer'])
        self.assertEqual(held['error'], 'MISSION_EVIDENCE_WRITE_HELD')
        self.assertEqual(self.view(token, plan, '/artifact')[0], 400)
        self.assertNotEqual(trace.reopen(plan['run_id'])['status'], 'COMPLETED')
        status, denied = self.call('POST', MISSIONS_PATH, token, {
            'goal': 'A different request.', 'request_id': secrets.token_hex(16),
        })
        self.assertEqual((status, denied['error']), (400, 'MISSION_EVIDENCE_WRITE_HELD'))

    def test_no_match_is_a_real_observation_and_can_change_the_next_tool(self):
        def planner(packet):
            observed = json.loads(packet['knowledge_evidence'])['observations']
            if not observed:
                return decision('search_files', '.', 'a-known-absent-value')
            if len(observed) == 1:
                self.assertEqual(observed[0]['outcome'], 'NO_MATCH')
                self.assertEqual(json.loads(observed[0]['data'])['matches'], [])
                return decision('list_files')
            return decision('complete', answer='The two reads are recorded.',
                            receipts=[item['receipt'] for item in observed])

        token = self.start_server(planner)
        plan = self.plan(token, 'Find the missing value, then inventory this workspace.')
        self.assertIn('manifest_sha256', plan['plan']['adapter'])
        self.assertEqual(self.start(token, plan)[0], 202)
        result = self.result(token, plan)
        self.assertEqual(result['status'], 'COMPLETED', result)
        self.assertEqual([item['operation'] for item in result['receipts']], ['search_files', 'list_files'])
        self.assertTrue(all('input_schema' in item and 'evidence' in item
                            for item in self.question.agent.capabilities()))

    def test_observation_write_failure_never_reaches_next_turn(self):
        token = self.start_server(lambda _: decision('list_files'))
        plan = self.plan(token, 'Inspect the pinned workspace.')
        trace = self.question.agent.trace
        append = trace.append

        def fail_observation(run_id, status, view):
            if status == 'OBSERVED':
                raise OSError('fixture storage fault')
            return append(run_id, status, view)

        with patch.object(trace, 'append', side_effect=fail_observation):
            self.assertEqual(self.start(token, plan)[0], 202)
            held = self.result(token, plan)
        self.assertEqual((held['status'], held['receipts']), ('HELD', []))
        self.assertEqual(trace.reopen(plan['run_id'])['receipts'], [])
        self.assertEqual(len(self.question._fixture.requests), 5)

    def test_model_can_end_without_claiming_unverified_success(self):
        token = self.start_server(lambda _: decision('insufficient_evidence'))
        plan = self.plan(token, 'Find a value outside the enrolled evidence.')
        self.assertEqual(self.start(token, plan)[0], 202)
        result = self.result(token, plan)
        self.assertEqual((result['status'], result['error']), ('FAILED', 'INSUFFICIENT_EVIDENCE'))
        self.assertEqual(self.view(token, plan, '/artifact')[0], 400)

    def test_expiry_after_durable_planning_fences_model_dispatch(self):
        token = self.start_server(lambda _: decision('list_files'))
        plan = self.plan(token, 'Inspect the pinned workspace.')
        agent = self.question.agent
        record = agent._record

        def finish_after_deadline(run, phase, **updates):
            record(run, phase, **updates)
            if phase == 'PLANNING':
                run.deadline = time.monotonic() - 0.01

        with patch.object(agent, '_record', side_effect=finish_after_deadline):
            self.assertEqual(self.start(token, plan)[0], 202)
            view = self.result(token, plan)
        self.assertEqual((view['status'], view['error']), ('BLOCKED', 'MISSION_DEADLINE'))
        self.assertEqual(self.question._fixture.requests, [])

    def test_free_profile_requires_the_owner_billing_scope_record(self):
        key = self.state / 'provider.env'
        key.write_text('OPENROUTER_API_KEY=disposable-token-only\n')
        key.chmod(0o600)
        with self.assertRaisesRegex(ExactCallError, 'FREE_WORKSPACE_BILLING_REVIEW_REQUIRED'):
            QuestionMission(self.state, free_openrouter=True, read_workspace=self.reads)


class FreeProviderTests(unittest.TestCase):
    def setUp(self):
        state = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(state)
        adapter = OpenAICompatibleProvider(provider='openrouter', api_key='disposable-token-only',
                                           model=FREE_READ_MODEL, base_url='https://openrouter.ai/api/v1')
        self.manager = ProviderManager(self.root, exact_adapter=adapter)
        self.request = ExactRequest('openrouter', FREE_READ_MODEL, (ChatMessage('user', 'Read an input.'),), 512)

    def test_wire_locks_provider_and_all_text_request_prices_before_transport(self):
        transport = self.enterContext(patch.object(OpenAICompatibleProvider, 'generate_exact', autospec=True))
        token = CancellationToken()
        self.manager.generate_exact(self.request, token, time.monotonic() + 2)
        transport.assert_called_once()
        bound = transport.call_args.args[1]
        body = json.loads(exact_request_body(bound))
        self.assertEqual(body['model'], FREE_READ_MODEL)
        self.assertEqual(body['provider'], {'only': ['liquid'], 'allow_fallbacks': False,
                                           'require_parameters': True,
                                           'max_price': {'prompt': '0', 'completion': '0', 'request': '0'}})
        self.assertEqual(body['plugins'], [{'id': name, 'enabled': False}
                                           for name in ('web', 'file-parser', 'response-healing')])
        self.assertNotIn('tools', body)
        with self.assertRaises(ExactCallError):
            self.manager.generate_exact(replace(self.request, requested_model='openai/alternate'), token,
                                        time.monotonic() + 2)
        with self.assertRaises(ExactCallError):
            self.manager.generate_with_fallback('Legacy path denied.')
        transport.assert_called_once()

    def test_provider_readback_requires_exact_model_cost_usage_and_id(self):
        payload = {'id': 'generation-1', 'provider': 'Liquid', 'model': FREE_READ_MODEL,
                   'choices': [{'finish_reason': 'stop', 'message': {'content': 'answer'}}],
                   'usage': {'cost': 0, 'prompt_tokens': 2, 'completion_tokens': 3, 'total_tokens': 5}}
        request = replace(self.request, free_openrouter_route='liquid')
        def decode(value):
            return decode_response(json.dumps(value).encode(), request)
        verified = decode(payload)
        self.assertEqual(verified.cost_usd, '0')
        self.assertEqual(verified.request_id, 'generation-1')
        for changed in (
            {**payload, 'provider': 'Another'}, {**payload, 'id': ''},
            {**payload, 'model': 'different/model:free'},
            {**payload, 'usage': {'cost': 0, 'completion_tokens': 3, 'total_tokens': 5, 'extra': 2}},
            {**payload, 'usage': {**payload['usage'], 'cost': '.00001'}},
        ):
            with self.subTest(changed=changed), self.assertRaises(ExactCallError):
                decode(changed)

    def test_zero_policy_cannot_enable_a_different_provider_or_an_uncapped_legacy_path(self):
        using_fixture = ProviderManager(self.root, fixture_base_url='http://127.0.0.1:8000/api/v1',
                                        state_dir=self.root)
        policy = CostPolicy(True, '0', '{}', zero_price_only=True)
        with self.assertRaisesRegex(ExactCallError, 'ZERO_PRICE_PROVIDER_REQUIRED'):
            CriticalPromptLoopService(using_fixture, self.root / 'traces', cost_policy=policy)
        with self.assertRaisesRegex(ExactCallError, 'ZERO_PRICE_POLICY_REQUIRED'):
            policy.admission('LIVE', (), None, '0.01', Decimal(0))


if __name__ == '__main__':
    unittest.main()
