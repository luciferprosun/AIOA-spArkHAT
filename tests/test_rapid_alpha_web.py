"""Loopback HTTP qualification of independently enrolled Alpha TEST guests."""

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

from providers.exact import ExactCallError
from runtime.mission.alpha_sessions import ALPHA_POLICY_SCHEMA
from runtime.mission.question import QuestionMission
from test_read_agent import decision
from tools.admission import PublicFileReads
from webapp import WebRuntimeService, make_server


ROOT = '/api/alpha/missions'


class AlphaWebTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        state = self.state = root / 'state'
        state.mkdir(mode=0o700)
        operator = state / 'operator.env'
        operator.write_text('AIOA_QUESTION_TOKEN=' + secrets.token_hex(32) + '\n')
        operator.chmod(0o600)
        self.claims = [secrets.token_hex(32) for _ in range(2)]
        self.values = [f'tenant-value-{secrets.token_hex(4)}' for _ in range(2)]
        enrollments = []
        for index, (claim, value) in enumerate(zip(self.claims, self.values)):
            path = root / f'tenant-{index}'
            path.mkdir(mode=0o700)
            (path / 'value.txt').write_text(value)
            enrollments.append({
                'tenant_id': f'tenant-{index}', 'user_id': f'guest-{index}', 'workspace_id': 'example',
                'root': str(path), 'files': {'value.txt': hashlib.sha256(value.encode()).hexdigest()},
                'claim_sha256': hashlib.sha256(claim.encode()).hexdigest(),
            })
        self.policy = root / 'alpha.json'
        self.policy.write_text(json.dumps({'schema': ALPHA_POLICY_SCHEMA, 'enrollments': enrollments}))
        self.policy.chmod(0o600)
        owner = root / 'owner'
        owner.mkdir(mode=0o700)
        (owner / 'owner.txt').write_text('owner-only-opaque-data')
        self.owner_reads = PublicFileReads(owner, {
            'owner.txt': hashlib.sha256(b'owner-only-opaque-data').hexdigest(),
        })

    def start_server(self, planner):
        question = QuestionMission(self.state, fixture=True, read_workspace=self.owner_reads,
                                   alpha_policy=self.policy)
        question._fixture.atomic_claim = planner
        server = self.enterContext(make_server('127.0.0.1', 0, WebRuntimeService(question=question)))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(question.close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self.question = question
        self.port = server.server_port
        self.origin = f'http://127.0.0.1:{self.port}'

    def request(self, method, path, *, cookie=None, data=None, headers=None):
        request_headers = {'Origin': self.origin, 'Content-Type': 'application/json'}
        if cookie is not None:
            request_headers['Cookie'] = cookie
        request_headers.update(headers or {})
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            conn.request(method, path, body=json.dumps(data) if data is not None else None,
                         headers=request_headers)
            result = conn.getresponse()
            return result.status, dict(result.getheaders()), result.read()
        finally:
            conn.close()

    def guest(self, index):
        status, headers, raw = self.request('POST', '/api/alpha/session', data={'claim_code': self.claims[index]})
        self.assertEqual(status, 201, raw)
        self.assertEqual(json.loads(raw)['mode'], 'TEST')
        self.assertIn('HttpOnly', headers['Set-Cookie'])
        self.assertIn('SameSite=Strict', headers['Set-Cookie'])
        return headers['Set-Cookie'].split(';', 1)[0]

    def prepare(self, cookie, request_id):
        status, _, raw = self.request('POST', ROOT, cookie=cookie, data={
            'goal': 'Find the value in the enrolled workspace.', 'request_id': request_id})
        self.assertEqual(status, 201, raw)
        return json.loads(raw)

    def await_result(self, cookie, path):
        until = time.monotonic() + 10
        while time.monotonic() < until:
            status, _, raw = self.request('GET', path, cookie=cookie)
            self.assertEqual(status, 200, raw)
            view = json.loads(raw)
            if view['status'] in {'COMPLETED', 'BLOCKED', 'FAILED', 'HELD', 'STOPPED'}:
                return view
            time.sleep(.025)
        self.fail('Alpha mission did not reach a terminal state')

    def test_scoped_idempotency_reads_and_artifact_bytes(self):
        def planner(packet):
            observations = json.loads(packet['knowledge_evidence'])['observations']
            if not observations:
                return decision('read_file', 'value.txt')
            first = observations[0]
            return decision('complete', answer=json.loads(first['data'])['content'], receipts=[first['receipt']])

        self.start_server(planner)
        self.assertEqual(self.request('GET', '/api/alpha/status')[0], 401)
        a, b = [self.guest(index) for index in range(2)]
        request_id = secrets.token_hex(16)
        first, second = [self.prepare(cookie, request_id) for cookie in (a, b)]
        self.assertNotEqual(first['run_id'], second['run_id'])
        self.assertEqual(self.prepare(a, request_id), first)
        self.assertNotIn('nonce', first)
        self.assertNotIn('goal', first)
        path = ROOT + '/' + first['run_id']
        for suffix in ('', '/events?after=0', '/artifacts', '/artifacts/read-evidence'):
            self.assertEqual(self.request('GET', path + suffix, cookie=b)[0], 404)
        self.assertEqual(self.request('POST', path + '/stop', cookie=b, data={})[0], 404)
        self.assertEqual(self.request('GET', '/api/session', cookie=a)[0], 401)
        for plan, cookie, value in zip((first, second), (a, b), self.values):
            path = ROOT + '/' + plan['run_id']
            approval = {'review_digest': plan['review_digest']}
            self.assertEqual(self.request('POST', path + '/start', cookie=cookie, data=approval)[0], 202)
            result = self.await_result(cookie, path)
            self.assertEqual((result['status'], result['answer']), ('COMPLETED', value))
            self.assertEqual(set(result['observations'][0]), {'operation', 'outcome', 'receipt'})
            self.assertEqual(self.request('POST', path + '/start', cookie=cookie, data=approval)[0], 409)
            _, _, index = self.request('GET', path + '/artifacts', cookie=cookie)
            meta, = json.loads(index)['artifacts']
            status, headers, data = self.request('GET', path + '/artifacts/read-evidence?download=1',
                                                 cookie=cookie)
            self.assertEqual(status, 200)
            self.assertIn('attachment', headers['Content-Disposition'])
            self.assertEqual(meta['sha256'], hashlib.sha256(data).hexdigest())
            self.assertEqual(meta['size_bytes'], len(data))

            run = self.question.agent._sessions[plan['run_id']]
            original = run.manifest
            run.manifest = {**original, 'terminal_hash': '0' * 64}
            status, _, raw = self.request('GET', path + '/artifacts/read-evidence', cookie=cookie)
            self.assertEqual((status, json.loads(raw)['error']), (400, 'TRACE_INTEGRITY_FAILED'))
            run.manifest = original

    def test_origin_and_scope_deny_before_dispatch_and_stop_fences(self):
        self.start_server(lambda _: decision('read_file', 'owner.txt'))
        a = self.guest(0)
        plan = self.prepare(a, secrets.token_hex(16))
        path = ROOT + '/' + plan['run_id']
        approval = {'review_digest': plan['review_digest']}
        self.assertEqual(self.request('POST', path + '/start', cookie=a, data=approval,
                                      headers={'Origin': 'http://localhost:1'})[0], 403)
        self.assertEqual(self.request('POST', path + '/start', cookie=a, data=approval,
                                      headers={'Forwarded': 'proto=https'})[0], 403)
        self.assertEqual(self.question._fixture.requests, [])
        self.assertEqual(self.request('POST', path + '/start', cookie=a, data=approval)[0], 202)
        failed = self.await_result(a, path)
        self.assertEqual((failed['status'], failed['observations']), ('BLOCKED', []))
        self.question.agent._thread.join(2)
        self.question._fixture.entered.clear()
        self.question._fixture.faults[6] = 'delay'
        second = self.prepare(a, secrets.token_hex(16))
        path = ROOT + '/' + second['run_id']
        approval = {'review_digest': second['review_digest']}
        self.assertEqual(self.request('POST', path + '/start', cookie=a, data=approval)[0], 202)
        self.assertTrue(self.question._fixture.entered.wait(2))
        status, _, raw = self.request('POST', path + '/stop', cookie=a, data={})
        self.assertEqual((status, json.loads(raw)['status']), (200, 'STOPPED'))
        self.question._fixture.release.set()
        self.question.agent._thread.join(2)
        self.assertEqual(len(self.question._fixture.requests), 6)

    def test_readiness_uses_admission_latch(self):
        self.start_server(lambda _: decision('insufficient_evidence'))
        self.assertEqual(self.question._fixture.remaining_requests(), 320)
        self.assertEqual(self.request('GET', '/readyz')[0], 200)
        with patch.object(self.question._fixture, 'remaining_requests', return_value=19):
            self.assertEqual(self.request('GET', '/readyz')[0], 503)
            self.assertEqual(self.request('GET', '/healthz')[0], 200)
        with patch.object(self.question.alpha, 'start_budget_ready', return_value=False):
            self.assertEqual(self.request('GET', '/readyz')[0], 503)
            self.assertEqual(self.request('GET', '/healthz')[0], 200)
        self.question.agent._evidence_held = True
        self.assertEqual(self.request('GET', '/readyz')[0], 503)
        self.assertEqual(self.request('GET', '/healthz')[0], 200)

    def test_guest_cost_reservation_fences_start_before_provider_dispatch(self):
        self.start_server(lambda _: decision('insufficient_evidence'))
        cookie = self.guest(0)
        plan = self.prepare(cookie, secrets.token_hex(16))
        path = ROOT + '/' + plan['run_id']
        approval = {'review_digest': plan['review_digest']}
        invalid = {'review_digest': '0' * 64}
        self.assertEqual(self.request('POST', path + '/start', cookie=cookie, data=invalid)[0], 409)
        with patch.object(self.question.alpha, 'reserve_start', side_effect=ExactCallError('ALPHA_BUDGET_EXHAUSTED')) as reserve:
            status, _, raw = self.request('POST', path + '/start', cookie=cookie, data=approval)
            self.assertEqual((status, json.loads(raw)['error']), (429, 'ALPHA_BUDGET_EXHAUSTED'))
            reserve.assert_called_once()
            self.assertEqual(reserve.call_args.kwargs, {
                'run_id': plan['run_id'], 'review_digest': plan['review_digest'], 'generation_requests': 20,
                'input_tokens': 327680, 'output_tokens': 10240, 'execution_seconds': 180, 'upper_bound_usd': '0',
            })
        self.assertEqual(self.question._fixture.requests, [])
        status, _, raw = self.request('GET', path, cookie=cookie)
        self.assertEqual((status, json.loads(raw)['status']), (200, 'AWAITING_APPROVAL'))
        self.assertEqual(self.request('POST', path + '/stop', cookie=cookie, data={})[0], 200)

    def test_guest_proposal_exhaustion_fences_trace_allocation(self):
        self.start_server(lambda _: decision('insufficient_evidence'))
        cookie = self.guest(0)
        for _ in range(8):
            self.prepare(cookie, secrets.token_hex(16))
        status, _, raw = self.request('POST', ROOT, cookie=cookie, data={
            'goal': 'Find the value in the enrolled workspace.', 'request_id': secrets.token_hex(16),
        })
        self.assertEqual((status, json.loads(raw)['error']), (429, 'ALPHA_BUDGET_EXHAUSTED'))
        self.assertEqual(len(self.question.agent.trace.run_ids()), 8)
        self.assertEqual(self.question._fixture.requests, [])
