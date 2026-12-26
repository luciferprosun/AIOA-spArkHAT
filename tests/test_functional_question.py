"""Functional question acceptance in private disposable Core state."""

import base64
from datetime import datetime, timezone
from decimal import Decimal
import http.client
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import unittest
from unittest.mock import patch

from critical_loop.policy import CostPolicy, INPUT_BOUND_POLICY
from critical_loop.review import canonical_sha256
from providers import openrouter_catalog as catalog
from providers.config import FREE_READ_MODEL
from providers.exact import ExactCallError
from webapp import WebRuntimeService, make_server

from runtime.core_admission import AdmissionError, Capability
from runtime.mission.question import QUESTION_LIMITS, QUESTION_MODEL, QuestionMission


class FunctionalQuestionTests(unittest.TestCase):
    def setUp(self):
        private_dir = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(private_dir)
        password = secrets.token_hex(32)
        self.private_file('operator.env', f'AIOA_QUESTION_TOKEN={password}')
        self.auth = 'Basic ' + base64.b64encode(f'operator:{password}'.encode()).decode()

    def private_file(self, name, value):
        fd = os.open(self.root / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(value + '\n')

    def start_server(self, *, policy=None, private_chat_readiness=False, owner_model_control=False):
        question = QuestionMission(self.root, fixture=policy is None, cost_policy=policy,
                                   private_chat_readiness=private_chat_readiness,
                                   openrouter_catalog=owner_model_control, owner_model_control=owner_model_control)
        self.addCleanup(question.close)
        server = self.enterContext(make_server('127.0.0.1', 0, WebRuntimeService(question=question)))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self.port = server.server_port
        self.question = question
        self.fixture = question._fixture

    def request(self, method, path, *, token=None, body=None, authenticated=True, headers=None):
        request_headers = {'Content-Type': 'application/json', **(headers or {})}
        if authenticated:
            request_headers['Authorization'] = self.auth
        if token is not None:
            request_headers['X-AIOA-Session-Token'] = token
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            connection.request(method, path, body=json.dumps(body) if body is not None else None,
                               headers=request_headers)
            reply = connection.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            connection.close()

    def session(self):
        status, response = self.request('GET', '/api/session')
        self.assertEqual(status, 200)
        self.assertTrue(response['question_profile'])
        return response['token']

    def plan(self, token, prompt):
        code, result = self.request('POST', '/api/chat', token=token, body={'prompt': prompt, 'mode': 'cpl'})
        self.assertEqual(code, 201, result)
        self.assertEqual(result['review_status'], 'AWAITING_ONE_USE_APPROVAL')
        return result['cpl']

    def approve(self, token, plan):
        return self.request('POST', '/api/cpl/start', token=token, body={
            name: plan[name] for name in ('run_id', 'plan_hash', 'nonce')
        })

    def owner_model_intent(self, token, *, paid=False, upstream='alibaba'):
        def row(model, price):
            return {
                'id': model, 'name': model, 'context_length': 65536,
                'architecture': {'input_modalities': ['text'], 'output_modalities': ['text']},
                'supported_parameters': ['response_format'], 'pricing': {'prompt': price, 'completion': '0'},
            }

        payload = {'data': [row(FREE_READ_MODEL, '0'), row('fixture/other:free', '0'), row('fixture/paid', '0.1')]}
        replies = [{'data': {'is_free_tier': False, 'usage': 0, 'limit': None}}, payload]
        paths = [catalog.KEY_PATH, catalog.MODELS_PATH]
        if paid:
            model = row(catalog.PAID_QUESTION_MODEL, '0.00000006')
            model['pricing']['completion'] = '0.00000036'
            payload['data'].append(model)
            route = {'tag': upstream, 'provider_name': 'Alibaba', 'context_length': 65536,
                     'max_completion_tokens': 4096,
                     'supported_parameters': ['max_tokens', 'reasoning', 'response_format'],
                     'pricing': {**model['pricing'], 'input_cache_write': '0.000000075'}}
            replies.append({'data': {'id': catalog.PAID_QUESTION_MODEL, 'endpoints': [route]}})
            paths.append(catalog.PAID_QUESTION_ENDPOINTS_PATH)
        with patch('providers.openrouter_catalog._read_json', side_effect=replies) as request:
            with patch('providers.config.read_openrouter_api_key', return_value='sk-or-v1-' + '1' * 64):
                code, snapshot = self.request('GET', catalog.REFRESH_PATH, token=token,
                                              headers={'X-AIOA-Intent': catalog.REFRESH_INTENT})
        self.assertEqual((code, snapshot['status']), (200, 'CATALOG_AVAILABLE'))
        self.assertEqual([call.args[0] for call in request.call_args_list], paths)
        return {'prompt': 'How can I verify a claim?', 'mode': 'cpl', 'model_selection': {
            'primary': catalog.PAID_QUESTION_MODEL if paid else FREE_READ_MODEL,
            'critics': [None] * 3 if paid else [None, FREE_READ_MODEL, None],
            'catalog_retrieved_at': snapshot['retrieved_at'],
        }}

    def test_owner_model_plan_binds_all_four_roles_and_starts_only_after_one_use_approval(self):
        self.start_server(owner_model_control=True)
        token = self.session()
        code, status = self.request('GET', '/api/status', token=token)
        self.assertEqual(code, 200)
        self.assertEqual(status['owner_model_control']['live_status'], 'HELD')
        self.assertIs(status['critical_loop']['live_enabled'], False)
        intent = self.owner_model_intent(token)
        code, response = self.request('POST', '/api/chat', token=token, body=intent)
        self.assertEqual(code, 201, response)
        planned = response['cpl']
        plan = planned['plan']
        binding = json.loads(plan['evidence'])['owner_model_test_binding']
        self.assertEqual(plan['models'], [FREE_READ_MODEL] * 4)
        self.assertEqual(binding['models'], plan['models'])
        self.assertEqual(binding['upstream'], status['owner_model_control']['test_upstream'])
        self.assertEqual(plan['provider_connection_id'], 'openrouter')
        self.assertEqual(plan['scope'], 'TEST')
        self.assertEqual(plan['cost']['upper_bound_usd'], '0')
        self.assertEqual(plan['limits'], QUESTION_LIMITS.to_dict())
        self.assertEqual(self.approve(self.session(), planned)[0], 404)
        self.assertEqual(self.approve(token, {**planned, 'plan_hash': '0' * 64})[0], 400)
        self.assertEqual(self.fixture.requests, [])
        self.assertEqual(self.approve(token, planned)[0], 202)
        result = self.question.loop.wait(planned['run_id'], timeout=5)
        self.assertEqual(result['execution_status'], 'COMPLETED', result['error'])
        self.assertEqual(result['transport'], 'LOCAL_HTTP_FIXTURE')
        self.assertEqual(result['authority'], 'ADVISORY_ONLY')
        self.assertEqual([request['model'] for request in self.fixture.requests], [FREE_READ_MODEL] * 5)
        self.assertTrue(self.request('GET', '/api/cpl/runs/' + planned['run_id'] + '/trace', token=token)[1]['ok'])
        self.assertEqual(self.approve(token, planned)[0], 409)

    def test_owner_model_paid_unknown_unenrolled_and_catalog_drift_are_held_before_dispatch(self):
        self.start_server(owner_model_control=True)
        token = self.session()
        intent = self.owner_model_intent(token)
        for critic, reason in [('fixture/paid', 'OWNER_MODEL_COST_HELD'),
                               ('fixture/other:free', 'OWNER_MODEL_UPSTREAM_NOT_ENROLLED'),
                               ('fixture/missing', 'OWNER_MODEL_EXACT_ID_REQUIRED')]:
            with self.subTest(critic=critic):
                payload = {**intent, 'model_selection': {**intent['model_selection'], 'critics': [None, critic, None]}}
                code, response = self.request('POST', '/api/chat', token=token, body=payload)
                self.assertEqual((code, response['error']), (400, reason))
        code, response = self.request('POST', '/api/chat', token=token, body=intent)
        self.assertEqual(code, 201, response)
        planned = response['cpl']
        code, response = self.request('POST', '/api/chat', token=token, body=intent)
        self.assertEqual(code, 201, response)
        code, denial = self.approve(token, planned)
        self.assertEqual((code, denial['error']), (400, 'OWNER_MODEL_PLAN_SUPERSEDED'))
        self.owner_model_intent(token)  # A newer catalog invalidates the plan before start.
        code, denial = self.approve(token, response['cpl'])
        self.assertEqual((code, denial['error']), (400, 'OWNER_MODEL_CATALOG_REFRESH_REQUIRED'))
        self.assertEqual(self.fixture.requests, [])

    def test_owner_model_control_requires_the_catalog_fixture_profile(self):
        for options in ({'fixture': False, 'openrouter_catalog': True}, {'fixture': True}):
            with self.subTest(options=options), self.assertRaisesRegex(
                    ExactCallError, 'OWNER_MODEL_CONTROL_TEST_REQUIRED'):
                QuestionMission(self.root, owner_model_control=True, **options)

    def test_paid_qwen_exact_route_and_all_five_stages_are_local_test_only(self):
        self.start_server(owner_model_control=True)
        token = self.session()
        intent = self.owner_model_intent(token, paid=True)
        code, result = self.request('POST', '/api/chat', token=token, body=intent)
        self.assertEqual(code, 201, result)
        planned = result['cpl']
        plan = planned['plan']
        binding = json.loads(plan['evidence'])['owner_model_test_binding']
        quote = binding['paid_review']
        self.assertEqual(plan['models'], [catalog.PAID_QUESTION_MODEL] * 4)
        self.assertEqual(binding['role_upstreams'], ['alibaba'] * 4)
        self.assertEqual(quote['proposed_provider_filter']['only'], ['alibaba'])
        self.assertIs(quote['proposed_provider_filter']['allow_fallbacks'], False)
        self.assertEqual(quote['requests_on_paid_route'], 5)
        self.assertEqual(Decimal(quote['published_rate_estimate_usd']), Decimal('0.0070656'))
        self.assertIsNone(quote['verified_live_cost_ceiling_usd'])
        self.assertIs(quote['dispatch_allowed'], False)
        self.assertEqual(quote['key_budget'], 'NO_LIMIT_REPORTED')
        self.assertEqual(plan['cost']['upper_bound_usd'], '0')
        self.assertEqual(self.fixture.requests, [])
        with patch('http.client.HTTPSConnection', side_effect=AssertionError('TEST must never open provider HTTPS')):
            self.assertEqual(self.approve(token, planned)[0], 202)
            completed = self.question.loop.wait(planned['run_id'], timeout=5)
        self.assertEqual(completed['execution_status'], 'COMPLETED', completed['error'])
        self.assertEqual(completed['transport'], 'LOCAL_HTTP_FIXTURE')
        self.assertEqual([row['model'] for row in self.fixture.requests], [catalog.PAID_QUESTION_MODEL] * 5)
        self.assertTrue(self.request('GET', '/api/cpl/runs/' + planned['run_id'] + '/trace', token=token)[1]['ok'])
        self.assertEqual(self.approve(token, planned)[0], 409)

    def test_paid_qwen_cannot_fallback_or_start_against_different_endpoint_pricing(self):
        self.start_server(owner_model_control=True)
        token = self.session()
        intent = self.owner_model_intent(token, paid=True, upstream='primeintellect/fp8')
        code, denial = self.request('POST', '/api/chat', token=token, body=intent)
        self.assertEqual((code, denial['error']), (400, 'OWNER_PAID_ROUTE_HELD'))
        intent = self.owner_model_intent(token, paid=True)
        intent['model_selection']['critics'][1] = FREE_READ_MODEL
        code, result = self.request('POST', '/api/chat', token=token, body=intent)
        self.assertEqual(code, 201, result)
        planned = result['cpl']
        binding = json.loads(planned['plan']['evidence'])['owner_model_test_binding']
        self.assertEqual(binding['role_upstreams'], ['alibaba', 'alibaba', 'liquid', 'alibaba'])
        self.assertEqual(binding['paid_review']['requests_on_paid_route'], 4)
        self.question.loop.manager._openrouter_catalog['paid_question_route']['pricing_usd']['prompt'] = '0.00000009'
        code, denial = self.approve(token, planned)
        self.assertEqual((code, denial['error']), (400, 'OWNER_MODEL_PLAN_BINDING_CHANGED'))
        self.assertEqual(self.fixture.requests, [])

    def test_owner_knowledge_and_verified_session_memory_share_one_cpl_plan(self):
        self.start_server(owner_model_control=True)
        first, second = self.session(), self.session()
        self.assertEqual(self.request('GET', '/api/review/scenario', token=first, authenticated=False)[0], 401)
        self.assertEqual(self.request('GET', '/api/review/scenario')[0], 403)
        code, registry = self.request('GET', '/api/review/scenario', token=first)
        self.assertEqual(code, 200)
        intent = self.owner_model_intent(first, paid=True)
        prior_question = 'Our private TEST reference label is RiverBlue.'
        code, response = self.request('POST', '/api/chat', token=first, body={**intent, 'prompt': prior_question})
        self.assertEqual(code, 201, response)
        prior = response['cpl']
        self.assertEqual(self.approve(first, prior)[0], 202)
        original = self.question.loop.wait(prior['run_id'], timeout=5)
        self.assertEqual(original['execution_status'], 'COMPLETED', original['error'])

        scenario = {**intent, 'knowledge_profile': 'german-law'}
        for token in (first, second):
            code, response = self.request('POST', '/api/chat', token=token, body=scenario)
            self.assertEqual(code, 201, response)
            context = json.loads(response['cpl']['plan']['evidence'])
            self.assertEqual(context['knowledge']['source_sha256'], canonical_sha256(registry['evidence']))
            self.assertEqual(context['knowledge']['sources'], registry['evidence'])
            self.assertEqual(context['knowledge']['as_of_date'], registry['as_of_date'])
            self.assertEqual(context['hat']['name'], 'research')
            self.assertEqual(context['scope'], 'SESSION_ADVISORY_ONLY')
            if token == first:
                self.assertEqual(context['previous_exchange']['question'], prior_question)
                self.assertEqual(context['previous_exchange']['terminal_hash'], original['evidence_chain']['terminal_hash'])
                planned = response['cpl']
            else:
                self.assertNotIn('previous_exchange', context)
        self.assertEqual(self.approve(second, planned)[0], 404)
        self.assertEqual(self.approve(first, planned)[0], 202)
        completed = self.question.loop.wait(planned['run_id'], timeout=5)
        self.assertEqual(completed['execution_status'], 'COMPLETED', completed['error'])
        prompt = json.loads(self.fixture.requests[5]['messages'][-1]['content'])
        self.assertEqual(json.loads(prompt['evidence']), json.loads(planned['plan']['evidence']))
        self.assertEqual(completed['knowledge_promotion'], 'DISABLED')
        self.assertTrue(self.request('GET', '/api/cpl/runs/' + planned['run_id'] + '/trace', token=first)[1]['ok'])

    def test_owner_knowledge_rejects_unscoped_source_bytes_and_memory_effects(self):
        self.start_server(owner_model_control=True)
        token = self.session()
        intent = self.owner_model_intent(token, paid=True)
        code, denial = self.request('POST', '/api/chat', token=token, body={**intent, 'knowledge_profile': 'arbitrary'})
        self.assertEqual((code, denial['error']), (400, 'OWNER_KNOWLEDGE_PROFILE_INVALID'))
        code, denial = self.request('POST', '/api/chat', token=token, body={
            **intent, 'knowledge_profile': 'german-law', 'evidence': 'A client-supplied legal record',
        })
        self.assertEqual((code, denial['error']), (400, 'QUESTION_ADVISORY_ONLY'))
        for operation in ('read', 'propose', 'decision', 'commit', 'activate'):
            with self.subTest(operation=operation):
                self.assertEqual(self.request('POST', f'/api/memory-patch/{operation}', token=token, body={})[0], 403)
        code, response = self.request('POST', '/api/chat', token=token, body={**intent, 'knowledge_profile': 'german-law'})
        self.assertEqual(code, 201, response)
        registry = self.request('GET', '/api/review/scenario', token=token)[1]
        registry['evidence'][0]['fact'] = 'Changed registry fixture'
        with patch('runtime.mission.question.bundled_scenario', return_value=registry):
            code, denial = self.approve(token, response['cpl'])
        self.assertEqual((code, denial['error']), (400, 'OWNER_KNOWLEDGE_BINDING_CHANGED'))
        self.assertEqual(self.fixture.requests, [])

    def test_readiness_only_cannot_dispatch_with_a_bound_credential_or_marker(self):
        self.private_file('provider.env', 'OPENROUTER_API_KEY=synthetic-fixture\nAIOA_OPENROUTER_ZERO_COST_SCOPE=VERIFIED')
        with patch('runtime.mission.question.read_openrouter_api_key', return_value='synthetic-fixture'):
            self.start_server(private_chat_readiness=True)
            code, session = self.request('GET', '/api/session')
            self.assertEqual(code, 200)
            self.assertIs(session['private_chat_readiness'], True)
            token = session['token']
            self.assertEqual(self.request('GET', '/api/status', authenticated=False, token=token)[0], 401)
            self.assertEqual(self.request('GET', '/api/status')[0], 403)
            code, result = self.request('GET', '/api/status', token=token)
            self.assertEqual(code, 200)
            self.assertEqual(result['model'], 'fixture/synthetic')
            self.assertIs(result['critical_loop']['live_enabled'], False)
            ready = result['private_chat_readiness']
            self.assertEqual(ready['model'], FREE_READ_MODEL)
            self.assertEqual(ready['credential_status'], 'CREDENTIAL_BOUND')
            self.assertEqual(ready['planned_questions'], 1)
            self.assertEqual(ready['planned_cpl_calls'], 5)
            self.assertEqual(ready['limits'], QUESTION_LIMITS.to_dict())
            self.assertEqual(ready['target_cost_usd'], '0.00')
            self.assertIsNone(ready['verified_upper_bound_usd'])
            self.assertIs(ready['dispatch_allowed'], False)
            for name in ('status', 'cost_policy_status', 'owner_review_status', 'final_dispatch_status'):
                self.assertEqual(ready[name], 'HELD')
            self.assertNotIn('synthetic-fixture', json.dumps(result))
            for path, body in (
                    ('/api/chat', {'prompt': 'Fixture prior to approval', 'mode': 'cpl'}),
                    ('/api/cpl/start', {'run_id': 'cpl-' + '0' * 32, 'plan_hash': '0' * 64, 'nonce': 'forged'}),
                    ('/api/cpl/cancel', {'run_id': 'cpl-' + '0' * 32}),
                    ('/api/agent/missions', {'goal': 'Fixture', 'request_id': '0' * 32})):
                with self.subTest(path=path):
                    code, response = self.request('POST', path, token=token, body=body)
                    self.assertEqual((code, response['error']), (403, 'PRIVATE_CHAT_READINESS_ONLY'))
            with self.assertRaisesRegex(ExactCallError, 'PRIVATE_CHAT_READINESS_ONLY'):
                self.question.request(token, 'POST', '/api/chat', {'prompt': 'Fixture', 'mode': 'cpl'})
            with self.assertRaises(AdmissionError):
                self.question.core.local_operator(Capability.OWNER_APPROVAL)
            self.assertEqual(self.question.loop.status()['run_ids'], [])
            self.assertEqual(self.fixture.requests, [])

    def test_readiness_only_reports_an_unbound_credential_as_held(self):
        with patch('runtime.mission.question.read_openrouter_api_key',
                   side_effect=ExactCallError('OPENROUTER_CREDENTIAL_MISMATCH')):
            self.start_server(private_chat_readiness=True)
            code, result = self.request('GET', '/api/status', token=self.session())
            self.assertEqual(code, 200)
            ready = result['private_chat_readiness']
            self.assertEqual(ready['credential_status'], 'HELD')
            self.assertEqual(ready['reason'], 'CREDENTIAL_BINDING_REQUIRED')
            self.assertIs(ready['dispatch_allowed'], False)
            self.assertEqual(self.fixture.requests, [])

    def test_readiness_only_refuses_live_or_catalog_composition(self):
        for options in ({'fixture': False}, {'fixture': True, 'openrouter_catalog': True}):
            with self.subTest(options=options), self.assertRaisesRegex(
                    ExactCallError, 'PRIVATE_CHAT_READINESS_TEST_REQUIRED'):
                QuestionMission(self.root, private_chat_readiness=True, **options)

    def test_entered_question_cpl_approval_evidence_and_no_repeat_in_test_scope(self):
        self.start_server()
        token = self.session()
        prompt = 'What does evidence integrity establish?'
        plan = self.plan(token, prompt)
        self.assertEqual(self.fixture.requests, [])
        self.assertEqual(plan['plan']['scope'], 'TEST')
        self.assertEqual(json.loads(plan['plan']['evidence'])['hat']['name'], 'research')
        code, _ = self.approve(token, {**plan, 'plan_hash': '0' * 64})
        self.assertEqual(code, 400)
        self.assertEqual(self.fixture.requests, [])
        self.assertEqual(self.approve(token, plan)[0], 202)
        result = self.question.loop.wait(plan['run_id'], timeout=5)
        self.assertEqual(result['execution_status'], 'COMPLETED', result['error'])
        self.assertEqual(len(result['reviews']), 3)
        self.assertEqual(result['generation_requests'], 5)
        self.assertEqual(result['transport'], 'LOCAL_HTTP_FIXTURE')
        self.assertEqual(result['authority'], 'ADVISORY_ONLY')
        self.assertEqual(json.loads(self.fixture.requests[0]['messages'][-1]['content'])['prompt'], prompt)
        code, proof = self.request('GET', '/api/cpl/runs/' + plan['run_id'] + '/trace', token=token)
        self.assertEqual(code, 200)
        self.assertTrue(proof['ok'])
        self.assertEqual(self.approve(token, plan)[0], 409)
        self.assertEqual(len(self.fixture.requests), 5)

    def test_modular_document_link_requires_owner_and_cannot_reach_api(self):
        question = QuestionMission(self.root, modular='TEST')
        self.addCleanup(question.close)
        server = self.enterContext(make_server('127.0.0.1', 0, WebRuntimeService(question=question)))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self.port = server.server_port
        navigation = {
            'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Mode': 'navigate',
            'Sec-Fetch-Dest': 'document', 'Sec-Fetch-User': '?1', 'Referer': 'https://other.invalid/',
        }

        def request(method='GET', path='/', *, authorized=False, headers=navigation):
            connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
            try:
                fields = dict(headers)
                if authorized:
                    fields['Authorization'] = self.auth
                connection.request(method, path, headers=fields)
                response = connection.getresponse()
                response.read()
                return response.status, response.getheader('Content-Type'), response.getheader('WWW-Authenticate')
            finally:
                connection.close()

        status, _, challenge = request()
        self.assertEqual(status, 401)
        self.assertTrue(challenge.startswith('Basic '))
        status, content, challenge = request(authorized=True)
        self.assertEqual(status, 200)
        self.assertTrue(content.startswith('text/html'))
        self.assertIsNone(challenge)
        self.assertEqual({}, question._sessions)
        for method, path, fields in (
            ('GET', '/api/session', navigation), ('GET', '/?extra=1', navigation),
            ('GET', '//', navigation), ('GET', '/app.js', navigation),
            ('POST', '/api/mod/chat', navigation),
            ('GET', '/', {**navigation, 'Origin': 'https://other.invalid'}),
            ('GET', '/', {**navigation, 'Origin': f'http://127.0.0.1:{self.port}'}),
            ('GET', '/', {**navigation, 'Host': 'other.invalid'}),
            ('GET', '/', {**navigation, 'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Dest': 'empty'}),
            ('GET', '/', {**navigation, 'Sec-Fetch-Dest': 'iframe'}),
            ('GET', '/', {k: v for k, v in navigation.items() if k != 'Sec-Fetch-User'}),
            ('GET', '/', {**navigation, 'Forwarded': 'host=other.invalid'}),
        ):
            with self.subTest(method=method, path=path, headers=fields):
                self.assertEqual(request(method, path, authorized=True, headers=fields)[0], 403)

    def test_effect_paths_and_client_authority_are_denied(self):
        self.start_server()
        self.assertEqual(self.request('GET', '/api/session', authenticated=False)[0], 401)
        self.assertEqual(self.request('GET', '/api/session', headers={'X-Forwarded-Proto': 'https'})[0], 403)
        self.assertEqual(self.request('GET', '/api/session', headers={'Origin': 'https://other.invalid'})[0], 403)
        self.assertEqual(self.request('GET', '/api/status')[0], 403)
        token = self.session()
        for path in ('/api/agent/run', '/api/nonzero/runs', '/api/model', '/api/cpl/plan'):
            with self.subTest(path=path):
                self.assertEqual(self.request('POST', path, token=token, body={})[0], 403)
        for body in ({'prompt': '/tools', 'mode': 'cpl'}, {'prompt': 'test', 'mode': 'plain'},
                     {'prompt': 'test', 'mode': 'cpl', 'run_budget_usd': '1'},
                     {'prompt': '\ud800', 'mode': 'cpl'}):
            self.assertEqual(self.request('POST', '/api/chat', token=token, body=body)[0], 400)
        with self.assertRaises(AdmissionError):
            self.question.core.local_operator(Capability.COMMIT)
        self.assertIs(self.question.runtime._memory_patch_admission, self.question.core)
        self.assertIsNone(self.question.runtime.executor)
        self.assertEqual(self.fixture.requests, [])

    def test_memory_and_reads_are_scoped_to_the_originating_session(self):
        self.start_server()
        first, second = self.session(), self.session()
        secret_fixture_text = 'Remember that my example name is SignalOrange.'
        initial = self.plan(first, secret_fixture_text)
        self.assertEqual(self.approve(first, initial)[0], 202)
        completed = self.question.loop.wait(initial['run_id'], timeout=5)
        self.assertEqual(completed['execution_status'], 'COMPLETED', completed['error'])
        answer = self.plan(first, 'What was the name?')
        context = json.loads(answer['plan']['evidence'])
        self.assertEqual(context['previous_exchange']['question'], secret_fixture_text)
        self.assertEqual(context['previous_exchange']['terminal_hash'], completed['evidence_chain']['terminal_hash'])
        other = self.plan(second, 'What was the name?')
        self.assertNotIn('previous_exchange', json.loads(other['plan']['evidence']))
        self.assertNotIn(secret_fixture_text, json.dumps(other))
        denied = self.request('GET', '/api/cpl/runs/' + initial['run_id'], token=second)
        self.assertEqual(denied[0], 404)
        self.assertEqual(self.approve(second, answer)[0], 404)
        self.assertEqual(self.request('POST', '/api/cpl/cancel', token=second,
                                      body={'run_id': answer['run_id']})[0], 404)
        self.assertEqual(self.request('GET', '/api/cpl/status', token=second)[1]['run_ids'], [other['run_id']])

    def test_stop_active_request_keeps_single_attempt_and_rejects_reuse(self):
        self.start_server()
        self.fixture.faults[1] = 'delay'
        token = self.session()
        plan = self.plan(token, 'What does STOP mean?')
        self.assertEqual(self.approve(token, plan)[0], 202)
        self.assertTrue(self.fixture.entered.wait(2))
        code, cancelled = self.request('POST', '/api/cpl/cancel', token=token, body={'run_id': plan['run_id']})
        self.assertEqual(code, 200)
        self.assertEqual(cancelled['execution_status'], 'CANCELLED')
        self.fixture.release.set()
        final = self.question.loop.wait(plan['run_id'], timeout=5)
        self.assertIsNone(final['final_answer'])
        self.assertEqual(self.approve(token, plan)[0], 409)
        self.assertEqual(len(self.fixture.requests), 1)

    def test_live_binding_is_exact_and_failed_approval_remains_held_on_restart(self):
        self.private_file('provider.env', 'NEBIUS_API_KEY=non-network-test-credential')
        quote = {QUESTION_MODEL: {'input_usd_per_million': '0.10', 'output_usd_per_million': '0.30',
                                 'currency': 'USD', 'input_bound_policy': INPUT_BOUND_POLICY,
                                 'quoted_utc': datetime.now(timezone.utc).isoformat()}}
        policy = CostPolicy(True, '0.01', json.dumps(quote))
        transport = self.enterContext(patch('runtime.mission.question.NebiusProvider.generate_exact',
                                            autospec=True, side_effect=ExactCallError('TEST_FAULT_NO_POST')))
        self.start_server(policy=policy)
        token = self.session()
        plan = self.plan(token, 'Explain the difference between input price and budget.')
        self.assertEqual(plan['plan']['models'], [QUESTION_MODEL] * 4)
        self.assertEqual(Decimal(plan['plan']['cost']['upper_bound_usd']), Decimal('0.00896'))
        transport.assert_not_called()
        self.assertEqual(self.approve(token, plan)[0], 202)
        failed = self.question.loop.wait(plan['run_id'], timeout=5)
        self.assertEqual(failed['execution_status'], 'FAILED')
        transport.assert_called_once()
        adapter, request, *_ = transport.call_args.args
        self.assertEqual(adapter.base_url, 'https://api.tokenfactory.nebius.com/v1')
        self.assertEqual(request.requested_model, QUESTION_MODEL)
        self.question.close()
        self.start_server(policy=policy)
        new_token = self.session()
        self.assertEqual(self.approve(new_token, plan)[0], 404)
        next_plan = self.plan(new_token, 'An independent follow-up question.')
        status, held = self.approve(new_token, next_plan)
        self.assertEqual(status, 400)
        self.assertEqual(held['error'], 'QUESTION_PRIOR_RUN_HELD')
        transport.assert_called_once()


if __name__ == '__main__':
    unittest.main()
