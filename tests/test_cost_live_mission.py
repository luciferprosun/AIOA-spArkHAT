"""Offline tests of the exact opt-in provider reservation and readback boundary."""

from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from critical_loop.live_budget import (BASE_URL, MODEL, UPSTREAM, LiveMissionBudget, credential_binding,
                                       all_in_request_nano_usd)
from critical_loop.policy import CostPolicy, INPUT_BOUND_POLICY, Limits
from critical_loop.service import CriticalPromptLoopService
from providers import ProviderManager
from providers.exact import ExactCallError, _SettlementHTTPResponse, decode_response, exact_request_body
from providers.openai_compatible import OpenAICompatibleProvider
from runtime.mission.read_agent import CoreReadAgent


class LiveMissionCostTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.key = 'deliberately-fake-credential-offline'
        self.now = datetime.now(timezone.utc)
        self.budget = LiveMissionBudget(owner_evidence_sha256='1' * 64,
                                        credential_binding=credential_binding(self.key, '1' * 64),
                                        reviewed_utc=self.now.isoformat(),
                                        expires_utc=(self.now + timedelta(hours=1)).isoformat(), max_turns=2)
        self.adapter = OpenAICompatibleProvider(provider='openrouter', model=MODEL, base_url=BASE_URL,
                                                api_key=self.key)
        self.manager = ProviderManager(self.root, exact_adapter=self.adapter)
        quote = {MODEL: {'quoted_utc': self.now.isoformat(), 'currency': 'USD',
                        'input_usd_per_million': '0', 'output_usd_per_million': '0',
                        'input_bound_policy': INPUT_BOUND_POLICY}}
        self.policy = CostPolicy(True, '0', json.dumps(quote), zero_price_only=True)
        self.service = self._open(live_budget=self.budget)
        self.owner = self._bind(self.service)
        self.post = []
        self.get = []
        self.ack = {}
        self.invalid_readback = None
        self.readback_status = 200
        self.post_error = None
        self.post_entered = Event()
        self.post_release = None
        self.readback_entered = Event()
        self.readback_release = None
        self.run_id = None
        generation = patch.object(self.adapter, 'generate_exact', side_effect=self._generate)
        generation.start()
        self.addCleanup(generation.stop)
        readback = patch('critical_loop.live_budget.http.client.HTTPSConnection', side_effect=self._connect)
        readback.start()
        self.addCleanup(readback.stop)

    def _open(self, *, live_budget):
        service = CriticalPromptLoopService(self.manager, self.root / 'trace', cost_policy=self.policy,
                                            live_budget=live_budget)
        self.addCleanup(service.close)
        return service

    @staticmethod
    def _bind(service):
        # The test isolates the service contract. CoreReadAgent integration has
        # its own tests using the real Core admission and mission owner nonce.
        owner = object.__new__(CoreReadAgent)
        owner.loop = service
        service.bind_read_agent(owner)
        return owner

    def _plan(self, digest='2' * 64, **options):
        return self.service.plan_read_turn(self.owner, {'prompt': 'Observe a local test fixture.', **options},
                                           schema={'name': 'decision', 'schema': {'type': 'object'}},
                                           mission_digest=digest)

    def _execute(self, plan):
        self.run_id = plan['run_id']
        self.service.start_read_turn(self.owner, self.run_id, plan['plan_hash'], plan['nonce'])
        # A complete fixture turn performs several real PBKDF2 checks.
        return self.service.wait(self.run_id, 20)

    def _generate(self, request, cancel, deadline):
        cancel.check(deadline)
        self.assertEqual(request.free_openrouter_route, UPSTREAM)
        intent = self.service.trace.reopen(self.run_id)
        self.assertEqual(len(intent['live_provider_settlements']) if 'live_provider_settlements' in intent else 0,
                         len(intent['live_stage_requests']) - 1)
        self.assertEqual(intent['live_stage_requests'][-1]['request_sha256'],
                         hashlib.sha256(exact_request_body(request)).hexdigest())
        self.assertEqual(len(self.post), len(self.get))
        request_id = f'gen-offline-{len(self.post) + 1}'
        self.post.append(request_id)
        if self.post_release is not None:
            self.post_entered.set()
            self.assertTrue(self.post_release.wait(5))
        if self.post_error is not None:
            raise ExactCallError(self.post_error, safe_metadata={'request_id': request_id})
        stage = intent['execution_status']
        if stage.startswith('REVIEWING_'):
            content = json.dumps({'summary': 'Local transport test.', 'findings': [], 'uncertainty': [],
                                  'evidence_conflicts': []})
        elif stage == 'REVISING':
            content = '{}'
        else:
            content = 'Initial advisory fixture.'
        self.ack[request_id] = {'id': request_id, 'model': MODEL, 'provider_name': 'Liquid',
                                'api_type': 'completions', 'upstream_inference_cost': None,
                                'total_cost': 0, 'usage': 0.0, 'is_byok': False, 'cancelled': False,
                                'streamed': False, 'finish_reason': 'stop', 'native_tokens_prompt': 31,
                                'native_tokens_completion': 7, 'native_tokens_reasoning': 3,
                                'tokens_prompt': 30, 'tokens_completion': 10}
        reply = {'id': request_id, 'model': MODEL, 'provider': 'Liquid',
                 'choices': [{'message': {'content': content}, 'finish_reason': 'stop'}],
                 'usage': {'prompt_tokens': 30, 'completion_tokens': 10, 'total_tokens': 40, 'cost': 0}}
        return decode_response(json.dumps(reply).encode(), request)

    def _connect(self, host, *, timeout, context):
        self.assertEqual(host, 'openrouter.ai')
        self.assertGreater(timeout, 0)
        case = self

        class Reply:
            chunked = False
            status = case.readback_status

            def __init__(self, data):
                self.body = json.dumps({'data': data}).encode()

            def getheader(self, name):
                return str(len(self.body)) if name == 'Content-Length' else None

            def read(self, size):
                return self.body[:size]

        class Connection:
            sock = None

            def connect(self):
                pass

            def request(self, method, path, *, headers):
                self_id = parse_qs(urlsplit(path).query)['id'][0]
                case.assertEqual((method, urlsplit(path).path), ('GET', '/api/v1/generation'))
                case.assertEqual(headers['Authorization'], 'Bearer ' + case.key)
                saved = case.service.trace.reopen(case.run_id)
                case.assertEqual(saved['provider_results'][-1]['request_id'], self_id)
                case.get.append(self_id)
                data = case.ack[self_id]
                if case.invalid_readback:
                    data = {**data, **case.invalid_readback}
                self.reply = Reply(data)

            def getresponse(self):
                if case.readback_release is not None:
                    case.readback_entered.set()
                    case.assertTrue(case.readback_release.wait(5))
                return self.reply

            def close(self):
                pass

        return Connection()

    def test_all_in_amount_rounds_up_after_fixed_fee_and_tax(self):
        amount = all_in_request_nano_usd(input_tokens=32_768, output_tokens=1_024,
                                         input_nano_per_million=100_000_000,
                                         output_nano_per_million=400_000_000,
                                         fixed_nano=1_000, tax_bps=2300, rounding_nano=100)
        self.assertEqual(amount, 4_535_600)
        with self.assertRaisesRegex(ExactCallError, 'INVALID_ALL_IN_QUOTE'):
            all_in_request_nano_usd(input_tokens=1, output_tokens=True, input_nano_per_million=0,
                                    output_nano_per_million=0, fixed_nano=0, tax_bps=0, rounding_nano=1)

    def test_exact_budget_binds_aggregate_caps_and_rejects_stale_or_rebound_key(self):
        quote = self.service.live_quote_mission(self.owner, limits=Limits(), turns=2)
        self.assertEqual((quote['max_calls'], quote['max_total_input_units'], quote['max_total_output_tokens']),
                         (10, 327680, 7168))
        self.assertEqual(quote['reserved_nano_usd'], 0)
        self.assertNotIn(self.key, str(quote))
        with self.assertRaisesRegex(ExactCallError, 'RESERVATION_MISMATCH'):
            self.service.live_quote_mission(self.owner, limits=Limits(), turns=3)
        expired = replace(self.budget, reviewed_utc=(self.now - timedelta(hours=2)).isoformat(),
                          expires_utc=(self.now - timedelta(hours=1)).isoformat())
        with self.assertRaisesRegex(ExactCallError, 'BILLING_EVIDENCE_STALE'):
            expired.require_current()
        with self.assertRaisesRegex(ExactCallError, 'EXACT_PROVIDER_REQUIRED'):
            replace(self.budget, credential_binding='pbkdf2-sha256-v1:' + 'f' * 64).require_manager(self.manager)

    def test_key_binding_is_scoped_to_owner_evidence_and_has_no_legacy_fallback(self):
        same = credential_binding(self.key, self.budget.owner_evidence_sha256)
        other = credential_binding(self.key, '2' * 64)
        self.assertEqual(self.budget.credential_binding, same)
        self.assertNotEqual(same, other)
        with patch('critical_loop.live_budget.hashlib.pbkdf2_hmac', wraps=hashlib.pbkdf2_hmac) as derive:
            self.assertEqual(self.budget.require_manager(self.manager), self.key)
            with patch.object(self.adapter, 'api_key', 'different-fixture-key'):
                with self.assertRaisesRegex(ExactCallError, 'EXACT_PROVIDER_REQUIRED'):
                    self.budget.require_manager(self.manager)
            self.assertEqual(derive.call_count, 2)
        self.assertNotIn(same, repr(self.budget))
        self.assertNotIn('_verified_credential', asdict(self.budget))
        quote = self.budget.quote(limits=Limits(), turns=2)
        self.assertNotIn(same, str(quote))
        with self.assertRaisesRegex(ExactCallError, 'BILLING_EVIDENCE_REQUIRED'):
            replace(self.budget, credential_binding='a' * 64)
        with self.assertRaisesRegex(ExactCallError, 'EXACT_PROVIDER_REQUIRED'):
            replace(self.budget, owner_evidence_sha256='2' * 64).require_manager(self.manager)

    def test_mission_reserves_once_and_settles_before_each_next_generation(self):
        with self.assertRaisesRegex(ExactCallError, 'MISSION_GRANT_REQUIRED'):
            self.service.plan({'prompt': 'No Core mission.'})
        plan = self._plan()
        with self.assertRaisesRegex(ExactCallError, 'READ_MISSION_GRANT_REQUIRED'):
            self.service.start(plan['run_id'], plan['plan_hash'], plan['nonce'])
        first = self._execute(plan)
        self.assertEqual(first['execution_status'], 'COMPLETED', first['error'])
        self.assertIn('live_mission_reservation_sha256', first['approval'])
        settlement = self.service.settle_read_turn(self.owner, first['run_id'], '2' * 64)
        self.assertEqual(settlement['actual_cost_usd'], '0')
        self.assertEqual(len(settlement['settlement_sha256']), 64)
        with self.assertRaisesRegex(ExactCallError, 'SETTLEMENT_HELD'):
            self.service.settle_read_turn(self.owner, first['run_id'], '3' * 64)
        with self.assertRaisesRegex(ExactCallError, 'ENROLLMENT_CONSUMED'):
            self._plan('3' * 64)
        with self.assertRaisesRegex(ExactCallError, 'ENROLLMENT_CONSUMED'):
            self._plan(limits={'input_tokens': 32_000})
        second = self._execute(self._plan())
        self.assertEqual(second['execution_status'], 'COMPLETED', second['error'])
        self.assertEqual(second['plan']['live_mission']['turn'], 2)
        self.assertNotIn('live_mission_reservation_sha256', second['approval'])
        with self.assertRaisesRegex(ExactCallError, 'MISSION_TURN_LIMIT'):
            self._plan()
        self.assertEqual(self.post, self.get)
        self.assertEqual(len(self.post), 10)

    def test_missing_original_readback_holds_without_redispatch_after_restart(self):
        self.readback_status = 404
        plan = self._plan()
        result = self._execute(plan)
        self.assertEqual(result['execution_status'], 'FAILED')
        self.assertEqual(result['error'], 'CPL_LIVE_SETTLEMENT_HELD')
        self.assertEqual(result['provider_results'][0]['request_id'], 'gen-offline-1')
        self.assertEqual(self.post, self.get)
        self.assertEqual(len(self.post), 1)
        self.service.close()
        self.service = self._open(live_budget=self.budget)
        self.owner = self._bind(self.service)
        self.assertEqual(self.service.get(plan['run_id'])['provider_results'], result['provider_results'])
        with self.assertRaisesRegex(ExactCallError, 'ENROLLMENT_CONSUMED'):
            self._plan()
        self.service.close()
        self.service = self._open(live_budget=None)
        with self.assertRaisesRegex(ExactCallError, 'ENROLLMENT_REQUIRED'):
            self.service.plan({'prompt': 'Do not downgrade this original intent.'})
        self.assertEqual(len(self.post), 1)

    def test_readback_cannot_settle_different_or_charged_generation(self):
        self.invalid_readback = {'id': 'gen-foreign', 'total_cost': 0.001}
        result = self._execute(self._plan())
        self.assertEqual(result['error'], 'CPL_LIVE_SETTLEMENT_HELD')
        self.assertEqual(len(result['provider_results']), 1)
        self.assertEqual(len(result.get('live_provider_settlements', ())), 0)
        self.assertEqual(self.post, self.get)

    def test_reasoning_is_counted_with_output_in_readback_cap(self):
        self.invalid_readback = {'native_tokens_reasoning': 1024}
        result = self._execute(self._plan())
        self.assertEqual(result['error'], 'CPL_LIVE_SETTLEMENT_HELD')
        self.assertEqual(len(self.post), 1)

    def test_upstream_charge_cannot_settle_from_zero_total_cost_alone(self):
        self.invalid_readback = {'upstream_inference_cost': 0.00001}
        result = self._execute(self._plan())
        self.assertEqual(result['error'], 'CPL_LIVE_SETTLEMENT_HELD')
        self.assertEqual(self.post, self.get)
        self.assertEqual(len(self.post), 1)

    def test_stop_after_durable_ack_preserves_receipt_and_blocks_following_stage(self):
        self.readback_release = Event()
        self.addCleanup(self.readback_release.set)
        plan = self._plan()
        self.run_id = plan['run_id']
        self.service.start_read_turn(self.owner, self.run_id, plan['plan_hash'], plan['nonce'])
        self.assertTrue(self.readback_entered.wait(5))
        stopped = self.service.cancel(self.run_id)
        self.readback_release.set()
        self.assertEqual(stopped['execution_status'], 'CANCELLED')
        final = self.service.wait(self.run_id, 5)
        self.assertEqual(final['provider_results'][0]['request_id'], 'gen-offline-1')
        self.assertEqual(final['generation_requests'], 1)
        self.assertEqual(final.get('live_provider_settlements', []), [])
        with self.assertRaisesRegex(ExactCallError, 'PROVIDER_OUTCOME_HELD'):
            self._plan()

    def _stop_before_provider_returns(self, *, deadline=False):
        self.post_release = Event()
        self.addCleanup(self.post_release.set)
        plan = self._plan()
        self.run_id = plan['run_id']
        self.service.start_read_turn(self.owner, self.run_id, plan['plan_hash'], plan['nonce'])
        self.assertTrue(self.post_entered.wait(5))
        if deadline:
            self.service._expire_run(self.service._runs[self.run_id])
        else:
            self.service.cancel(self.run_id)
        terminal = self.service.get(self.run_id)
        self.assertNotIn('late_provider_ack', terminal)
        self.post_release.set()
        final = self.service.wait(self.run_id, 5)
        self.assertEqual((final['execution_status'], final['error']),
                         (terminal['execution_status'], terminal['error']))
        self.assertEqual(final['live_provider_status'], 'HELD_ORIGINAL_PROVIDER_OUTCOME')
        self.assertEqual(final['provider_results'], [])
        durable = self.service.trace.reopen(self.run_id, final['evidence_chain'])
        self.assertEqual(durable['late_provider_ack'], {
            'request_id': 'gen-offline-1', 'stage': 'DRAFTING', 'index': 0,
            'request_sha256': final['live_stage_requests'][0]['request_sha256'],
        })
        self.assertEqual(durable['execution_status'], terminal['execution_status'])
        self.assertEqual(self.post, ['gen-offline-1'])
        self.assertEqual(self.get, [])
        return final

    def test_stop_retains_late_ack_from_valid_generation_response(self):
        final = self._stop_before_provider_returns()
        self.assertEqual(final['execution_status'], 'CANCELLED')

    def test_deadline_retains_late_ack_from_provider_transport_error(self):
        self.post_error = 'MISSING_REPORTED_MODEL'
        final = self._stop_before_provider_returns(deadline=True)
        self.assertEqual(final['execution_status'], 'FAILED')
        self.assertEqual(final['error'], 'RUN_DEADLINE_EXCEEDED')

    def _run_wire_response(self, *, extra_declared_bytes=0, close_delimited=False):
        case = self
        methods = []
        raw = json.dumps({
            'id': 'gen-wire-offline', 'model': MODEL, 'provider': 'Liquid',
            'choices': [{'message': {'content': 'Fixture response.'}, 'finish_reason': 'stop'}],
            'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2, 'cost': 0},
        }).encode()

        class Reply:
            status = 200
            chunked = False
            closed = False

            def getheader(self, name):
                if name == 'Content-Length' and not close_delimited:
                    return str(len(raw) + extra_declared_bytes)
                return None

            def isclosed(self):
                return self.closed

            def read1(self, maximum):
                case.assertGreaterEqual(maximum, len(raw))
                case.service.cancel(case.run_id)
                self.closed = True
                return raw

        class Connection:
            sock = None

            def connect(self):
                pass

            def request(self, method, path, body=None, headers=None):
                methods.append(method)
                case.assertEqual((method, path), ('POST', '/api/v1/chat/completions'))
                case.assertIs(self.response_class, _SettlementHTTPResponse)

            def getresponse(self):
                return Reply()

            def close(self):
                pass

        generate = OpenAICompatibleProvider.generate_exact.__get__(self.adapter)
        with patch.object(self.adapter, 'generate_exact', wraps=generate), patch(
                'providers.exact.http.client.HTTPSConnection', return_value=Connection()):
            result = self._execute(self._plan())
        self.assertEqual(methods, ['POST'])
        self.assertEqual(result['provider_results'], [])
        self.assertEqual(result['live_provider_status'], 'HELD_ORIGINAL_PROVIDER_OUTCOME')
        return self.service.trace.reopen(result['run_id'], result['evidence_chain'])

    def test_wire_stop_after_complete_length_frame_retains_original_id(self):
        durable = self._run_wire_response()
        self.assertEqual(durable['execution_status'], 'CANCELLED')
        self.assertEqual(durable['late_provider_ack']['request_id'], 'gen-wire-offline')

    def test_wire_stop_after_truncated_length_frame_retains_no_id(self):
        durable = self._run_wire_response(extra_declared_bytes=1)
        self.assertEqual(durable['execution_status'], 'CANCELLED')
        self.assertNotIn('late_provider_ack', durable)

    def test_wire_close_delimited_response_retains_no_id(self):
        durable = self._run_wire_response(close_delimited=True)
        self.assertEqual(durable['execution_status'], 'FAILED')
        self.assertEqual(durable['error'], 'INCOMPLETE_HTTP_FRAMING')
        self.assertNotIn('request_id', durable['unresolved_live_generation']['provider_ack'])

    def test_uncertain_post_retains_only_safe_original_diagnostics(self):
        self.post_error = 'MISSING_REPORTED_MODEL'
        result = self._execute(self._plan())
        self.assertEqual(result['error'], self.post_error)
        self.assertEqual(result['unresolved_live_generation']['provider_ack'], {'request_id': 'gen-offline-1'})
        self.assertNotIn(self.key, str(result))
        self.assertEqual(len(self.post), 1)
        self.assertEqual(self.get, [])
