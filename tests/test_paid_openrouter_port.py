"""Paid CPL protocol checks with synthetic data and a durable inert Core sink."""

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
from runtime.memory_patch.persistence.ports import TransactionRunner
from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits as GovernorLimits
from nv03_support import DurableFactory

from critical_loop.policy import Limits
from critical_loop.review import SUPPORTED_ROLES, canonical_sha256
from critical_loop.service import SEQUENCE, CriticalPromptLoopService
from providers.config import FREE_READ_MODEL, LOCAL_FIXTURE_AUTH_MARKER, ProviderConfig, ProviderManager
from providers.exact import CancellationToken, ExactCallError, ExactRequest
from providers.messages import ChatMessage
from providers.openai_compatible import OpenAICompatibleProvider
from providers.openrouter_catalog import PAID_QUESTION_MODEL as MODEL, PAID_QUESTION_UPSTREAM as UPSTREAM


BASE = 'https://openrouter.ai/api/v1'
ENDPOINT = BASE + '/chat/completions'
RUN_ID = 'cpl-' + 'a' * 32
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
LIMITS = Limits(draft_tokens=512, critic_tokens=512, revision_tokens=512,
                input_tokens=16384, request_timeout_seconds=20, run_deadline_seconds=110)
MESSAGES = (ChatMessage('system', 'Respond with advisory text.'), ChatMessage('user', 'Synthetic question.'))
OBSERVED_PRICES = {'prompt': '0.00000006', 'completion': '0.00000036',
                   'input_cache_read': '0.000000003', 'input_cache_write': '0.000000075'}
EFFECTS = ('num_fetches', 'num_search_results', 'num_media_prompt', 'num_media_completion',
           'num_input_audio_prompt', 'native_tokens_completion_images')


class PaidOpenRouterPortTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(scratch)
        self.credentials = self.enterContext(patch('providers.config.read_openrouter_api_key',
                                                   side_effect=AssertionError('credential lookup')))
        self.https = self.enterContext(patch('http.client.HTTPSConnection',
                                             side_effect=AssertionError('real transport')))
        self.cancel = CancellationToken()
        self.deadline = time.monotonic() + 30

    def setup_candidate(self):
        from critical_loop import paid_budget as port

        self.port = port
        self.plan = {'run_id': RUN_ID, 'scope': 'LIVE', 'provider_connection_id': 'openrouter',
                     'models': [MODEL] * 4, 'upstream': UPSTREAM, 'endpoint': ENDPOINT,
                     'roles': list(SUPPORTED_ROLES), 'sequence': list(SEQUENCE),
                     'expected_generation_requests': 5, 'limits': LIMITS.to_dict(),
                     'prompt': 'Synthetic question.', 'evidence': '',
                     'expires_utc': (NOW + timedelta(minutes=5)).isoformat()}
        self.route = {'status': 'TARIFF_OBSERVED', 'model': MODEL, 'upstream': UPSTREAM,
                      'endpoint': ENDPOINT, 'source': BASE + f'/models/{MODEL}/endpoints',
                      'retrieved_at': NOW.isoformat(),
                      'context_length': 65536, 'max_completion_tokens': 4096,
                      'pricing_usd': dict(OBSERVED_PRICES)}
        self.binding = port.PaidChatBinding(
            source_sha256='1' * 64, session_sha256='2' * 64,
            plan_sha256=canonical_sha256(self.plan),
            credential_sha256=hashlib.sha256(b'synthetic-port-credential').hexdigest())
        self.review = port.PaidBillingReview(
            binding=self.binding, route_sha256=canonical_sha256(self.route),
            owner_evidence_sha256='3' * 64, budget_evidence_sha256='4' * 64,
            reviewed_utc=NOW.isoformat(), expires_utc=(NOW + timedelta(hours=1)).isoformat(),
            budget_expires_utc=(NOW + timedelta(days=1)).isoformat(),
            available_nano_usd=20_000_000, request_nano_usd=10_000, extra_nano_usd=7_000,
            tax_bps=500, rounding_nano_usd=100, enforced=port.REQUIRED_ENFORCEMENT)
        self.scope = OwnerScope('port-test', 'synthetic-owner', 'port-workspace', 'port-session')
        limits = GovernorLimits(20_000_000, 10)
        self.policy = GovernorPolicy(self.scope, 'offline-test-sink', limits, limits, limits)
        self.reopen_sink()
        self.governor.start_epoch(self.principal(Capability.MANAGE))

    def reopen_sink(self):
        self.core = CoreAdmission(LocalOwnerAssignment(self.scope, frozenset(Capability),
            frozenset({'test-only'}), frozenset({MODEL}), operator_approved=True), clock=lambda: NOW)
        self.addCleanup(self.core.close)
        factory = DurableFactory(self.root / 'inert-governor.json')
        runner = TransactionRunner(self.core, factory)
        self.addCleanup(runner.close)
        self.governor = CoreDualGovernor(self.core, runner, self.policy, clock=lambda: 100)

    def principal(self, capability=Capability.COMMIT):
        return self.core.local_operator(capability)

    def inputs(self, **overrides):
        return {'plan': self.plan, 'route': self.route, 'review': self.review,
                'binding': self.binding, 'history': self.governor.inspect(self.principal(Capability.READ)),
                'now': NOW, **overrides}

    def prepare(self, quote, stage=SEQUENCE[0], prior=(), messages=MESSAGES, **overrides):
        return self.port.prepare_paid_stage(quote, stage, messages, prior=prior, **self.inputs(**overrides))

    def dispatch_marker(self, call, quote):
        self.governor.reserve(self.principal(), call.reservation, quote.epoch)
        marker = self.governor.dispatch_commit(self.principal(), call.reservation.request_id, quote.epoch)
        self.assertTrue(marker['dispatch_now'])
        return marker['reservation']

    @staticmethod
    def replies(index=0, *, reasoning=4):
        generation_id = f'gen-synthetic-{index}'
        completion = {'id': generation_id, 'model': MODEL, 'provider': 'Alibaba',
                      'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'Advisory.'}}],
                      'usage': {'prompt_tokens': 17, 'completion_tokens': 11, 'total_tokens': 28,
                                'completion_tokens_details': {'reasoning_tokens': reasoning},
                                'is_byok': False, 'cost': 0.000005}}
        readback = {'id': generation_id, 'model': MODEL, 'provider_name': 'Alibaba', 'api_type': 'completions',
                    'finish_reason': 'stop', 'is_byok': False, 'streamed': False, 'cancelled': False,
                    'preset_id': None, 'router': None, 'tokens_prompt': 17, 'tokens_completion': 11,
                    'native_tokens_prompt': 17, 'native_tokens_completion': 11 - reasoning,
                    'native_tokens_reasoning': reasoning,
                    'upstream_inference_cost': 0.000003, 'total_cost': 0.000005, 'usage': 0.000005,
                    'upstream_id': None, 'app_id': None, 'cache_discount': None, 'native_tokens_cached': 0,
                    'service_tier': None, 'provider_responses': None, 'workspace_id': None,
                    'origin': 'fixture', 'data_region': 'global', 'external_user': None, 'web_search_engine': None,
                    'user_agent': None, 'http_referer': None, 'created_at': NOW.isoformat(),
                    'latency': 100, 'moderation_latency': None, 'generation_time': 80, 'native_finish_reason': 'stop',
                    **dict.fromkeys(EFFECTS, 0)}
        return completion, readback

    @staticmethod
    def encoded(value):
        return json.dumps(value).encode()

    def test_paid_identity_is_held_before_credentials_or_legacy_transport(self):
        # Exercise the legacy branch without invoking its host state constructor.
        manager = object.__new__(ProviderManager)
        manager._strict_coding = None
        manager.provider_chain = [ProviderConfig('openrouter', MODEL, True)]
        manager.fixture_base_url = None
        manager.current_model = 'openrouter/' + MODEL
        request = ExactRequest('openrouter', MODEL, MESSAGES, 512)
        callbacks = Mock()
        for kwargs in ({}, {'fixture_dispatch': (callbacks, callbacks)}, {'expected_fixture_base_url': BASE}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ExactCallError, 'PAID_HOST_AUTHORITY_REQUIRED'):
                manager.generate_exact(request, self.cancel, self.deadline, **kwargs)
        callbacks.assert_not_called()
        with self.assertRaisesRegex(ExactCallError, 'PAID_HOST_AUTHORITY_REQUIRED'):
            manager.generate_with_fallback('Legacy alternate must stay closed.')
        adapter = OpenAICompatibleProvider(provider='openrouter', api_key='synthetic-port-credential',
                                           model=MODEL, base_url=BASE)
        with self.assertRaisesRegex(ValueError, 'EXACT_ADAPTER_BINDING_DENIED'):
            ProviderManager(self.root, exact_adapter=adapter)
        with self.assertRaisesRegex(ExactCallError, 'PAID_HOST_AUTHORITY_REQUIRED'):
            adapter.generate_exact(request, self.cancel, self.deadline)
        free = ProviderManager(self.root, exact_adapter=OpenAICompatibleProvider(
            provider='openrouter', api_key='synthetic-port-credential', model=FREE_READ_MODEL, base_url=BASE))
        loop = CriticalPromptLoopService(free, self.root / 'traces')
        self.addCleanup(loop.close)
        with self.assertRaisesRegex(ExactCallError, 'PAID_HOST_AUTHORITY_REQUIRED'):
            loop.plan({'prompt': 'Synthetic question.', 'models': [MODEL] * 4})
        self.assertEqual(loop.status()['run_ids'], [])
        self.credentials.assert_not_called()
        self.https.assert_not_called()

    def test_exact_wire_and_conservative_quote(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        self.assertEqual(quote.request_nano_usd_by_stage, (2_585_500,) * 5)
        self.assertEqual(quote.reserved_nano_usd, 12_927_500)
        call = self.prepare(quote)
        self.assertEqual((call.post.method, call.post.url, call.post.timeout_seconds), ('POST', ENDPOINT, 20))
        body = json.loads(call.post.body)
        self.assertEqual(set(body), {'model', 'messages', 'temperature', 'stream', 'n', 'max_tokens', 'provider'})
        self.assertEqual(body['model'], MODEL)
        self.assertEqual(body['messages'], [{'role': m.role, 'content': m.content} for m in MESSAGES])
        self.assertIs(body['stream'], False)
        self.assertEqual((body['n'], body['max_tokens'], body['temperature']), (1, 512, 0))
        self.assertEqual(body['provider'], {'only': [UPSTREAM], 'allow_fallbacks': False, 'require_parameters': True,
                         'max_price': {'prompt': '0.06', 'completion': '0.36', 'request': '0.00001'}})
        self.assertEqual(call.post.max_response_bytes, LIMITS.response_bytes)
        self.assertEqual(call.reservation.money_nano, quote.request_nano_usd_by_stage[0])
        self.assertEqual(call.request.budget_reservation_id, call.reservation.request_id)
        self.assertEqual(call.request.trace_id, RUN_ID)
        self.assertNotEqual(call.reservation.request_digest,
                            self.prepare(quote, messages=(MESSAGES[0], ChatMessage('user', 'Changed.')))
                            .reservation.request_digest)

    def test_unverified_controls_fees_budget_and_changes_are_held(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        changed_models = {**self.plan, 'models': [MODEL] * 3 + ['fixture/other']}
        changed_plan = {**self.plan, 'prompt': 'Different question.'}
        changed_route = {**self.route, 'upstream': 'auto'}
        changed_price = deepcopy(self.route)
        changed_price['pricing_usd']['prompt'] = '0.00000007'
        for overrides in (
            {'plan': changed_models}, {'plan': changed_plan}, {'route': changed_route}, {'route': changed_price},
            {'binding': replace(self.binding, credential_sha256='5' * 64)},
            {'binding': replace(self.binding, session_sha256='5' * 64)},
            {'binding': replace(self.binding, source_sha256='5' * 64)},
            {'review': replace(self.review, enforced=())},
            {'review': None},
            {'review': replace(self.review, extra_nano_usd=None)},
            {'review': replace(self.review, available_nano_usd=12_927_499)},
            {'review': replace(self.review, budget_expires_utc=NOW.isoformat())},
            {'review': replace(self.review, tax_bps=0)},
            {'now': NOW + timedelta(hours=2)},
            {'history': None},
        ):
            with self.subTest(fields=tuple(overrides)), self.assertRaises(ExactCallError):
                self.prepare(quote, **overrides)
        for plan in (changed_models, {**self.plan, 'scope': 'TEST'},
                     {**self.plan, 'expected_generation_requests': 6},
                     {**self.plan, 'prior_provider_outcome': 'UNKNOWN'}):
            binding = replace(self.binding, plan_sha256=canonical_sha256(plan))
            review = replace(self.review, binding=binding)
            with self.subTest(plan=plan), self.assertRaises(ExactCallError):
                self.port.quote_paid_turn(**self.inputs(plan=plan, binding=binding, review=review))
        for route in (changed_route, {**self.route, 'endpoint': BASE},
                      {**self.route, 'retrieved_at': (NOW - timedelta(days=2)).isoformat()},
                      {**self.route, 'pricing_usd': {**self.route['pricing_usd'], 'hidden_fee': None}}):
            review = replace(self.review, route_sha256=canonical_sha256(route))
            with self.subTest(route=route), self.assertRaises(ExactCallError):
                self.port.quote_paid_turn(**self.inputs(route=route, review=review))
        self.https.assert_not_called()

    def test_five_sequential_stages_with_independent_readbacks_and_exact_reservations(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        prior = ()
        for index, stage in enumerate(SEQUENCE):
            call = self.prepare(quote, stage, prior)
            body = json.loads(call.post.body)
            self.assertEqual(body['model'], MODEL)
            self.assertEqual('response_format' in body, 1 <= index <= 3)
            record = self.dispatch_marker(call, quote)
            completion, readback = self.replies(index)
            if prior:
                duplicate = {**completion, 'id': prior[-1].generation_id}
                with self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
                    call.decode_completion(record, self.encoded(duplicate), self.cancel, self.deadline)
            transport = Mock(side_effect=(self.encoded(completion), self.encoded({'data': readback})))
            ack = call.decode_completion(record, transport(call.post), self.cancel, self.deadline)
            lookup = call.readback(ack)
            self.assertEqual((lookup.method, lookup.url, lookup.body),
                             ('GET', f'{BASE}/generation?id=gen-synthetic-{index}', None))
            self.assertLessEqual(lookup.timeout_seconds, 8)
            settlement = call.verify_settlement(record, ack, transport(lookup), self.cancel, self.deadline)
            self.assertEqual(settlement.cost_usd, '0.000005')
            self.assertEqual(settlement.reasoning_tokens, 4)
            self.assertEqual(transport.call_count, 2)
            self.governor.settle(self.principal(), call.reservation.request_id, quote.epoch, settlement.digest)
            prior += (settlement,)
        after = self.governor.inspect(self.principal(Capability.READ))
        self.assertEqual(after['exposure']['global']['money_nano'], quote.reserved_nano_usd)
        self.assertEqual({row['state'] for row in after['reservations'].values()}, {'COMMITTED'})
        with self.assertRaises(ExactCallError):
            self.prepare(quote)

    def test_negative_paid_receipts_never_settle(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        changed = self.prepare(quote, messages=(MESSAGES[0], ChatMessage('user', 'Changed request.')))
        record = self.dispatch_marker(call, quote)
        completion, readback = self.replies()
        raw_completion = self.encoded(completion)
        ack = call.decode_completion(record, raw_completion, self.cancel, self.deadline)
        for field, value in (('id', 'gen-other'), ('model', 'qwen/other'), ('provider_name', 'Other'),
                             ('native_tokens_reasoning', None), ('native_tokens_reasoning', 5),
                             ('native_tokens_completion', 510), ('tokens_prompt', 18), ('is_byok', True),
                             ('num_fetches', 1), ('streamed', True), ('cancelled', True), ('router', 'auto'),
                             ('preset_id', 'hidden'), ('total_cost', -1), ('total_cost', 1), ('usage', 0),
                             ('total_cost', '0.000005'), ('undocumented_fee', 1)):
            with self.subTest(field=field, value=value), self.assertRaises(ExactCallError):
                raw = self.encoded({'data': {**readback, field: value}})
                call.verify_settlement(record, ack, raw, self.cancel, self.deadline)
        for raw in (b'', b'{"data": {"id":"gen-a","id":"gen-b"}}', b' ' * 16_385,
                    self.encoded({'data': {k: v for k, v in readback.items() if k != 'total_cost'}})):
            with self.subTest(raw_length=len(raw)), self.assertRaises(ExactCallError):
                call.verify_settlement(record, ack, raw, self.cancel, self.deadline)
        for field, value in (('request_digest', '9' * 64), ('state', 'UNKNOWN'), ('money_nano', 1)):
            with self.subTest(field=field), self.assertRaises(ExactCallError):
                call.verify_settlement({**record, field: value}, ack, self.encoded({'data': readback}),
                                       self.cancel, self.deadline)
        injected = deepcopy(completion)
        injected['choices'][0]['message']['tool_calls'] = [{'id': 'tool-1'}]
        with self.assertRaises(ExactCallError):
            call.decode_completion(record, self.encoded(injected), self.cancel, self.deadline)
        with self.assertRaises(ExactCallError):
            changed.decode_completion(record, raw_completion, self.cancel, self.deadline)
        pricey = deepcopy(completion)
        pricey['usage']['cost'] = 0.0001  # Under the reservation but above the approved rates at this usage.
        pricey_ack = call.decode_completion(record, self.encoded(pricey), self.cancel, self.deadline)
        with self.assertRaises(ExactCallError):
            call.verify_settlement(record, pricey_ack,
                                   self.encoded({'data': {**readback, 'total_cost': 0.0001, 'usage': 0.0001}}),
                                   self.cancel, self.deadline)

    def test_r1_generation_readback_accepts_complete_documented_neutral_shape(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        record = self.dispatch_marker(call, quote)
        completion, readback = self.replies(reasoning=0)
        self.assertEqual(len(readback), 42)
        ack = call.decode_completion(record, self.encoded(completion), self.cancel, self.deadline)
        for metadata, upstream_cost in (({'upstream_inference_cost': None}, None), ({
            'upstream_id': 'synthetic-upstream', 'app_id': 17, 'cache_discount': 0, 'native_tokens_cached': 2,
            'service_tier': 'default', 'provider_responses': [], 'workspace_id': 'synthetic-workspace',
            'external_user': 'synthetic-user', 'user_agent': 'synthetic-agent',
            'http_referer': 'https://fixture.invalid', 'request_id': 'synthetic-request', 'session_id': None,
            'response_cache_source_id': None, 'billed_duration_ms': None, 'upstream_inference_cost': 0,
        }, '0')):
            with self.subTest(upstream_cost=upstream_cost):
                result = call.verify_settlement(record, ack, self.encoded({'data': {**readback, **metadata}}),
                                                self.cancel, self.deadline)
                self.assertEqual(result.generation_id, ack.generation_id)
                self.assertEqual((result.cost_usd, result.reasoning_tokens), ('0.000005', 0))
                self.assertEqual(result.readback.upstream_cost_usd, upstream_cost)

    def test_r1_generation_readback_rejects_malformed_metadata_and_unreviewed_effects(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        record = self.dispatch_marker(call, quote)
        completion, readback = self.replies(reasoning=0)
        ack = call.decode_completion(record, self.encoded(completion), self.cancel, self.deadline)
        changes = (
            ('upstream_id', 1), ('app_id', True), ('origin', None), ('created_at', 'invalid'),
            ('native_tokens_cached', None), ('native_tokens_cached', 18), ('workspace_id', {}),
            ('cache_discount', -1), ('cache_discount', float('inf')), ('cache_discount', 1),
            ('latency', '100'), ('generation_time', -1), ('session_id', []),
            ('provider_responses', {}), ('provider_responses', [{'provider_name': 'fallback'}]),
            ('service_tier', 'priority'), ('data_region', 'europe'), ('router', 'auto'),
            ('web_search_engine', 'synthetic-search'), ('response_cache_source_id', 'gen-cached'),
            ('billed_duration_ms', 0), ('num_fetches', None), ('num_search_results', 1),
            ('id', 'gen-different'), ('model', 'qwen/substitute'), ('provider_name', 'substitute'),
            ('total_cost', None), ('total_cost', 0.000004), ('total_cost', 1), ('usage', None),
            ('unexpected_metadata', None),
        )
        for key, value in changes:
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
                raw = self.encoded({'data': {**readback, key: value}})
                call.verify_settlement(record, ack, raw, self.cancel, self.deadline)
        for missing in ('provider_responses', 'web_search_engine', 'num_fetches', 'total_cost'):
            with self.subTest(missing=missing), self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
                raw = self.encoded({'data': {k: v for k, v in readback.items() if k != missing}})
                call.verify_settlement(record, ack, raw, self.cancel, self.deadline)

    def test_r2_generation_readback_accepts_fractional_timings(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        record = self.dispatch_marker(call, quote)
        completion, readback = self.replies(reasoning=0)
        ack = call.decode_completion(record, self.encoded(completion), self.cancel, self.deadline)
        baseline = call.verify_settlement(record, ack, self.encoded({'data': readback}), self.cancel, self.deadline)

        for field, fractional in (('latency', 12.5), ('moderation_latency', 0.25), ('generation_time', 80.75)):
            for value in (fractional, 0, None):
                with self.subTest(field=field, value=value):
                    raw = self.encoded({'data': {**readback, field: value}})
                    actual = call.verify_settlement(record, ack, raw, self.cancel, self.deadline)
                    self.assertEqual((actual.generation_id, actual.cost_usd), (baseline.generation_id, baseline.cost_usd))

    def test_r2_generation_readback_rejects_invalid_timings_and_fractional_app_id(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        record = self.dispatch_marker(call, quote)
        completion, readback = self.replies(reasoning=0)
        ack = call.decode_completion(record, self.encoded(completion), self.cancel, self.deadline)
        invalid = (True, False, '12.5', -1, -0.5, float('nan'), float('inf'), float('-inf'), [], {})

        for field in ('latency', 'moderation_latency', 'generation_time'):
            for value in invalid:
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
                    raw = self.encoded({'data': {**readback, field: value}})
                    call.verify_settlement(record, ack, raw, self.cancel, self.deadline)
        with self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
            raw = self.encoded({'data': {**readback, 'app_id': 12.5}})
            call.verify_settlement(record, ack, raw, self.cancel, self.deadline)

    def test_r1_completion_accepts_documented_cost_details_without_rebilling(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        record = self.dispatch_marker(call, quote)
        completion, _ = self.replies(reasoning=0)
        components = {'upstream_inference_prompt_cost': 0.000003,
                      'upstream_inference_completions_cost': 0.000002}
        for details in (
            components, {**components, 'upstream_inference_cost': None},
            {**components, 'upstream_inference_cost': 0.000005},
            {**components, 'upstream_inference_completions_cost': 0.000001, 'upstream_inference_cost': 0.000004},
            None,
        ):
            with self.subTest(details=details):
                completion['usage']['cost_details'] = details
                ack = call.decode_completion(record, self.encoded(completion), self.cancel, self.deadline)
                self.assertEqual(ack.cost_usd, '0.000005')

    def test_r1_completion_rejects_bad_cost_details_and_server_tools(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        record = self.dispatch_marker(call, quote)
        completion, _ = self.replies(reasoning=0)
        prompt = 'upstream_inference_prompt_cost'
        output = 'upstream_inference_completions_cost'
        components = {prompt: 0.000003, output: 0.000002}
        for details in (
            True, [], '0.000005', {prompt: 0.000003}, {**components, output: None},
            {**components, prompt: '0.000003'}, {**components, prompt: True}, {**components, prompt: -0.01},
            {**components, prompt: float('nan')}, {**components, prompt: float('inf')}, {**components, prompt: 1},
            {prompt: 0.002, output: 0.002}, {**components, 'upstream_inference_cost': 0.000004},
            {**components, 'upstream_inference_cost': '0.000005'},
            {**components, 'server_tool_cost': 0}, {**components, 'server_tool_cost': None},
            {**components, 'unknown_fee': 0},
        ):
            with self.subTest(details=details), self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
                completion['usage']['cost_details'] = details
                call.decode_completion(record, self.encoded(completion), self.cancel, self.deadline)
        completion['usage']['cost_details'] = components
        for key in ('server_tool_use_details', 'deferred_tools_details'):
            changed = {**completion, 'usage': {**completion['usage'], key: {}}}
            with self.subTest(key=key), self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
                call.decode_completion(record, self.encoded(changed), self.cancel, self.deadline)
        raw = self.encoded(completion).replace(b'"cost_details": {', b'"cost_details": {"upstream_inference_prompt_cost": 0, ')
        with self.assertRaisesRegex(ExactCallError, 'PAID_SETTLEMENT_HELD'):
            call.decode_completion(record, raw, self.cancel, self.deadline)

    def test_stop_uncertainty_restart_and_no_replay(self):
        self.setup_candidate()
        quote = self.port.quote_paid_turn(**self.inputs())
        call = self.prepare(quote)
        record = self.dispatch_marker(call, quote)
        self.governor.set_kill(self.principal(Capability.MANAGE), True)
        self.cancel.cancel()
        transport = Mock(side_effect=TimeoutError('synthetic uncertainty'))
        with self.assertRaises(TimeoutError):
            transport(call.post)
        with self.assertRaises(ExactCallError):
            call.decode_completion(record, self.encoded(self.replies()[0]), self.cancel, self.deadline)
        with self.assertRaises(ExactCallError):
            self.prepare(quote, SEQUENCE[1])
        self.governor.mark_unknown(self.principal(), call.reservation.request_id, quote.epoch,
                                   canonical_sha256('fixture-uncertain'))
        self.reopen_sink()
        history = self.governor.inspect(self.principal(Capability.READ))
        self.assertEqual(history['reservations'][call.reservation.request_id]['state'], 'UNKNOWN')
        self.assertEqual(history['exposure']['global']['money_nano'], call.reservation.money_nano)
        self.assertFalse(self.governor.dispatch_commit(self.principal(), call.reservation.request_id,
                                                       quote.epoch)['dispatch_now'])
        new_epoch = self.governor.start_epoch(self.principal(Capability.MANAGE))
        self.assertNotEqual(new_epoch, quote.epoch)
        self.assertFalse(self.governor.dispatch_commit(self.principal(), call.reservation.request_id,
                                                       new_epoch)['dispatch_now'])
        with self.assertRaises(ExactCallError):
            self.port.quote_paid_turn(**self.inputs())
        transport.assert_called_once()

    def test_existing_question_fixture_completes_the_five_qwen_stages_without_sockets(self):
        from runtime.mission.question import QuestionMission

        operator = self.root / 'operator.env'
        operator.write_text('AIOA_QUESTION_TOKEN=' + '1' * 64 + '\n')
        operator.chmod(0o600)
        base_url = 'http://127.0.0.1:8123/api/v1'
        fixture = Mock(base_url=base_url)
        snapshot = {
            'status': 'CATALOG_AVAILABLE', 'retrieved_at': datetime.now(timezone.utc).isoformat(),
            'models': [{'id': MODEL, 'kind': 'EXACT', 'proposal_selectable': True, 'price_class': 'PAID',
                        'context_length': 65536, 'input_modalities': ['text'], 'output_modalities': ['text'],
                        'supported_parameters': ['response_format']}],
            'paid_question_route': {'status': 'TARIFF_OBSERVED', 'model': MODEL, 'upstream': UPSTREAM,
                                    'context_length': 65536, 'max_completion_tokens': 4096,
                                    'pricing_usd': dict(OBSERVED_PRICES)},
            'paid_question_key_budget': 'NO_LIMIT_REPORTED',
        }
        calls = []

        def fake_connection(host, port, **_kwargs):
            self.assertEqual((host, port), ('127.0.0.1', 8123))
            connection = Mock()

            def post(method, path, body, headers):
                self.assertEqual((method, path), ('POST', '/api/v1/chat/completions'))
                self.assertEqual(headers['Authorization'], 'Bearer ' + LOCAL_FIXTURE_AUTH_MARKER)
                request = json.loads(body)
                calls.append(request)
                content = ('{"summary":"Synthetic advisory review.","findings":[],"uncertainty":[],"evidence_conflicts":[]}'
                           if 'response_format' in request else 'Synthetic advisory answer.')
                raw = self.encoded({'id': f'local-fixture-{len(calls)}', 'model': request['model'],
                                    'choices': [{'finish_reason': 'stop', 'message': {'content': content}}],
                                    'usage': {'prompt_tokens': 10, 'completion_tokens': 10, 'total_tokens': 20}})
                reply = Mock(status=200, chunked=False)
                reply.getheader.side_effect = {'Content-Length': str(len(raw))}.get
                reply.isclosed.side_effect = (False, True)
                reply.read1.return_value = raw
                connection.getresponse.return_value = reply

            connection.request.side_effect = post
            return connection

        with (patch('critical_loop.fixture.LocalCPLFixture', return_value=fixture),
              patch.object(ProviderManager, 'openrouter_catalog', return_value=snapshot),
              patch('http.client.HTTPConnection', side_effect=fake_connection) as transport):
            question = QuestionMission(self.root, fixture=True, openrouter_catalog=True, owner_model_control=True)
            self.addCleanup(question.close)
            token = question.create_session()['token']
            status, response = question.request(token, 'POST', '/api/chat', {
                'prompt': 'Synthetic question.', 'mode': 'cpl', 'model_selection': {
                    'primary': MODEL, 'critics': [None] * 3, 'catalog_retrieved_at': snapshot['retrieved_at'],
                },
            })
            self.assertEqual(status, 201)
            plan = response['cpl']
            review = json.loads(plan['plan']['evidence'])['owner_model_test_binding']['paid_review']
            self.assertEqual(review['published_rate_estimate_usd'], '0.007065600')
            self.assertIsNone(review['verified_live_cost_ceiling_usd'])
            self.assertIs(review['dispatch_allowed'], False)
            transport.assert_not_called()
            approval = {name: plan[name] for name in ('run_id', 'plan_hash', 'nonce')}
            self.assertEqual(question.request(token, 'POST', '/api/cpl/start', approval)[0], 202)
            completed = question.loop.wait(plan['run_id'], timeout=5)
            self.assertEqual(completed['execution_status'], 'COMPLETED', completed['error'])
            self.assertEqual(completed['transport'], 'LOCAL_HTTP_FIXTURE')
            self.assertEqual(completed['plan']['cost']['upper_bound_usd'], '0')
            self.assertEqual([body['model'] for body in calls], [MODEL] * 5)
            self.assertTrue(all('provider' not in body for body in calls))
            self.assertEqual(transport.call_count, 5)
            with self.assertRaisesRegex(ExactCallError, 'AUTHORIZATION_ALREADY_CONSUMED'):
                question.request(token, 'POST', '/api/cpl/start', approval)
        self.credentials.assert_not_called()
        self.https.assert_not_called()
