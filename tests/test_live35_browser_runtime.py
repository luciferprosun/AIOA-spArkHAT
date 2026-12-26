"""Offline regression tests for shared public planning and the native browser guard."""

from contextlib import ExitStack
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from providers.exact import ProviderResult, ExactCallError
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.browser_agent.sparkhat_browser.egress import PublicHttpsScope, SYSTEM_EGRESS_UNVERIFIED
from runtime.mission.agent_identity import InvocationRole
from runtime.mission.modular_chat import CHAT
from test_live34d_natural_language_routing import zenodo_http_fixture


MODEL = 'fixture/admitted-model'
SUBJECT = 'Seagrass restoration'
ASK = 'Find Seagrass restoration on Zenodo. Describe how the work was measured.'
AMBIGUOUS = 'Find an article on Zenodo.'


def plan(decision, text='', *, read=False):
    start = text.index(SUBJECT) if decision == 'PUBLIC_SEARCH' else 0
    return {'decision': decision, 'message': 'current', 'start': start,
            'end': start + len(SUBJECT) if decision == 'PUBLIC_SEARCH' else 0,
            'read_sources': read, 'metadata': ['publication_date'] if decision == 'PUBLIC_SEARCH' else []}


class SharedPlannerTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(TemporaryDirectory()))
        self.question, self.provider, self.wire = zenodo_http_fixture(
            stack, root, secrets.token_hex(32), query='Seagrass+restoration', topic=SUBJECT)
        self.provider.catalog.return_value = ([{'id': MODEL, 'supported_parameters': ['response_format']}], None)
        self.provider.supports_agent.return_value = False
        self.session = self.question.create_session()['token']
        self.calls = []
        self.outcomes = []

        def generate(request, cancel):
            context = request.invocation
            self.assertEqual(request.requested_model, MODEL)
            self.assertEqual(context.grant.names, ())
            self.calls.append(context.role)
            answer = self.outcomes.pop(0)
            if context.role is InvocationRole.INTENT_PLANNER:
                self.assertIsNotNone(request.response_schema_json)
                self.planned = json.loads(request.messages[-1].content)
                answer = json.dumps(answer)
            return ProviderResult(answer, 'openrouter', MODEL, MODEL, 'EXACT', 'fixture-' + str(len(self.calls)),
                                  {'total_tokens': 10}, 'stop', 'LIVE', cost_usd='0.001')

        self.provider.generate.side_effect = generate

    def submit(self, turn, prompt, *, session=None, reference=None):
        body = {'id': f'{turn:032x}', 'prompt': prompt, 'mode': 'AUTO', 'model': MODEL}
        if reference:
            body['read_clarification'] = reference
        return self.question.request(session or self.session, 'POST', CHAT, body)[1]

    def test_selected_model_plans_general_read_and_keeps_real_receipt_contract(self):
        self.outcomes.extend((plan('PUBLIC_SEARCH', ASK, read=True), 'The record-page excerpt is bounded.'))
        result = self.submit(1, ASK)
        self.assertEqual(result['state'], 'WEB_USED')
        self.assertEqual(result['generation_state'], 'OBSERVED')
        self.assertEqual(result['cost_usd'], '0.002')
        self.assertEqual(result['read_plan']['decision'], 'PUBLIC_SEARCH')
        self.assertEqual(len(result['page_reads']), 2)
        self.assertEqual(self.calls, [InvocationRole.INTENT_PLANNER, InvocationRole.SYNTHESIZER])
        self.assertEqual(self.wire.call_count, 3)
        self.assertEqual(self.planned, {'current': ASK})

    def test_explicit_index_can_be_planned_without_a_search_verb(self):
        phrase = 'Potrzebuję materiałów na temat Seagrass restoration z Zenodo.'
        self.outcomes.append(plan('PUBLIC_SEARCH', phrase))
        result = self.submit(1, phrase)
        self.assertEqual(result['state'], 'WEB_USED')
        self.assertEqual(self.calls, [InvocationRole.INTENT_PLANNER])
        self.wire.assert_called_once()

    def test_clarification_is_scoped_one_use_and_cleared_on_stop(self):
        self.outcomes.extend((plan('NEEDS_SCOPE'), 'Ordinary reply in the other session.',
                              plan('PUBLIC_SEARCH', SUBJECT), 'Ordinary reply after consumption.',
                              plan('NEEDS_SCOPE'), 'Ordinary reply after STOP.'))
        key = self.submit(1, AMBIGUOUS)['read_clarification']
        self.assertFalse(self.wire.called)
        other = self.question.create_session()['token']
        self.assertEqual(self.submit(2, SUBJECT, session=other, reference=key)['skill'], 'conversation')
        readback = self.submit(3, SUBJECT, reference=key)
        self.assertEqual(readback['state'], 'WEB_USED')
        self.assertEqual(self.planned, {'current': SUBJECT, 'previous': AMBIGUOUS})
        self.assertIn('continuation_sha256', readback['read_plan'])
        self.assertEqual(self.submit(4, SUBJECT, reference=key)['skill'], 'conversation')
        key = self.submit(5, AMBIGUOUS)['read_clarification']
        self.question.request(self.session, 'POST', '/api/mod/stop', {})
        self.assertEqual(self.submit(6, SUBJECT, reference=key)['skill'], 'conversation')
        self.wire.assert_called_once()

    def test_protected_tail_and_named_spark_never_dispatch_another_port(self):
        mixed = self.submit(1, 'Find Seagrass restoration on Zenodo and publish it.')
        self.assertEqual(mixed['state'], 'NEEDS_SCOPE')
        named = self.submit(2, 'Use Spark Browser to open https://www.iana.org/')
        self.assertEqual(named['state'], 'HELD')
        self.assertEqual(named['reason'], SYSTEM_EGRESS_UNVERIFIED)
        self.assertFalse(named['execution']['invoked'])
        self.assertRegex(named['execution']['scope_sha256'], r'[a-f0-9]{64}')
        self.wire.assert_not_called()
        self.provider.generate.assert_not_called()

    def test_invalid_finish_is_recorded_but_not_quoted_to_owner(self):
        self.provider.generate.side_effect = None
        self.provider.generate.return_value = ProviderResult(
            '{"decision":', 'openrouter', MODEL, MODEL, 'EXACT', 'fixture-truncated-plan',
            {'total_tokens': 10}, 'length', 'LIVE', cost_usd='0.001')
        result = self.submit(1, ASK)
        self.assertEqual(result['read_plan']['reason'], 'PLAN_INVALID_FINISH')
        self.assertEqual(result['read_plan']['decision'], 'INVALID')
        self.assertEqual(result['cost_usd'], '0.001')
        self.assertNotIn('PLAN_INVALID', result['reply'])
        self.assertIn('No sources were read.', result['reply'])
        self.assertNotIn('read_clarification', result)
        self.provider.generate.assert_called_once()
        self.wire.assert_not_called()

    def test_invalid_span_and_unknown_plan_do_not_dispatch_or_retry(self):
        wrong = plan('PUBLIC_SEARCH', ASK)
        wrong['end'] = len(ASK) + 1
        self.outcomes.append(wrong)
        held = self.submit(1, ASK)
        self.assertEqual(held['state'], 'PLAN_INVALID')
        self.assertEqual(held['read_plan']['reason'], 'PLAN_INVALID_RANGE')
        self.assertNotIn('read_clarification', held)
        self.provider.generate.side_effect = ExactCallError('MOD_TRANSPORT_STATUS_UNKNOWN')
        with self.assertRaisesRegex(ExactCallError, 'MOD_TRANSPORT_STATUS_UNKNOWN'):
            self.submit(2, ASK)
        with self.assertRaisesRegex(ExactCallError, 'MOD_NO_REPLAY'):
            self.submit(2, ASK)
        self.assertEqual(self.provider.generate.call_count, 2)
        self.wire.assert_not_called()


class PublicBrowserPolicyTests(unittest.TestCase):
    def test_connect_grant_does_not_authorize_another_host_port_or_url(self):
        target = 'https://www.iana.org/domains?format=plain'
        scope = PublicHttpsScope('a' * 64, 'b' * 32, time.monotonic() + 30, (target,))
        self.assertEqual(scope.check_url(target, allowed=lambda: True), target)
        self.assertEqual(scope.admit_connect('CONNECT', 'www.iana.org:443', allowed=lambda: True), 'www.iana.org')
        for authority in ('www.iana.org:8443', 'www.iana.org:0443', '127.0.0.1:443',
                          '[::1]:443', 'www.iana.org:443/domains', 'iana.org:443'):
            with self.subTest(authority=authority), self.assertRaises(BlockedUrl):
                scope.admit_connect('CONNECT', authority, allowed=lambda: True)
        with self.assertRaises(BlockedUrl):
            scope.check_url('https://www.iana.org/other', allowed=lambda: True)
        with self.assertRaises(BlockedUrl):
            scope.admit_connect('CONNECT', 'www.iana.org:443', allowed=lambda: False)
        with patch('runtime.browser_agent.sparkhat_browser.egress.time.monotonic', return_value=scope.expires):
            with self.assertRaises(BlockedUrl):
                scope.check_url(target, allowed=lambda: True)
