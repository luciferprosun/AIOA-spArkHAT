from dataclasses import replace
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from critical_loop.fixture import FIXTURE_EVIDENCE, FIXTURE_PROMPT, LocalCPLFixture
from critical_loop.redaction import redact_secret_text
from critical_loop.service import CriticalPromptLoopService
from providers.config import ProviderManager
from providers.exact import CancellationToken, ExactCallError, ExactRequest, NOSANA_MODEL_ID
from providers.messages import ChatMessage
from providers.openai_compatible import OpenAICompatibleProvider


class NosanaCPLTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_existing_cpl_runs_all_five_stages_against_loopback(self):
        with LocalCPLFixture() as fixture:
            manager = ProviderManager(self.root, state_dir=self.root, fixture_base_url=fixture.base_url,
                                      fixture_provider='nosana')
            service = CriticalPromptLoopService(manager, self.root / 'trace')
            self.addCleanup(service.close)
            plan = service.plan({'prompt': FIXTURE_PROMPT, 'evidence': FIXTURE_EVIDENCE})
            self.assertEqual('TEST', plan['plan']['scope'])
            self.assertEqual('nosana', plan['plan']['provider_connection_id'])
            self.assertEqual([NOSANA_MODEL_ID] * 4, plan['plan']['models'])
            self.assertEqual('0', plan['plan']['cost']['upper_bound_usd'])
            service.start(plan['run_id'], plan['plan_hash'], plan['nonce'])
            result = service.wait(plan['run_id'], timeout=60)
            self.assertEqual('COMPLETED', result['execution_status'], result.get('error'))
            self.assertEqual([NOSANA_MODEL_ID] * 5, [call['model'] for call in fixture.requests])
            self.assertFalse(any(call['stream'] for call in fixture.requests))
            self.assertTrue(all('response_format' in call for call in fixture.requests[1:4]))

    def test_wrong_model_and_live_transport_fail_before_connect(self):
        request = ExactRequest('nosana', NOSANA_MODEL_ID, (ChatMessage('user', 'Synthetic'),), 128)
        adapter = OpenAICompatibleProvider('nosana', 'fixture-key', NOSANA_MODEL_ID,
                                           'https://inference.nosana.com/v1')
        with patch('providers.exact.http.client.HTTPSConnection') as connect:
            with self.assertRaisesRegex(ExactCallError, 'NOSANA_LIVE_QUALIFICATION_REQUIRED'):
                adapter.generate_exact(request, CancellationToken(), time.monotonic() + 5)
            connect.assert_not_called()
        with self.assertRaisesRegex(ExactCallError, 'NOSANA_MODEL_NOT_PINNED'):
            replace(request, requested_model='other/model').validate()

    def test_nosana_fixture_cannot_send_outside_loopback(self):
        manager = ProviderManager(self.root, state_dir=self.root,
                                  fixture_base_url='https://inference.nosana.com/v1',
                                  fixture_provider='nosana')
        request = ExactRequest('nosana', NOSANA_MODEL_ID, (ChatMessage('user', 'Synthetic'),), 128,
                               transport_scope='TEST')
        with patch('providers.exact.http.client.HTTPSConnection') as connect:
            with self.assertRaisesRegex(ExactCallError, 'FIXTURE_LOOPBACK_ONLY'):
                manager.generate_exact(request, CancellationToken(), time.monotonic() + 5)
            connect.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'FIXTURE_PROVIDER_NOT_ADMITTED'):
            ProviderManager(self.root, fixture_provider='nosana')

    def test_nosana_credential_shape_is_redacted_without_a_loaded_key(self):
        key = 'nos_' + 'fixture-only-1234567'
        self.assertEqual('token [REDACTED]', redact_secret_text('token ' + key))
