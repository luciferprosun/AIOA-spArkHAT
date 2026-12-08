from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from critical_loop.policy import CostPolicy, INPUT_BOUND_POLICY
from critical_loop.service import CriticalPromptLoopService
from providers import ProviderManager
from providers.exact import ExactCallError, decode_response
from providers.nebius import DEFAULT_NEBIUS_MODEL


class NebiusCPLTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = patch.dict(
            os.environ,
            {
                "AOIA_HOME": str(self.root / "state"),
                "AIOA_COMPETITION_PROFILE": "nebius-personal-ai",
                "NEBIUS_API_KEY": "test-key-not-a-real-secret",
            },
            clear=True,
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.manager = ProviderManager(self.root / "runtime")
        quote = {
            DEFAULT_NEBIUS_MODEL: {
                "quoted_utc": datetime.now(timezone.utc).isoformat(),
                "currency": "USD",
                "input_usd_per_million": "1",
                "output_usd_per_million": "1",
                "input_bound_policy": INPUT_BOUND_POLICY,
            }
        }
        self.service = CriticalPromptLoopService(
            self.manager,
            self.root / "trace",
            cost_policy=CostPolicy(True, "5", json.dumps(quote)),
        )
        self.addCleanup(self.service.close)
        self.requests = []
        self.transport = patch.object(
            self.manager,
            "generate_exact",
            side_effect=self._generate,
        )
        self.transport.start()
        self.addCleanup(self.transport.stop)

    def _generate(self, request, cancel, deadline):
        request.validate()
        cancel.check(deadline)
        self.assertEqual(request.provider_connection_id, "nebius")
        self.assertEqual(request.transport_scope, "LIVE")
        self.assertEqual(request.requested_model, DEFAULT_NEBIUS_MODEL)
        self.requests.append(request)
        if request.response_schema_json:
            content = json.dumps(
                {
                    "summary": "Bounded advisory finding.",
                    "findings": [
                        {
                            "category": "uncertainty",
                            "severity": "warning",
                            "title": "Needs verification",
                            "detail": "Mock transport proves routing, not factual truth.",
                        }
                    ],
                    "uncertainty": ["Fresh independent evidence is still required."],
                    "evidence_conflicts": [],
                }
            )
        elif len(self.requests) == 5:
            content = "Final advisory response from mocked Nebius transport."
        else:
            content = "Initial advisory draft from mocked Nebius transport."

        raw = json.dumps(
            {
                "id": f"mock-nebius-{len(self.requests)}",
                "model": request.requested_model,
                "choices": [
                    {
                        "message": {"content": content},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 10,
                    "total_tokens": 20,
                },
            }
        ).encode()
        return decode_response(raw, request)
    def test_full_cpl_uses_nebius_for_all_five_calls(self) -> None:
        plan = self.service.plan(
            {
                "prompt": "Review this harmless test request.",
                "evidence": "Synthetic evidence for transport routing only.",
                "run_budget_usd": "1",
            }
        )
        self.assertEqual(plan["plan"]["provider_connection_id"], "nebius")
        self.assertEqual(
            plan["plan"]["models"],
            [DEFAULT_NEBIUS_MODEL] * 4,
        )

        self.service.start(plan["run_id"], plan["plan_hash"], plan["nonce"])
        result = self.service.wait(plan["run_id"], 5)

        self.assertEqual(result["execution_status"], "COMPLETED", result["error"])
        self.assertEqual(result["generation_requests"], 5)
        self.assertEqual(len(self.requests), 5)
        self.assertEqual(
            {request.provider_connection_id for request in self.requests},
            {"nebius"},
        )
        self.assertEqual(
            {request.requested_model for request in self.requests},
            {DEFAULT_NEBIUS_MODEL},
        )

    def test_completed_live_reserve_survives_service_restart(self):
        proposal = {'prompt': 'Fixture for retained cost.', 'run_budget_usd': '1'}
        plan = self.service.plan(proposal)
        amount = plan['plan']['cost']['upper_bound_usd']
        self.service.start(plan['run_id'], plan['plan_hash'], plan['nonce'])
        self.assertEqual(self.service.wait(plan['run_id'], 5)['execution_status'], 'COMPLETED')
        self.service.close()

        reopened = CriticalPromptLoopService(
            self.manager, self.root / 'trace',
            cost_policy=replace(self.service.cost_policy, session_budget_usd=amount),
        )
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.status()['session_reserved_usd'], amount)
        with self.assertRaisesRegex(ExactCallError, 'BUDGET_EXCEEDED'):
            reopened.plan(proposal)
        self.assertEqual(len(self.requests), 5)

    def test_uncertain_live_post_holds_new_starts_across_restart(self):
        proposal = {'prompt': 'Fixture for an uncertain acknowledgement.', 'run_budget_usd': '1'}
        plan = self.service.plan(proposal)
        with patch.object(self.manager, 'generate_exact', side_effect=ExactCallError('TEST_ACK_LOST')) as transport:
            self.service.start(plan['run_id'], plan['plan_hash'], plan['nonce'])
            self.assertEqual(self.service.wait(plan['run_id'], 5)['execution_status'], 'FAILED')
            transport.assert_called_once()
        self.service.close()

        reopened = CriticalPromptLoopService(self.manager, self.root / 'trace', cost_policy=self.service.cost_policy)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.status()['session_reserved_usd'], plan['plan']['cost']['upper_bound_usd'])
        original = reopened.get(plan['run_id'])
        fresh = reopened.plan(proposal)
        self.assertEqual(fresh['plan']['prior_provider_outcome'], 'HELD')
        self.assertEqual(fresh['live_provider_status'], 'HELD_PRIOR_PROVIDER_OUTCOME')
        self.assertEqual(reopened.status()['session_reserved_usd'], plan['plan']['cost']['upper_bound_usd'])
        with self.assertRaisesRegex(ExactCallError, 'CPL_PROVIDER_OUTCOME_HELD'):
            reopened.start(fresh['run_id'], fresh['plan_hash'], fresh['nonce'])
        self.assertEqual(reopened.get(plan['run_id']), original)
        self.assertEqual(self.requests, [])

    def test_incomplete_live_result_holds_before_another_call(self):
        proposal = {'prompt': 'Fixture for missing request identity.', 'run_budget_usd': '1'}
        plan = self.service.plan(proposal)
        with patch.object(self.manager, 'generate_exact', side_effect=lambda *args: replace(
            self._generate(*args), request_id=None,
        )):
            self.service.start(plan['run_id'], plan['plan_hash'], plan['nonce'])
            result = self.service.wait(plan['run_id'], 5)
        self.assertEqual((result['execution_status'], result['error']),
                         ('FAILED', 'CPL_LIVE_PROVIDER_RECEIPT_REQUIRED'))
        self.assertEqual(result['generation_requests'], 1)
        self.assertIsNone(result['provider_results'][0]['request_id'])
        self.assertIsNone(result['final_answer'])
        self.assertEqual(len(self.requests), 1)

    def test_duplicate_live_request_identity_holds_before_next_review(self):
        plan = self.service.plan({'prompt': 'Fixture for duplicate request identity.', 'run_budget_usd': '1'})
        with patch.object(self.manager, 'generate_exact', side_effect=lambda *args: replace(
            self._generate(*args), request_id='same-mocked-id',
        )):
            self.service.start(plan['run_id'], plan['plan_hash'], plan['nonce'])
            result = self.service.wait(plan['run_id'], 5)
        self.assertEqual((result['execution_status'], result['error']),
                         ('FAILED', 'CPL_LIVE_PROVIDER_RECEIPT_REQUIRED'))
        self.assertIsNone(result['final_answer'])
        self.assertEqual(len(self.requests), 2)

    def test_retained_completion_without_usage_cannot_release_another_live_start(self):
        proposal = {'prompt': 'Fixture for a legacy completion without usage.', 'run_budget_usd': '1'}
        original = self.service.plan(proposal)
        with patch.object(self.service, '_live_receipt_key', side_effect=lambda row: (
            row['provider_connection_id'], row['request_id'],
        )), patch.object(self.manager, 'generate_exact', side_effect=lambda *args: replace(
            self._generate(*args), usage=None,
        )):
            self.service.start(original['run_id'], original['plan_hash'], original['nonce'])
            self.assertEqual(self.service.wait(original['run_id'], 5)['execution_status'], 'COMPLETED')
        self.service.close()

        reopened = CriticalPromptLoopService(self.manager, self.root / 'trace', cost_policy=self.service.cost_policy)
        self.addCleanup(reopened.close)
        retained = reopened.get(original['run_id'])
        self.assertEqual(retained['execution_status'], 'COMPLETED')
        self.assertIsNone(retained['provider_results'][0]['usage'])
        fresh = reopened.plan(proposal)
        with self.assertRaisesRegex(ExactCallError, 'CPL_PROVIDER_OUTCOME_HELD'):
            reopened.start(fresh['run_id'], fresh['plan_hash'], fresh['nonce'])
        self.assertEqual(reopened.get(original['run_id']), retained)
        self.assertEqual(len(self.requests), 5)


if __name__ == "__main__":
    unittest.main()
