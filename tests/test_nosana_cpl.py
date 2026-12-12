"""Verify the frozen Nosana chat contract with loopback-only TEST transport."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from critical_loop.fixture import FIXTURE_EVIDENCE, FIXTURE_PROMPT, LocalCPLFixture
from critical_loop.redaction import redact_secret_text
from critical_loop.service import CriticalPromptLoopService
from providers.config import LOCAL_FIXTURE_AUTH_MARKER, ProviderManager
from providers.exact import CancellationToken, ExactCallError, ExactRequest, NOSANA_MODEL_ID, decode_response
from providers.messages import ChatMessage
from providers.openai_compatible import OpenAICompatibleProvider


class NosanaCPLTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fixture = self.enterContext(LocalCPLFixture(delay_seconds=10))
        with patch("providers.config.load_api_environment") as load_environment:
            self.manager = ProviderManager(self.root, state_dir=self.root, fixture_base_url=self.fixture.base_url,
                                           fixture_provider="nosana")
        load_environment.assert_not_called()
        self.service = CriticalPromptLoopService(self.manager, self.root / "trace")
        self.addCleanup(self.service.close)
        self.request = ExactRequest("nosana", NOSANA_MODEL_ID, (ChatMessage("user", "Synthetic input."),),
                                    128, transport_scope="TEST")

    def plan(self, **fields):
        return self.service.plan({"prompt": FIXTURE_PROMPT, "evidence": FIXTURE_EVIDENCE, **fields})

    def start(self, plan):
        return self.service.start(plan["run_id"], plan["plan_hash"], plan["nonce"])

    def execute(self, **fields):
        plan = self.plan(**fields)
        self.start(plan)
        return self.service.wait(plan["run_id"], 8)

    def test_exact_cpl_has_five_requests_and_fixture_evidence_only(self):
        self.assertFalse((self.root / "state").exists())
        self.assertEqual(self.manager.strict_status()["mode"], "TEST")
        self.assertEqual(self.manager.available_models(), [f"nosana/{NOSANA_MODEL_ID}"])
        self.assertEqual(self.manager.strict_known_secrets(), (LOCAL_FIXTURE_AUTH_MARKER,))
        result = self.execute()
        plan = result["plan"]
        self.assertEqual(result["execution_status"], "COMPLETED", result["error"])
        self.assertEqual(plan["scope"], "TEST")
        self.assertEqual(plan["provider_connection_id"], "nosana")
        self.assertEqual(plan["models"], [NOSANA_MODEL_ID] * 4)
        self.assertEqual(plan["cost"]["upper_bound_usd"], "0")
        self.assertEqual(result["transport"], "LOCAL_HTTP_FIXTURE")
        self.assertEqual(result["live_provider_status"], "NOT_EXECUTED_NO_BUDGET_AUTHORIZATION")
        self.assertEqual(len(result["reviews"]), 3)
        providers = result["provider_results"]
        self.assertEqual(len({entry["request_id"] for entry in providers}), 5)
        for entry in providers:
            self.assertEqual(entry["transport_scope"], "TEST")
            self.assertEqual(entry["reported_model"], NOSANA_MODEL_ID)
            self.assertEqual(entry["identity_status"], "EXACT_MATCH")
            self.assertEqual(entry["usage"], {"prompt_tokens": 100, "completion_tokens": 100, "total_tokens": 200})
            self.assertNotIn("cost_usd", entry)
        self.assertEqual([call["model"] for call in self.fixture.requests], [NOSANA_MODEL_ID] * 5)
        self.assertTrue(all(call["stream"] is False for call in self.fixture.requests))
        self.assertTrue(all("response_format" in call for call in self.fixture.requests[1:4]))
        self.assertTrue(self.service.verify(result["run_id"])["ok"])

    def test_existing_read_owner_binds_typed_final_schema(self):
        schema = {
            "name": "local_read_decision", "strict": True,
            "schema": {"type": "object", "properties": {"action": {"type": "string", "enum": ["complete"]}},
                       "required": ["action"], "additionalProperties": False},
        }
        self.fixture.atomic_claim = '{"action":"complete"}'
        owner = object()
        self.service.bind_read_agent(owner)
        plan = self.service.plan_read_turn(owner, {"prompt": FIXTURE_PROMPT, "evidence": FIXTURE_EVIDENCE},
                                           schema=schema, mission_digest="a" * 64)
        with self.assertRaisesRegex(ExactCallError, "CPL_READ_MISSION_GRANT_REQUIRED"):
            self.start(plan)
        self.assertEqual(self.fixture.requests, [])
        self.service.start_read_turn(owner, plan["run_id"], plan["plan_hash"], plan["nonce"])
        result = self.service.wait(plan["run_id"], 8)
        self.assertEqual(result["execution_status"], "COMPLETED", result["error"])
        self.assertEqual(json.loads(result["final_answer"]), {"action": "complete"})
        self.assertEqual(self.fixture.requests[-1]["response_format"], {"type": "json_schema", "json_schema": schema})

    def test_live_wrong_model_and_wrong_provider_fail_closed(self):
        adapter = OpenAICompatibleProvider("nosana", LOCAL_FIXTURE_AUTH_MARKER, NOSANA_MODEL_ID,
                                           "https://inference.nosana.com/v1")
        deadline = time.monotonic() + 5
        with (
            patch("providers.exact.http.client.HTTPSConnection") as https,
            patch("providers.exact.http.client.HTTPConnection") as http,
        ):
            live = replace(self.request, transport_scope="LIVE")
            with self.assertRaisesRegex(ExactCallError, "NOSANA_LIVE_QUALIFICATION_REQUIRED"):
                adapter.generate_exact(live, CancellationToken(), deadline)
            with self.assertRaisesRegex(ExactCallError, "NOSANA_LIVE_QUALIFICATION_REQUIRED"):
                self.manager.generate_exact(live, CancellationToken(), deadline)
            with self.assertRaisesRegex(ExactCallError, "NOSANA_MODEL_NOT_PINNED"):
                self.plan(models=["wrong/model"] * 4)
            with self.assertRaisesRegex(ExactCallError, "FIXTURE_PROVIDER_NOT_ADMITTED"):
                self.manager.generate_exact(replace(self.request, provider_connection_id="openrouter"),
                                            CancellationToken(), deadline)
            http.assert_not_called()
            https.assert_not_called()
        with self.assertRaisesRegex(ValueError, "NOSANA_MODEL_NOT_PINNED"):
            self.manager.switch_model("nebius/other-model")
        with self.assertRaisesRegex(ValueError, "FIXTURE_PROVIDER_NOT_ADMITTED"):
            ProviderManager(self.root, fixture_provider="nosana")
        with self.assertRaisesRegex(ValueError, "EXACT_ADAPTER_BINDING_DENIED"):
            ProviderManager(self.root, exact_adapter=adapter)

    def test_fixture_refuses_non_loopback_and_normal_provider_selection(self):
        manager = ProviderManager(self.root, state_dir=self.root, fixture_provider="nosana",
                                  fixture_base_url="https://inference.nosana.com/v1")
        other = ProviderManager(self.root, state_dir=self.root, fixture_base_url=self.fixture.base_url)
        deadline = time.monotonic() + 5
        with (
            patch("providers.exact.http.client.HTTPSConnection") as https,
            patch("providers.exact.http.client.HTTPConnection") as http,
        ):
            with self.assertRaisesRegex(ExactCallError, "FIXTURE_LOOPBACK_ONLY"):
                manager.generate_exact(self.request, CancellationToken(), deadline)
            with self.assertRaisesRegex(ExactCallError, "FIXTURE_PROVIDER_NOT_ADMITTED"):
                other.generate_exact(self.request, CancellationToken(), deadline)
            http.assert_not_called()
            https.assert_not_called()

    def test_bad_wire_responses_fail_before_another_call(self):
        for fault, code in (
            ("wrong_model", "MODEL_IDENTITY_MISMATCH"),
            ("missing_usage", "NOSANA_FIXTURE_RECEIPT_REQUIRED"),
            ("output_limit", "USAGE_LIMIT_EXCEEDED"),
            ("bad_json", "INVALID_PROVIDER_RESPONSE"),
            ("truncated_http", "INCOMPLETE_HTTP_BODY"),
        ):
            with self.subTest(fault=fault):
                self.fixture.requests.clear()
                self.fixture.faults[1] = fault
                result = self.execute()
                self.assertEqual(result["execution_status"], "FAILED")
                self.assertEqual(result["error"], code)
                self.assertIsNone(result["final_answer"])
                self.assertEqual(result["generation_requests"], 1)
                self.assertEqual(len(self.fixture.requests), 1)

    def test_receipt_requires_id_and_consistent_token_totals(self):
        payload = {
            "id": "request-123", "model": NOSANA_MODEL_ID,
            "choices": [{"message": {"content": "Synthetic response."}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
        }
        for change in (
            {"id": None}, {"id": " "},
            {"usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 13}},
            {"usage": {"prompt_tokens": 10, "completion_tokens": 4}},
        ):
            with self.subTest(change=change):
                with self.assertRaisesRegex(ExactCallError, "NOSANA_FIXTURE_RECEIPT_REQUIRED"):
                    decode_response(json.dumps({**payload, **change}).encode(), self.request)

    def test_timed_out_fixture_attempt_is_terminal(self):
        self.fixture.faults[1] = "delay"
        result = self.execute(limits={"request_timeout_seconds": .2, "run_deadline_seconds": 5})
        self.assertEqual(result["execution_status"], "FAILED")
        self.assertIn(result["error"], {"TRANSPORT_TIMEOUT", "DEADLINE_EXCEEDED"})
        self.assertEqual(len(self.fixture.requests), 1)
        self.assertIsNone(result["final_answer"])

    def test_stop_after_dispatch_never_reissues_on_same_nonce_or_restart(self):
        self.fixture.faults[1] = "delay"
        plan = self.plan()
        self.start(plan)
        self.assertTrue(self.fixture.entered.wait(5))
        self.assertEqual(self.service.cancel(plan["run_id"])["execution_status"], "CANCELLED")
        self.fixture.release.set()
        result = self.service.wait(plan["run_id"], 5)
        self.assertEqual(result["execution_status"], "CANCELLED")
        self.assertIsNone(result["final_answer"])
        with self.assertRaisesRegex(ExactCallError, "AUTHORIZATION_ALREADY_CONSUMED"):
            self.start(plan)
        self.service.close()
        reopened = CriticalPromptLoopService(self.manager, self.root / "trace")
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.get(plan["run_id"])["execution_status"], "CANCELLED")
        self.assertTrue(reopened.verify(plan["run_id"])["ok"])
        self.assertEqual(len(self.fixture.requests), 1)

    def test_nosana_secret_shape_is_redacted_without_credentials(self):
        synthetic = "nos_" + "fixture-only-1234567"
        self.assertEqual(redact_secret_text(f"example {synthetic}"), "example [REDACTED]")


if __name__ == "__main__":
    unittest.main()
