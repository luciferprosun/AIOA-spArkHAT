"""Exercise the bound CPL fixture endpoint without opening a connection."""

import json
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, PropertyMock, patch, sentinel

from runtime.mission import coding_cpl
from runtime.mission.warrant import WarrantError

from critical_loop.service import CriticalPromptLoopService, RunPlan, _Run
from providers import config, exact
from providers.messages import ChatMessage


APPROVED_BASE = "http://127.0.0.1:10123/api/v1"
OTHER_BASE = "http://127.0.0.1:10124/api/v1"


class ProviderAdapterBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.manager = object.__new__(config.ProviderManager)
        self.manager._strict_coding = None
        self.manager.fixture_base_url = APPROVED_BASE
        self.manager.provider_chain = [config.ProviderConfig("openrouter", coding_cpl.FIXTURE_MODEL)]
        self.messages = (ChatMessage("user", "Review the synthetic fixture."),)
        self.request = exact.ExactRequest("openrouter", coding_cpl.FIXTURE_MODEL, self.messages, 32,
                                          transport_scope="TEST")
        self.hooks = (Mock(), Mock())
        self.deadline = time.monotonic() + 10

    def call(self):
        return self.manager.generate_exact(
            self.request, exact.CancellationToken(), self.deadline,
            fixture_dispatch=self.hooks, expected_fixture_base_url=APPROVED_BASE,
        )

    def test_changed_fixture_endpoint_fails_before_adapter_construction(self):
        self.manager.fixture_base_url = OTHER_BASE
        with patch.object(config, "OpenAICompatibleProvider") as constructor, \
             patch.object(exact, "generate_http_exact") as send:
            with self.assertRaisesRegex(exact.ExactCallError, "CPL_CODING_FIXTURE_DESTINATION_CHANGED"):
                self.call()
        constructor.assert_not_called()
        send.assert_not_called()

    def test_adapter_uses_the_same_base_value_checked_at_entry(self):
        with patch.object(config.ProviderManager, "fixture_base_url", new_callable=PropertyMock,
                          side_effect=[APPROVED_BASE, OTHER_BASE, APPROVED_BASE], create=True) as base, \
             patch.object(exact, "generate_http_exact", return_value=sentinel.result) as send:
            self.assertIs(self.call(), sentinel.result)
        base.assert_called_once_with()
        self.assertEqual(send.call_args.args[0].base_url, APPROVED_BASE)
        self.assertEqual(send.call_args.kwargs, {
            "fixture": True, "before_send": self.hooks[0], "begin_post": self.hooks[1],
        })

    def test_bound_cpl_rejects_an_injected_fixture_manager_before_send(self):
        service = object.__new__(CriticalPromptLoopService)
        service.scope = "TEST"
        service.manager = SimpleNamespace(fixture_base_url=APPROVED_BASE, generate_exact=Mock())
        service._execution_guard = None
        service._secrets = ()
        service._lock = threading.RLock()
        payload = {
            "limits": {}, "provider_connection_id": "openrouter", "models": [coding_cpl.FIXTURE_MODEL] * 4,
            "cost": {}, "coding_candidate": {"patchset_sha256": "a" * 64},
        }
        run = _Run(
            RunPlan("fixture", json.dumps(payload), "b" * 64, "unused", self.deadline),
            {"execution_status": "DRAFTING", "generation_requests": 0},
            deadline=self.deadline, coding_guard=Mock(), expected_fixture_base_url=APPROVED_BASE,
        )
        with self.assertRaisesRegex(exact.ExactCallError, "CPL_CODING_PROVIDER_DENIED"):
            service._call(run, coding_cpl.FIXTURE_MODEL, self.messages, 32)
        service.manager.generate_exact.assert_not_called()

        service.manager = self.manager
        run.coding_preflight = Mock(side_effect=exact.ExactCallError("CODING_CPL_STAGE_FENCED"))
        with (patch.object(self.manager, "generate_exact") as send,
              self.assertRaisesRegex(exact.ExactCallError, "CODING_CPL_STAGE_FENCED")):
            service._call(run, coding_cpl.FIXTURE_MODEL, self.messages, 32)
        run.coding_preflight.assert_called_once_with()
        send.assert_not_called()

    def test_review_requires_an_exact_fixture_destination_and_current_adapter(self):
        controller = object.__new__(coding_cpl.CoreCodingCPL)
        controller.service = SimpleNamespace(scope="TEST", manager=self.manager)
        review = {"binding": {"adapter_id": coding_cpl.OPENROUTER_ADAPTER}, "fixture_base_url": APPROVED_BASE}
        with patch.object(coding_cpl.mission_capabilities, "require_current_adapter_binding") as current:
            controller._require_provider_review(review)
            current.assert_called_once_with(coding_cpl.OPENROUTER_ADAPTER, review["binding"], scope="TEST")
            self.manager.fixture_base_url = OTHER_BASE
            with self.assertRaisesRegex(WarrantError, "CODING_CPL_FIXTURE_DESTINATION_CHANGED"):
                controller._require_provider_review(review)
            self.manager.fixture_base_url = "http://localhost:10123/api/v1"
            with self.assertRaisesRegex(WarrantError, "CODING_CPL_FIXTURE_DESTINATION_INVALID"):
                controller._require_provider_review(review)
