"""The existing authenticated conversation and coding console share one Core."""

import json
import unittest
from unittest.mock import patch

import test_nz11_coding_web as web

from runtime.mission.coding_tasks import coding_http_request


class MissionWebTests(unittest.TestCase):
    def setUp(self):
        self.host = web.CodingWebTests()
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)
        self.request = self.host.request
        self.intake = {"mode": "coding-mission", "prompt": "Add a module.",
                       "mission": {"schema": "aioa.coding-mission-request.v1"}}
        self.intent = "coding-coding_mission_intake-v1"

    def test_conversation_intake_uses_proposal_port_without_model_call(self):
        proposed = {"mission_id": "example", "stage": "TASK_RECEIVED"}
        with (
            patch.object(self.host.runtime, "coding_request", return_value=proposed) as core,
            patch.object(self.host.runtime, "assistant_request") as muse,
        ):
            code, result = self.request("POST", "/api/chat", self.intake, intent=self.intent)
        self.assertEqual(code, 201)
        self.assertEqual(result["mission"], proposed)
        self.assertIs(result["provider_call"], False)
        core.assert_called_once_with(
            "coding_mission_intake", {"schema": self.intake["mission"]["schema"],
                                      "prompt": self.intake["prompt"]},
            principal=self.host.service._coding_principals["MANAGE"],
        )
        muse.assert_not_called()

    def test_conversation_cannot_supply_approval_or_substitute_prompt(self):
        with (
            patch.object(self.host.runtime, "coding_request") as core,
            patch.object(self.host.runtime, "assistant_request") as muse,
        ):
            for change, path, token, intent, status in (
                ({}, "/api/chat", False, self.intent, 403),
                ({}, "/api/chat", True, None, 403),
                ({}, "/api/chat", True, "coding-coding_mission_authorize-v1", 403),
                ({}, "/api/chat?approve=1", True, self.intent, 400),
                ({"approved": True}, "/api/chat", True, self.intent, 400),
                ({"mission": {"prompt": "substituted"}}, "/api/chat", True, self.intent, 400),
            ):
                with self.subTest(change=change, path=path, intent=intent):
                    self.assertEqual(self.request(
                        "POST", path, {**self.intake, **change}, token=token, intent=intent,
                    )[0], status)
        core.assert_not_called()
        muse.assert_not_called()

    def test_status_capabilities_and_owner_actions_share_the_existing_coding_port(self):
        status = "/api/agent/coding/missions/example"
        capabilities = "/api/agent/coding/mission-capabilities"
        authorize = "/api/agent/coding/coding_mission_authorize"
        payload = {"mission_id": "example", "reviewed_digest": "a" * 64}
        with patch.object(self.host.runtime, "coding_request", return_value={}) as core:
            self.assertEqual(self.request("GET", status, token=False)[0], 403)
            self.assertEqual(self.request("GET", status)[0], 200)
            core.assert_called_once_with("coding_mission_status", {"mission_id": "example"},
                                         principal=self.host.service._coding_principals["READ"])
            core.reset_mock()
            self.assertEqual(self.request("GET", capabilities)[0], 200)
            core.assert_called_once_with("coding_mission_capabilities", {},
                                         principal=self.host.service._coding_principals["READ"])
            core.reset_mock()
            self.assertEqual(self.request("POST", authorize, payload, intent=self.intent)[0], 403)
            core.assert_not_called()
            self.assertEqual(self.request("POST", authorize, payload,
                                          intent="coding-coding_mission_authorize-v1")[0], 200)
            core.assert_called_once_with("coding_mission_authorize", payload,
                                         principal=self.host.service._coding_principals["OWNER_APPROVAL"])

    def test_existing_chat_modes_keep_the_muse_entry_point(self):
        with patch.object(self.host.runtime, "assistant_request", return_value={"ok": True, "mode": "cpl"}) as muse:
            self.assertEqual(self.request("POST", "/api/chat", {"prompt": "Explain this."})[0], 201)
        muse.assert_called_once_with("Explain this.", mode="cpl", plan_options={})

    def test_existing_cli_reads_status_and_capabilities_through_the_same_server(self):
        connection = self.host.case.case.case.root / "mission-connection.json"
        connection.write_text(json.dumps({"port": self.host.server.server_port,
                                          "csrf_token": self.host.service.csrf_token}))
        connection.chmod(0o600)
        with patch.object(self.host.runtime, "coding_request", side_effect=lambda action, *_args, **_kw: {
            "action": action,
        }):
            self.assertEqual(coding_http_request(connection, "coding_mission_status", {"mission_id": "example"}),
                             {"action": "coding_mission_status"})
            self.assertEqual(coding_http_request(connection, "coding_mission_capabilities", {}),
                             {"action": "coding_mission_capabilities"})
        with self.assertRaisesRegex(ValueError, "CODING_REQUEST_SCHEMA"):
            coding_http_request(connection, "coding_mission_capabilities", {"mission_id": "example"})


if __name__ == "__main__":
    unittest.main()
