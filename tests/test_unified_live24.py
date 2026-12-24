"""Acceptance through the Unified launcher and owner-session routes with fixture IO."""
import json
from types import SimpleNamespace

import pytest

from providers.exact import ExactCallError, decode_response
from providers.modular_openrouter import ModularOpenRouter
from providers.openai_compatible import LLAMA_MODEL, LLAMA_SELECTOR, OpenAICompatibleProvider
from providers.tool_calling import ToolCall
from runtime import webapp
from runtime.browser_agent import public_navigation as navigation
from runtime.mission import modular_github

import test_modular_github_app as app
from test_spark_public_navigation import ORIGIN, WireFixture

MODEL = {"id": LLAMA_MODEL, "name": "Llama fixture", "price_class": "FREE",
         "pricing_usd": {"prompt": "0", "completion": "0"},
         "supported_parameters": ["tools", "tool_choice"]}
CHAT = "/api/mod/chat"
CONNECTIONS = "/api/mod/connections"


def test_launcher_composes_owner_chat_scoped_github_and_spark_browser(tmp_path, monkeypatch):
    state = tmp_path / "state"
    workspace = tmp_path / "workspace"
    state.mkdir(mode=0o700)
    workspace.mkdir(mode=0o700)
    operator = state / "operator.env"
    operator.write_text("AIOA_QUESTION_TOKEN=" + "8" * 64 + "\n")
    operator.chmod(0o600)
    monkeypatch.setenv("AIOA_MODULAR_CODING", "1")
    monkeypatch.setenv("OPENAI_COMPATIBLE_BASE_URL", "https://llama.example.invalid/v1")
    monkeypatch.setenv("OPENAI_COMPATIBLE_API_KEY", "synthetic-fixture-key")
    monkeypatch.setattr("sys.argv", [
        "runtime.webapp", "--modular-question", "LIVE", "--modular-web-agent", "--host",
        "127.0.0.1", "--port", "40920", "--state-dir", str(state), "--coding-workspace", str(workspace),
    ])
    monkeypatch.setattr(ModularOpenRouter, "catalog", lambda self, refresh=False: ([MODEL], None))
    requests = []

    def conversational(self, request, cancel):
        requests.append(request)
        return SimpleNamespace(content="Synthetic conversation", request_id="fixture-chat",
                               cost_usd="0", usage=None, finish_reason="stop")

    def compatibility(self, request, cancel, deadline):
        cancel.check(deadline)
        requests.append(request)
        return decode_response(json.dumps({
            "model": LLAMA_MODEL, "id": "fixture-compatible", "choices": [
                {"finish_reason": "stop", "message": {"content": "Synthetic compatible reply"}},
            ],
        }).encode(), request)

    monkeypatch.setattr(ModularOpenRouter, "generate", conversational)
    monkeypatch.setattr(OpenAICompatibleProvider, "generate_exact", compatibility)

    repo = next(iter(modular_github.REPOSITORIES))
    broker_wire = WireFixture()
    broker_wire.responses = [broker_wire.ok(b"<main>Synthetic document</main>")]
    original_init = navigation.PublicNavigationBroker.__init__

    def fixture_broker(broker):
        original_init(broker, offline_wire=broker_wire)

    monkeypatch.setattr(navigation.PublicNavigationBroker, "__init__", fixture_broker)
    upstream = app.GitHubFixture(state)
    upstream.responses[app.ROOT][1].update(private=False, visibility="public")
    monkeypatch.setattr(modular_github.github_remote, "_https_once", lambda *a: pytest.fail("unbound egress"))
    model_calls = []

    def agent(self, request, turns, tools, cancel, deadline, *, final, observe, guard):
        cancel.check(deadline)
        guard()
        assert not final and not turns
        assert [tool["function"]["name"] for tool in tools] == ["github_repository"]
        model_calls.append("proposal")
        observe("github-fixture-one", "0", None)
        return None, "tool_calls", ToolCall("fixture", "github_repository", "{}")

    monkeypatch.setattr(ModularOpenRouter, "generate_agent", agent)

    class InProcessServer:
        server_port = 40920

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def serve_forever(self):
            question = self.question
            token = question.create_session()["token"]
            with pytest.raises(ExactCallError, match="QUESTION_SESSION_REQUIRED"):
                question.request("", "GET", "/api/mod/models")

            def send(id_, prompt, model=MODEL["id"], **extra):
                return question.request(token, "POST", CHAT, {
                    "id": id_ * 32, "prompt": prompt, "model": model, "mode": "AUTO", **extra,
                })[1]

            status = question.request(token, "GET", "/api/mod/status")[1]
            assert status["unified"]["cpl"]["state"] == "HELD"
            assert status["github_workspace"]["publication"]["production"] == "DISABLED"
            catalog = question.request(token, "GET", "/api/mod/models")[1]["models"]
            assert catalog[0]["aliases"] == ["llama", "llama-openrouter"]
            assert catalog[-1]["id"] == LLAMA_SELECTOR and not catalog[-1]["agent_supported"]
            assert send("a", "Synthetic conversational question")["reply"] == "Synthetic conversation"
            assert send("b", "Synthetic compatible question", LLAMA_SELECTOR)["provider"] == "openai-compat"
            assert len(requests[-1].messages) == 2  # Different provider, no previous conversation.
            assert send("c", "Follow up", LLAMA_SELECTOR)["history_turns"] == 1
            assert send("d", "Back to the first model")["history_turns"] == 1

            scope = {"repository": repo, "branch": "main", "path": ""}
            task = dict(commander=["github_repository"], github=scope)
            with pytest.raises(ExactCallError, match="MOD_AGENT_MODEL_UNAVAILABLE"):
                send("e", f"Read GitHub repository {repo}", LLAMA_SELECTOR, **task)
            assert not model_calls and not upstream.calls
            result = send("e", f"Read GitHub repository {repo}", **task)
            assert result["state"] == "HELD" and result["execution"]["reason"] == "READ_HOST_REQUIRED"
            assert not result["tool_receipts"] and not result.get("commander_results")
            with pytest.raises(ExactCallError, match="MOD_NO_REPLAY"):
                send("e", f"Read GitHub repository {repo}", **task)
            assert model_calls == ["proposal"] and not upstream.calls

            # Positive owner path through the existing enrolled App. The issuer,
            # repository, token and transport all belong to this isolated fixture.
            assert question.modular.connect.github_app.configured()
            question.modular.connect.github_app = upstream.source
            binding = app.enroll(question, token)
            assert binding["receipt"]["upstream"]["identity"]["visibility"] == "public"
            proposal = app.prepare(question, token, app.prompt())["connect_proposal"]
            result = app.approve(question, token, proposal)
            assert result["receipt"]["state"] == "OBSERVED"
            assert result["receipt"]["transport"] == "OFFLINE_GITHUB_APP_FIXTURE"
            assert result["data"]["repository_id"] == app.SCOPE["repository_id"]
            assert result["receipt"]["provenance"]["head_sha"] == app.HEAD
            statuses = result["receipt"]["upstream"]["http_statuses"]["repository_read"]
            assert statuses == [200] * 5
            calls = list(upstream.calls)
            with pytest.raises(ExactCallError, match="CONNECT_NO_REPLAY"):
                app.approve(question, token, proposal)
            assert upstream.calls == calls and model_calls == ["proposal"]

            assert send("f", "Publish a PDF from " + ORIGIN + " to GitHub")["state"] == "NEEDS_SCOPE"
            result = question.request(token, "POST", CONNECTIONS, {
                "service": "browser_document", "operation": navigation.OPERATION,
                "action": "read", "id": "f" * 32, "navigation": "open",
                "arguments": {"origin": ORIGIN, "url": ORIGIN + "/fixture"},
            })[1]
            assert result["receipt"]["transport_mode"] == "OFFLINE_FIXTURE"
            assert result["observation"]["text"] == "Synthetic document"
            assert len(broker_wire.requests) == 1 and not broker_wire.open_sockets
            assert result["receipt"]["chromium"] == navigation.LIVE_BLOCKER

            def pdf_agent(self, request, turns, tools, cancel, deadline, *, final, observe,
                          required=False, guard=None):
                guard()
                if not final:
                    assert required and [tool["function"]["name"] for tool in tools] == ["web_fetch"]
                    observe("pdf-fixture-source", "0", None)
                    args = json.dumps({"url": ORIGIN + "/fixture"})
                    return None, "tool_calls", ToolCall("pdf_fixture", "web_fetch", args)
                assert not tools and "Synthetic document" in turns[-1].content
                observe("pdf-fixture-summary", "0", None)
                return "The fixture describes a synthetic document.", "stop", None

            monkeypatch.setattr(ModularOpenRouter, "generate_agent", pdf_agent)
            broker_wire.answers.append(("93.184.216.34",))
            broker_wire.responses.append(broker_wire.ok(b"<main>Synthetic document</main>"))
            result = send("0", "Summarize " + ORIGIN + "/fixture as a downloadable PDF")
            assert result["state"] == "OFFLINE_FIXTURE" and result["sources"] == [ORIGIN + "/fixture"]
            assert result["artifact_receipt"]["source_receipt_sha256"] == result["page_reads"][0]["receipt"]["receipt_sha256"]
            assert result["artifact_draft"]["media_type"] == "application/pdf"
            assert len(broker_wire.requests) == 2 and not broker_wire.open_sockets
            with pytest.raises(ExactCallError, match="REPORT_REQUEST_DENIED"):
                question.request(token, "POST", "/api/mod/coding", {"action": "approve_spark_report"})
            with pytest.raises(ExactCallError, match="MOD_ROUTE_DENIED"):
                question.request(token, "POST", "/api/native-operator", {"op": "github_write_approve"})
            self.ran = True

    server = InProcessServer()

    def make_server(host, port, service):
        assert (host, port) == ("127.0.0.1", 40920)
        server.question = service.question
        return server

    monkeypatch.setattr(webapp, "make_server", make_server)
    webapp.main()
    assert server.ran and server.question.modular.writer is None
