# tests/test_recovery13_github_model_tools.py
"""Tests for runtime/mission/github_model_tools.py (RECOVERY-13).

CLEAN tests: they import ONLY the new module (loaded by file path, so no
repo package ``__init__`` is executed) plus fixtures defined here. They do
not import, run or touch any other repo code, and they never touch the
network. Dynamic execution is done by a separate worker.
"""

import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.dirname(HERE)
MODULE_PATH = os.path.join(WORK, "runtime", "mission", "github_model_tools.py")
PROMPT_PATH = os.path.join(WORK, "runtime", "mission", "github_model_system_prompt.md")
JSON_PATH = os.path.join(WORK, "runtime", "mission", "github_model_tools.json")


def _load_module():
    spec = importlib.util.spec_from_file_location("github_model_tools", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    # dataclasses with ``from __future__ import annotations`` resolve string
    # annotations via sys.modules[cls.__module__]; the module must be
    # registered before exec_module, or collection fails with AttributeError.
    sys.modules["github_model_tools"] = module
    spec.loader.exec_module(module)
    return module


gmt = _load_module()

OP = "a" * 32
BASE_SHA = "b" * 40
TREE_SHA = "c" * 40
PLAN_DIGEST = "d" * 64
NOW = 1000000.0


class FakeSnapshot:
    def __init__(self, sha, entries):
        self.sha = sha
        self.entries = entries


class FakeChain:
    """Fake V1 chain: records every call; returns canned outcomes."""

    def __init__(self):
        self.calls = []
        self.read_result = (BASE_SHA, FakeSnapshot(TREE_SHA, {
            "src/example.py": ("100644", "blob", "e" * 40),
        }))
        self.blob_result = b"print('hi')\n"
        self.plan_digest = PLAN_DIGEST
        self.execute_result = {
            "state": "COMMIT_AND_DRAFT_PR_VERIFIED",
            "remote_effect_verified": True,
            "commit_sha": "f" * 40,
            "branch": "aioa/change-" + OP,
            "pr_url": "https://github.com/luciferprosun/AIOA-spArkHAT/pull/1",
        }
        self.readback_result = {
            "state": "COMMIT_AND_DRAFT_PR_VERIFIED",
            "remote_effect_verified": True,
            "live_verified": False,
            "commit_sha": "f" * 40,
            "branch": "aioa/change-" + OP,
            "pr_url": "https://github.com/luciferprosun/AIOA-spArkHAT/pull/1",
        }

    def chain(self):
        return gmt.V1Chain(
            read_demo_base=self.read_demo_base,
            read_blob=self.read_blob,
            build_selected_plan=self.build_selected_plan,
            require_review_operation=self.require_review_operation,
            execute_create_only=self.execute_create_only,
            readback=self.readback,
            guardian_check=lambda: True,
            check_cumulative_spend=lambda *, spent_usd, next_cost_usd: None,
        )

    def read_demo_base(self, **kwargs):
        self.calls.append(("read_demo_base", kwargs))
        return self.read_result

    def read_blob(self, path, blob_sha):
        self.calls.append(("read_blob", path, blob_sha))
        return self.blob_result

    def build_selected_plan(self, **kwargs):
        self.calls.append(("build_selected_plan", kwargs))
        digest = self.plan_digest

        class Plan:
            def digest(self):
                return digest

        return Plan()

    def require_review_operation(self, operation, *, session_id, epoch):
        self.calls.append(("require_review_operation", operation, session_id, epoch))
        return {"review_digest": "0" * 64}

    def execute_create_only(self, **kwargs):
        self.calls.append(("execute_create_only", kwargs))
        return dict(self.execute_result)

    def readback(self, **kwargs):
        self.calls.append(("readback", kwargs))
        return dict(self.readback_result)


def _session(fake=None, qualified=False):
    fake = fake or FakeChain()
    session = gmt.ModelToolSession(chain=fake.chain(), v1_qualified=qualified)
    session.clock = lambda: NOW
    return session, fake


def _edit_args():
    return {
        "operation_id": OP,
        "base_sha": BASE_SHA,
        "base_tree_sha": TREE_SHA,
        "title": "Test change",
        "body": "Test body.",
        "files": [
            {"path": "src/example.py", "operation": "MODIFY", "content": "print('hi')\n"},
        ],
    }


def _warrant():
    return gmt.Warrant(
        warrant_id="w-1", operation_id=OP, plan_digest=PLAN_DIGEST,
        expires_at=NOW + 300, approved=True,
    )


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

def test_tool_schemas_are_valid_json_schema():
    tools = gmt.tools_json()
    assert [t["function"]["name"] for t in tools] == [
        "github_read", "github_edit_create", "github_review",
        "github_commit_push_pr", "github_readback",
    ]
    for tool in tools:
        assert tool["type"] == "function"
        fn = tool["function"]
        assert isinstance(fn["name"], str) and fn["name"]
        assert isinstance(fn["description"], str) and len(fn["description"]) > 20
        params = fn["parameters"]
        assert params["type"] == "object"
        assert isinstance(params["properties"], dict) and params["properties"]
        assert isinstance(params["required"], list)
        assert set(params["required"]) <= set(params["properties"])
        assert params.get("additionalProperties") is False


def test_tools_json_file_matches_module():
    with open(JSON_PATH, encoding="utf-8") as fh:
        from_file = json.load(fh)
    assert from_file == gmt.tools_json()


def test_tool_descriptions_contain_no_secrets():
    text = json.dumps(gmt.tools_json())
    assert not re.search(r"ghp_|github_pat_|sk-|token|secret|password", text, re.IGNORECASE)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def test_dispatch_rejects_unknown_tool():
    session, _ = _session()
    result = gmt.dispatch(session, "github_push_main", {})
    assert result.status == "VALIDATION_ERROR"
    assert result.reason == "UNKNOWN_TOOL"


def test_dispatch_rejects_invalid_arguments():
    session, _ = _session()
    # missing required plan_digest + bad operation_id pattern + extra property
    result = gmt.dispatch(session, "github_review", {
        "operation_id": "not-hex", "surprise": 1,
    })
    assert result.status == "VALIDATION_ERROR"
    assert result.reason == "VALIDATION_FAILED"


def test_edit_rejects_out_of_bounds_patch():
    session, _ = _session()
    args = _edit_args()
    args["files"] = [
        {"path": "src/a.py", "operation": "ADD", "content": "x\n"},
        {"path": "src/b.py", "operation": "ADD", "content": "x\n"},
        {"path": "src/c.py", "operation": "ADD", "content": "x\n"},
        {"path": "src/d.py", "operation": "ADD", "content": "x\n"},
    ]
    result = gmt.dispatch(session, "github_edit_create", args)
    assert result.status == "VALIDATION_ERROR"
    # 4 files breach the schema maxItems=3 (VALIDATION_FAILED) and the V1
    # 1-3 file bound alike; either reason proves the bound is enforced.
    assert result.reason in ("VALIDATION_FAILED", "V1_BOUNDS")


def test_edit_rejects_forbidden_path():
    session, _ = _session()
    args = _edit_args()
    args["files"] = [
        {"path": ".github/workflows/evil.yml", "operation": "ADD", "content": "x\n"},
    ]
    result = gmt.dispatch(session, "github_edit_create", args)
    assert result.status == "VALIDATION_ERROR"


def test_edit_rejects_guessed_sha():
    session, _ = _session()
    args = _edit_args()
    args["base_sha"] = "not-a-sha"
    result = gmt.dispatch(session, "github_edit_create", args)
    assert result.status == "VALIDATION_ERROR"


# ---------------------------------------------------------------------------
# Gates: STOP / warrant / Guardian / budget / qualification
# ---------------------------------------------------------------------------

def test_stop_gate_blocks_every_tool():
    session, fake = _session()
    session.stop("STOPPED_BY_HUMAN")
    for tool, args in [
        ("github_read", {"repository": gmt.REPOSITORY}),
        ("github_edit_create", _edit_args()),
        ("github_review", {"operation_id": OP, "plan_digest": PLAN_DIGEST}),
        ("github_commit_push_pr", {"operation_id": OP, "plan_digest": PLAN_DIGEST, "warrant_id": "w-1"}),
        ("github_readback", {"operation_id": OP, "plan_digest": PLAN_DIGEST,
                             "expected_commit_sha": "f" * 40,
                             "expected_branch": "aioa/change-" + OP}),
    ]:
        result = gmt.dispatch(session, tool, args)
        assert result.status == "HELD", tool
        assert result.reason == "STOP", tool
    assert fake.calls == []


def test_commit_push_without_warrant_is_held_and_never_touches_network():
    session, fake = _session(qualified=True)
    result = gmt.dispatch(session, "github_commit_push_pr", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST, "warrant_id": "w-1",
    })
    assert result.status == "HELD"
    assert result.reason in ("WARRANT_NOT_FOUND", "WARRANT_REQUIRED")
    assert not [c for c in fake.calls if c[0] == "execute_create_only"]


def test_commit_push_with_expired_warrant_is_held():
    session, fake = _session(qualified=True)
    warrant = _warrant()
    warrant.expires_at = NOW - 1
    session.register_warrant(warrant)
    result = gmt.dispatch(session, "github_commit_push_pr", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST, "warrant_id": "w-1",
    })
    assert result.status == "HELD"
    assert result.reason == "WARRANT_INVALID"
    assert not [c for c in fake.calls if c[0] == "execute_create_only"]


def test_commit_push_with_warrant_but_no_qualification_is_held():
    session, fake = _session(qualified=False)
    session.register_warrant(_warrant())
    result = gmt.dispatch(session, "github_commit_push_pr", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST, "warrant_id": "w-1",
    })
    assert result.status == "HELD"
    assert result.reason == "QUALIFICATION_REQUIRED"
    assert not [c for c in fake.calls if c[0] == "execute_create_only"]


def test_commit_push_with_warrant_and_qualification_calls_chain_once():
    session, fake = _session(qualified=True)
    session.register_warrant(_warrant())
    session.plans[OP] = {"plan_digest": PLAN_DIGEST}
    result = gmt.dispatch(session, "github_commit_push_pr", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST, "warrant_id": "w-1",
    })
    assert result.status == "ok"
    assert result.data["commit_sha"] == "f" * 40
    assert result.data["branch"] == "aioa/change-" + OP
    assert len([c for c in fake.calls if c[0] == "execute_create_only"]) == 1


def test_guardian_denied_blocks_edit():
    fake = FakeChain()
    chain = fake.chain()
    chain.guardian_check = lambda: False
    session = gmt.ModelToolSession(chain=chain)
    session.clock = lambda: NOW
    result = gmt.dispatch(session, "github_edit_create", _edit_args())
    assert result.status == "HELD"
    assert result.reason == "GUARDIAN_DENIED"
    assert not [c for c in fake.calls if c[0] == "build_selected_plan"]


def test_budget_exceeded_blocks_read():
    fake = FakeChain()
    chain = fake.chain()

    def _over_budget(*, spent_usd, next_cost_usd):
        raise ValueError("BUDGET_EXCEEDED")

    chain.check_cumulative_spend = _over_budget
    session = gmt.ModelToolSession(chain=chain)
    session.clock = lambda: NOW
    result = gmt.dispatch(session, "github_read", {"repository": gmt.REPOSITORY})
    assert result.status == "HELD"
    assert result.reason == "BUDGET_EXCEEDED"
    assert fake.calls == []


# ---------------------------------------------------------------------------
# UNKNOWN is never retried automatically
# ---------------------------------------------------------------------------

def test_unknown_outcome_is_never_retried():
    session, fake = _session(qualified=True)
    session.register_warrant(_warrant())
    session.plans[OP] = {"plan_digest": PLAN_DIGEST}
    fake.execute_result = {"state": "UNRESOLVED", "remote_effect_verified": False}
    args = {"operation_id": OP, "plan_digest": PLAN_DIGEST, "warrant_id": "w-1"}
    first = gmt.dispatch(session, "github_commit_push_pr", args)
    assert first.status == "UNKNOWN"
    assert first.reason == "OUTCOME_UNKNOWN"
    second = gmt.dispatch(session, "github_commit_push_pr", args)
    assert second.status == "HELD"
    assert second.reason == "UNKNOWN_NOT_RETRIED"
    assert len([c for c in fake.calls if c[0] == "execute_create_only"]) == 1


def test_readback_unknown_is_never_retried():
    session, fake = _session()
    fake.readback_result = {"state": "UNRESOLVED", "remote_effect_verified": False}
    args = {"operation_id": OP, "plan_digest": PLAN_DIGEST,
            "expected_commit_sha": "f" * 40, "expected_branch": "aioa/change-" + OP}
    first = gmt.dispatch(session, "github_readback", args)
    assert first.status == "UNKNOWN"
    second = gmt.dispatch(session, "github_readback", args)
    assert second.status == "HELD"
    assert second.reason == "UNKNOWN_NOT_RETRIED"
    assert len([c for c in fake.calls if c[0] == "readback"]) == 1


# ---------------------------------------------------------------------------
# Read / review / readback happy paths + secret scrubbing
# ---------------------------------------------------------------------------

def test_read_returns_base_and_tree_without_warrant():
    session, fake = _session()
    result = gmt.dispatch(session, "github_read", {
        "repository": gmt.REPOSITORY, "paths": ["src/example.py"],
    })
    assert result.status == "ok"
    assert result.data["base_sha"] == BASE_SHA
    assert result.data["base_tree_sha"] == TREE_SHA
    assert result.data["files"][0]["path"] == "src/example.py"
    assert result.data["files"][0]["blob_sha"] == "e" * 40


def test_review_needs_envelope_registered_by_aioa():
    session, fake = _session()
    result = gmt.dispatch(session, "github_review", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST,
    })
    assert result.status == "HELD"
    assert result.reason == "REVIEW_ENVELOPE_MISSING"


def test_review_passes_with_registered_envelope():
    session, fake = _session()
    session.register_review_envelope(OP, {"policy_epoch": 0})
    session.plans[OP] = {"plan_digest": PLAN_DIGEST}
    result = gmt.dispatch(session, "github_review", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST,
    })
    assert result.status == "ok"
    assert result.data["review"]["passed"] is True


def test_readback_verified_ok():
    session, fake = _session()
    result = gmt.dispatch(session, "github_readback", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST,
        "expected_commit_sha": "f" * 40, "expected_branch": "aioa/change-" + OP,
    })
    assert result.status == "ok"
    assert result.data["remote_effect_verified"] is True
    assert result.data["state"] == "COMMIT_AND_DRAFT_PR_VERIFIED"


def test_results_never_leak_secrets():
    session, fake = _session()
    fake.execute_result = {
        "state": "COMMIT_AND_DRAFT_PR_VERIFIED",
        "remote_effect_verified": True,
        "commit_sha": "f" * 40,
        "branch": "aioa/change-" + OP,
        "pr_url": "https://github.com/luciferprosun/AIOA-spArkHAT/pull/1",
        "token": "ghp_" + "x" * 36,
        "installation_token": "ghs_" + "y" * 36,
        "api_key": "sk-" + "z" * 20,
    }
    session2, _ = _session(qualified=True)
    session2.register_warrant(_warrant())
    session2.plans[OP] = {"plan_digest": PLAN_DIGEST}
    # reuse the leaky fake chain on the qualified session
    session2.chain = fake.chain()
    result = gmt.dispatch(session2, "github_commit_push_pr", {
        "operation_id": OP, "plan_digest": PLAN_DIGEST, "warrant_id": "w-1",
    })
    assert result.status == "ok"
    blob = json.dumps(result.to_dict())
    assert "ghp_" not in blob
    assert "ghs_" not in blob
    assert "sk-" not in blob
    assert "token" not in result.data
    assert "installation_token" not in result.data
    assert "api_key" not in result.data


def test_scrub_redacts_token_shaped_values():
    scrubbed = gmt._scrub({"status": "ok", "pr_url": "https://example.invalid/x",
                           "token": "ghp_" + "x" * 36})
    assert "token" not in scrubbed
    assert scrubbed["pr_url"].endswith("/x")


# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------

def test_system_prompt_contains_the_bans():
    with open(PROMPT_PATH, encoding="utf-8") as fh:
        prompt = fh.read()
    lowered = prompt.lower()
    assert "nie omijaj review" in lowered
    assert "nie omijaj warrantu" in lowered
    assert "nie pchasz do main" in lowered or "nigdy push do main" in lowered
    assert "nie zgaduj sha" in lowered
    assert "held" in lowered
    assert "unknown" in lowered
    assert "github_read" in prompt and "github_readback" in prompt
    assert "8192" in prompt
    assert "token" in lowered  # the prompt forbids asking for tokens
