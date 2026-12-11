"""HANDOFF-23: typed fetch -> PDF -> GitHub-plan task loop tests.

Fixture-only: the fetch is a stub, the base tree is a synthetic
GitTreeSnapshot, the PDF is built by the stdlib-only writer. No network,
no keys, no live GitHub.
"""

import pytest

from runtime.mission.agent_task_loop import (
    build_agent_pdf,
    public_web_fetch,
    run_fetch_pdf_publish_task,
)
from runtime.mission.git_publish import GitTreeSnapshot
from runtime.mission.git_objects import git_object


def _base_snapshot():
    return GitTreeSnapshot.from_regular_blobs(
        {"src/textutil.py": git_object("blob", b"fixture\n")}
    )


def _bindings(**overrides):
    values = {
        "fetch": lambda url: "line one\nline two\n",
        "source_url": "https://example.invalid/doc",
        "title": "Agent task",
        "operation_id": "a" * 32,
        "issued_at": 1796000000,
        "base": _base_snapshot(),
        "base_sha": "1" * 40,
        "source_sha": "2" * 40,
        "capsule_digest": "0" * 64,
        "source_reply_sha256": "2" * 64,
        "source_receipt_sha256": "3" * 64,
        "receipt_sha256": "4" * 64,
    }
    values.update(overrides)
    return values


def test_pdf_shape():
    raw = build_agent_pdf("Agent task", ["one", "two"])
    assert raw.startswith(b"%PDF-1.4\n")
    assert raw.endswith(b"%%EOF\n")
    assert len(raw) <= 32768
    assert b"/Count 1" in raw
    assert b"/Type /Page" in raw


def test_pdf_multi_page():
    raw = build_agent_pdf("Long", ["line %d" % index for index in range(200)])
    assert b"/Count 4" in raw


def test_pdf_transliterates_polish_to_ascii():
    raw = build_agent_pdf("Zażółć gęślą jaźń", ["zażółć gęślą jaźń"])
    assert all(byte < 128 for byte in raw)


def test_pdf_rejects_bad_title():
    with pytest.raises(ValueError, match="AGENT_PDF_DENIED"):
        build_agent_pdf("", ["one"])
    with pytest.raises(ValueError, match="AGENT_PDF_DENIED"):
        build_agent_pdf("bad\ntitle", ["one"])


def test_pdf_rejects_oversize():
    lines = ["x" * 85 for _ in range(3000)]
    with pytest.raises(ValueError, match="AGENT_PDF_TOO_LARGE"):
        build_agent_pdf("Too big", lines)


def test_task_loop_builds_plan_preview():
    result = run_fetch_pdf_publish_task(**_bindings())
    assert result["source_url"] == "https://example.invalid/doc"
    assert result["source_text_chars"] > 0
    assert 0 < result["pdf_bytes"] <= 32768
    assert len(result["pdf_sha256"]) == 64
    assert len(result["plan_digest"]) == 64
    assert result["plan_branch"].startswith("aioa/pdf-")
    assert result["scope"]["paths"] == ("agent-demo/task-" + "a" * 32 + ".pdf",)
    assert result["scope"]["operations"] == ("ADD",)
    assert result["remote_write_allowed"] is False
    assert result["gate"] == "BLOCKED_EXACT_OWNER_GO_AND_CREATE_ONLY_TRANSPORT"
    assert result["qualification_required"] is True


def test_task_loop_rejects_empty_fetch():
    with pytest.raises(ValueError, match="AGENT_TASK_EMPTY"):
        run_fetch_pdf_publish_task(**_bindings(fetch=lambda url: "   \n"))


def test_task_loop_rejects_bad_url():
    with pytest.raises(ValueError, match="AGENT_TASK_URL"):
        run_fetch_pdf_publish_task(**_bindings(source_url="ftp://example.invalid/x"))


def test_task_loop_rejects_bad_operation_id():
    with pytest.raises(ValueError, match="AGENT_TASK_OPERATION"):
        run_fetch_pdf_publish_task(**_bindings(operation_id="xyz"))


def test_public_web_fetch_requires_callable_protected():
    with pytest.raises(ValueError, match="AGENT_FETCH_CONFIGURATION"):
        public_web_fetch(protected=None)
