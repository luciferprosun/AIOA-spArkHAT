"""Typed fetch -> PDF -> GitHub-plan task loop (HANDOFF-23).

This is the one place the agent's demo loop lives as typed code: fetch a
public document through the mediated transport, render it as a bounded PDF,
and build a standalone ``PdfArtifactPlan`` for it. The loop is pure plan
construction — no transport, no credentials, no network, no effect:

* ``fetch`` is injected by the caller. Production callers pass a closure
  over the mediated ``runtime.tools.public_web.fetch_page`` (origin
  allow-list, redaction, no raw Chromium launch); see
  :func:`public_web_fetch`. Tests pass a stub.
* The PDF is built by a stdlib-only writer (the core has no PDF
  dependency): one bounded PDF, ``%PDF-`` header, ``%%EOF`` trailer,
  at most ``PDF_MAX_BYTES``.
* The plan is a ``PdfArtifactPlan`` (Git Data API, create-only,
  ``agent-demo/<name>.pdf``, ADD only). It opens no gate: publication
  still needs a valid owner-issued qualification scoped to this exact
  plan (``require_qualified_pdf_plan``) plus the owner's exact go-ahead.
  The returned preview says so explicitly: ``remote_write_allowed`` is
  always False here.

Model-JSON -> capsule binding (R13 gaps L-1..L-4) is deliberately NOT
done here: the loop takes typed arguments from host code, never a model
payload. A model may propose the task (title, source URL); host code
validates the values and calls this loop.
"""

from __future__ import annotations

import textwrap
import time

from runtime.mission.git_recipe import require, sha256
from runtime.mission.github_pdf_binary_path import (
    pdf_artifact_plan,
    pdf_artifact_scope,
    validate_pdf_bytes,
)
from runtime.mission.git_publish import PDF_MAX_BYTES

_PDF_VERSION = b"%PDF-1.4\n"
_PAGE_WIDTH = 595
_PAGE_HEIGHT = 842
_MARGIN = 56
_TITLE_SIZE = 16
_BODY_SIZE = 11
_LINE_HEIGHT = 14
_WRAP_WIDTH = 85
_FIRST_PAGE_LINES = 48
_LATER_PAGE_LINES = 52


_TRANSLITERATE = str.maketrans({
    "ą": "a", "ć": "c", "ę": "e", "ł": "l", "ń": "n", "ó": "o",
    "ś": "s", "ź": "z", "ż": "z",
    "Ą": "A", "Ć": "C", "Ę": "E", "Ł": "L", "Ń": "N", "Ó": "O",
    "Ś": "S", "Ź": "Z", "Ż": "Z",
    "à": "a", "á": "a", "â": "a", "ã": "a", "ä": "a", "å": "a",
    "è": "e", "é": "e", "ê": "e", "ë": "e",
    "ì": "i", "í": "i", "î": "i", "ï": "i",
    "ò": "o", "ô": "o", "õ": "o", "ö": "o", "ø": "o",
    "ù": "u", "ú": "u", "û": "u", "ü": "u",
    "ý": "y", "ÿ": "y", "ñ": "n", "ç": "c", "ß": "ss",
})


def _pdf_escape(text):
    # Helvetica here renders plain ASCII only; transliterate diacritics
    # instead of emitting bytes a viewer would show as mojibake.
    text = text.translate(_TRANSLITERATE)
    out = []
    for char in text:
        if char in "()\\":
            out.append("\\" + char)
        elif ord(char) < 32 or ord(char) == 127:
            out.append(" ")
        elif ord(char) > 127:
            out.append("?")
        else:
            out.append(char)
    return "".join(out)


def _wrap_lines(lines):
    wrapped = []
    for line in lines:
        require(type(line) is str, "AGENT_PDF_LINES")
        stripped = line.rstrip()
        if not stripped:
            wrapped.append("")
            continue
        wrapped.extend(
            textwrap.wrap(stripped, width=_WRAP_WIDTH, break_long_words=True,
                          break_on_hyphens=False) or [""])
    return wrapped


def build_agent_pdf(title, lines):
    """Render one bounded stdlib-only PDF. Returns bytes.

    ``title`` is the document heading (1..200 printable chars).
    ``lines`` is the body text, one string per line. Raises
    ``AGENT_PDF_DENIED`` for bad input and ``AGENT_PDF_TOO_LARGE``
    when the result would exceed ``PDF_MAX_BYTES``.
    """
    require(type(title) is str and 1 <= len(title) <= 200
            and all(32 <= ord(char) < 127 or char in "ąćęłńóśźżĄĆĘŁŃÓŚŹŻ" for char in title),
            "AGENT_PDF_DENIED")
    require(type(lines) is list and all(type(line) is str for line in lines),
            "AGENT_PDF_DENIED")
    wrapped = _wrap_lines(lines)
    pages = []
    rest = wrapped
    first = True
    while rest or first:
        take = _FIRST_PAGE_LINES if first else _LATER_PAGE_LINES
        pages.append(rest[:take])
        rest = rest[take:]
        first = False
    body = bytearray(_PDF_VERSION)
    offsets = {}

    def add_object(number, content):
        offsets[number] = len(body)
        body.extend(b"%d 0 obj\n" % number)
        body.extend(content)
        body.extend(b"\nendobj\n")

    total_pages = len(pages)
    kids = " ".join("%d 0 R" % (5 + 2 * index) for index in range(total_pages))
    add_object(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    add_object(2, ("<< /Type /Pages /Kids [%s] /Count %d >>"
                   % (kids, total_pages)).encode("ascii"))
    add_object(3, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    add_object(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for index, page_lines in enumerate(pages):
        content = ["BT"]
        y = _PAGE_HEIGHT - _MARGIN
        if index == 0:
            content.append("/F1 %d Tf" % _TITLE_SIZE)
            content.append("1 0 0 1 %d %d Tm (%s) Tj"
                           % (_MARGIN, y, _pdf_escape(title)))
            y -= _TITLE_SIZE + 12
        content.append("/F2 %d Tf" % _BODY_SIZE)
        for line in page_lines:
            content.append("1 0 0 1 %d %d Tm (%s) Tj"
                           % (_MARGIN, y, _pdf_escape(line)))
            y -= _LINE_HEIGHT
        content.append("ET")
        stream = "\n".join(content).encode("latin-1", "replace")
        page_number = 5 + 2 * index
        add_object(page_number,
                   ("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] "
                    "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                    "/Contents %d 0 R >>" % (_PAGE_WIDTH, _PAGE_HEIGHT, page_number + 1)).encode("ascii"))
        add_object(page_number + 1,
                   b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
    xref_at = len(body)
    count = 5 + 2 * total_pages
    body.extend(b"xref\n0 %d\n" % count)
    body.extend(b"0000000000 65535 f \n")
    for number in range(1, count):
        body.extend(b"%010d 00000 n \n" % offsets[number])
    body.extend(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                % (count, xref_at))
    raw = bytes(body)
    require(len(raw) <= PDF_MAX_BYTES, "AGENT_PDF_TOO_LARGE")
    return validate_pdf_bytes(raw)


def public_web_fetch(*, protected, timeout_seconds=30):
    """Build the mediated fetch closure for production callers.

    ``protected`` is the redaction predicate the mediated transport
    requires (see ``runtime.tools.public_web.fetch_page``). Each call
    opens one bounded fetch with its own cancellation token; no fetch
    runs without a deadline.
    """
    from providers.exact import CancellationToken
    from runtime.tools.public_web import fetch_page

    require(callable(protected)
            and type(timeout_seconds) in (int, float) and 0 < timeout_seconds <= 300,
            "AGENT_FETCH_CONFIGURATION")

    def fetch(source_url):
        cancel = CancellationToken()
        deadline = time.monotonic() + timeout_seconds
        result = fetch_page(source_url, cancel, deadline, protected=protected)
        return result["text"]

    return fetch


def run_fetch_pdf_publish_task(
    *,
    fetch,
    source_url,
    title,
    operation_id,
    issued_at,
    base,
    base_sha,
    source_sha,
    capsule_digest,
    source_reply_sha256,
    source_receipt_sha256,
    receipt_sha256,
    path=None,
    body=None,
    aioa_repository=False,
):
    """Run fetch -> PDF -> plan for one task. Returns a plan preview.

    ``fetch`` is the injected mediated fetch (``fetch(url) -> str``).
    ``base`` is the ``GitTreeSnapshot`` the plan binds to; the remaining
    digests are the typed bindings the plan requires (see
    ``PdfArtifactPlan``). The returned dict carries the built plan plus
    its scope and the explicit gate statement: no remote write happens
    here, ever — publication needs a valid owner-issued qualification
    and the owner's exact go-ahead.
    """
    require(callable(fetch), "AGENT_TASK_FETCH")
    require(type(source_url) is str
            and (source_url.startswith("https://") or source_url.startswith("http://"))
            and len(source_url) <= 2048, "AGENT_TASK_URL")
    require(type(operation_id) is str
            and len(operation_id) == 32
            and all(char in "0123456789abcdef" for char in operation_id),
            "AGENT_TASK_OPERATION")
    text = fetch(source_url)
    require(type(text) is str and text.strip(), "AGENT_TASK_EMPTY")
    pdf = build_agent_pdf(title, text.splitlines())
    if path is None:
        path = "agent-demo/task-%s.pdf" % operation_id
    if body is None:
        body = ("Agent task from %s\nPDF sha256: %s\n"
                % (source_url, sha256(pdf)))
    plan = pdf_artifact_plan(
        pdf_bytes=pdf,
        path=path,
        title=title,
        body=body,
        operation_id=operation_id,
        issued_at=issued_at,
        base=base,
        base_sha=base_sha,
        source_sha=source_sha,
        capsule_digest=capsule_digest,
        source_reply_sha256=source_reply_sha256,
        source_receipt_sha256=source_receipt_sha256,
        receipt_sha256=receipt_sha256,
        aioa_repository=aioa_repository,
    )
    return {
        "source_url": source_url,
        "source_text_chars": len(text),
        "pdf_bytes": len(pdf),
        "pdf_sha256": sha256(pdf),
        "plan": plan,
        "plan_digest": plan.digest,
        "plan_branch": plan.branch,
        "scope": pdf_artifact_scope(plan),
        "remote_write_allowed": False,
        "gate": "BLOCKED_EXACT_OWNER_GO_AND_CREATE_ONLY_TRANSPORT",
        "qualification_required": True,
    }


__all__ = [
    "build_agent_pdf",
    "public_web_fetch",
    "run_fetch_pdf_publish_task",
]
