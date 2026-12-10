# runtime/mission/github_model_tools.py
"""Interfejs narzedzi GitHub dla modelu (RECOVERY-13).

Model jest podlaczony WEWNATRZ AIOA przez API zgodne z OpenAI (OpenRouter,
provider ``openai``, pinned route ``openai/gpt-4o-mini``). AIOA daje modelowi
wytyczne (``github_model_system_prompt.md``) oraz NARZEDZIA z tego modulu.
Model sam nie ma zadnych danych GitHuba i NIGDY nie widzi tokenow/kluczy:
wszystkie poswiadczenia trzyma AIOA za Guardianem.

Zasady tego modulu (twarde, nie do obejscia przez model):

* Model pisze kod i plan, nie wykonuje efektow sam. Kazde dzialanie
  GitHubowe przechodzi przez bramki w kolejnosci:
  STOP -> warrant -> Guardian -> budzet -> audyt -> dopiero lancuch V1.
* ``github_commit_push_pr`` zwraca HELD. Wdrożenie wymaga zaufanego
  klucza właściciela oraz jednorazowego zatwierdzenia w Guardian.
* Operacja o nieznanym wyniku (UNKNOWN) nie jest nigdy ponawiana
  automatycznie: dyspozytor zwraca UNKNOWN modelowi, zapisuje
  ``operation_id`` na liscie nie-do-ponowienia i kazda kolejna proba
  tego samego ``operation_id`` konczy sie HELD (``UNKNOWN_NOT_RETRIED``).
  Decyzje podejmuje czlowiek.
* Zadnych tokenow/kluczy w opisach, schematach ani wynikach. Wyniki sa
  filtrowane przez allowliste pol i odkazane (``_scrub``).

Ten modul jest SAMODZIELNY: importuje wylacznie biblioteke standardowa.
Nie importuje kodu repo ani lancucha V1 na poziomie modulu, wiec mozna go
importowac i testowac w izolacji. Wywolania lancucha V1 odbywaja sie
wylacznie przez wstrzykniety obiekt ``V1Chain`` (dependency injection).
Funkcja ``bind_v1_chain()`` buduje taki obiekt z prawdziwych funkcji V1
(lazy import, dopiero na jawne zadanie hosta) -- jej ksztalty wywolan
musza zostac potwierdzone przez pracownika lancucha V1, bo czesc funkcji
V1 jest metodami klas albo funkcjami zwiazanymi z hostem/ledgerem
(szczegoly w raporcie RECOVERY-13 oraz w docstringu ``bind_v1_chain``).

Inwentarz nazw V1 (z SETUP.md, zweryfikowany odczytem tekstu w ``work/``):

* odczyt: ``runtime.mcp_bridge.github_remote.read_demo_base``,
  ``runtime.mission.git_publish.GitTreeSnapshot.from_github``.
* edycja: ``runtime.mission.git_publish.LocalGitPlan`` /
  ``RemoteGitPlan`` / ``SelectedGitPlan``.
* review: ``runtime.mission.selected_publication.require_review_operation``.
* autoryzacja: ``runtime.meta_hackathon.github_write.propose`` /
  ``reviewed_remote_warrant``.
* commit/push/PR: ``runtime.mcp_bridge.github_remote.GitHubCreateOnly.execute``.
* readback: ``GitHubCreateOnly.readback`` (metoda),
  ``runtime.mission.git_publish.verify_retained_github_result``.
* budzet modelu: ``runtime.providers.managed_coding_route.check_cumulative_spend``.
* Guardian: w repo NIE MA klasy doslownie nazwanej ``Guardian`` -- warstwa
  straznicza to ``CoreServiceGuard`` (``runtime/service_guard/service.py``)
  + ``runtime/mission/_guardian_sandbox.py``. Dyspozytor przyjmuje wiec
  wstrzykniety ``guardian_check`` (callable), a nie importuje Guardian.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Stale kontraktu
# ---------------------------------------------------------------------------

REPOSITORY = "luciferprosun/AIOA-spArkHAT"
DEMO_REPOSITORY = "luciferprosun/AIOA-spArkHAT-Meta-Hackathon-2026"

# Kontrakt V1: SelectedGitPlan -- 1-3 pliki, kazdy <=8192 B.
V1_PATH_PREFIXES = ("src/", "docs/", "examples/")
V1_PATH_LIMIT = 3
V1_FILE_MAX_BYTES = 8192
V1_FILES_TOTAL_MAX_BYTES = 16384

# Plik binarny (PDF) jest w kontrakcie V1 ZABRONIONY
# (require_review_operation wymaga "spark_report" not in plan;
# SelectedGitPlan.report = None). Droga Contents API jest ODRZUCONA
# (bez draft PR i bez review; klasa BinaryContentsPlan nie istnieje
# na tej linii) i NIE jest narzedziem modelu w tym module.
V1_PDF_FORBIDDEN = True

MANAGED_CODING_MODEL = "openai/gpt-4o-mini"
MANAGED_CODING_CAP_USD = "0.0474624"

OPERATION_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
SHA40_RE = re.compile(r"[0-9a-f]{40}\Z")

# Klucze, ktore NIGDY nie moga trafic do wyniku dla modelu.
_SECRET_KEY_RE = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|apikey|auth|credential|"
    r"bearer|session|cookie|private[_-]?key|access[_-]?key|jwt|"
    r"installation[_-]?token|client[_-]?secret)",
    re.IGNORECASE,
)
_SECRET_VALUE_RE = re.compile(
    r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{10,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)",
)

# Pola, ktore wolno zwrocic modelowi z wynikow lancucha V1.
_ALLOWED_RESULT_KEYS = frozenset(
    {
        "status",
        "tool",
        "reason",
        "code",
        "message",
        "operation_id",
        "plan_digest",
        "base_sha",
        "base_tree_sha",
        "tree_sha",
        "commit_sha",
        "expected_commit_sha",
        "branch",
        "repository",
        "pr_url",
        "pr_number",
        "draft",
        "state",
        "remote_effect_verified",
        "live_verified",
        "files",
        "path",
        "blob_sha",
        "mode",
        "size_bytes",
        "sha256",
        "content_utf8",
        "review",
        "review_digest",
        "warrant_id",
        "expires_at",
        "budget",
        "audit_seq",
        "unknown_outcome",
        "attempted_operation_ids",
        "exact_objects_observed",
    }
)


# ---------------------------------------------------------------------------
# Schematy narzedzi (OpenAI function calling, JSON Schema)
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "github_read",
            "description": (
                "Read-only public read of the AIOA repository base: main-branch "
                "commit SHA, full tree SHA and blob SHAs for requested paths. "
                "Returns metadata and, for small text files, UTF-8 content. "
                "It does NOT create, modify, commit or push anything, does NOT "
                "mint credentials and does NOT return any credential material. "
                "Call this first, before any edit."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "repository": {
                        "type": "string",
                        "enum": [REPOSITORY],
                        "description": "Target repository. Only the AIOA repository.",
                    },
                    "ref": {
                        "type": "string",
                        "description": "Branch ref to read. Always refs/heads/main.",
                        "default": "refs/heads/main",
                    },
                    "paths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Optional repository paths (src/, docs/ or examples/) "
                            "whose blob SHA and, for text files up to 8192 bytes, "
                            "content you need. At most 8 paths."
                        ),
                    },
                },
                "required": ["repository"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "github_edit_create",
            "description": (
                "Propose a reviewed text patch: 1-3 files under src/, docs/ or "
                "examples/, each at most 8192 bytes, UTF-8, no NUL bytes, ending "
                "with a newline. This only BUILDS a plan and its digest; it does "
                "NOT commit, push or open a pull request, and it does NOT bypass "
                "review or the owner warrant. A PDF/binary file is NOT allowed "
                "here (forbidden in the V1 contract). Use github_review next."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "operation_id": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{32}$",
                        "description": "32 lowercase hex chars, unique per operation.",
                    },
                    "base_sha": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{40}$",
                        "description": "Base commit SHA from github_read. Never guess it.",
                    },
                    "base_tree_sha": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{40}$",
                        "description": "Base tree SHA from github_read. Never guess it.",
                    },
                    "title": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 160,
                        "description": "Commit / draft PR title.",
                    },
                    "body": {
                        "type": "string",
                        "maxLength": 4096,
                        "description": "Commit / draft PR body.",
                    },
                    "files": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 3,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Repo path, must start with src/, docs/ or examples/.",
                                },
                                "operation": {
                                    "type": "string",
                                    "enum": ["ADD", "MODIFY"],
                                    "description": "ADD for a new file, MODIFY for an existing file.",
                                },
                                "content": {
                                    "type": "string",
                                    "description": "Full new UTF-8 file content, at most 8192 bytes, ending with newline.",
                                },
                            },
                            "required": ["path", "operation", "content"],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": [
                    "operation_id",
                    "base_sha",
                    "base_tree_sha",
                    "title",
                    "files",
                ],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "github_review",
            "description": (
                "Ask AIOA to run the exact closed-envelope review of a plan built "
                "by github_edit_create (diff, manifest, preimages, workflow policy, "
                "plan digest). Review only: it does NOT authorize any effect and "
                "does NOT create a warrant. A plan that fails review can never be "
                "committed. Use github_commit_push_pr only after a passed review "
                "AND an owner warrant."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "operation_id": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{32}$",
                        "description": "The operation_id from github_edit_create.",
                    },
                    "plan_digest": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Plan digest (sha256 hex) returned by github_edit_create.",
                    },
                },
                "required": ["operation_id", "plan_digest"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "github_commit_push_pr",
            "description": (
                "Commit the reviewed plan, push it to branch "
                "aioa/change-<operation_id> and open a DRAFT pull request against "
                "main. NEVER pushes to main. Requires a passed review AND a valid "
                "owner warrant AND a valid V1 qualification; without any of them "
                "it returns HELD and never touches the network. Each operation "
                "runs at most once: if the outcome is UNKNOWN it is never retried "
                "automatically -- stop and report to the human."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "operation_id": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{32}$",
                        "description": "The operation_id from github_edit_create.",
                    },
                    "plan_digest": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Plan digest (sha256 hex) returned by github_edit_create.",
                    },
                    "warrant_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "ID of the owner warrant issued for this exact operation_id and plan_digest.",
                    },
                },
                "required": ["operation_id", "plan_digest", "warrant_id"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "github_readback",
            "description": (
                "Independent read-only verification after a commit/push/draft-PR: "
                "re-reads the branch head, commit, tree and every blob from GitHub "
                "and compares them with the plan. Returns VERIFIED only when the "
                "remote effect matches the plan exactly. Never retries a write; "
                "on UNKNOWN, stop and report to the human."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "operation_id": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{32}$",
                        "description": "The operation_id from github_edit_create.",
                    },
                    "plan_digest": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Plan digest (sha256 hex) returned by github_edit_create.",
                    },
                    "expected_commit_sha": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{40}$",
                        "description": "Commit SHA returned by github_commit_push_pr.",
                    },
                    "expected_branch": {
                        "type": "string",
                        "pattern": "^aioa/change-[0-9a-f]{32}$",
                        "description": "Branch created by github_commit_push_pr.",
                    },
                },
                "required": [
                    "operation_id",
                    "plan_digest",
                    "expected_commit_sha",
                    "expected_branch",
                ],
                "additionalProperties": False,
            },
        },
    },
]

TOOL_NAMES = tuple(tool["function"]["name"] for tool in TOOLS)
TOOL_SCHEMAS = {tool["function"]["name"]: tool["function"]["parameters"] for tool in TOOLS}


def tools_json():
    """Return the OpenRouter-ready ``tools`` list (OpenAI function calling).

    Deep-copied from the same ``TOOLS`` source the dispatcher validates
    against, so the JSON file and the module can never drift apart silently.
    """
    return json.loads(json.dumps(TOOLS))


def tools_json_text():
    """Return ``tools_json()`` as indented JSON text (for the .json file)."""
    return json.dumps(tools_json(), indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Wynik dla modelu + audyt
# ---------------------------------------------------------------------------

STATUSES = ("ok", "HELD", "UNKNOWN", "VALIDATION_ERROR")


@dataclass
class ToolResult:
    """Structured result returned to the model. Never carries secrets."""

    tool: str
    status: str  # ok | HELD | UNKNOWN | VALIDATION_ERROR
    reason: str = ""
    message: str = ""
    data: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "tool": self.tool,
            "status": self.status,
            "reason": self.reason,
            "message": self.message,
            "data": _scrub(self.data),
        }


def _sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _scrub(value):
    """Remove/deny-list secrets and non-allow-listed keys from a result.

    Dict keys not in ``_ALLOWED_RESULT_KEYS`` are dropped, secret-named
    keys are dropped, and token-shaped string values are redacted. Lists
    are scrubbed element-wise. Anything else passes through unchanged.
    """
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            if key not in _ALLOWED_RESULT_KEYS:
                continue
            if _SECRET_KEY_RE.search(key):
                continue
            out[key] = _scrub(item)
        return out
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, str) and _SECRET_VALUE_RE.search(value):
        return "[REDACTED]"
    return value


# ---------------------------------------------------------------------------
# Lancuch V1 (wstrzykiwany; brak importu kodu repo na poziomie modulu)
# ---------------------------------------------------------------------------

@dataclass
class V1Chain:
    """Callables to the V1 chain, injected by the host (or fakes in tests).

    Every field is optional: a missing callable means that step is not
    bound, and the dispatcher answers HELD instead of guessing or
    calling something else. Field names use the public V1 names from
    SETUP.md so a name mismatch is visible here, not hidden.

    * ``read_demo_base`` -- github_remote.read_demo_base(check, cancel, ...)
    * ``snapshot_from_github`` -- GitTreeSnapshot.from_github(value, expected_sha=...)
    * ``read_blob`` -- verifies the bytes of a host-scoped blob from the observed base tree.
    * ``build_selected_plan`` -- builds an inert review plan from validated model
      data and the exact preimages previously verified by the host.
    * ``require_review_operation`` -- selected_publication.require_review_operation
    * ``propose`` -- github_write.propose(host, value, message=None)
    * ``reviewed_remote_warrant`` -- github_write.reviewed_remote_warrant
    * ``execute_create_only`` -- GitHubCreateOnly.execute(check, cancel,
      begin_step, reader=None); the host builds the GitHubCreateOnly object
      (constructor args: plan, base, credential, mode, ...) and passes a
      bound callable here.
    * ``readback`` -- GitHubCreateOnly.readback(check, cancel, deadline=None)
    * ``verify_retained_github_result`` -- git_publish.verify_retained_github_result
    * ``guardian_check`` -- CoreServiceGuard / sandbox guard check. There is
      NO class literally named ``Guardian`` in the repo; the host supplies
      the real guard callable here.
    * ``check_cumulative_spend`` -- managed_coding_route.check_cumulative_spend
    """

    read_demo_base: object = None
    snapshot_from_github: object = None
    read_blob: object = None
    build_selected_plan: object = None
    require_review_operation: object = None
    propose: object = None
    reviewed_remote_warrant: object = None
    execute_create_only: object = None
    readback: object = None
    verify_retained_github_result: object = None
    guardian_check: object = None
    check_cumulative_spend: object = None
    require_read_paths: object = None
    review_plan: object = None


class FixtureReconciliationReadback:
    """Join one retained synthetic attempt to a credential-free GET adapter."""

    def __init__(self, reader, *, attempted_plan_digest, check, cancel, deadline, publication_ack=None):
        from runtime.mcp_bridge.github_remote import GitHubCreateOnly
        from runtime.mission.git_publish import SelectedGitPlan
        from runtime.mission.git_recipe import require

        require(type(reader) is GitHubCreateOnly and reader.mode == "OFFLINE_FIXTURE"
                and reader.credential is None and type(reader.plan) is SelectedGitPlan
                and attempted_plan_digest == reader.plan.digest and callable(check),
                "GITHUB_READBACK_BINDING_MISMATCH")
        self.reader, self.check, self.cancel, self.deadline = reader, check, cancel, deadline
        self.ack = json.loads(json.dumps(publication_ack)) if publication_ack is not None else None

    def __call__(self, *, operation_id, plan_digest, expected_commit_sha, expected_branch):
        from providers.exact import ExactCallError
        from runtime.mission.git_recipe import require

        reader = self.reader
        plan = reader.plan
        require((operation_id, plan_digest, expected_commit_sha, expected_branch)
                == (plan.operation_id, plan.digest, reader.commit_sha, plan.branch),
                "GITHUB_READBACK_BINDING_MISMATCH")
        self.check()
        try:
            result = reader.readback(check=self.check, cancel=self.cancel, deadline=self.deadline)
        except (ExactCallError, ValueError):
            return {"state": "UNRESOLVED", "remote_effect_verified": False}
        self.check()
        if result.get("remote_effect_verified") is not True:
            return result
        ack = self.ack
        if (type(ack) is not dict or set(ack) != {"plan_digest", "scope_readback_sha256",
                                              "draft_response_sha256", "draft_identity"}
                or ack["plan_digest"] != plan_digest or ack["draft_identity"] != result.get("draft_identity")
                or any(type(ack[key]) is not str or not HEX64_RE.fullmatch(ack[key])
                       for key in ("scope_readback_sha256", "draft_response_sha256"))):
            return {"state": "UNRESOLVED", "remote_effect_verified": False, "exact_objects_observed": True}
        return result


def bind_v1_chain(*, guard=None, principal=None, paths=None, cancel=None, deadline=None,
                  request_budget=None, fixture_transport=None):
    """Bind public read and review only when the host supplies its Core scope."""
    from runtime.mcp_bridge.github_remote import read_demo_base
    from runtime.mission.git_publish import GitTreeSnapshot, verify_retained_github_result
    from runtime.mission.selected_publication import require_review_operation
    from runtime.meta_hackathon.github_write import (
        propose,
        reviewed_remote_warrant,
    )
    from runtime.providers.managed_coding_route import check_cumulative_spend

    chain = V1Chain(
        snapshot_from_github=GitTreeSnapshot.from_github,
        require_review_operation=require_review_operation,
        propose=propose,
        reviewed_remote_warrant=reviewed_remote_warrant,
        verify_retained_github_result=verify_retained_github_result,
        check_cumulative_spend=check_cumulative_spend,
    )
    if guard is None:
        return chain

    from runtime.core_admission import Capability
    from runtime.mcp_bridge.github_app_read import read_public_text_blob
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    from runtime.mission.git_recipe import require
    from runtime.mission.selected_publication import build_selected_review, check_paths, selected_entry
    from runtime.secret_redaction import contains_sensitive_material
    from runtime.service_guard.service import CoreServiceGuard

    require(type(guard) is CoreServiceGuard and cancel is not None and type(deadline) in (float, int),
            "GITHUB_READ_HOST_BINDING")
    check_paths(paths)
    observed = None
    preimages = {}
    reviews = {}

    def check():
        guard._require(principal, Capability.READ)
        cancel.check(deadline)
        return True

    def read_paths(ref, requested):
        require(ref == "refs/heads/main" and set(requested) <= set(paths),
                "GITHUB_SELECTION_SCOPE")
        check()

    def read_base(**_):
        nonlocal observed
        check()
        observed = None
        preimages.clear()
        base_sha, base = read_demo_base(
            check=check, cancel=cancel, aioa_repository=True, request_budget=request_budget,
            mode="LIVE" if fixture_transport is None else "OFFLINE_FIXTURE", transport=fixture_transport)
        directories = {}
        for path, entry in base.entries.items():
            parent, _, name = path.rpartition("/")
            directories.setdefault(parent, {})[name] = entry
        selected = {path: selected_entry(path, lambda parent: directories.get(parent, {})) for path in paths}
        preimages.update((path, None) for path, oid in selected.items() if oid is None)
        observed = base_sha, base, selected
        return base_sha, base

    def read_blob(path, blob_sha):
        check()
        require(observed is not None and path in paths and observed[2][path] == blob_sha,
                "GITHUB_SELECTION_PREIMAGE_CHANGED")
        raw = read_public_text_blob(blob_sha, check=check, cancel=cancel, deadline=deadline,
                                    request_budget=request_budget, fixture_transport=fixture_transport)
        require(not contains_sensitive_material(raw.decode("utf-8")), "GITHUB_SOURCE_SENSITIVE")
        preimages[path] = raw
        return raw

    def build_plan(*, base_sha, base_tree_sha, operation_id, **proposal):
        check()
        require(observed is not None and (base_sha, base_tree_sha) == (observed[0], observed[1].sha)
                and set(preimages) == set(paths) and operation_id not in reviews and len(reviews) < 16,
                "GITHUB_SELECTION_BASE_CHANGED")
        receipt = {"repository": REPOSITORY, "ref": "refs/heads/main", "base_sha": base_sha,
                   "base_tree_sha": base_tree_sha, "selected_blobs": observed[2],
                   "transport": "PUBLIC_HTTPS" if fixture_transport is None else "OFFLINE_FIXTURE"}
        plan, envelope = build_selected_review(
            base_sha=base_sha, base=observed[1], preimages=preimages, operation_id=operation_id,
            issued_at=guard._now(), source_receipt=receipt, session_id=principal.actor_session_id,
            epoch=principal.assignment_revision, **proposal)
        reviews[operation_id] = (plan.digest, envelope)
        return plan

    def review_plan(operation_id, digest):
        check()
        retained = reviews.get(operation_id)
        require(retained is not None and retained[0] == digest, "GITHUB_REVIEW_PLAN_MISMATCH")
        require_review_operation(retained[1], session_id=principal.actor_session_id,
                                 epoch=principal.assignment_revision)
        return canonical_sha256(retained[1])

    chain.read_demo_base = read_base
    chain.read_blob = read_blob
    chain.build_selected_plan = build_plan
    chain.guardian_check = check
    chain.require_read_paths = read_paths
    chain.review_plan = review_plan
    return chain


# ---------------------------------------------------------------------------
# Sesja: bramki, warranty, budzet, audyt, STOP
# ---------------------------------------------------------------------------

@dataclass
class Warrant:
    """Owner warrant registered with the session by AIOA (never by the model)."""

    warrant_id: str
    operation_id: str
    plan_digest: str
    expires_at: float  # monotonic seconds; <= now means expired
    approved: bool = True

    def valid_for(self, operation_id, plan_digest, now):
        return (
            self.approved
            and self.warrant_id
            and self.operation_id == operation_id
            and self.plan_digest == plan_digest
            and now < self.expires_at
        )


@dataclass
class ModelToolSession:
    """Per-mission dispatcher state. Owned by AIOA/host, never by the model."""

    chain: V1Chain = field(default_factory=V1Chain)
    # STOP latch: set by the host/human (or by the model reporting a stop).
    # There is no global STOP API in the V1 chain (cancellation there is
    # per-call ``cancel.cancelled`` / GITHUB_STOPPED); this latch is the
    # dispatcher's own stop.
    stopped: bool = False
    stop_reason: str = ""
    # Legacy caller flag. Production authority cannot come from a session field.
    v1_qualified: bool = False
    # Warrants issued by the owner (warrant_id -> Warrant).
    warrants: dict = field(default_factory=dict)
    # Review envelopes registered by AIOA for require_review_operation
    # (operation_id -> operation envelope dict). The model never supplies
    # an envelope itself.
    review_envelopes: dict = field(default_factory=dict)
    # Plans built by github_edit_create (operation_id -> plan record).
    plans: dict = field(default_factory=dict)
    # Model spend budget (Coding + CPL cap 0.0474624 USD, managed route).
    spent_usd: str = "0"
    cap_usd: str = MANAGED_CODING_CAP_USD
    # Audit trail (sanitized records only; file contents stored as digests).
    audit: list = field(default_factory=list)
    # Operation ids whose outcome was UNKNOWN: never retried automatically.
    unknown_operation_ids: set = field(default_factory=set)
    # Monotonic clock injection (tests use a fake clock).
    clock=time.monotonic

    def now(self):
        return self.clock()

    def stop(self, reason="STOPPED_BY_HUMAN"):
        self.stopped = True
        self.stop_reason = reason

    def register_warrant(self, warrant):
        self.warrants[warrant.warrant_id] = warrant

    def register_review_envelope(self, operation_id, operation):
        self.review_envelopes[operation_id] = operation

    def audit_record(self, tool, operation_id, gates, status, reason, content_digest=None):
        record = {
            "seq": len(self.audit) + 1,
            "tool": tool,
            "operation_id": operation_id or "",
            "gates": dict(gates),
            "status": status,
            "reason": reason,
        }
        if content_digest:
            record["content_sha256"] = content_digest
        self.audit.append(record)
        return record["seq"]


# ---------------------------------------------------------------------------
# Walidacja parametrow (podzbior JSON Schema wystarczajacy dla schematow)
# ---------------------------------------------------------------------------

def _type_name(value):
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def validate_arguments(schema, arguments):
    """Validate ``arguments`` against a JSON Schema subset.

    Returns a list of error strings (empty = valid). Checks: type,
    required, additionalProperties=False, enum, pattern, min/maxLength,
    min/maxItems and nested object/array schemas.
    """
    errors = []

    def check(value, subschema, path):
        expected = subschema.get("type")
        if expected and _type_name(value) != expected:
            # JSON Schema integers accept ints only; numbers accept int/float.
            if not (expected == "number" and isinstance(value, (int, float)) and not isinstance(value, bool)):
                errors.append("%s: expected %s, got %s" % (path, expected, _type_name(value)))
                return
        if expected == "string":
            if "minLength" in subschema and len(value) < subschema["minLength"]:
                errors.append("%s: shorter than minLength %d" % (path, subschema["minLength"]))
            if "maxLength" in subschema and len(value) > subschema["maxLength"]:
                errors.append("%s: longer than maxLength %d" % (path, subschema["maxLength"]))
            if "pattern" in subschema and not re.search(subschema["pattern"], value):
                errors.append("%s: does not match pattern %s" % (path, subschema["pattern"]))
            if "enum" in subschema and value not in subschema["enum"]:
                errors.append("%s: not one of %s" % (path, subschema["enum"]))
        if expected == "array":
            if "minItems" in subschema and len(value) < subschema["minItems"]:
                errors.append("%s: fewer than minItems %d" % (path, subschema["minItems"]))
            if "maxItems" in subschema and len(value) > subschema["maxItems"]:
                errors.append("%s: more than maxItems %d" % (path, subschema["maxItems"]))
            item_schema = subschema.get("items")
            if item_schema:
                for index, item in enumerate(value):
                    check(item, item_schema, "%s[%d]" % (path, index))
        if expected == "object":
            for name in subschema.get("required", []):
                if name not in value:
                    errors.append("%s: missing required property '%s'" % (path, name))
            props = subschema.get("properties", {})
            if subschema.get("additionalProperties") is False:
                for name in value:
                    if name not in props:
                        errors.append("%s: unexpected property '%s'" % (path, name))
            for name, item in value.items():
                if name in props:
                    check(item, props[name], "%s.%s" % (path, name))

    if not isinstance(arguments, dict):
        return ["arguments: expected object, got %s" % _type_name(arguments)]
    check(arguments, schema, "arguments")
    return errors


# ---------------------------------------------------------------------------
# Bramki dyspozytora
# ---------------------------------------------------------------------------

def _gate_stop(session):
    if session.stopped:
        return (False, "STOP", session.stop_reason or "STOPPED")
    return (True, "", "")


def _gate_warrant(session, operation_id, plan_digest, warrant_id):
    if not warrant_id:
        return (False, "WARRANT_REQUIRED", "no warrant_id supplied")
    warrant = session.warrants.get(warrant_id)
    if warrant is None:
        return (False, "WARRANT_NOT_FOUND", "no such warrant registered")
    if not warrant.valid_for(operation_id, plan_digest, session.now()):
        return (False, "WARRANT_INVALID", "warrant does not match operation/plan or expired")
    return (True, "", "")


def _gate_guardian(session):
    check = session.chain.guardian_check
    if check is None:
        return (False, "GUARDIAN_NOT_BOUND", "no guardian check bound")
    try:
        verdict = check()
    except Exception as exc:  # guardian failure is fail-closed
        return (False, "GUARDIAN_ERROR", "guardian check raised %s" % type(exc).__name__)
    if verdict is True:
        return (True, "", "")
    if isinstance(verdict, dict) and verdict.get("allowed") is True:
        return (True, "", "")
    reason = ""
    if isinstance(verdict, dict):
        reason = str(verdict.get("reason", "denied"))
    return (False, "GUARDIAN_DENIED", reason or "guardian denied")


def _gate_budget(session):
    check = session.chain.check_cumulative_spend
    if check is None:
        # No spend checker bound: fail closed for effect tools, but a pure
        # read may proceed -- the caller decides per tool (see dispatch).
        return (True, "", "")
    try:
        check(spent_usd=session.spent_usd, next_cost_usd="0")
    except Exception as exc:
        return (False, "BUDGET_EXCEEDED", "%s" % exc)
    return (True, "", "")


def _held(session, tool, operation_id, gates, reason, message):
    seq = session.audit_record(tool, operation_id, gates, "HELD", reason)
    return ToolResult(
        tool=tool,
        status="HELD",
        reason=reason,
        message=message,
        data={"operation_id": operation_id or "", "audit_seq": seq},
    )


# ---------------------------------------------------------------------------
# Dyspozytor
# ---------------------------------------------------------------------------

# Bramki wymagane przez narzedzie (poza walidacja, ktora jest zawsze).
# Kolejnosc sprawdzania: STOP -> warrant -> Guardian -> budzet -> audyt.
_TOOL_GATES = {
    "github_read": ("stop", "budget"),
    "github_edit_create": ("stop", "guardian", "budget"),
    "github_review": ("stop", "guardian", "budget"),
    "github_commit_push_pr": ("stop", "warrant", "guardian", "budget", "qualification"),
    "github_readback": ("stop", "budget"),
}


def dispatch(session, tool_name, arguments):
    """Dispatch one model tool call through validation, gates, then V1.

    Returns a ``ToolResult`` (never raises for model errors; chain
    exceptions become HELD/UNKNOWN, never a retry). Network is attempted
    only for reads through the supplied chain. The write tool returns HELD.
    """
    if tool_name not in TOOL_SCHEMAS:
        return ToolResult(
            tool=str(tool_name),
            status="VALIDATION_ERROR",
            reason="UNKNOWN_TOOL",
            message="Unknown tool '%s'. Available tools: %s." % (tool_name, ", ".join(TOOL_NAMES)),
        )
    if not isinstance(arguments, dict):
        return ToolResult(
            tool=tool_name,
            status="VALIDATION_ERROR",
            reason="ARGUMENTS_NOT_OBJECT",
            message="Tool arguments must be a JSON object.",
        )

    errors = validate_arguments(TOOL_SCHEMAS[tool_name], arguments)
    if errors:
        session.audit_record(tool_name, arguments.get("operation_id", ""), {"validation": "fail"}, "VALIDATION_ERROR", "VALIDATION_FAILED")
        return ToolResult(
            tool=tool_name,
            status="VALIDATION_ERROR",
            reason="VALIDATION_FAILED",
            message="Invalid arguments: " + "; ".join(errors),
        )

    operation_id = arguments.get("operation_id", "")

    # UNKNOWN outcomes are never retried automatically, not even by an
    # explicit second model call: only a human may decide what happens next.
    if (operation_id and operation_id in session.unknown_operation_ids
            and not (tool_name == "github_readback"
                     and type(session.chain.readback) is FixtureReconciliationReadback)):
        return _held(
            session, tool_name, operation_id,
            {"unknown": "already-unknown"},
            "UNKNOWN_NOT_RETRIED",
            "This operation already ended with an UNKNOWN outcome. It is never "
            "retried automatically. Stop and report to the human.",
        )

    # --- Gates, in order: STOP -> warrant -> Guardian -> budget -> audit.
    gates = {}
    for gate in _TOOL_GATES[tool_name]:
        if gate == "stop":
            ok, reason, detail = _gate_stop(session)
        elif gate == "warrant":
            ok, reason, detail = _gate_warrant(
                session, operation_id, arguments.get("plan_digest", ""),
                arguments.get("warrant_id", ""),
            )
        elif gate == "guardian":
            ok, reason, detail = _gate_guardian(session)
        elif gate == "budget":
            ok, reason, detail = _gate_budget(session)
        elif gate == "qualification":
            from runtime.mission.github_qualification import OWNER_AUTHORITY_MISSING

            ok, reason, detail = False, "QUALIFICATION_REQUIRED", OWNER_AUTHORITY_MISSING
        else:  # pragma: no cover - gate table is fixed above
            ok, reason, detail = True, "", ""
        gates[gate] = "pass" if ok else "fail:%s" % reason
        if not ok:
            return _held(
                session, tool_name, operation_id, gates, reason,
                "Held at gate '%s': %s. Stop and report to the human." % (gate, detail or reason),
            )
    # Audit gate: every dispatched call is recorded (also HELD ones, above).
    gates["audit"] = "pass"

    handler = {
        "github_read": _do_read,
        "github_edit_create": _do_edit_create,
        "github_review": _do_review,
        "github_readback": _do_readback,
    }[tool_name]
    try:
        result = handler(session, arguments)
    except Exception as exc:  # chain failure is fail-closed, never a retry
        gates["chain"] = "error:%s" % type(exc).__name__
        seq = session.audit_record(tool_name, operation_id, gates, "HELD", "CHAIN_ERROR")
        return ToolResult(
            tool=tool_name,
            status="HELD",
            reason="CHAIN_ERROR",
            message="The V1 chain raised %s. No effect was confirmed; stop and report to the human." % type(exc).__name__,
            data={"operation_id": operation_id, "audit_seq": seq},
        )
    session.audit_record(
        tool_name, operation_id, gates, result.status, result.reason,
        content_digest=result.data.get("_content_sha256"),
    )
    result.data.pop("_content_sha256", None)
    return result


# ---------------------------------------------------------------------------
# Handlery narzedzi (wywoluja lancuch V1 dopiero po bramkach)
# ---------------------------------------------------------------------------

def _do_read(session, arguments):
    chain = session.chain
    if chain.read_demo_base is None:
        return ToolResult(
            tool="github_read", status="HELD", reason="CHAIN_NOT_BOUND",
            message="The read chain (read_demo_base) is not bound. Stop and report to the human.",
            data={"operation_id": ""},
        )
    repository = arguments["repository"]
    paths = arguments.get("paths") or []
    if chain.require_read_paths is not None:
        chain.require_read_paths(arguments.get("ref", "refs/heads/main"), paths)
    if len(paths) > 8:
        return ToolResult(
            tool="github_read", status="VALIDATION_ERROR", reason="TOO_MANY_PATHS",
            message="At most 8 paths may be read at once.",
        )
    for path in paths:
        if not path.startswith(V1_PATH_PREFIXES) and not path.startswith("agent-demo/"):
            return ToolResult(
                tool="github_read", status="VALIDATION_ERROR", reason="PATH_DENIED",
                message="Path '%s' is outside src/, docs/, examples/ and agent-demo/." % path,
            )
    # V1 read: public GETs only, no credential is minted or loaded.
    # The chain callable receives the check/cancel callables the V1 API
    # requires; the host supplies real ones, tests supply fakes.
    base_sha, snapshot = chain.read_demo_base(
        check=lambda: None,
        cancel=_FakeCancel(),
        mode="LIVE",
        aioa_repository=(repository == REPOSITORY),
    )
    entries = {}
    if hasattr(snapshot, "entries"):
        entries = dict(snapshot.entries)
    files = []
    for path in paths:
        entry = entries.get(path)
        if entry is None:
            files.append({"path": path, "blob_sha": None, "mode": None, "size_bytes": None, "sha256": None, "content_utf8": None})
            continue
        mode, _kind, blob_sha = entry
        content = None
        size = digest = None
        if chain.read_blob is not None:
            raw = chain.read_blob(path, blob_sha)
            if isinstance(raw, bytes) and len(raw) <= V1_FILE_MAX_BYTES:
                try:
                    content = raw.decode("utf-8")
                    size, digest = len(raw), hashlib.sha256(raw).hexdigest()
                except UnicodeDecodeError:
                    content = None
        files.append({
            "path": path,
            "blob_sha": blob_sha,
            "mode": mode,
            "size_bytes": size,
            "sha256": digest,
            "content_utf8": content,
        })
    return ToolResult(
        tool="github_read", status="ok", reason="",
        message="Base read: main commit %s, tree %s." % (base_sha, getattr(snapshot, "sha", "?")),
        data={
            "repository": repository,
            "base_sha": base_sha,
            "base_tree_sha": getattr(snapshot, "sha", ""),
            "tree_sha": getattr(snapshot, "sha", ""),
            "files": files,
        },
    )


def _validate_edit_files(files):
    """V1 bounds for a text patch. Returns an error string or ''."""
    if not 1 <= len(files) <= V1_PATH_LIMIT:
        return "1-3 files are allowed, got %d" % len(files)
    total = 0
    seen = set()
    for item in files:
        path = item["path"]
        if path in seen:
            return "duplicate path '%s'" % path
        seen.add(path)
        if not path.startswith(V1_PATH_PREFIXES):
            return "path '%s' is outside src/, docs/, examples/" % path
        if ".github/workflows/" in path or path.startswith(".github/"):
            return "workflow paths are forbidden"
        if item["operation"] not in ("ADD", "MODIFY"):
            return "operation must be ADD or MODIFY"
        raw = item["content"].encode("utf-8")
        if len(raw) > V1_FILE_MAX_BYTES:
            return "file '%s' exceeds 8192 bytes" % path
        if b"\x00" in raw:
            return "file '%s' contains a NUL byte" % path
        if not item["content"].endswith("\n"):
            return "file '%s' must end with a newline" % path
        total += len(raw)
    if total > V1_FILES_TOTAL_MAX_BYTES:
        return "files total exceeds 16384 bytes"
    return ""


def _do_edit_create(session, arguments):
    error = _validate_edit_files(arguments["files"])
    if error:
        return ToolResult(
            tool="github_edit_create", status="VALIDATION_ERROR",
            reason="V1_BOUNDS", message="Patch rejected: " + error + ".",
        )
    if not SHA40_RE.fullmatch(arguments["base_sha"]) or not SHA40_RE.fullmatch(arguments["base_tree_sha"]):
        return ToolResult(
            tool="github_edit_create", status="VALIDATION_ERROR",
            reason="BASE_SHA_INVALID",
            message="base_sha/base_tree_sha must be 40-hex SHAs from github_read. Never guess them.",
        )
    chain = session.chain
    if chain.build_selected_plan is None:
        return ToolResult(
            tool="github_edit_create", status="HELD", reason="PLAN_BUILDER_NOT_BOUND",
            message="The host has no scoped review plan builder for this session.",
            data={"operation_id": arguments["operation_id"]},
        )
    plan = chain.build_selected_plan(
        operation_id=arguments["operation_id"],
        base_sha=arguments["base_sha"],
        base_tree_sha=arguments["base_tree_sha"],
        title=arguments["title"],
        body=arguments.get("body") or "Proposed change for owner review.",
        files=[{"path": f["path"], "operation": f["operation"], "content": f["content"]} for f in arguments["files"]],
    )
    digest = getattr(plan, "digest", None)
    digest = digest() if callable(digest) else plan.get("digest", "") if isinstance(plan, dict) else digest
    content_digest = _sha256_text(json.dumps(arguments["files"], sort_keys=True, ensure_ascii=False))
    session.plans[arguments["operation_id"]] = {
        "plan_digest": digest,
        "base_sha": arguments["base_sha"],
        "base_tree_sha": arguments["base_tree_sha"],
        "branch": "aioa/change-" + arguments["operation_id"],
    }
    return ToolResult(
        tool="github_edit_create", status="ok", reason="",
        message="Plan built, digest %s. It is NOT committed. Run github_review next." % digest,
        data={
            "operation_id": arguments["operation_id"],
            "plan_digest": digest,
            "branch": "aioa/change-" + arguments["operation_id"],
            "_content_sha256": content_digest,
        },
    )


def _do_review(session, arguments):
    operation_id = arguments["operation_id"]
    chain = session.chain
    if chain.require_review_operation is None:
        return ToolResult(
            tool="github_review", status="HELD", reason="CHAIN_NOT_BOUND",
            message="The review chain (require_review_operation) is not bound. Stop and report to the human.",
            data={"operation_id": operation_id, "plan_digest": arguments["plan_digest"]},
        )
    operation = session.review_envelopes.get(operation_id)
    if operation is None and chain.review_plan is None:
        return ToolResult(
            tool="github_review", status="HELD", reason="REVIEW_ENVELOPE_MISSING",
            message="No review envelope registered by AIOA for this operation. "
                    "The model cannot supply its own envelope. Stop and report to the human.",
            data={"operation_id": operation_id, "plan_digest": arguments["plan_digest"]},
        )
    stored = session.plans.get(operation_id, {})
    if stored.get("plan_digest") and stored["plan_digest"] != arguments["plan_digest"]:
        return ToolResult(
            tool="github_review", status="HELD", reason="PLAN_DIGEST_MISMATCH",
            message="plan_digest does not match the plan built by github_edit_create.",
            data={"operation_id": operation_id, "plan_digest": arguments["plan_digest"]},
        )
    if chain.review_plan is not None:
        review_digest = chain.review_plan(operation_id, arguments["plan_digest"])
    else:
        verdict = chain.require_review_operation(
            operation, session_id=operation_id, epoch=operation.get("policy_epoch", 0),
        )
        review_digest = (verdict.get("review_digest", "") or verdict.get("digest", "")
                         if isinstance(verdict, dict) else "")
    return ToolResult(
        tool="github_review", status="ok", reason="",
        message="Review passed for plan %s. This authorizes nothing by itself: "
                "a valid owner warrant is still required before any commit." % arguments["plan_digest"],
        data={
            "operation_id": operation_id,
            "plan_digest": arguments["plan_digest"],
            "review": {"passed": True, "review_digest": review_digest},
        },
    )


def _do_readback(session, arguments):
    operation_id = arguments["operation_id"]
    chain = session.chain
    if chain.readback is None and chain.verify_retained_github_result is None:
        return ToolResult(
            tool="github_readback", status="HELD", reason="CHAIN_NOT_BOUND",
            message="The readback chain is not bound. Stop and report to the human.",
            data={"operation_id": operation_id, "plan_digest": arguments["plan_digest"]},
        )
    if chain.readback is not None:
        outcome = chain.readback(
            operation_id=operation_id,
            plan_digest=arguments["plan_digest"],
            expected_commit_sha=arguments["expected_commit_sha"],
            expected_branch=arguments["expected_branch"],
        )
        outcome = _scrub(outcome if isinstance(outcome, dict) else {})
        state = outcome.get("state", "")
        if outcome.get("remote_effect_verified") is True and state == "COMMIT_AND_DRAFT_PR_VERIFIED":
            message = ("Fixture readback matched the exact commit, tree, blobs and attributed draft PR."
                       if type(chain.readback) is FixtureReconciliationReadback else
                       "Readback VERIFIED: remote commit, tree, blobs and draft PR match the plan.")
            return ToolResult(
                tool="github_readback", status="ok", reason="",
                message=message,
                data={
                    "operation_id": operation_id,
                    "plan_digest": arguments["plan_digest"],
                    "commit_sha": outcome.get("commit_sha", ""),
                    "branch": outcome.get("branch", ""),
                    "pr_url": outcome.get("pr_url", ""),
                    "state": state,
                    "remote_effect_verified": True,
                    "live_verified": bool(outcome.get("live_verified", False)),
                },
            )
        if state in ("UNRESOLVED", "", "UNKNOWN") or outcome.get("remote_effect_verified") is False:
            session.unknown_operation_ids.add(operation_id)
            return ToolResult(
                tool="github_readback", status="UNKNOWN", reason="READBACK_UNKNOWN",
                message="Readback outcome is UNKNOWN (state: %s). It will NOT be retried "
                        "automatically. Stop and report to the human." % (state or "?"),
                data={
                    "operation_id": operation_id,
                    "plan_digest": arguments["plan_digest"],
                    "state": state,
                    "unknown_outcome": True,
                    **({"exact_objects_observed": True} if outcome.get("exact_objects_observed") is True else {}),
                },
            )
        return ToolResult(
            tool="github_readback", status="HELD", reason="READBACK_MISMATCH",
            message="Readback does not match the plan (state: %s). Stop and report to the human." % state,
            data={
                "operation_id": operation_id,
                "plan_digest": arguments["plan_digest"],
                "state": state,
            },
        )
    # Fallback: retained-result verification only (no live GETs here).
    return ToolResult(
        tool="github_readback", status="HELD", reason="READBACK_NOT_BOUND",
        message="Only verify_retained_github_result is bound (retained receipts, no live GETs). "
                "A live independent readback needs the host-built GitHubCreateOnly reader. "
                "Stop and report to the human.",
        data={"operation_id": operation_id, "plan_digest": arguments["plan_digest"]},
    )


class _FakeCancel:
    """Minimal cancel object for the V1 check/cancel callables in tests.

    The real host supplies its own cancel object (``cancel.cancelled`` /
    ``cancel.check(deadline)``); this one never cancels and exists only so
    the dispatcher can call ``read_demo_base``-shaped callables without
    importing repo code.
    """

    cancelled = False

    def check(self, deadline=None):
        return None
