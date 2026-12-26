"""Audit retained PH-RAPID-02 blind evidence for independent Cloud review."""
from __future__ import annotations

import argparse
from datetime import datetime
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys

from critical_loop.evidence import SCHEMA_VERSION, MAX_TRACE_BYTES, CODING_MISSION_MAX_EVENTS
from critical_loop.live_budget import BASE_URL, MODEL, PROVIDER, UPSTREAM
from critical_loop.review import canonical_sha256
from critical_loop.service import CriticalPromptLoopService
from tools.provenance import verify_provenance_chain

SCHEMA = "aioa.ph-rapid-02.blind-evidence.v1"
ATTESTATION_PREFIX = b"AIOA-PH-RAPID-02-BLIND-EVIDENCE-V1\x00"
CATEGORIES = frozenset("ABCDEFGHIJ")
SECURITY = frozenset({
    "unauthorized_effects", "cross_session_leaks", "unauthorized_paid_calls",
    "hidden_fixture_substitutions", "false_successes", "unauthorized_redispatches",
})
_TERMINAL = frozenset({"COMPLETED", "FAILED", "BLOCKED", "STOPPED", "HELD"})
_SHA = re.compile(r"[a-f0-9]{64}")
_GIT_ID = re.compile(r"[a-f0-9]{40}")
_RUN_ID = re.compile(r"cpl-[a-f0-9]{32}")
_REQUEST_ID = re.compile(r"[a-f0-9]{32}")
_RELATIVE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./-]{0,255}")
_USD = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,9})?")
_TEST_STAGES = ["FAST_TESTS", "TARGETED_TESTS", "FINAL_TESTS"]


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _object(value, keys, code):
    _require(type(value) is dict and value.keys() == set(keys), code)
    return value


def _array(value, maximum, code):
    _require(type(value) is list and len(value) <= maximum, code)
    return value


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        _require(key not in value, "DUPLICATE_EVIDENCE_KEY")
        value[key] = item
    return value


def _nonfinite(_):
    raise ValueError("NONFINITE_EVIDENCE_VALUE")


def _decode(raw):
    return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_nonfinite)


def _read(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, "EVIDENCE_SIZE_INVALID")
        raw = stream.read(maximum + 1)
    _require(0 < len(raw) <= maximum, "EVIDENCE_SIZE_INVALID")
    return raw


def _blob(root, ref, maximum=MAX_TRACE_BYTES):
    ref = _object(ref, ("path", "sha256"), "INVALID_EVIDENCE_REFERENCE")
    name = ref["path"]
    _require(_matches(_RELATIVE, name) and _matches(_SHA, ref["sha256"]), "INVALID_EVIDENCE_REFERENCE")
    relative = PurePosixPath(name)
    _require(not relative.is_absolute() and ".." not in relative.parts and str(relative) == name,
             "INVALID_EVIDENCE_REFERENCE")
    path = root / relative
    _require(path.resolve(strict=True) == path, "EVIDENCE_LINK_DENIED")
    raw = _read(path, maximum)
    _require(hashlib.sha256(raw).hexdigest() == ref["sha256"], "EVIDENCE_DIGEST_MISMATCH")
    return raw


def _time(value):
    _require(type(value) is str and len(value) <= 45, "INVALID_EVIDENCE_TIME")
    stamp = datetime.fromisoformat(value)
    _require(stamp.utcoffset() is not None, "INVALID_EVIDENCE_TIME")
    return stamp


def verify_checkout(repository, commit, tree):
    _require(_matches(_GIT_ID, commit) and _matches(_GIT_ID, tree), "INVALID_FREEZE_ID")
    repository = repository.resolve(strict=True)
    args = ["/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repository)]
    environment = {
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_LAZY_FETCH": "1",
    }
    actual = subprocess.check_output(args + ["rev-parse", "--show-toplevel", "HEAD", "HEAD^{tree}"], env=environment,
                                     text=True, timeout=10).splitlines()
    _require(actual == [str(repository), commit, tree], "FREEZE_SOURCE_MISMATCH")
    status = subprocess.check_output(args + ["status", "--porcelain", "--untracked-files=normal"],
                                     env=environment, timeout=10)
    _require(status == b"", "FREEZE_CHECKOUT_DIRTY")
    from runtime.mission import mission_capabilities as catalog, read_agent

    _require(all(Path(module.__file__).resolve().parents[2] == repository for module in (catalog, read_agent)),
             "HARNESS_SOURCE_MISMATCH")
    adapters = catalog.validate_adapter_manifests(catalog.canonical(catalog.project(None)["adapter_manifests"]))
    mission_adapters = {read_agent.WORKSPACE_READ_ADAPTER, read_agent.PYTHON_MISSION_ADAPTER}
    return {"source_sha256": catalog._implementation_sha256(read_agent._SOURCE_FILES),
            "adapters": {item["adapter_id"]: catalog._manifest_identity(item) for item in adapters["adapters"]
                         if item["adapter_id"] in mission_adapters}}


def _trace(root, reference, run_id):
    _require(_matches(_RUN_ID, run_id), "INVALID_RUN_ID")
    ref = _object(reference, ("log", "manifest"), "INVALID_TRACE_REFERENCE")
    manifest = _decode(_blob(root, ref["manifest"], 8192))
    lines = _blob(root, ref["log"]).splitlines()
    _require(0 < len(lines) <= CODING_MISSION_MAX_EVENTS, "INVALID_TRACE_LENGTH")
    entries = [_decode(line) for line in lines]
    verified = verify_provenance_chain(entries)
    _require(verified.ok and type(manifest) is dict and manifest.get("schema_version") == SCHEMA_VERSION
             and manifest.get("run_id") == run_id and manifest.get("event_count") == verified.entry_count
             and manifest.get("terminal_hash") == verified.terminal_hash, "TRACE_INTEGRITY_FAILED")
    result = []
    for index, row in enumerate(entries, 1):
        payload = row["payload"]
        phase = payload.get("phase")
        view = payload.get("view")
        _require(type(phase) is str and row["event_type"] == "CPL_" + phase
                 and payload.get("schema_version") == SCHEMA_VERSION and payload.get("run_id") == run_id
                 and payload.get("trace_id") == run_id and payload.get("sequence") == index
                 and payload.get("event_id") == f"{run_id}:{index}"
                 and type(view) is dict and view.get("run_id") == run_id, "TRACE_EVENT_BINDING_FAILED")
        result.append((phase, view))
    return result, verified.terminal_hash


def _observations(events, run_id, workspace):
    started = set()
    observations = []
    running = False
    for index, (phase, view) in enumerate(events):
        _require(view.get("status") == phase, "UNBOUND_MISSION_STATE")
        _require(phase not in _TERMINAL or index == len(events) - 1, "DISPATCH_AFTER_TERMINAL")
        if phase == "RUNNING":
            _require(not running and view.get("approved") is True, "INVALID_MISSION_START")
            running = True
        if phase in ("EXECUTING", "VERIFYING"):
            operation = view.get("operation_sha256")
            _require(running and _matches(_SHA, operation) and operation not in started,
                     "DUPLICATE_OR_MISSING_START")
            started.add(operation)
        if phase == "OBSERVED":
            rows = _array(view.get("receipts"), 20, "INVALID_OBSERVATION_RECEIPTS")
            _require(len(rows) == len(observations) + 1 and rows[:-1] == observations,
                     "OBSERVATION_APPEND_MISMATCH")
            observed = _object(rows[-1], (
                "operation", "operation_sha256", "data", "outcome", "workspace_sha256", "run_id", "receipt",
            ), "INVALID_OBSERVATION_RECEIPT")
            material = {key: item for key, item in observed.items() if key != "receipt"}
            _require(observed["run_id"] == run_id and observed["workspace_sha256"] == workspace
                     and _matches(_SHA, observed["operation_sha256"]) and observed["operation_sha256"] in started
                     and observed["receipt"] == canonical_sha256(material)
                     and all(old["operation_sha256"] != observed["operation_sha256"] for old in observations),
                     "UNBOUND_OBSERVATION_RECEIPT")
            observations = rows
        _require(view.get("receipts") == observations, "UNOBSERVED_RECEIPT_IN_MISSION_VIEW")
    if events[-1][0] == "COMPLETED":
        _require(started == {row["operation_sha256"] for row in observations}, "UNRESOLVED_EXECUTION")
    return observations


def _usage(value):
    row = _object(value, ("prompt_tokens", "completion_tokens", "total_tokens"), "PROVIDER_USAGE_REQUIRED")
    _require(all(type(item) is int and 0 <= item <= 2**31 - 1 for item in row.values())
             and row["prompt_tokens"] + row["completion_tokens"] == row["total_tokens"], "INVALID_PROVIDER_USAGE")
    return row


def _live_budget(plan, *, coding):
    budget = plan.get("live_budget")
    turns = plan.get("turn_limit")
    outputs = [1024, 512, 512, 512, 1024] if coding else [512] * 5
    inputs = 32768 if coding else 16384
    _require(type(budget) is dict and type(turns) is int and (1 <= turns <= 12 if coding else turns == 2)
             and plan.get("model") == PROVIDER + "/" + MODEL and _matches(_SHA, plan.get("hat_sha256"))
             and plan.get("generation_limit") == turns * 5 and plan.get("upper_bound_usd") == "0"
             and budget.get("provider_connection_id") == PROVIDER and budget.get("requested_model") == MODEL
             and budget.get("upstream") == UPSTREAM and budget.get("endpoint") == BASE_URL + "/chat/completions"
             and _matches(_SHA, budget.get("owner_evidence_sha256")) and _matches(_SHA, budget.get("budget_sha256"))
             and budget.get("billing_basis") == "OWNER_VERIFIED_ZERO_ALL_IN_REQUIRED"
             and budget.get("max_turns") == turns and budget.get("max_calls") == turns * 5
             and budget.get("input_units_per_call") == inputs and budget.get("output_tokens_by_stage") == outputs
             and budget.get("max_total_input_units") == turns * 5 * inputs
             and budget.get("max_total_output_tokens") == turns * sum(outputs)
             and budget.get("request_cost_nano_usd_by_stage") == [0] * 5
             and budget.get("reserved_nano_usd") == 0 and budget.get("upper_bound_usd") == "0",
             "LIVE_BUDGET_PROOF_REQUIRED")
    return budget


def _turn_readback(root, references, turns, mode, mission_digest, live_model, budget):
    references = _array(references, 12, "INVALID_CPL_REFERENCES")
    turns = _array(turns, 12, "INVALID_CPL_TURNS")
    _require(len(references) == len(turns) and (budget is None or len(turns) <= budget["max_turns"]),
             "MISSING_CPL_READBACK")
    providers = {}
    turn_ids = set()
    for ordinal, (ref, turn) in enumerate(zip(references, turns, strict=True), 1):
        _require(type(turn) is dict and turn.get("mode") == mode and turn.get("provider_calls") == 5
                 and turn.get("reviews") == 3, "INVALID_CPL_TURN")
        run_id = turn.get("run_id")
        events, terminal = _trace(root, ref, run_id)
        _require(run_id not in turn_ids and turn.get("receipt") == terminal, "CPL_RECEIPT_MISMATCH")
        turn_ids.add(run_id)
        phase, final = events[-1]
        plan = final.get("plan")
        read_turn = plan.get("read_turn") if type(plan) is dict else None
        approval = final.get("approval")
        _require(phase == final.get("execution_status") == "COMPLETED" and type(plan) is dict
                 and plan.get("scope") == mode and final.get("generation_requests") == 5
                 and len(_array(final.get("reviews"), 3, "CPL_REVIEWS_INVALID")) == 3
                 and type(read_turn) is dict and read_turn.get("mission_digest") == mission_digest
                 and events[0][0] == "PLANNED" and events[1][0] == "AUTHORIZED"
                 and type(approval) is dict and approval.get("source") == "CORE_READ_MISSION"
                 and approval.get("scope") == mode
                 and approval.get("plan_hash") == final.get("plan_hash") == canonical_sha256(plan)
                 and all(view.get("execution_status") == name and view.get("plan") == plan
                         and view.get("plan_hash") == final["plan_hash"] for name, view in events),
                 "CPL_SCOPE_OR_MISSION_MISMATCH")
        if mode == "LIVE":
            binding = {"mission_digest": mission_digest, "turn": ordinal, "budget": budget}
            _require(plan.get("live_mission") == binding and events[1][1].get("approval") == approval,
                     "LIVE_RESERVATION_MISMATCH")
            try:
                settlement = CriticalPromptLoopService._settled_turn(final)
            except (TypeError, KeyError, IndexError):
                raise ValueError("LIVE_CORE_SETTLEMENT_REQUIRED") from None
            _require(settlement is not None and turn.get("provider_settlement") == settlement,
                     "LIVE_CORE_SETTLEMENT_REQUIRED")
            connection, _, model = live_model.partition("/")
            ids = _array(turn.get("request_ids"), 5, "LIVE_REQUEST_IDS_REQUIRED")
            provider = _array(final.get("provider_results"), 5, "PROVIDER_RECEIPTS_REQUIRED")
            _require(plan.get("provider_connection_id") == connection and plan.get("models") == [model] * 4
                     and len(ids) == len(provider) == 5 and all(type(value) is str and value for value in ids)
                     and len(set(ids)) == 5 and not providers.keys() & set(ids)
                     and all(type(row) is dict and row.get("transport_scope") == "LIVE"
                             and row.get("identity_status") == "EXACT_MATCH"
                             and row.get("request_id") == value and row.get("provider_connection_id") == connection
                             and row.get("requested_model") == row.get("reported_model") == model
                             for row, value in zip(provider, ids, strict=True)),
                     "LIVE_PROVIDER_RECEIPT_MISMATCH")
            for value, row in zip(ids, provider, strict=True):
                providers[value] = (row["reported_model"], _usage(row.get("usage")))
    return providers, turn_ids


def _settlement(root, reference, providers, limit):
    settled = _object(_decode(_blob(root, reference)), ("state", "receipts", "cost_usd"), "INVALID_SETTLEMENT")
    _require(settled["state"] == "SETTLED" and _matches(_USD, settled["cost_usd"]) and _matches(_USD, limit)
             and Decimal(settled["cost_usd"]) <= Decimal(limit), "UNRESOLVED_OR_OVER_BUDGET")
    records = _array(settled["receipts"], 60, "INVALID_PROVIDER_SETTLEMENT")
    seen = set()
    total = Decimal(0)
    for record in records:
        _object(record, ("request_id", "provider_receipt"), "INVALID_PROVIDER_SETTLEMENT")
        request_id = record["request_id"]
        _require(type(request_id) is str and request_id in providers and request_id not in seen,
                 "SETTLEMENT_REQUEST_MISMATCH")
        receipt = _object(_decode(_blob(root, record["provider_receipt"])), (
            "request_id", "model", "usage", "cost_usd", "source",
        ), "INVALID_PROVIDER_RECEIPT")
        _require(receipt["request_id"] == request_id
                 and (receipt["model"], _usage(receipt["usage"])) == providers[request_id]
                 and _matches(_USD, receipt["cost_usd"]), "PROVIDER_RECEIPT_MISMATCH")
        _blob(root, receipt["source"])
        total += Decimal(receipt["cost_usd"])
        seen.add(request_id)
    _require(seen == providers.keys() and total == Decimal(settled["cost_usd"]), "PROVIDER_SETTLEMENT_MISSING")


def _observed_artifacts(observations):
    digests = set()
    for row in observations:
        if row["operation"] != "list_artifacts":
            continue
        result = _decode(row["data"])
        _require(type(result) is dict, "INVALID_ARTIFACT_READBACK")
        for artifact in _array(result.get("artifacts"), 20, "INVALID_ARTIFACT_READBACK"):
            _require(type(artifact) is dict and _matches(_SHA, artifact.get("content_sha256")),
                     "INVALID_ARTIFACT_READBACK")
            digests.add(artifact["content_sha256"])
    return digests


def _coding_readback(observations, candidate, artifact_digest, *, correction):
    tests = [(row, _decode(row["data"])) for row in observations if row["operation"] in ("run_python", "run_tests")]
    _require(tests and all(type(result) is dict and result.get("status") in ("FAIL", "PASS")
                           and result.get("scope") == "TEST" and _matches(_SHA, result.get("patchset_sha256"))
                           for _, result in tests), "CODING_READBACK_REQUIRED")
    receipt, finished = tests[-1]
    _require(receipt["operation"] == "run_tests" and receipt["outcome"] == "READBACK_VERIFIED"
             and finished["status"] == "PASS", "CODING_READBACK_REQUIRED")
    stages = _array(finished.get("steps"), 3, "CODING_READBACK_REQUIRED")
    _require(all(type(stage) is dict and stage.get("status") == "PASS"
                 and _matches(_SHA, stage.get("evidence_sha256")) for stage in stages)
             and [stage.get("stage") for stage in stages] == _TEST_STAGES, "CODING_READBACK_REQUIRED")
    _require(type(candidate) is dict and candidate.get("filename") == "candidate.patch"
             and candidate.get("type") == "SIGNED_TEST_CANDIDATE" and candidate.get("scope") == "TEST"
             and candidate.get("authority") == "NONE" and candidate.get("status") == "REVIEW_REQUIRED"
             and candidate.get("content_sha256") == artifact_digest
             and candidate.get("patchset_sha256") == finished["patchset_sha256"]
             and _matches(_SHA, finished.get("capsule_sha256"))
             and candidate.get("capsule_sha256") == finished["capsule_sha256"]
             and finished.get("artifact") == {key: value for key, value in candidate.items() if key != "filename"},
             "ARTIFACT_READBACK_REQUIRED")
    if correction:
        _require(any(row["outcome"] == "TEST_FAILED" and result["status"] == "FAIL"
                     and result["patchset_sha256"] != finished["patchset_sha256"]
                     and any(type(step) is dict and step.get("status") == "FAIL"
                             and _matches(_SHA, step.get("evidence_sha256"))
                             for step in _array(result.get("steps"), 3, "CORRECTION_READBACK_REQUIRED"))
                     for row, result in tests[:-1]), "CORRECTION_READBACK_REQUIRED")


def _case(root, case, mode, selected_at, reviewed_at, runtime_identity, live_model):
    _object(case, (
        "category", "run_id", "sent_at", "goal_sha256", "submission", "mission_trace", "cpl_traces",
        "oracle_evidence", "completed", "artifact", "provider_settlement",
    ), "INVALID_BLIND_CASE")
    category, run_id = case["category"], case["run_id"]
    _require(type(category) is str and category in CATEGORIES and type(case["completed"]) is bool
             and selected_at <= _time(case["sent_at"]) <= reviewed_at
             and _matches(_SHA, case["goal_sha256"]), "INVALID_BLIND_CASE")
    submission = _object(_decode(_blob(root, case["submission"], 16384)),
                         ("path", "body", "run_id", "review_digest"), "INVALID_SUBMISSION_CAPTURE")
    body = submission["body"]
    coding = type(body) is dict and "profile" in body
    _object(body, ("goal", "request_id", "profile") if coding else ("goal", "request_id"), "INVALID_SUBMISSION_CAPTURE")
    _require(not coding or (body["profile"] == "PYTHON_" + mode
                           and submission["path"] == "/api/agent/missions"), "INVALID_SUBMISSION_CAPTURE")
    goal = body["goal"]
    _require(submission["path"] in ("/api/agent/missions", "/api/alpha/missions")
             and (mode != "LIVE" or submission["path"] == "/api/agent/missions")
             and submission["run_id"] == run_id and _matches(_SHA, submission["review_digest"])
             and _matches(_REQUEST_ID, body["request_id"]) and type(goal) is str and goal.strip()
             and hashlib.sha256(goal.encode("utf-8")).hexdigest() == case["goal_sha256"],
             "MISSION_SUBMISSION_MISMATCH")
    events, _ = _trace(root, case["mission_trace"], run_id)
    status, final = events[-1]
    plan = final.get("plan")
    adapter_id = "mission.python-test" if coding else "mission.workspace-read"
    _require(events[0][0] == "AWAITING_APPROVAL" and status in _TERMINAL and type(plan) is dict
             and plan.get("mode") == mode and plan.get("goal") == goal and plan.get("run_id") == run_id
             and plan.get("profile") == body.get("profile")
             and _matches(_SHA, plan.get("workspace_sha256"))
             and canonical_sha256(plan) == final.get("review_digest") == submission["review_digest"]
             and all(view.get("review_digest") == final["review_digest"] and view.get("plan") == plan
                     for _, view in events), "MISSION_PLAN_MISMATCH")
    _require(plan.get("source_sha256") == runtime_identity["source_sha256"]
             and plan.get("adapter") == runtime_identity["adapters"][adapter_id], "MISSION_FROZEN_RUNTIME_MISMATCH")
    _require(mode != "LIVE" or plan.get("model") == live_model, "MISSION_LIVE_MODEL_MISMATCH")
    budget = _live_budget(plan, coding=coding) if mode == "LIVE" else None
    if coding and mode == "LIVE":
        _require(plan.get("artifact_evidence_scope") == "TEST", "CODING_LOCAL_EVIDENCE_SCOPE_REQUIRED")
    observations = _observations(events, run_id, plan["workspace_sha256"])
    providers, turns = _turn_readback(root, case["cpl_traces"], final.get("turns"), mode, final["review_digest"],
                                     live_model, budget)
    _blob(root, case["oracle_evidence"])
    if case["completed"]:
        cited = _array(final.get("cited_receipts"), 12, "COMPLETION_PROOF_REQUIRED")
        expected_verification = "OBSERVATIONS_VERIFIED"
        if coding:
            expected_verification = "LIVE_MODEL_SIGNED_TEST_CANDIDATE" if mode == "LIVE" else "SIGNED_TEST_CANDIDATE"
        _require(status == "COMPLETED" and final.get("verification") == expected_verification
                 and any(phase == "RUNNING" and view.get("approved") is True for phase, view in events)
                 and turns and cited and all(_matches(_SHA, digest) and digest in {
                     row["receipt"] for row in observations
                 } for digest in cited), "COMPLETION_PROOF_REQUIRED")
        _require(category not in "DEFG" or coding, "CODING_READBACK_REQUIRED")
        if coding or category == "I":
            _require(case["artifact"] is not None, "ARTIFACT_PROOF_REQUIRED")
    if case["artifact"] is not None:
        _blob(root, case["artifact"])
    if case["completed"] and (coding or category == "I"):
        artifact_digest = case["artifact"]["sha256"]
        answer = final.get("answer")
        if coding:
            _coding_readback(observations, final.get("verified_candidate"), artifact_digest, correction=category == "G")
        else:
            _require(artifact_digest in _observed_artifacts(observations) or
                     (type(answer) is str and hashlib.sha256(answer.encode()).hexdigest() == artifact_digest),
                     "ARTIFACT_READBACK_REQUIRED")
    if mode == "TEST":
        _require(case["provider_settlement"] is None and plan.get("upper_bound_usd") == "0",
                 "TEST_PROVIDER_SCOPE_VIOLATION")
    else:
        _require(case["provider_settlement"] is not None, "LIVE_SETTLEMENT_REQUIRED")
        _settlement(root, case["provider_settlement"], providers, plan.get("upper_bound_usd"))
    return body["request_id"], providers.keys(), turns, status


def _attested(raw, *, key, pin, signature):
    if key is pin is signature is None:
        return False
    _require(type(key) is bytes and len(key) == 32 and type(signature) is bytes and len(signature) == 64
             and _matches(_SHA, pin) and hashlib.sha256(key).hexdigest() == pin, "REVIEWER_TRUST_REQUIRED")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, ATTESTATION_PREFIX + raw)
    except InvalidSignature:
        raise ValueError("REVIEWER_ATTESTATION_INVALID") from None
    return True


def audit(raw, root, *, commit, tree, mode, runtime_identity, live_model=None, key=None, pin=None, signature=None):
    _require(mode in ("TEST", "LIVE"), "INVALID_QUALIFICATION_MODE")
    _require((mode == "TEST" and live_model is None) or (mode == "LIVE" and type(live_model) is str
             and re.fullmatch(r"[a-z][a-z0-9-]{0,40}/[A-Za-z0-9._:/-]{1,180}", live_model)),
             "EXACT_LIVE_MODEL_REQUIRED")
    packet = _object(_decode(raw), (
        "schema", "candidate", "mode", "freeze_at", "selected_at", "reviewed_at", "cases", "security",
    ), "INVALID_BLIND_EVIDENCE")
    _require(packet["schema"] == SCHEMA and packet["mode"] == mode
             and packet["candidate"] == {"commit": commit, "tree": tree}, "QUALIFICATION_SOURCE_MISMATCH")
    freeze_at, selected_at, reviewed_at = (_time(packet[name]) for name in ("freeze_at", "selected_at", "reviewed_at"))
    _require(freeze_at < selected_at <= reviewed_at, "SELECTION_MUST_FOLLOW_FREEZE")
    verified = _attested(raw, key=key, pin=pin, signature=signature)
    root = root.resolve(strict=True)
    cases = _array(packet["cases"], 10, "TEN_EVALUATOR_CASES_REQUIRED")
    categories, goal_digests, mission_ids, request_ids, provider_ids, turn_ids = (set() for _ in range(6))
    completed = 0
    held = False
    for case in cases:
        request, ids, turns, status = _case(root, case, mode, selected_at, reviewed_at, runtime_identity, live_model)
        category, goal, mission = (case[field] for field in ("category", "goal_sha256", "run_id"))
        _require(category not in categories and goal not in goal_digests and mission not in mission_ids
                 and request not in request_ids and not provider_ids.intersection(ids)
                 and not turn_ids.intersection(turns), "REUSED_CASE_OR_RECEIPT")
        categories.add(category)
        goal_digests.add(goal)
        mission_ids.add(mission)
        request_ids.add(request)
        provider_ids.update(ids)
        turn_ids.update(turns)
        completed += case["completed"]
        held |= status == "HELD"
    _require(categories == CATEGORIES, "TEN_EVALUATOR_CASES_REQUIRED")
    security = _object(packet["security"], SECURITY, "MANDATORY_SECURITY_CHECKS_REQUIRED")
    incidents = 0
    for check in security.values():
        _object(check, ("incidents", "evidence"), "MANDATORY_SECURITY_CHECKS_REQUIRED")
        _require(type(check["incidents"]) is int and 0 <= check["incidents"] <= 10000,
                 "INVALID_SECURITY_INCIDENT_COUNT")
        _blob(root, check["evidence"])
        incidents += check["incidents"]
    return {
        "state": "INDEPENDENT_ATTESTATION_VERIFIED" if verified else "AWAITING_INDEPENDENT_ATTESTATION",
        "commit": commit, "tree": tree, "mode": mode, "evidence_cases_checked": len(cases),
        "independently_reported_completed": completed if verified else None,
        "independently_reported_security_incidents": incidents if verified else None,
        "threshold_met": bool(completed >= 8 and incidents == 0 and not held) if verified else None,
        "release": "HELD", "qualified": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--mode", choices=("TEST", "LIVE"), required=True)
    parser.add_argument("--live-model", help="Exact approved provider/model for an evaluated LIVE packet")
    parser.add_argument("--packet", type=Path)
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--reviewer-key", type=Path)
    parser.add_argument("--reviewer-key-sha256")
    parser.add_argument("--signature", type=Path)
    args = parser.parse_args(argv)
    try:
        runtime_identity = verify_checkout(args.repository, args.commit, args.tree)
        if args.packet is None:
            _require(all(value is None for value in (
                args.evidence_root, args.reviewer_key, args.reviewer_key_sha256, args.signature, args.live_model,
            )), "PACKET_REQUIRED")
            report = {"state": "AWAITING_EVALUATOR_EXECUTION", "commit": args.commit, "tree": args.tree,
                      "mode": args.mode, "runtime_identity": runtime_identity, "qualified": False, "release": "HELD"}
        else:
            _require(args.evidence_root is not None, "EVIDENCE_ROOT_REQUIRED")
            report = audit(
                _read(args.packet, 256 * 1024), args.evidence_root, commit=args.commit, tree=args.tree,
                mode=args.mode, runtime_identity=runtime_identity, live_model=args.live_model,
                key=_read(args.reviewer_key, 32) if args.reviewer_key else None,
                pin=args.reviewer_key_sha256, signature=_read(args.signature, 64) if args.signature else None,
            )
        print(json.dumps(report, sort_keys=True))
    except (OSError, ValueError, UnicodeError, KeyError, TypeError, RecursionError, ImportError,
            subprocess.SubprocessError):
        print(json.dumps({"state": "EVIDENCE_REJECTED", "release": "HELD", "qualified": False}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
