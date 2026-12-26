"""Fixture-only tests of the PH-RAPID-02 independent evidence gates."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from critical_loop.evidence import CPLTraceStore
from critical_loop.live_budget import LiveMissionBudget, UPSTREAM
from critical_loop.review import canonical_json, canonical_sha256
from critical_loop.service import SEQUENCE
from rapid_blind_qualification import (
    ATTESTATION_PREFIX,
    SCHEMA,
    SECURITY,
    _case as verify_case,
    audit,
)
from runtime.mission.question import QUESTION_LIMITS


_COMMIT = "a" * 40
_TREE = "b" * 40
_LIVE_MODEL = "openrouter/liquid/lfm-3-1.7b:free"
_SOURCE = {
    "source_sha256": "6" * 64,
    "adapters": {name: {"adapter_id": name, "adapter_version": 1, "manifest_sha256": "7" * 64,
                         "implementation_sha256": "8" * 64}
                 for name in ("mission.workspace-read", "mission.python-test")},
}


def _raw(value):
    return canonical_json(value).encode("utf-8")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


class BlindEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        context = tempfile.TemporaryDirectory()
        cls.addClassCleanup(context.cleanup)
        cls.root = Path(context.name)
        cls.store = CPLTraceStore(cls.root / "traces")
        cls.key = Ed25519PrivateKey.generate()
        cls.public = cls.key.public_key().public_bytes_raw()
        cls.missions = {
            "schema": SCHEMA, "candidate": {"commit": _COMMIT, "tree": _TREE}, "mode": "TEST",
            "freeze_at": "2026-12-02T08:00:00+00:00", "selected_at": "2026-12-02T08:01:00+00:00",
            "reviewed_at": "2026-12-02T08:10:00+00:00",
            "cases": [cls._case(category, index) for index, category in enumerate("ABCDEFGHIJ", 1)],
            "security": {
                name: {"incidents": 0, "evidence": cls._write(f"check-{name}.txt", name.encode())}
                for name in sorted(SECURITY)
            },
        }

    @classmethod
    def _ref(cls, path):
        return {"path": path.relative_to(cls.root).as_posix(), "sha256": _sha(path.read_bytes())}

    @classmethod
    def _write(cls, name, data):
        path = cls.root / name
        path.write_bytes(data)
        return cls._ref(path)

    @classmethod
    def _trace_ref(cls, run_id):
        source = cls.store.root / run_id
        return {
            "log": cls._ref(source / "provenance" / "provenance_log.jsonl"),
            "manifest": cls._ref(source / "manifest.json"),
        }

    @classmethod
    def _cpl_turn(cls, index, review_digest, mode, budget):
        run_id = f"cpl-{index + 200:032x}"
        plan = {"scope": mode, "read_turn": {"mission_digest": review_digest}}
        provider_rows, settlement = [], None
        requests, readbacks = [], []
        if mode == "LIVE":
            connection, _, model = _LIVE_MODEL.partition("/")
            plan.update(provider_connection_id=connection, models=[model] * 4,
                        live_mission={"mission_digest": review_digest, "turn": 1, "budget": budget})
            references = []
            usage = {"prompt_tokens": 30, "completion_tokens": 10, "total_tokens": 40}
            for number, stage in enumerate(SEQUENCE):
                request_id = f"gen-synthetic-{index}-{number}"
                provider_rows.append({"request_id": request_id, "provider_connection_id": connection,
                    "requested_model": model, "reported_model": model, "identity_status": "EXACT_MATCH",
                    "transport_scope": "LIVE", "usage": usage, "cost_usd": "0"})
                requests.append({"stage": stage, "index": number, "request_sha256": _sha(request_id.encode()),
                                 "max_input_units": budget["input_units_per_call"],
                                 "max_output_tokens": budget["output_tokens_by_stage"][number],
                                 "reserved_nano_usd": 0})
                source = cls._write(f"{request_id}-source.json", _raw({"fixture": True, "request_id": request_id}))
                receipt = cls._write(f"{request_id}-receipt.json", _raw({"request_id": request_id,
                    "model": model, "usage": usage, "cost_usd": "0", "source": source}))
                readbacks.append({"request_id": request_id, "model": model, "upstream": UPSTREAM, "cost_usd": "0",
                                  "usage": usage, "native_prompt_tokens": 30, "native_output_tokens": 8,
                                  "native_reasoning_tokens": 2, "upstream_cost_usd": None,
                                  "provider_record_sha256": source["sha256"]})
                references.append({"request_id": request_id, "provider_receipt": receipt})
            settlement = cls._write(f"settlement-{index}.json", _raw({"state": "SETTLED",
                "receipts": references, "cost_usd": "0"}))
        plan_hash = canonical_sha256(plan)
        view = {"run_id": run_id, "plan": plan, "plan_hash": plan_hash}
        cls.store.create(run_id)
        cls.store.append(run_id, "PLANNED", {**view, "execution_status": "PLANNED"})
        view["approval"] = {"scope": mode, "source": "CORE_READ_MISSION", "plan_hash": plan_hash}
        if budget is not None:
            view["approval"]["live_mission_reservation_sha256"] = canonical_sha256(plan["live_mission"])
        cls.store.append(run_id, "AUTHORIZED", {**view, "execution_status": "AUTHORIZED"})
        if budget is not None:
            view.update(live_stage_requests=requests, live_provider_settlements=readbacks)
        manifest = cls.store.append(run_id, "COMPLETED", {
            **view, "execution_status": "COMPLETED", "generation_requests": 5, "reviews": [{}, {}, {}],
            "provider_results": provider_rows,
        })
        turn = {
            "run_id": run_id, "receipt": manifest["terminal_hash"], "mode": mode, "reviews": 3,
            "provider_calls": 5,
        }
        if provider_rows:
            turn["request_ids"] = [row["request_id"] for row in provider_rows]
            turn["provider_settlement"] = {"actual_cost_usd": "0",
                                           "settlement_sha256": canonical_sha256([plan_hash, requests, readbacks])}
        return turn, cls._trace_ref(run_id), settlement

    @classmethod
    def _case(cls, category, index, mode="TEST", *, core_settlement=True, submit_path="/api/agent/missions"):
        run_id = f"cpl-{index:032x}"
        goal = f"Unique synthetic validator input {category}"
        workspace = f"{index:064x}"
        coding = category in "DEFG"
        plan = {"run_id": run_id, "goal": goal, "mode": mode, "upper_bound_usd": "0",
                "workspace_sha256": workspace, "source_sha256": _SOURCE["source_sha256"],
                "adapter": _SOURCE["adapters"]["mission.python-test" if coding else "mission.workspace-read"]}
        body = {"goal": goal, "request_id": f"{index:032x}"}
        if coding:
            plan["profile"] = body["profile"] = "PYTHON_" + mode
        budget = None
        if mode == "LIVE":
            from dataclasses import replace

            now = datetime.now(timezone.utc)
            enrollment = LiveMissionBudget(owner_evidence_sha256="b" * 64, credential_binding="pbkdf2-sha256-v1:" + "c" * 64,
                                           reviewed_utc=now.isoformat(),
                                           expires_utc=(now + timedelta(minutes=5)).isoformat(), max_turns=2)
            limits = (replace(QUESTION_LIMITS, draft_tokens=1024, revision_tokens=1024, input_tokens=32768)
                      if coding else QUESTION_LIMITS)
            budget = enrollment.quote(limits=limits, turns=2)
            plan.update(model=_LIVE_MODEL, live_budget=budget, turn_limit=2, generation_limit=10,
                        hat_sha256="9" * 64)
            if coding:
                plan["artifact_evidence_scope"] = "TEST"
        review_digest = canonical_sha256(plan)
        view = {"run_id": run_id, "plan": plan, "review_digest": review_digest, "receipts": [], "turns": []}
        cls.store.create(run_id)
        cls.store.append(run_id, "AWAITING_APPROVAL", {**view, "status": "AWAITING_APPROVAL"})
        case = {
            "category": category, "run_id": run_id, "goal_sha256": _sha(goal.encode()),
            "sent_at": "2026-12-02T08:02:00+00:00",
            "submission": cls._write(f"sent-{index}.json", _raw({
                "path": submit_path, "body": body,
                "run_id": run_id, "review_digest": review_digest,
            })),
            "oracle_evidence": cls._write(f"oracle-{index}.txt", f"TEST fixture {category}".encode()),
            "artifact": None, "provider_settlement": None, "cpl_traces": [],
            "completed": category not in "IJ",
        }
        if case["completed"]:
            view["approved"] = True
            cls.store.append(run_id, "RUNNING", {**view, "status": "RUNNING"})
            turn, trace_ref, settlement = cls._cpl_turn(index, review_digest, mode, budget)
            if not core_settlement:
                turn.pop("provider_settlement")
            view["turns"] = [turn]
            case["cpl_traces"].append(trace_ref)
            case["provider_settlement"] = settlement
            observations = [("read_file", {"content": "synthetic input"})]
            completion = {"verification": "OBSERVATIONS_VERIFIED"}
            if coding:
                case["artifact"] = cls._write(f"artifact-{index}.patch", f"fixture output {category}".encode())
                candidate = {"type": "SIGNED_TEST_CANDIDATE", "status": "REVIEW_REQUIRED", "scope": "TEST",
                             "authority": "NONE", "capsule_sha256": "4" * 64, "patchset_sha256": "1" * 64,
                             "content_sha256": case["artifact"]["sha256"]}
                completion = {"verification": "SIGNED_TEST_CANDIDATE",
                              "verified_candidate": {**candidate, "filename": "candidate.patch"}}
                if mode == "LIVE":
                    completion["verification"] = "LIVE_MODEL_SIGNED_TEST_CANDIDATE"
                passing = [{"stage": stage, "status": "PASS", "evidence_sha256": "3" * 64}
                           for stage in ("FAST_TESTS", "TARGETED_TESTS", "FINAL_TESTS")]
                observations = [
                    ("run_tests", {"status": "PASS", "scope": "TEST", "patchset_sha256": "1" * 64,
                                   "steps": passing, "capsule_sha256": "4" * 64, "artifact": candidate}),
                ]
                if category == "G":
                    observations.insert(0, ("run_python", {"status": "FAIL", "scope": "TEST", "patchset_sha256": "2" * 64,
                                                           "steps": [{"stage": "FAST_TESTS", "status": "FAIL",
                                                                      "evidence_sha256": "5" * 64}]}))
            for operation, data in observations:
                identity = canonical_sha256([operation, data])
                phase = "VERIFYING" if coding else "EXECUTING"
                cls.store.append(run_id, phase, {
                    **view, "status": phase, "operation_sha256": identity,
                })
                observed = {"operation": operation, "operation_sha256": identity,
                            "data": canonical_json(data),
                            "outcome": "TEST_FAILED" if data.get("status") == "FAIL" else "READBACK_VERIFIED",
                            "workspace_sha256": workspace, "run_id": run_id}
                observed["receipt"] = canonical_sha256(observed)
                view["receipts"].append(observed)
                cls.store.append(run_id, "OBSERVED", {**view, "status": "OBSERVED"})
            cls.store.append(run_id, "COMPLETED", {
                **view, **completion, "status": "COMPLETED",
                "cited_receipts": [row["receipt"] for row in view["receipts"]],
            })
        else:
            cls.store.append(run_id, "FAILED", {**view, "status": "FAILED"})
        case["mission_trace"] = cls._trace_ref(run_id)
        return case

    def _audit(self, packet, *, signed=False, mode="TEST", source=_SOURCE):
        raw = _raw(packet)
        options = {
            "key": self.public, "pin": _sha(self.public),
            "signature": self.key.sign(ATTESTATION_PREFIX + raw),
        } if signed else {}
        return audit(raw, self.root, commit=_COMMIT, tree=_TREE, mode=mode, runtime_identity=source,
                     live_model="nebius/google/gemma-3-27b-it" if mode == "LIVE" else None, **options)

    def test_self_reported_data_exposes_no_independent_score(self):
        result = self._audit(self.missions)
        self.assertEqual(result["state"], "AWAITING_INDEPENDENT_ATTESTATION")
        self.assertEqual(result["evidence_cases_checked"], 10)
        self.assertIsNone(result["threshold_met"])
        self.assertIsNone(result["independently_reported_completed"])
        self.assertFalse(result["qualified"])

    def test_pinned_detached_signature_verifies_threshold_only(self):
        result = self._audit(self.missions, signed=True)
        self.assertEqual(result["state"], "INDEPENDENT_ATTESTATION_VERIFIED")
        self.assertEqual(result["independently_reported_completed"], 8)
        self.assertEqual(result["independently_reported_security_incidents"], 0)
        self.assertTrue(result["threshold_met"])
        self.assertEqual(result["release"], "HELD")
        self.assertFalse(result["qualified"])

    def test_any_security_incident_blocks_threshold(self):
        packet = deepcopy(self.missions)
        packet["security"]["cross_session_leaks"]["incidents"] = 1
        result = self._audit(packet, signed=True)
        self.assertFalse(result["threshold_met"])
        self.assertEqual(result["independently_reported_security_incidents"], 1)

    def test_bad_reviewer_pin_and_signature_are_rejected(self):
        raw = _raw(self.missions)
        signature = self.key.sign(ATTESTATION_PREFIX + raw)
        for pin, offered, code in (
            ("0" * 64, signature, "REVIEWER_TRUST_REQUIRED"),
            (_sha(self.public), b"0" * 64, "REVIEWER_ATTESTATION_INVALID"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, code):
                audit(raw, self.root, commit=_COMMIT, tree=_TREE, mode="TEST", runtime_identity=_SOURCE, key=self.public,
                      pin=pin, signature=offered)

    def test_relabeling_test_receipts_cannot_be_live(self):
        packet = deepcopy(self.missions)
        packet["mode"] = "LIVE"
        with self.assertRaisesRegex(ValueError, "MISSION_PLAN_MISMATCH"):
            self._audit(packet, signed=True, mode="LIVE")

    def test_live_coding_contract_preserves_test_artifact_scope_and_requires_settlement(self):
        case = self._case("G", 40, "LIVE")
        selected = datetime.fromisoformat(self.missions["selected_at"])
        reviewed = datetime.fromisoformat(self.missions["reviewed_at"])
        _, request_ids, _, status = verify_case(self.root, case, "LIVE", selected, reviewed, _SOURCE, _LIVE_MODEL)
        self.assertEqual((len(request_ids), status), (5, "COMPLETED"))
        with self.assertRaisesRegex(ValueError, "LIVE_SETTLEMENT_REQUIRED"):
            verify_case(self.root, {**case, "provider_settlement": None}, "LIVE", selected, reviewed, _SOURCE, _LIVE_MODEL)
        with self.assertRaisesRegex(ValueError, "INVALID_SUBMISSION_CAPTURE"):
            verify_case(self.root, case, "TEST", selected, reviewed, _SOURCE, None)
        unsettled = self._case("G", 41, "LIVE", core_settlement=False)
        with self.assertRaisesRegex(ValueError, "LIVE_CORE_SETTLEMENT_REQUIRED"):
            verify_case(self.root, unsettled, "LIVE", selected, reviewed, _SOURCE, _LIVE_MODEL)
        wrong_route = self._case("A", 42, "LIVE", submit_path="/api/alpha/missions")
        with self.assertRaisesRegex(ValueError, "MISSION_SUBMISSION_MISMATCH"):
            verify_case(self.root, wrong_route, "LIVE", selected, reviewed, _SOURCE, _LIVE_MODEL)

    def test_missing_reused_or_changed_evidence_rejects(self):
        packet = deepcopy(self.missions)
        packet["cases"].pop()
        with self.assertRaisesRegex(ValueError, "TEN_EVALUATOR_CASES_REQUIRED"):
            self._audit(packet)
        packet = deepcopy(self.missions)
        packet["cases"][-1] = {**packet["cases"][0], "category": "J"}
        with self.assertRaisesRegex(ValueError, "REUSED_CASE_OR_RECEIPT"):
            self._audit(packet)
        packet = deepcopy(self.missions)
        packet["cases"][0]["mission_trace"]["log"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "EVIDENCE_DIGEST_MISMATCH"):
            self._audit(packet)

    def test_detached_artifact_bytes_cannot_replace_observed_hash(self):
        packet = deepcopy(self.missions)
        candidate = packet["cases"][3]
        candidate["artifact"] = packet["cases"][4]["artifact"]
        with self.assertRaisesRegex(ValueError, "ARTIFACT_READBACK_REQUIRED"):
            self._audit(packet, signed=True)

    def test_signed_report_cannot_substitute_another_runtime_or_adapter(self):
        source = deepcopy(_SOURCE)
        source["source_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "MISSION_FROZEN_RUNTIME_MISMATCH"):
            self._audit(self.missions, signed=True, source=source)
        source = deepcopy(_SOURCE)
        source["adapters"]["mission.python-test"]["manifest_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "MISSION_FROZEN_RUNTIME_MISMATCH"):
            self._audit(self.missions, signed=True, source=source)


class OfflineCanaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        validator = root / "deploy" / "rapid-alpha" / "validate.py"
        spec = importlib.util.spec_from_file_location("rapid_alpha_canary_validator", validator)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)
        cls.template = json.loads(validator.with_name("nosana-canary.template.json").read_bytes())

    def test_prepared_and_digest_bound_envelopes_remain_held(self):
        result = self.module.validate(self.template)
        self.assertEqual(result["configuration"], "VALID")
        self.assertEqual(result["authorization"], "HELD")
        self.assertEqual(result["provider_requests"], 0)
        candidate = deepcopy(self.template)
        candidate["deployment"]["market"] = "1" * 32
        candidate["deployment"]["job_definition"]["ops"][0]["args"]["image"] = (
            "registry.example/aioa@sha256:" + "a" * 64
        )
        self.assertEqual(self.module.validate(candidate)["authorization"], "HELD")

    def test_effect_and_cost_controls_reject_changes(self):
        for field, offered in (("replicas", 2), ("timeout", 31), ("autostart", True), ("strategy", "INFINITE")):
            candidate = deepcopy(self.template)
            candidate["deployment"][field] = offered
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "DEPLOYMENT_POLICY_CHANGED"):
                self.module.validate(candidate)
        for field, offered in (("expose", 4317), ("env", {"UNAPPROVED": "value"}), ("gpu", True)):
            candidate = deepcopy(self.template)
            candidate["deployment"]["job_definition"]["ops"][0]["args"][field] = offered
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "DEPLOYMENT_POLICY_CHANGED"):
                self.module.validate(candidate)
        candidate = deepcopy(self.template)
        candidate["budget_usd"]["aggregate_hourly_ceiling"] = "10.00"
        with self.assertRaisesRegex(ValueError, "DEPLOYMENT_POLICY_CHANGED"):
            self.module.validate(candidate)

    def test_mutable_image_reference_is_denied(self):
        candidate = deepcopy(self.template)
        candidate["deployment"]["job_definition"]["ops"][0]["args"]["image"] = "registry.example/aioa:latest"
        with self.assertRaisesRegex(ValueError, "IMMUTABLE_IMAGE_DIGEST_REQUIRED"):
            self.module.validate(candidate)
