"""Standard-library TEST fixtures. No host authority, provider, or persistence."""
import ast
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from runtime import host_authority as host

ROOT = Path(__file__).resolve().parents[1]
SECOND = host.SECOND
BOOT = 1_000 * SECOND
UTC = 1_800_000_000 * SECOND


def digest(label):
    return sha256(label.encode("ascii")).hexdigest()


def fixture():
    prompt = "Fixture observation café.\nNo suggested action."
    quote = {
        "sha256": digest("quote"), "utc_ns": UTC - SECOND,
        "input_rate_usd_per_million": "0.20", "output_rate_usd_per_million": "0.40",
    }
    peers = {
        role: {
            "uid": 1001 + number, "pid": 3001 + number, "start_ticks": 4001 + number,
            "launch_id": digest(role + "-launch")[:32], "image_sha256": digest(role + "-image"),
        }
        for number, role in enumerate(("broker", "core", "console"))
    }
    return {
        "context": {
            **peers, "boot_id": digest("boot")[:32],
            "broker_instance": digest("broker instance")[:32], "core_instance": digest("core instance")[:32],
            "core_session": digest("core session")[:32], "account_generation": digest("account gen")[:32],
            "account_sha256": digest("fixture account"), "effective_policy_sha256": digest("effective policy"),
            "owner_uid": peers["console"]["uid"], "console_session": "fixture-local-session", "seat": "fixture-seat",
            "enrollment_revision": 5, "session_deadline_ns": BOOT + 120 * SECOND,
            "enrollment_deadline_ns": BOOT + 180 * SECOND, "policy_deadline_ns": BOOT + 120 * SECOND,
        },
        "plan": {
            "scope": ["tenant", "owner", "space", "slot"],
            "grant": {"id": digest("grant")[:32], "sha256": digest("grant")},
            "source": {
                "base_commit": digest("base commit")[:40], "base_tree": digest("base tree")[:40],
                "tree": digest("tree")[:40], "patch_sha256": digest("patch"), "index_sha256": digest("index"),
                "snapshot_sha256": digest("snapshot"), "runtime_manifest_sha256": digest("manifest"),
                "worktree_overlay": False,
            },
            "store": {
                "binding_sha256": digest("private store binding"), "deployment": "test-deployment",
                "generation": digest("store generation")[:32], "mode": "NEW_ONLY",
                "directory_identity_sha256": digest("physical directory"),
                "database_identity_sha256": digest("physical database"),
                "marker_identity_sha256": digest("physical marker"),
            },
            "state": {
                "epoch": 1, "state_version": 2, "kill": False, "reservation_ids": [],
                "held_count": 0, "held_history_sha256": digest("empty"), "startup_latched": True,
            },
            "materials": {
                "policy_sha256": digest("app policy"), "prompt_sha256": sha256(prompt.encode()).hexdigest(),
                "system_sha256": "0bad569a7dead54e1538bf0a377b060d7e0d50ad7205172f1b8ab4b732b9a68a",
                "catalog": {"sha256": digest("catalog"), "utc_ns": UTC - SECOND},
                "quote": quote,
            },
            "readiness": {"sha256": digest("ready"), "grant_sha256": digest("separate readiness grant"),
                          "status": "AWAITING_FINAL_DISPATCH_GO", "created_utc_ns": UTC - 2 * SECOND,
                          "expires_utc_ns": UTC + 90 * SECOND},
            "limits": {
                "authority": "ADVISORY_ONLY", "endpoint": "https://api.tokenfactory.nebius.com/v1",
                "cap_nano_usd": 200_000, "estimate_nano_usd": 200 * (435 + len(prompt.encode())) + 400 * 128,
                "max_attempts": 1, "max_retry": 0, "fallback": False, "risk_units": 1,
                "max_input_bytes": 1024, "max_input_units": 2048, "max_response_bytes": 4096,
                "max_reservations": 1,
            },
            "request_template": {
                "request_id": "local-advisory-once-v1", "budget_reservation_id": "local-advisory-once-v1",
                "provider_id": "nebius", "model_id": "nvidia/Nemotron-3_5-Lightning",
                "input_text": prompt, "max_output_tokens": 128, "request_timeout": 20,
                "requested_output_schema": "aioa-readonly-advice-v1",
            },
        },
    }


def clock(after=0):
    return host.TestClock(BOOT + after, UTC + after)


def replace_field(document, field, value):
    *parents, key = field.split(".")
    for parent in parents:
        document = document[parent]
    document[key] = value


class Ceremony:
    """All clock, peer and readback values are supplied by this fixture."""

    def __init__(self, data=None):
        self.data = fixture() if data is None else data
        self.broker = host.TestHostAuthority(host.encode_test_frame("enrollment", self.data))

    def observe(self, sample):
        read = host.decode_test_frame(self.broker.begin_read(sample), "read-request")
        plan, context = self.data["plan"], self.data["context"]
        header = {"read_id": read["read_id"], "observed_boot_ns": sample.boot_ns}
        return deepcopy((
            {**header, "snapshot": {
                "context": context, "scope": plan["scope"], "source": plan["source"], "grant": plan["grant"],
                "materials": plan["materials"], "readiness": plan["readiness"], "store": plan["store"],
                "seat_active": True, "seat_local": True, "seat_exclusive": True,
            }},
            {**header, "peer": context["core"], "context_sha256": read["context_sha256"], "scope": plan["scope"],
             "store": {key: plan["store"][key] for key in ("binding_sha256", "deployment", "generation", "mode")},
             "state": plan["state"], "transaction_sha256": digest("fixture read " + read["read_id"])},
        ))

    @staticmethod
    def frames(source, core):
        return host.encode_test_frame("host-observation", source), host.encode_test_frame("core-readback", core)

    def offer(self, sample=None):
        sample = sample if sample is not None else clock()
        frame = self.broker.offer(sample, *self.frames(*self.observe(sample)))
        return host.decode_test_frame(frame, "offer")

    def decision(self, offer, shift=0):
        binding = {name: value for name, value in offer.items() if name != "display"}
        return deepcopy({
            "choice": "GO", "binding": binding, "peer": self.data["context"]["console"],
            "auth": {"action": host.ACTION, "result": "AUTH_SELF_FRESH", "go_boot_ns": BOOT + shift,
                     "start_boot_ns": BOOT + 1 + shift, "finish_boot_ns": BOOT + 2 + shift},
        })

    def handoff(self, shift=0):
        decision = self.decision(self.offer(), shift)
        sample = clock(4 + shift)
        return self.broker.decide(
            sample, host.encode_test_frame("decision", decision), *self.frames(*self.observe(sample)),
        )

    def admitted(self):
        frame = self.handoff()
        sample = clock(5)
        return self.broker.consume_handoff(sample, frame, *self.frames(*self.observe(sample)))

    def request(self, admitted):
        return {**self.data["plan"]["request_template"], "trace_id": admitted["trace_id"]}


class BoundaryTest(unittest.TestCase):
    def assert_terminal(self, ceremony, stage="DENIED"):
        self.assertEqual(ceremony.broker.status(), {"mode": "TEST", "stage": stage, "effect_authority": False})
        with self.assertRaises(host.TestRefused):
            ceremony.broker.begin_read(clock(100))

    def test_protected_entry_point_always_blocked(self):
        for role in ("broker", "core", "console", "TEST", "worker", None, {"qualified": True}):
            with self.subTest(role=role), self.assertRaisesRegex(host.HostAuthorityBlocked, "BLOCKED_AUTH"):
                host.open_protected_endpoint(role)
        self.assertIs(host.TestHostAuthority(host.encode_test_frame("enrollment", fixture()))
                      .status()["effect_authority"], False)

    def test_exact_one_use_provider_request_is_TEST(self):
        ceremony = Ceremony()
        admitted = ceremony.admitted()
        request = ceremony.request(admitted)
        independently_encoded = json.dumps(request, ensure_ascii=False, sort_keys=True,
                                           separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.assertEqual(admitted, {
            "mode": "TEST", "effect_authority": False, "trace_id": request["trace_id"],
            "request_sha256": sha256(independently_encoded).hexdigest(),
        })
        self.assertNotEqual(admitted["request_sha256"], request["trace_id"])
        sample = clock(6)
        claim = ceremony.broker.submit(
            sample, host.encode_test_frame("submit", {"request": request}),
            *ceremony.frames(*ceremony.observe(sample)),
        )
        self.assertEqual(claim, {"mode": "TEST", "effect_authority": False,
                                 "request_sha256": admitted["request_sha256"]})
        self.assert_terminal(ceremony, "SPENT")
        with self.assertRaises(host.TestRefused):
            ceremony.broker.submit(sample, host.encode_test_frame("submit", {"request": request}), b"", b"")

    def test_readiness_and_fresh_go_are_in_request_binding(self):
        original = Ceremony().handoff()
        changed = fixture()
        changed["plan"]["readiness"]["sha256"] = digest("other readiness")
        variations = (Ceremony(changed).handoff(), Ceremony().handoff(shift=1))
        first = host.decode_test_frame(original, "handoff")
        for frame in variations:
            other = host.decode_test_frame(frame, "handoff")
            self.assertNotEqual(first["basis"]["offer"]["challenge_id"], other["basis"]["offer"]["challenge_id"])
            self.assertNotEqual(first["authorization_sha256"], other["authorization_sha256"])
            self.assertNotEqual(first["request_sha256"], other["request_sha256"])
        decision = host.decode_test_frame(variations[1], "handoff")["basis"]["decision_sha256"]
        self.assertNotEqual(first["basis"]["decision_sha256"], decision)
        self.assertNotEqual(first["basis"]["offer"]["plan_sha256"],
                            host.decode_test_frame(variations[0], "handoff")["basis"]["offer"]["plan_sha256"])

    def test_offer_is_lossless_and_keeps_private_store_digest(self):
        data = fixture()
        prompt = "Observe the string café\n\u202e GO 👩."
        data["plan"]["request_template"]["input_text"] = prompt
        data["plan"]["materials"]["prompt_sha256"] = sha256(prompt.encode()).hexdigest()
        data["plan"]["limits"]["estimate_nano_usd"] = 200 * (435 + len(prompt.encode())) + 400 * 128
        ceremony = Ceremony(data)
        offer = ceremony.offer()
        display = offer["display"]
        self.assertEqual(display["request_template"]["input_text"], prompt)
        self.assertEqual(display["scope"], data["plan"]["scope"])
        self.assertEqual(display["effect"], "ONE_ADVISORY_PROVIDER_REQUEST")
        self.assertEqual(display["limits"]["endpoint"], data["plan"]["limits"]["endpoint"])
        self.assertNotIn("binding_sha256", display["store"])
        wire = host.encode_test_frame("offer", offer)
        self.assertIn(b"\\u202e", wire)
        self.assertNotIn(prompt.encode(), wire)
        self.assertNotIn(data["plan"]["store"]["binding_sha256"].encode(), wire)
        self.assertNotIn("trace_id", display["request_template"])

    def test_frames_refuse_wrong_domain_size_and_json_types(self):
        valid = host.encode_test_frame("enrollment", fixture())
        bad_frames = (
            b"", b"{}", bytearray(valid), valid + b"\n", b" " + valid, valid.replace(b'"TEST"', b'"LIVE"'),
            valid.replace(b".v1", b".v2"), valid.replace(b'"enrollment"', b'"handoff"', 1),
            valid.replace(b'"kind":', b'"kind":"enrollment","kind":', 1),
            valid.replace(b'"epoch":1', b'"epoch":true', 1),
            valid.replace(b'"epoch":1', b'"epoch":1.0', 1),
            valid.replace(b'"epoch":1', b'"epoch":NaN', 1),
            valid.replace(b'"epoch":1', b'"epoch":-1', 1),
            valid.replace(b'"epoch":1', b'"epoch":9223372036854775808', 1),
            valid.replace(b'"epoch":1', b'"epoch":' + b"1" * 30, 1),
            valid.replace(b'"epoch":1', b'"epoch":1,"epoch":1', 1),
            b"[" * 2000 + b"]" * 2000, b"x" * (host.MAX_FRAME_BYTES + 1),
            valid[:-1], b"\xef\xbb\xbf" + valid, b'{"a":"\xff"}',
        )
        for index, frame in enumerate(bad_frames):
            with self.subTest(case=index), self.assertRaises(host.TestRefused):
                host.TestHostAuthority(frame)

    def test_enrollment_rejects_wrong_subject_and_policy_or_limits(self):
        changes = {
            "context.owner_uid": 0, "context.console.uid": 1005, "context.core.uid": 1001,
            "context.core.pid": 3001, "context.seat": "", "context.enrollment_revision": True,
            "plan.source.worktree_overlay": True, "plan.store.mode": "EXISTING_ONLY",
            "plan.state.reservation_ids": ["held-request"], "plan.state.kill": True,
            "plan.state.held_count": 1, "plan.state.startup_latched": False,
            "plan.request_template.trace_id": digest("caller"),
            "plan.request_template.request_id": "different", "plan.request_template.provider_id": "other",
            "plan.request_template.model_id": "other/model", "plan.request_template.max_output_tokens": 129,
            "plan.request_template.request_timeout": 21, "plan.request_template.input_text": "/home/private",
            "plan.request_template.requested_output_schema": "arbitrary",
            "plan.readiness.expires_utc_ns": UTC + 301 * SECOND,
            "plan.readiness.created_utc_ns": UTC + 100 * SECOND,
            "plan.readiness.status": "READY", "plan.readiness.grant_sha256": "caller supplied",
            "plan.limits.cap_nano_usd": 10, "plan.limits.estimate_nano_usd": 1,
            "plan.limits.endpoint": "https://other.invalid", "plan.limits.authority": "TOOL",
            "plan.limits.max_attempts": 2, "plan.limits.max_retry": 1, "plan.limits.fallback": True,
            "plan.limits.risk_units": True, "plan.limits.max_input_bytes": 4096,
            "plan.limits.max_reservations": 2, "plan.limits.max_response_bytes": 4097,
            "plan.materials.quote.input_rate_usd_per_million": "0.00000000000000000001",
            "plan.materials.quote.output_rate_usd_per_million": "101",
            "plan.materials.prompt_sha256": digest("different prompt"),
            "plan.materials.system_sha256": digest("different system prompt"),
        }
        for field, value in changes.items():
            data = fixture()
            replace_field(data, field, value)
            with self.subTest(field=field), self.assertRaises(host.TestRefused):
                Ceremony(data)

    def test_independent_host_readback_rejects_substitutions(self):
        changes = [
            ("snapshot.context." + key, value) for key, value in {
                "owner_uid": 1015, "enrollment_revision": 6, "console_session": "foreign",
                "seat": "remote", "account_generation": digest("recreated uid")[:32],
                "account_sha256": digest("foreign owner"), "boot_id": digest("reboot")[:32],
                "broker_instance": digest("restart")[:32], "core_instance": digest("restart")[:32],
                "core_session": digest("foreign session")[:32], "effective_policy_sha256": digest("new rules"),
                "console.pid": 5501, "console.start_ticks": 6000, "console.image_sha256": digest("other image"),
                "console.launch_id": digest("other launch")[:32],
            }.items()
        ]
        changes += [("snapshot." + key, value) for key, value in {
            "seat_local": False, "seat_active": False, "seat_exclusive": False,
            "scope": ["tenant", "foreign", "space", "slot"],
            "source.base_commit": digest("substitute base")[:40], "source.base_tree": digest("substitute base tree")[:40],
            "source.tree": digest("substitute tree")[:40], "source.patch_sha256": digest("substitute patch"),
            "source.index_sha256": digest("substitute index"), "source.snapshot_sha256": digest("substitute snapshot"),
            "source.runtime_manifest_sha256": digest("substitute runtime"), "source.worktree_overlay": True,
            "grant.sha256": digest("substitute grant"), "grant.id": digest("substitute grant")[:32],
            "materials.policy_sha256": digest("substitute policy"), "materials.prompt_sha256": digest("new prompt"),
            "materials.catalog.sha256": digest("new catalog"), "materials.catalog.utc_ns": UTC,
            "materials.quote.sha256": digest("new quote"), "materials.quote.utc_ns": UTC,
            "materials.quote.input_rate_usd_per_million": "0.21",
            "readiness.sha256": digest("new readiness"), "readiness.expires_utc_ns": UTC + 10 * SECOND,
            "readiness.status": "HELD", "readiness.grant_sha256": digest("new readiness grant"),
            "store.binding_sha256": digest("same metadata different path"),
            "store.directory_identity_sha256": digest("same path different directory"),
            "store.database_identity_sha256": digest("replaced database"),
            "store.marker_identity_sha256": digest("replaced marker"),
            "store.generation": digest("other generation")[:32], "store.mode": "EXISTING_ONLY",
        }.items()]
        for field, value in changes:
            with self.subTest(field=field):
                ceremony = Ceremony()
                sample = clock()
                source, core = ceremony.observe(sample)
                replace_field(source, field, value)
                with self.assertRaises(host.TestRefused):
                    ceremony.broker.offer(sample, *ceremony.frames(source, core))
                self.assert_terminal(ceremony)

    def test_independent_core_readback_rejects_substitutions(self):
        changes = {
            "context_sha256": digest("foreign context"), "peer.pid": 3900, "peer.start_ticks": 4020,
            "scope": ["tenant", "owner", "slot", "space"],
            "peer.uid": 1030, "peer.launch_id": digest("other launch")[:32],
            "peer.image_sha256": digest("other image"), "transaction_sha256": "missing",
            "state.epoch": 2, "state.state_version": 3, "state.kill": True,
            "state.held_count": 1, "state.reservation_ids": ["reserved"],
            "state.held_history_sha256": digest("held"), "state.startup_latched": False,
            "store.binding_sha256": digest("foreign store"), "store.generation": digest("stale store")[:32],
            "store.mode": "EXISTING_ONLY", "observed_boot_ns": BOOT - 1, "read_id": digest("wrong READ"),
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                ceremony = Ceremony()
                sample = clock()
                source, core = ceremony.observe(sample)
                replace_field(core, field, value)
                with self.assertRaises(host.TestRefused):
                    ceremony.broker.offer(sample, *ceremony.frames(source, core))
                self.assert_terminal(ceremony)

    def test_readback_challenges_are_stage_and_instance_bound(self):
        ceremony = Ceremony()
        source, core = ceremony.observe(clock())
        offer = host.decode_test_frame(ceremony.broker.offer(clock(), *ceremony.frames(source, core)), "offer")
        sample = clock(4)
        new_source, new_core = ceremony.observe(sample)
        self.assertNotEqual(new_core["read_id"], core["read_id"])
        with self.assertRaises(host.TestRefused):
            ceremony.broker.decide(sample, host.encode_test_frame("decision", ceremony.decision(offer)),
                                   *ceremony.frames(new_source, core))
        self.assert_terminal(ceremony)
        other = Ceremony()
        new_source, _ = other.observe(clock())
        self.assertNotEqual(new_source["read_id"], source["read_id"])

    def test_mutation_after_offer_is_detected_before_handoff(self):
        ceremony = Ceremony()
        offer = ceremony.offer()
        sample = clock(4)
        source, core = ceremony.observe(sample)
        source["snapshot"]["materials"]["prompt_sha256"] = digest("replaced prompt")
        with self.assertRaises(host.TestRefused):
            ceremony.broker.decide(sample, host.encode_test_frame("decision", ceremony.decision(offer)),
                                   *ceremony.frames(source, core))
        self.assert_terminal(ceremony)

    def test_console_binding_and_fresh_authentication_shape(self):
        cases = {
            "choice": "CANCEL", "binding.challenge_id": digest("replayed challenge"),
            "binding.display_sha256": digest("wrong displayed plan"),
            "binding.plan_sha256": digest("changed request"), "binding.context_sha256": digest("other context"),
            "binding.observations_sha256": digest("other observations"), "peer.uid": 1100, "peer.pid": 3100,
            "peer.start_ticks": 4200, "peer.image_sha256": digest("substitute console"),
            "peer.launch_id": digest("substitute launch")[:32], "auth": None,
            "auth.result": "CACHED", "auth.action": "org.freedesktop.policykit.exec",
            "auth.go_boot_ns": BOOT - 1, "auth.start_boot_ns": BOOT - 1,
            "auth.finish_boot_ns": BOOT + 5,
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                ceremony = Ceremony()
                decision = ceremony.decision(ceremony.offer())
                replace_field(decision, field, value)
                sample = clock(4)
                frames = ceremony.frames(*ceremony.observe(sample))
                with self.assertRaises(host.TestRefused):
                    ceremony.broker.decide(sample, host.encode_test_frame("decision", decision), *frames)
                self.assert_terminal(ceremony)
                with self.assertRaises(host.TestRefused):
                    ceremony.broker.decide(sample, host.encode_test_frame("decision", decision), *frames)

    def test_malformed_decision_is_terminal(self):
        ceremony = Ceremony()
        ceremony.offer()
        sample = clock(4)
        with self.assertRaises(host.TestRefused):
            ceremony.broker.decide(sample, b'{"choice":"GO"}', *ceremony.frames(*ceremony.observe(sample)))
        self.assert_terminal(ceremony)

    def test_freshness_window_and_exact_earliest_deadline(self):
        for field, value in {
            "plan.readiness.created_utc_ns": UTC + 1,
            "plan.readiness.expires_utc_ns": UTC,
            "plan.materials.catalog.utc_ns": UTC - host.PRICE_WINDOW,
            "plan.materials.quote.utc_ns": UTC + 1,
            "context.session_deadline_ns": BOOT,
        }.items():
            data = fixture()
            replace_field(data, field, value)
            ceremony = Ceremony(data)
            with self.subTest(field=field), self.assertRaises(host.TestRefused):
                ceremony.broker.begin_read(clock())
            self.assert_terminal(ceremony)
        for field, value, deadline in (
            ("context.policy_deadline_ns", BOOT + 7, BOOT + 7),
            ("context.enrollment_deadline_ns", BOOT + 8, BOOT + 8),
            ("context.session_deadline_ns", BOOT + 9, BOOT + 9),
            ("plan.readiness.expires_utc_ns", UTC + 3, BOOT + 3),
            ("plan.materials.quote.utc_ns", UTC - host.PRICE_WINDOW + 9, BOOT + 9),
        ):
            data = fixture()
            replace_field(data, field, value)
            ceremony = Ceremony(data)
            with self.subTest(field=field):
                self.assertEqual(ceremony.offer()["deadline_boot_ns"], deadline)
                with self.assertRaises(host.TestRefused):
                    ceremony.broker.begin_read(clock(deadline - BOOT))
                self.assert_terminal(ceremony)
        self.assertEqual(Ceremony().offer()["deadline_boot_ns"], BOOT + host.GO_WINDOW)

    def test_clock_regression_jump_suspend_and_slow_observation(self):
        for sample in (
            host.TestClock(BOOT - 1, UTC), host.TestClock(BOOT + 1, UTC - 1),
            host.TestClock(BOOT + 2 * SECOND, UTC), clock(host.GO_WINDOW), None,
        ):
            ceremony = Ceremony()
            ceremony.offer()
            with self.subTest(sample=sample), self.assertRaises(host.TestRefused):
                ceremony.broker.begin_read(sample)
            self.assert_terminal(ceremony)
        ceremony = Ceremony()
        observations = ceremony.frames(*ceremony.observe(clock()))
        with self.assertRaises(host.TestRefused):
            ceremony.broker.offer(clock(host.READ_WINDOW), *observations)
        self.assert_terminal(ceremony)

    def test_handoff_foreign_malformed_and_replayed_fail_closed(self):
        for substitution in ("foreign", "malformed", "production", "digest", "changed digest"):
            with self.subTest(substitution=substitution):
                ceremony = Ceremony()
                exact = ceremony.handoff()
                if substitution == "foreign":
                    frame = Ceremony().handoff()
                elif substitution == "malformed":
                    frame = exact[:-1]
                elif substitution == "production":
                    frame = exact.replace(b'"TEST"', b'"HOST"')
                elif substitution == "digest":
                    frame = digest("retained receipt").encode()
                else:
                    handoff = host.decode_test_frame(exact, "handoff")
                    handoff["request_sha256"] = digest("foreign request")
                    frame = host.encode_test_frame("handoff", handoff)
                sample = clock(5)
                frames = ceremony.frames(*ceremony.observe(sample))
                with self.assertRaises(host.TestRefused):
                    ceremony.broker.consume_handoff(sample, frame, *frames)
                self.assert_terminal(ceremony)
                with self.assertRaises(host.TestRefused):
                    ceremony.broker.consume_handoff(sample, exact, *frames)
        ceremony = Ceremony()
        frame = ceremony.handoff()
        sample = clock(5)
        frames = ceremony.frames(*ceremony.observe(sample))
        ceremony.broker.consume_handoff(sample, frame, *frames)
        with self.assertRaises(host.TestRefused):
            ceremony.broker.consume_handoff(sample, frame, *frames)
        self.assert_terminal(ceremony)

    def test_core_reread_and_expiry_at_acceptance_and_submission(self):
        for stage in ("HANDOFF", "SUBMIT"):
            ceremony = Ceremony()
            frame = ceremony.handoff() if stage == "HANDOFF" else host.encode_test_frame(
                "submit", {"request": ceremony.request(ceremony.admitted())},
            )
            method = ceremony.broker.consume_handoff if stage == "HANDOFF" else ceremony.broker.submit
            sample = clock(6)
            source, core = ceremony.observe(sample)
            core["state"]["kill"] = True
            with self.subTest(stage=stage), self.assertRaises(host.TestRefused):
                method(sample, frame, *ceremony.frames(source, core))
            self.assert_terminal(ceremony)
        ceremony = Ceremony()
        frame = ceremony.handoff()
        sample = clock(host.GO_WINDOW - 1)
        frames = ceremony.frames(*ceremony.observe(sample))
        with self.assertRaises(host.TestRefused):
            ceremony.broker.consume_handoff(clock(host.GO_WINDOW), frame, *frames)
        self.assert_terminal(ceremony)

    def test_substituted_request_consumes_the_only_claim(self):
        ceremony = Ceremony()
        receipt = ceremony.admitted()
        exact = ceremony.request(receipt)
        changed = {**exact, "input_text": exact["input_text"] + " changed"}
        sample = clock(6)
        frames = ceremony.frames(*ceremony.observe(sample))
        with self.assertRaises(host.TestRefused):
            ceremony.broker.submit(sample, host.encode_test_frame("submit", {"request": changed}), *frames)
        self.assert_terminal(ceremony)
        with self.assertRaises(host.TestRefused):
            ceremony.broker.submit(sample, host.encode_test_frame("submit", {"request": exact}), *frames)

    def test_async_fences_cover_every_pending_stage(self):
        for event in ("STOP", "REVOKED", "DISCONNECTED", "SESSION_LOST", "RESTART", "CLOSED", "CLOCK_UNSAFE"):
            for stage in ("OFFER", "DECIDE", "HANDOFF", "SUBMIT"):
                with self.subTest(event=event, stage=stage):
                    ceremony = Ceremony()
                    if stage == "DECIDE":
                        ceremony.offer()
                    if stage == "HANDOFF":
                        ceremony.handoff()
                    if stage == "SUBMIT":
                        ceremony.admitted()
                    ceremony.observe(clock(6))
                    ceremony.broker.fence(event)
                    self.assert_terminal(ceremony, event)
                    with self.assertRaises(host.TestRefused):
                        ceremony.broker.offer(clock(6), b"", b"")

    def test_policy_action_and_deployment_templates_are_inactive(self):
        directory = ROOT / "deploy/host_authority"
        raw = (directory / (host.ACTION + ".policy.in")).read_bytes()
        self.assertNotIn(b"<!DOCTYPE", raw)
        policy = ElementTree.fromstring(raw)
        self.assertEqual(policy.tag, "policyconfig")
        self.assertEqual(len(policy), 1)
        self.assertEqual(policy[0].attrib, {"id": host.ACTION})
        self.assertEqual([item.tag for item in policy[0]], ["description", "message", "defaults"])
        self.assertEqual([(item.tag, item.text) for item in policy[0].find("defaults")],
                         [("allow_any", "no"), ("allow_inactive", "no"), ("allow_active", "no")])
        rules = (directory / (host.ACTION + ".rules.in")).read_text()
        code = "\n".join(line for line in rules.splitlines() if not line.startswith("//"))
        self.assertEqual(re.findall(r"polkit.Result.(\w+)", code), ["NOT_HANDLED", "NO"])
        self.assertIn(f'action.id !== "{host.ACTION}"', code)
        launch = json.loads((directory / "supervisor-console-channel.json.in").read_bytes())
        self.assertEqual(launch["status"], "BLOCKED_AUTH")
        self.assertIs(launch["activatable"], False)
        self.assertIs(launch["supervisor"]["auto_start"], False)
        self.assertEqual(launch["channel"]["status"], "UNIMPLEMENTED")
        self.assertIs(launch["channel"]["public_listener"], False)
        self.assertEqual(launch["channel"]["max_frame_bytes"], host.MAX_FRAME_BYTES)
        self.assertTrue(all(value is None for value in launch["identities"].values()))
        self.assertEqual(launch["policykit"]["action"], host.ACTION)
        self.assertEqual(launch["policykit"]["default"], "no")
        self.assertEqual(launch["policykit"]["conditional_result_after_qualification"], "auth_self")
        for field in ("enable_conditional_result", "retain_authorization", "allow_admin_fallback"):
            self.assertIs(launch["policykit"][field], False)

    def test_request_template_matches_frozen_provider_shape_statically(self):
        path = ROOT / "runtime/providers/nvidia.py"
        source = ast.parse(path.read_bytes(), str(path))
        contract = next(node for node in source.body if isinstance(node, ast.ClassDef)
                        and node.name == "ProviderRequest")
        fields = {node.target.id for node in contract.body if isinstance(node, ast.AnnAssign)}
        self.assertEqual(fields, set(fixture()["plan"]["request_template"]) | {"trace_id"})
        system = next(node.value.value for node in source.body if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "SYSTEM" for target in node.targets))
        self.assertEqual(sha256(system.encode("utf-8")).hexdigest(), fixture()["plan"]["materials"]["system_sha256"])
        self.assertEqual(len(system.encode("utf-8")) + 32 + 2 * 64, 435)


class StoreEncodingTest(unittest.TestCase):
    def setUp(self):
        self.values = {
            "scope": ("tenant", "owner", "space", "slot"), "deployment": "main",
            "generation": "0" * 32, "directory": "/home/fixture/café/\udcff",
            "directory_identity": (5, 867), "mode": "NEW_ONLY",
            "filename": "core-records.sqlite3", "format_version": 1,
        }

    def test_explicit_private_encoding_vector(self):
        # Hand-written key order and value encodings, including a surrogate.
        private_json = (
            b'{"deployment":"6d61696e","directory":"2f686f6d652f666978747572652f636166c3a92fedb3bf",'
            b'"directory_identity":[5,867],"filename":"636f72652d7265636f7264732e73716c69746533",'
            b'"format_version":1,"generation":"3030303030303030303030303030303030303030303030303030303030303030",'
            b'"mode":"4e45575f4f4e4c59","scope":["74656e616e74","6f776e6572","7370616365","736c6f74"]}'
        )
        expected = sha256(b"aioa.local-advisory.store-binding.v1\0" + private_json).hexdigest()
        self.assertEqual(host.private_store_binding_digest(**self.values), expected)

    def test_every_field_is_bound_and_order_is_preserved(self):
        original = host.private_store_binding_digest(**self.values)
        cases = (
            ("deployment", "other"), ("generation", "1" * 32), ("directory", "/home/fixture/another"),
            ("directory_identity", (6, 867)), ("directory_identity", (5, 868)),
            ("directory_identity", (867, 5)), ("mode", "EXISTING_ONLY"),
            ("filename", "other.sqlite3"), ("format_version", 2),
        )
        for field, changed in cases:
            with self.subTest(field=field, changed=changed):
                self.assertNotEqual(original, host.private_store_binding_digest(**{**self.values, field: changed}))
        scope = self.values["scope"]
        for index in range(4):
            changed = scope[:index] + ("other",) + scope[index + 1:]
            self.assertNotEqual(original, host.private_store_binding_digest(**{**self.values, "scope": changed}))
        self.assertNotEqual(original, host.private_store_binding_digest(**{**self.values, "scope": scope[::-1]}))

    def test_exact_unicode_forms_and_non_boolean_integer_fields(self):
        variants = ("/home/fixture/café", "/home/fixture/cafe\u0301", "/home/fixture/\ud800\udc00",
                    "/home/fixture/\U00010000", "/home/fixture/?")
        digests = {host.private_store_binding_digest(**{**self.values, "directory": value}) for value in variants}
        self.assertEqual(len(digests), len(variants))
        for field, value in (("directory_identity", (True, 867)), ("format_version", True),
                             ("directory_identity", (5, float("inf")))):
            with self.subTest(field=field), self.assertRaises(host.TestRefused):
                host.private_store_binding_digest(**{**self.values, field: value})

    def test_runner_home_scratch_and_existing_canonical_path_rejection(self):
        if os.environ.get("AIOA_CI_EXPECTED_PROFILE"):
            parent = ROOT.parent / "scratch"
            self.assertTrue(parent.is_relative_to(Path("/home")))
            self.assertNotEqual(os.getuid(), 0)
            try:
                parent.mkdir(mode=0o700)
            except FileExistsError:
                pass
            else:
                self.addCleanup(parent.rmdir)
            info = parent.lstat()
            self.assertTrue(stat.S_ISDIR(info.st_mode))
            self.assertEqual(info.st_uid, os.getuid())
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
            directory = self.enterContext(tempfile.TemporaryDirectory(prefix="aioa-ci-", dir=parent))
            self.enterContext(patch.dict(os.environ, {"A02P_SCRATCH": directory, "TMPDIR": directory}))

        scratch = Path(os.environ["A02P_SCRATCH"])
        self.assertEqual(scratch, Path(os.environ["TMPDIR"]))
        self.assertTrue(scratch.is_dir() and scratch.is_relative_to(Path("/home")))
        self.assertEqual(scratch.parent, ROOT.parent / "scratch")
        raw_path = str(scratch / "pure-store-fixture")
        values = {**self.values, "directory": raw_path}
        result = host.private_store_binding_digest(**values)
        self.assertRegex(result, r"^[0-9a-f]{64}$")
        self.assertNotIn(raw_path, result)
        self.assertNotIn(raw_path.encode().hex(), result)
        self.assertEqual(result, host.private_store_binding_digest(**values))
        # Execute only the unchanged pure path predicate, extracted by AST.
        path = ROOT / "runtime/memory_patch/contracts/serialization.py"
        tree = ast.parse(path.read_bytes(), str(path))
        pattern = next(node for node in tree.body if isinstance(node, ast.Assign)
                       and node.targets[0].id == "_MACHINE_PATH_PATTERNS")
        guard = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name == "reject_machine_specific_path")
        namespace = {"re": re, "ContractValidationError": ValueError}
        exec(compile(ast.Module(body=[pattern, guard], type_ignores=[]), str(path), "exec"), namespace)
        with self.assertRaisesRegex(ValueError, "must not contain"):
            namespace["reject_machine_specific_path"](raw_path)


if __name__ == "__main__":
    unittest.main()
