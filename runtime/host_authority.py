"""Offline owner-broker contract for Main AIOA.

Only the TEST state machine runs in this package. The protected entry point
cannot obtain a channel, enroll a host, or issue authority. No caller-supplied
object can switch the fixture protocol into a deployed protocol.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from itertools import count
import json
import re
from threading import Lock
from typing import Literal, NoReturn

ACTION = "org.aioa.sparkhat.owner-mission-go"
SCHEMA = "aioa.host-authority.v1"
MAX_FRAME_BYTES = 16_384
SECOND = 1_000_000_000
READ_WINDOW = 5 * SECOND
GO_WINDOW = 60 * SECOND
READINESS_WINDOW = 300 * SECOND
PRICE_WINDOW = 86_400 * SECOND
MAX_INT = 2**63 - 1
_MODEL = "nvidia/Nemotron-3_5-Lightning"
_REQUEST = "local-advisory-once-v1"
_ENDPOINT = "https://api.tokenfactory.nebius.com/v1"
_SYSTEM_SHA256 = "0bad569a7dead54e1538bf0a377b060d7e0d50ad7205172f1b8ab4b732b9a68a"
_ADVISORY_FRAMING_BYTES = 275 + 32 + 2 * 64
_PHASES = frozenset({"OFFER", "DECIDE", "HANDOFF", "SUBMIT"})
_FENCES = frozenset({
    "STOP", "REVOKED", "DISCONNECTED", "SESSION_LOST", "RESTART", "CLOSED", "CLOCK_UNSAFE",
})
_MESSAGES = frozenset({
    "enrollment", "read-request", "host-observation", "core-readback",
    "offer", "decision", "handoff", "submit",
})
_MACHINE_PATH = re.compile(r"^(?:/home/|/media/|/Users/|[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/])")
_TEST_INSTANCES = count(1)


class HostAuthorityBlocked(RuntimeError):
    """The supervised transport and qualified console are unavailable."""


class TestRefused(ValueError):
    """A TEST operation terminated. The exception contains no input data."""

    __test__ = False


def open_protected_endpoint(role: Literal["broker", "core", "console"]) -> NoReturn:
    """Reserved supervisor-only entry point. Every role fails closed here."""
    raise HostAuthorityBlocked("HOST_AUTHORITY_BLOCKED_AUTH")


def _require(condition):
    if not condition:
        raise TestRefused("TEST_HOST_AUTHORITY_REFUSED")


def _json(value, *, ascii_only=True):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=ascii_only, allow_nan=False,
    ).encode("ascii" if ascii_only else "utf-8")


def _hash(domain, fields):
    return sha256(domain.encode("ascii") + b"\0" + _json(fields)).hexdigest()


def _fields(value, names):
    _require(type(value) is dict and value.keys() == set(names.split()))
    return value


def _hex(value, size=64):
    _require(type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % size, value) is not None)


def _token(value, pattern=r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"):
    _require(type(value) is str and re.fullmatch(pattern, value) is not None)


def _uint(value, minimum=0, maximum=MAX_INT):
    _require(type(value) is int and minimum <= value <= maximum)


def _equal(left, right):
    # JSON equality keeps booleans distinct from integers in received frames.
    _require(_json(left) == _json(right))


def _reject_json(value):
    raise TestRefused("TEST_HOST_AUTHORITY_INVALID_JSON")


def _integer(value):
    _require(len(value) <= 19)
    parsed = int(value)
    _uint(parsed)
    return parsed


def _object(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def encode_test_frame(kind, payload):
    """Encode the TEST wire envelope. This helper conveys no provenance."""
    _require(type(kind) is str and kind in _MESSAGES and type(payload) is dict)
    try:
        frame = _json({"schema": SCHEMA, "mode": "TEST", "kind": kind, "payload": payload})
    except (ValueError, TypeError, RecursionError):
        raise TestRefused("TEST_HOST_AUTHORITY_INVALID_JSON") from None
    _require(len(frame) <= MAX_FRAME_BYTES)
    return frame


def decode_test_frame(frame, kind):
    """Decode one canonical TEST envelope. State entry points validate its payload."""
    _require(type(frame) is bytes and 0 < len(frame) <= MAX_FRAME_BYTES)
    try:
        message = json.loads(
            frame.decode("ascii"), object_pairs_hook=_object, parse_int=_integer,
            parse_float=_reject_json, parse_constant=_reject_json,
        )
        _fields(message, "schema mode kind payload")
        expected = encode_test_frame(kind, message["payload"])
        _require(frame == expected)
    except (ValueError, RecursionError):
        raise TestRefused("TEST_HOST_AUTHORITY_INVALID_FRAME") from None
    return message["payload"]


def private_store_binding_digest(
    *, scope: tuple[str, str, str, str], deployment: str, generation: str, directory: str,
    directory_identity: tuple[int, int], mode: str, filename: str, format_version: int,
) -> str:
    """VLA-R-02 private preimage. Call within the future protected boundary.

    The caller supplies the validated DeploymentStoreBinding field values in
    field order, including mode.value. Physical checks are a separate contract.
    """
    _require(type(scope) is tuple and len(scope) == 4)
    _require(type(directory_identity) is tuple and len(directory_identity) == 2)
    for value in directory_identity:
        _require(type(value) is int and value > 0)
    _require(type(format_version) is int and format_version > 0)

    def text_bytes(value):
        _require(type(value) is str)
        return value.encode("utf-8", "surrogatepass").hex()

    return _hash("aioa.local-advisory.store-binding.v1", {
        "scope": [text_bytes(value) for value in scope],
        "deployment": text_bytes(deployment),
        "generation": text_bytes(generation),
        "directory": text_bytes(directory),
        "directory_identity": list(directory_identity),
        "mode": text_bytes(mode),
        "filename": text_bytes(filename),
        "format_version": format_version,
    })


def _peer(peer):
    _fields(peer, "uid pid start_ticks launch_id image_sha256")
    _uint(peer["uid"], 1, 2**32 - 2)
    _uint(peer["pid"], 1, 2**31 - 1)
    _uint(peer["start_ticks"], 1)
    _hex(peer["launch_id"], 32)
    _hex(peer["image_sha256"])


def _context(context):
    _fields(context, "boot_id broker_instance core_instance core_session console_session seat "
            "owner_uid account_sha256 account_generation enrollment_revision effective_policy_sha256 "
            "session_deadline_ns enrollment_deadline_ns policy_deadline_ns broker core console")
    for field in ("boot_id", "broker_instance", "core_instance", "core_session", "account_generation"):
        _hex(context[field], 32)
    for field in ("account_sha256", "effective_policy_sha256"):
        _hex(context[field])
    for field in ("enrollment_revision", "session_deadline_ns", "enrollment_deadline_ns", "policy_deadline_ns"):
        _uint(context[field], 1)
    _token(context["console_session"])
    _token(context["seat"])
    peers = [context[role] for role in ("broker", "core", "console")]
    for peer in peers:
        _peer(peer)
    for field in ("uid", "pid", "launch_id"):
        _require(len({peer[field] for peer in peers}) == len(peers))
    _uint(context["owner_uid"], 1, 2**32 - 2)
    _require(context["owner_uid"] == context["console"]["uid"])


def _source(source):
    _fields(source, "base_commit base_tree tree patch_sha256 index_sha256 snapshot_sha256 "
            "runtime_manifest_sha256 worktree_overlay")
    for field in ("base_commit", "base_tree", "tree"):
        _hex(source[field], 40)
    for field in ("patch_sha256", "index_sha256", "snapshot_sha256", "runtime_manifest_sha256"):
        _hex(source[field])
    _require(source["worktree_overlay"] is False)


def _store(store):
    _fields(store, "binding_sha256 deployment generation mode directory_identity_sha256 "
            "database_identity_sha256 marker_identity_sha256")
    _token(store["deployment"], r"[A-Za-z0-9._:/-]{1,128}")
    _require(not _MACHINE_PATH.search(store["deployment"]))
    _hex(store["generation"], 32)
    _require(store["mode"] == "NEW_ONLY")
    for field in ("binding_sha256", "directory_identity_sha256",
                  "database_identity_sha256", "marker_identity_sha256"):
        _hex(store[field])


def _state(state):
    _fields(state, "epoch state_version kill reservation_ids held_count held_history_sha256 startup_latched")
    _uint(state["epoch"], 1)
    _uint(state["state_version"], 1)
    _uint(state["held_count"], 0, 0)
    _hex(state["held_history_sha256"])
    _require(state["kill"] is False and state["startup_latched"] is True)
    _require(type(state["reservation_ids"]) is list and not state["reservation_ids"])


def _request(template):
    _fields(template, "request_id provider_id model_id input_text budget_reservation_id "
            "max_output_tokens request_timeout requested_output_schema")
    _require(template["request_id"] == template["budget_reservation_id"] == _REQUEST)
    _require(template["provider_id"] == "nebius" and template["model_id"] == _MODEL)
    _require(template["requested_output_schema"] == "aioa-readonly-advice-v1")
    _uint(template["max_output_tokens"], 128, 128)
    _uint(template["request_timeout"], 1, 20)
    text = template["input_text"]
    _require(type(text) is str and 0 < len(text) <= 1024 and text.strip() and not _MACHINE_PATH.search(text))
    try:
        prompt = text.encode("utf-8")
    except UnicodeEncodeError:
        raise TestRefused("TEST_HOST_AUTHORITY_INVALID_PROMPT") from None
    _require(len(prompt) <= 1024)
    return prompt


def _rate(value):
    _token(value, r"(?:0|[1-9][0-9]{0,2})(?:\.[0-9]{1,18})?")
    rate = Fraction(value)
    _require(rate <= 100)
    return rate


def _materials(materials, request, prompt):
    _fields(materials, "policy_sha256 prompt_sha256 system_sha256 catalog quote")
    _hex(materials["policy_sha256"])
    _require(materials["prompt_sha256"] == sha256(prompt).hexdigest())
    _require(materials["system_sha256"] == _SYSTEM_SHA256)
    catalog = _fields(materials["catalog"], "sha256 utc_ns")
    quote = _fields(materials["quote"], "sha256 utc_ns input_rate_usd_per_million output_rate_usd_per_million")
    for item in (catalog, quote):
        _hex(item["sha256"])
        _uint(item["utc_ns"], 1)
    input_cost = (_ADVISORY_FRAMING_BYTES + len(prompt)) * _rate(quote["input_rate_usd_per_million"])
    output_cost = request["max_output_tokens"] * _rate(quote["output_rate_usd_per_million"])
    estimate = 1000 * (input_cost + output_cost)
    return (estimate.numerator + estimate.denominator - 1) // estimate.denominator


def _plan(plan):
    _fields(plan, "scope source grant store state materials readiness limits request_template")
    scope = plan["scope"]
    _require(type(scope) is list and len(scope) == 4)
    for value in scope:
        _token(value)
    _source(plan["source"])
    grant = _fields(plan["grant"], "id sha256")
    _hex(grant["id"], 32)
    _hex(grant["sha256"])
    _store(plan["store"])
    _state(plan["state"])
    ready = _fields(plan["readiness"], "sha256 grant_sha256 status created_utc_ns expires_utc_ns")
    _hex(ready["sha256"])
    _hex(ready["grant_sha256"])
    _require(ready["status"] == "AWAITING_FINAL_DISPATCH_GO")
    _uint(ready["created_utc_ns"], 1)
    _uint(ready["expires_utc_ns"], 1)
    _require(0 < ready["expires_utc_ns"] - ready["created_utc_ns"] <= READINESS_WINDOW)
    prompt = _request(plan["request_template"])
    estimate = _materials(plan["materials"], plan["request_template"], prompt)
    limits = _fields(plan["limits"], "authority endpoint max_attempts max_retry fallback "
                     "risk_units cap_nano_usd estimate_nano_usd max_input_bytes max_input_units "
                     "max_response_bytes max_reservations")
    fixed = {
        "authority": "ADVISORY_ONLY", "endpoint": _ENDPOINT, "max_attempts": 1,
        "max_retry": 0, "fallback": False, "risk_units": 1, "max_input_bytes": 1024,
        "max_input_units": 2048, "max_response_bytes": 4096, "max_reservations": 1,
    }
    _equal({key: limits[key] for key in fixed}, fixed)
    _uint(limits["cap_nano_usd"], 1, 1_000_000)
    _uint(limits["estimate_nano_usd"], 0, limits["cap_nano_usd"])
    _require(limits["estimate_nano_usd"] == estimate)


def _request_digest(request):
    fields = request.copy()
    trace = fields.pop("trace_id", None)
    _hex(trace)
    _request(fields)
    # Exact canonical ProviderRequest bytes for this string/integer-only schema.
    return sha256(_json(request, ascii_only=False)).hexdigest()


@dataclass(frozen=True, slots=True)
class TestClock:
    """Synthetic CLOCK_BOOTTIME and UTC samples in nanoseconds."""

    __test__ = False
    boot_ns: int
    utc_ns: int


class TestHostAuthority:
    """One inert broker challenge, one inert Core handoff, one TEST claim.

    The separate frames model pinned data origins. Callers can fabricate every
    fixture here. No method authenticates a person or yields an effect capability.
    """

    __test__ = False

    def __init__(self, enrollment: bytes):
        data = _fields(decode_test_frame(enrollment, "enrollment"), "plan context")
        _plan(data["plan"])
        _context(data["context"])
        self._enrollment = enrollment
        self._plan_sha256 = _hash(SCHEMA + ".plan.TEST", data["plan"])
        self._context_sha256 = _hash(SCHEMA + ".context.TEST", data["context"])
        self._instance = next(_TEST_INSTANCES)
        self._lock = Lock()
        self._stage = "OFFER"
        self._anchor = self._last = None
        self._read = self._offer = self._handoff = self._expected_request = None
        self._deadline = None

    def status(self):
        with self._lock:
            return {"mode": "TEST", "stage": self._stage, "effect_authority": False}

    def _terminal(self, stage):
        self._stage = stage
        self._read = self._offer = self._handoff = self._expected_request = self._deadline = None

    def fence(self, event: str):
        with self._lock:
            if self._stage in _PHASES:
                self._terminal(event if type(event) is str and event in _FENCES else "DENIED")

    def _clock(self, clock):
        _require(type(clock) is TestClock)
        _uint(clock.boot_ns, 1)
        _uint(clock.utc_ns, 1)
        if self._last is None:
            self._anchor = clock
        else:
            _require(clock.boot_ns >= self._last.boot_ns and clock.utc_ns >= self._last.utc_ns)
            boot_delta = clock.boot_ns - self._anchor.boot_ns
            utc_delta = clock.utc_ns - self._anchor.utc_ns
            _require(abs(boot_delta - utc_delta) <= SECOND)
        self._last = clock
        _require(self._deadline is None or clock.boot_ns < self._deadline)

    def _fresh_deadline(self, clock, data):
        plan, context = data["plan"], data["context"]
        ready = plan["readiness"]
        catalog, quote = (plan["materials"][name]["utc_ns"] for name in ("catalog", "quote"))
        _require(max(ready["created_utc_ns"], catalog, quote) <= clock.utc_ns)
        utc_deadline = min(ready["expires_utc_ns"], catalog + PRICE_WINDOW, quote + PRICE_WINDOW)
        deadline = min(
            clock.boot_ns + max(0, utc_deadline - clock.utc_ns),
            context["session_deadline_ns"], context["enrollment_deadline_ns"],
            context["policy_deadline_ns"], clock.boot_ns + GO_WINDOW,
        )
        _require(clock.boot_ns < deadline)
        return deadline

    def begin_read(self, clock: TestClock) -> bytes:
        """Return a phase-bound TEST READ challenge for both observation lanes."""
        with self._lock:
            _require(self._stage in _PHASES)
            try:
                _require(self._read is None)
                self._clock(clock)
                data = decode_test_frame(self._enrollment, "enrollment")
                self._fresh_deadline(clock, data)
                binding = {
                    "phase": self._stage, "context_sha256": self._context_sha256,
                    "plan_sha256": self._plan_sha256, "issued_boot_ns": clock.boot_ns,
                }
                read_id = _hash(SCHEMA + ".read.TEST", {**binding, "fixture_instance": self._instance})
                self._read = (read_id, clock.boot_ns)
                return encode_test_frame("read-request", {**binding, "read_id": read_id})
            except TestRefused:
                self._terminal("DENIED")
                raise

    def _observe(self, clock, data, read, host, core):
        read_id, read_start = read
        for observation in (host, core):
            stamp = observation["observed_boot_ns"]
            _uint(stamp, read_start, clock.boot_ns)
            _require(observation["read_id"] == read_id)
        plan, context = data["plan"], data["context"]
        _equal(host["snapshot"], {
            "context": context, "scope": plan["scope"], "source": plan["source"], "grant": plan["grant"],
            "materials": plan["materials"], "readiness": plan["readiness"], "store": plan["store"],
            "seat_active": True, "seat_local": True, "seat_exclusive": True,
        })
        _equal(core["peer"], context["core"])
        _equal(core["context_sha256"], self._context_sha256)
        _equal(core["scope"], plan["scope"])
        _equal(core["store"], {
            key: plan["store"][key] for key in ("binding_sha256", "deployment", "generation", "mode")
        })
        _equal(core["state"], plan["state"])
        _hex(core["transaction_sha256"])

    @contextmanager
    def _transition(self, stage, clock, host_frame, core_frame):
        with self._lock:
            _require(self._stage in _PHASES)
            previous, read = self._stage, self._read
            # Consume before parsing either lane or the decision/handoff.
            self._stage = "DENIED"
            self._read = None
            try:
                _require(previous == stage and read is not None)
                self._clock(clock)
                _require(clock.boot_ns - read[1] < READ_WINDOW)
                data = decode_test_frame(self._enrollment, "enrollment")
                current_deadline = self._fresh_deadline(clock, data)
                host = _fields(decode_test_frame(host_frame, "host-observation"), "read_id observed_boot_ns snapshot")
                core = _fields(decode_test_frame(core_frame, "core-readback"), "read_id observed_boot_ns peer "
                               "context_sha256 scope store state transaction_sha256")
                self._observe(clock, data, read, host, core)
                observations = _hash(SCHEMA + ".observations.TEST", {"host": host, "core": core})
                yield data, current_deadline, observations
            finally:
                if self._stage == "DENIED":
                    self._terminal("DENIED")

    def offer(self, clock: TestClock, host_frame: bytes, core_frame: bytes) -> bytes:
        with self._transition("OFFER", clock, host_frame, core_frame) as (data, deadline, observations):
            plan, context = data["plan"], data["context"]
            # The protected display receives no raw path or private store-binding digest.
            display = {
                **plan,
                "store": {key: value for key, value in plan["store"].items() if key != "binding_sha256"},
                "seat": context["seat"], "enrollment_revision": context["enrollment_revision"],
                "effect": "ONE_ADVISORY_PROVIDER_REQUEST",
            }
            binding = {
                "plan_sha256": self._plan_sha256, "context_sha256": self._context_sha256,
                "observations_sha256": observations,
                "issued_boot_ns": clock.boot_ns, "deadline_boot_ns": deadline,
            }
            challenge = _hash(SCHEMA + ".challenge.TEST", {**binding, "fixture_instance": self._instance})
            display_sha = _hash(SCHEMA + ".display.TEST", {**binding, "challenge_id": challenge, "display": display})
            self._offer = {**binding, "challenge_id": challenge, "display_sha256": display_sha}
            frame = encode_test_frame("offer", {**self._offer, "display": display})
            self._deadline = deadline
            self._stage = "DECIDE"
            return frame

    def decide(self, clock: TestClock, frame: bytes, host_frame: bytes, core_frame: bytes) -> bytes:
        with self._transition("DECIDE", clock, host_frame, core_frame) as (data, deadline, observations):
            offer = self._offer
            self._offer = None
            decision = _fields(decode_test_frame(frame, "decision"), "choice binding peer auth")
            _equal(decision["binding"], offer)
            _equal(decision["peer"], data["context"]["console"])
            _require(decision["choice"] == "GO")
            auth = _fields(decision["auth"], "action result go_boot_ns start_boot_ns finish_boot_ns")
            _require(auth["action"] == ACTION and auth["result"] == "AUTH_SELF_FRESH")
            _uint(auth["go_boot_ns"], offer["issued_boot_ns"], clock.boot_ns)
            _uint(auth["start_boot_ns"], auth["go_boot_ns"], clock.boot_ns)
            _uint(auth["finish_boot_ns"], auth["start_boot_ns"] + 1, clock.boot_ns)
            expiry = min(self._deadline, deadline)
            basis = {
                "offer": offer, "deadline_boot_ns": expiry, "observations_sha256": observations,
                "decision_sha256": _hash(SCHEMA + ".decision.TEST", decision),
            }
            authorization = _hash(SCHEMA + ".authorization.TEST", basis)
            request = {**data["plan"]["request_template"], "trace_id": authorization}
            handoff = {
                "basis": basis, "peer": data["context"]["broker"],
                "authorization_sha256": authorization, "request_sha256": _request_digest(request),
            }
            self._handoff = encode_test_frame("handoff", handoff)
            self._deadline = expiry
            self._stage = "HANDOFF"
            return self._handoff

    def consume_handoff(self, clock: TestClock, frame: bytes, host_frame: bytes, core_frame: bytes):
        with self._transition("HANDOFF", clock, host_frame, core_frame) as (data, deadline, _):
            expected = self._handoff
            self._handoff = None
            handoff = _fields(decode_test_frame(frame, "handoff"), "basis peer authorization_sha256 request_sha256")
            _require(frame == expected)
            _equal(handoff["peer"], data["context"]["broker"])
            authorization = _hash(SCHEMA + ".authorization.TEST", handoff["basis"])
            request = {**data["plan"]["request_template"], "trace_id": authorization}
            digest = _request_digest(request)
            _require(authorization == handoff["authorization_sha256"] and digest == handoff["request_sha256"])
            self._expected_request = digest
            self._deadline = min(self._deadline, deadline)
            self._stage = "SUBMIT"
            return {"mode": "TEST", "effect_authority": False, "trace_id": authorization, "request_sha256": digest}

    def submit(self, clock: TestClock, frame: bytes, host_frame: bytes, core_frame: bytes):
        with self._transition("SUBMIT", clock, host_frame, core_frame):
            expected = self._expected_request
            self._expected_request = None
            request = _fields(decode_test_frame(frame, "submit"), "request")["request"]
            _require(type(request) is dict)
            digest = _request_digest(request)
            _require(digest == expected)
            self._terminal("SPENT")
            return {"mode": "TEST", "effect_authority": False, "request_sha256": digest}
