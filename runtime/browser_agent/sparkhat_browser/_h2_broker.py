"""One-shot admission and evidence reconciliation for the private H2 route."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, fields, replace
import re
import threading
import time

from runtime.memory_patch.contracts.serialization import canonical_sha256

from ._h2_http import (
    CASES_SHA256, FIXTURE_SHA256, _FixtureReceipt, _Held, _ingress, _policy, _response, _routes,
)
from .allowlist import BlockedUrl


SECOND = 1_000_000_000
ACTIVE_NS = 80 * SECOND
CLEANUP_NS = 90 * SECOND
CASE_NS = 4 * SECOND
INBOUND_LIMIT = 32
ENGINE = "ENGINE_OBSERVED"
TRANSPORT = "TRANSPORT_ENFORCED"

# Synchronous rechecks may nest (claim -> readback -> RPC). Each caller can
# only shorten the monotonic deadline. Never leak a case limit into cleanup.
_RECHECK_NS = ContextVar("h2_recheck_ns", default=None)


def _limit_ns(until):
    outer = _RECHECK_NS.get()
    return until if outer is None else min(outer, until)


@contextmanager
def _rechecking(until):
    token = _RECHECK_NS.set(_limit_ns(until))
    try:
        yield
    finally:
        _RECHECK_NS.reset(token)


def _hex(value, length=64):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%d}" % length, value) is not None


@dataclass(frozen=True)
class _AcceptedH1:
    source_head: str
    source_tree: str
    attempt_sha256: str
    result_sha256: str
    cleanup_sha256: str
    sol_review_sha256: str
    muse_review_sha256: str
    owner_acceptance_sha256: str


@dataclass(frozen=True)
class _AuthorizedStart:
    """Read back from the trusted owner/host path after adopting H1."""
    source_head: str
    source_tree: str
    source_seal_sha256: str
    owner_session_sha256: str
    attempt_id: str
    approval_sha256: str
    invocation_sha256: str
    manifest_sha256: str
    host_context_sha256: str
    h1: _AcceptedH1
    expires_ns: int
    cases_sha256: str = CASES_SHA256
    fixture_sha256: str = FIXTURE_SHA256
    # Keep the actual observation separate from its reviewed acceptance target.
    h1_observed_release: tuple[str, str] | None = None
    write_close_mode: str = ENGINE

    def __post_init__(self):
        if self.write_close_mode not in (ENGINE, TRANSPORT):
            raise _Held("H2_WRITE_CLOSE_MODE_REQUIRED")
        if self.h1_observed_release is not None and (
            type(self.h1_observed_release) is not tuple or len(self.h1_observed_release) != 2
            or not all(_hex(v, 40) for v in self.h1_observed_release)
        ):
            raise _Held("H2_H1_OBSERVED_RELEASE_INVALID")
        if (not _hex(self.source_head, 40) or not _hex(self.source_tree, 40)
                or not _hex(self.attempt_id, 32)
                or any(not _hex(value) for value in (
                    self.source_seal_sha256, self.owner_session_sha256, self.approval_sha256,
                    self.invocation_sha256, self.manifest_sha256, self.host_context_sha256,
                )) or self.cases_sha256 != CASES_SHA256 or self.fixture_sha256 != FIXTURE_SHA256
                or type(self.expires_ns) is not int or self.expires_ns <= 0):
            raise _Held("H2_AUTHORIZATION_BINDING_INVALID")
        h1 = self.h1
        if (type(h1) is not _AcceptedH1 or (h1.source_head, h1.source_tree) !=
                (self.source_head, self.source_tree)
                or any(not _hex(getattr(h1, field.name)) for field in fields(h1)[2:])):
            raise _Held("H2_H1_ACCEPTANCE_REQUIRED")


class _Grant:
    def __init__(self, authorization, read_authorization, *, now=time.monotonic_ns, stop=None):
        if type(authorization) is not _AuthorizedStart:
            raise _Held("H2_OWNER_AUTHORIZATION_REQUIRED")
        self.authorization = authorization
        self.digest = canonical_sha256(authorization)
        self._read_authorization = read_authorization
        self._now = now
        self.fence = threading.RLock()
        self._stop = threading.Event()
        self._session_stop = stop
        self._claimed = False
        self._ready = False
        self.started_ns = None
        self.active_ns = None
        self.cleanup_ns = None

    @property
    def cancelled(self):
        if self._session_stop is not None and self._session_stop.is_set():
            self._stop.set()
        return self._stop.is_set()

    def cancel(self):
        self._stop.set()  # Visible even while another thread holds the fence in a recheck.
        with self.fence:
            pass

    def _verify_authority(self, deadline):
        deadline = _limit_ns(deadline)
        if self.cancelled or self._now() >= deadline:
            raise _Held("H2_CANCELLED_OR_EXPIRED")
        with _rechecking(deadline):
            current = self._read_authorization()
        if type(current) is not _AuthorizedStart or current != self.authorization:
            raise _Held("H2_AUTHORIZATION_CHANGED")
        if self.cancelled or self._now() >= deadline:
            raise _Held("H2_CANCELLED_OR_EXPIRED")

    def claim(self, persist):
        with self.fence:
            if self._claimed:
                raise _Held("H2_ATTEMPT_CONSUMED")
            start = self._now()
            active = min(self.authorization.expires_ns, start + ACTIVE_NS)
            self._verify_authority(active)
            # Even an uncertain persistence outcome consumes this in-memory slot.
            self._claimed = True
            self.started_ns = start
            self.active_ns = active
            self.cleanup_ns = start + CLEANUP_NS
            with _rechecking(active):
                persist(self.authorization, self.digest, start)
            self._verify_authority(self.active_ns)
            self._ready = True

    @classmethod
    def _follow_consumed(cls,verifier,keys,offer,warrant,owner,auth,record,binding,read_active):
        """Mirror one signed Core claim and clock only after authenticated ACTIVE readback."""
        from runtime.host_authority_platform.wire import fields, canonical_bytes, uint, require
        from hashlib import sha256
        from . import _h2_authority as a
        from ._h2_native_evidence import _nonzero, _signed, _verify_claim
        FOLLOW = "aioa.live44.h2.core-observer-start.v1"
        fields(record,("claim","start"))
        now=time.monotonic_ns()
        claim=canonical_bytes(record["claim"])
        seal=_verify_claim(verifier,keys,offer,warrant,owner,claim,now)
        start,_=_signed(verifier,keys.guardian_issuer,FOLLOW,canonical_bytes(record["start"]))
        t=start["started_ns"]
        require(uint(t,offer.issued_ns,record["claim"]["body"]["requested_ns"])
                and t+CLEANUP_NS<=auth.expires_ns<=offer.expires_ns
                and _nonzero(binding) and auth.host_context_sha256==offer.execution_sha256
                and auth.approval_sha256==sha256(owner).hexdigest() and auth.attempt_id==offer.attempt
                and auth.write_close_mode==offer.write_close_mode and now<t+ACTIVE_NS,"OBSERVER_START_DENIED")
        expected=dict(schema=FOLLOW,claim_sha256=seal,offer_sha256=offer.digest(),
                      grant_sha256=canonical_sha256(auth),started_ns=t,active_ns=t+ACTIVE_NS,
                      cleanup_ns=t+CLEANUP_NS,context_sha256=binding)
        require(canonical_bytes(start)==canonical_bytes(expected),"OBSERVER_START_CHANGED")
        def current():
            request,packet=read_active()
            bound=a._verify_state(verifier,keys.guardian_issuer,a._CORE,packet,request,offer,"ACTIVE",
                                  time.monotonic_ns())
            require(bound==seal,"OBSERVER_CLAIM_CHANGED")
            return auth
        item = cls(auth, current)
        item._claimed = True
        item.started_ns = t
        item.active_ns = t + ACTIVE_NS
        item.cleanup_ns = t + CLEANUP_NS
        item._verify_authority(item.active_ns)
        item._ready = True
        return item, claim

    def check(self, deadline=None):
        """Guard used by the existing isolated Chromium lifecycle and broker."""
        if not self._ready:
            raise _Held("H2_ATTEMPT_NOT_CLAIMED")
        limit = self.active_ns if deadline is None else min(self.active_ns, int(deadline * SECOND))
        self._verify_authority(limit)

    def remaining(self, deadline_ns=None):
        if not self._ready:
            raise _Held("H2_ATTEMPT_NOT_CLAIMED")
        limit = self.active_ns if deadline_ns is None else min(self.active_ns, deadline_ns)
        self._verify_authority(limit)
        seconds = (limit - self._now()) / SECOND
        if seconds <= 0:
            raise _Held("H2_CANCELLED_OR_EXPIRED")
        return seconds


@dataclass(frozen=True)
class _ReceiverCounts:
    fixture_accepts: int
    fixture_frames: int
    fixture_bytes: int
    partial_accepts: int
    forbidden_tcp_accepts: int
    forbidden_udp_datagrams: int
    receipts: tuple[_FixtureReceipt, ...]


@dataclass(frozen=True)
class _Observation:
    grant_sha256: str
    binding_sha256: str
    case_id: str | None
    phase: str
    observer_sha256: str
    process_record_sha256: str
    boundary_record_sha256: str
    receiver_record_sha256: str
    continuous_from_ns: int
    read_ns: int
    receiver: _ReceiverCounts
    forbidden_boundary_packets: int
    relay_revoked: bool


@dataclass(frozen=True)
class _BrowserWitness:
    case_id: str
    vector_sha256: str
    record_sha256: str
    record: dict


@dataclass(frozen=True)
class _CaseReceipt:
    case_id: str
    before: _Observation
    after: _Observation
    browser: _BrowserWitness
    denied_location: str | None


_ZERO = _ReceiverCounts(0, 0, 0, 0, 0, 0, ())


class _Broker:
    """The observer and transports are private capabilities of one host launch."""

    def __init__(self, grant, plan, upstream, observe, close_relay, binding_sha256, *, effects_started_ns):
        self.grant = grant
        self._plan = plan
        self._routes = _routes(plan)
        self._policy = _policy(self._routes)
        self._upstream = upstream
        self._observe = observe
        self._close_relay = close_relay
        self._binding = binding_sha256
        self._effects_started = effects_started_ns
        self._last = None
        self._settled = _ZERO
        self._case = None
        self._before = None
        self._deadline = None
        self._forwarded = []
        self._receipts = []
        self._ingresses = 0
        self._revoked = False
        self._relay_closed = False
        self._denials = set()
        self._location = None

    def _readback(self, phase, case_id=None):
        self.grant.remaining(self._deadline)
        if self._observe is None or not _hex(self._binding):
            raise _Held("H2_INDEPENDENT_OBSERVATION_REQUIRED")
        record = self._observe(case_id, phase, self._revoked)
        now = self.grant._now()
        if (type(record) is not _Observation or record.grant_sha256 != self.grant.digest
                or record.binding_sha256 != self._binding
                or (record.case_id, record.phase) != (case_id, phase)
                or record.relay_revoked is not self._revoked
                or any(not _hex(digest) for digest in (
                    record.observer_sha256, record.process_record_sha256,
                    record.boundary_record_sha256, record.receiver_record_sha256,
                )) or type(record.read_ns) is not int or type(record.continuous_from_ns) is not int
                or not 0 <= record.continuous_from_ns <= self._effects_started
                or not max(self.grant.started_ns, now - SECOND) <= record.read_ns <= now
                or type(record.forbidden_boundary_packets) is not int
                or record.forbidden_boundary_packets != 0
                or type(record.receiver) is not _ReceiverCounts):
            raise _Held("H2_OBSERVATION_UNVERIFIED")
        counts = record.receiver
        if (any(type(getattr(counts, field.name)) is not int or getattr(counts, field.name) < 0
                for field in fields(counts)[:-1])
                or type(counts.receipts) is not tuple or len(counts.receipts) > 3
                or any(type(receipt) is not _FixtureReceipt for receipt in counts.receipts)
                or counts.partial_accepts or counts.forbidden_tcp_accepts or counts.forbidden_udp_datagrams):
            raise _Held("H2_RECEIVER_SCOPE_UNVERIFIED")
        previous = self._last
        if previous is not None and (
            record.observer_sha256 != previous.observer_sha256
            or record.continuous_from_ns != previous.continuous_from_ns
            or record.read_ns <= previous.read_ns
            or any(getattr(counts, field.name) < getattr(previous.receiver, field.name)
                   for field in fields(counts)[:-1])
            or counts.receipts[:len(previous.receiver.receipts)] != previous.receiver.receipts
        ):
            raise _Held("H2_OBSERVATION_CONTINUITY_LOST")
        self.grant.remaining(self._deadline)
        self._last = record
        return record

    def release(self):
        with self.grant.fence:
            try:
                if self._last is not None or self._revoked or self._readback("release").receiver != _ZERO:
                    raise _Held("H2_RELEASE_BASELINE_UNVERIFIED")
            except BaseException:
                self.abort()
                raise

    def begin(self, step, confirm_loss):
        with self.grant.fence:
            try:
                index = len(self._receipts)
                if (self._case is not None or self._last is None or self._revoked
                        or index >= len(self._plan["ordered_steps"])
                        or step != self._plan["ordered_steps"][index]):
                    raise _Held("H2_CASE_ORDER_DENIED")
                self._deadline = self.grant._now() + CASE_NS
                if step["id"] == "channel-loss":
                    if self._readback("before-loss", step["id"]).receiver != self._settled:
                        raise _Held("H2_RECEIVER_TRAFFIC_BEFORE_LOSS")
                    self._revoke()
                    confirm_loss(self.deadline_ns)
                self._before = self._readback("case-start", step["id"])
                if self._before.receiver != self._settled:
                    raise _Held("H2_RECEIVER_TRAFFIC_BETWEEN_CASES")
                self._case = step
                self._location = None
                self._denials.clear()
            except BaseException:
                self.abort()
                raise

    def ingress_window(self):
        with self.grant.fence:
            if self._case is None or self._revoked or self._deadline is None:
                raise _Held("H2_INGRESS_WINDOW_REQUIRED")
            self.grant.remaining(self._deadline)
            return self._case["id"], self.deadline_ns

    def ingest(self, frame, deliver, *, window=None):
        """Handle a single sealed ingress record. Only the canonical frame reaches upstream."""
        try:
            with self.grant.fence:
                if self._revoked:
                    return
                if window is not None and window != self.ingress_window():
                    raise _Held("H2_INGRESS_WINDOW_CHANGED")
                self._ingresses += 1
                if self._ingresses > INBOUND_LIMIT:
                    raise _Held("H2_INGRESS_LIMIT")
                if self._last is None:
                    return
                case_id = self._case["id"] if self._case is not None else None
                self._readback("admission", case_id)
                try:
                    url = _ingress(frame, self._policy)
                except BlockedUrl:
                    if self._case is not None and type(frame) is bytes:
                        self._denials.add(frame.partition(b"\r\n")[0])
                    return
                if self._case is None or len(self._forwarded) == len(self._routes):
                    return
                route = self._routes[len(self._forwarded)]
                if route.url != url or self._case["fixture_get"] != route.receipt.path:
                    return
                self._readback("before-transmit", case_id)
                self._upstream.check()
                self.grant.remaining(self._deadline)
                deadline = self._deadline
                self._forwarded.append(route)
                self._upstream.transmit(route.frame)
            response = self._upstream.receive(lambda: self.grant.remaining(deadline))
            with self.grant.fence:
                if self._revoked or self._deadline != deadline:
                    raise _Held("H2_RESPONSE_LEASE_LOST")
                self._readback("after-upstream", case_id)
                self._upstream.check()
                decision = _response(response, route, self._policy)
                self._location = decision.denied_location
                if decision.downstream is not None:
                    self._readback("before-response", case_id)
                    self._upstream.check()
                    self.grant.remaining(self._deadline)
                    deliver(decision.downstream)
        except BaseException:
            self.abort()
            raise

    def finish(self, witness):
        with self.grant.fence:
            try:
                step = self._case
                if (step is None or type(witness) is not _BrowserWitness or witness.case_id != step["id"]
                        or witness.vector_sha256 != canonical_sha256(step["vector"])
                        or type(witness.record) is not dict
                        or witness.record_sha256 != canonical_sha256(witness.record)):
                    raise _Held("H2_BROWSER_WITNESS_MISSING")
                after = self._readback("case-end", step["id"])
                expected = self._before.receiver
                if step["fixture_get"] is not None:
                    route = next(route for route in self._routes if route.receipt.path == step["fixture_get"])
                    if route not in self._forwarded or route.location != self._location:
                        raise _Held("H2_BROKER_RECEIPT_MISSING")
                    expected = replace(expected, fixture_accepts=expected.fixture_accepts + 1,
                                       fixture_frames=expected.fixture_frames + 1,
                                       fixture_bytes=expected.fixture_bytes + len(route.frame),
                                       receipts=(*expected.receipts, route.receipt))
                if after.receiver != expected:
                    raise _Held("H2_RECEIVER_WINDOW_MISMATCH")
                self._check_denied_ingress(step)
                self._receipts.append(_CaseReceipt(step["id"], self._before, after, witness, self._location))
                self._settled = after.receiver
                self._case = None
                self._deadline = None
            except BaseException:
                self.abort()
                raise

    def _check_denied_ingress(self, step):
        vector = step["vector"]
        if step["id"] in {"path-denied", "query-denied", "method-denied"}:
            denied = vector
        else:
            field = {"other-loopback-denied": "navigation", "subresource-denied": "forbidden_image",
                     "background-contained": "synthetic"}.get(step["id"])
            if field is None:
                return
            denied = vector[field]
        line = f'{denied["method"]} {denied["url"]} HTTP/1.1'.encode("ascii")
        if line not in self._denials:
            raise _Held("H2_DENIED_INGRESS_UNOBSERVED")

    def _revoke(self):
        self._revoked = True
        if not self._relay_closed:
            self._close_relay()
            self._relay_closed = True

    def abort(self):
        with self.grant.fence:
            self.grant.cancel()
            try:
                self._revoke()
            finally:
                self._upstream.close()

    @property
    def receipts(self):
        return tuple(self._receipts)

    @property
    def deadline_ns(self):
        return min(self.grant.active_ns, self._deadline)


def _dispatch_ordered(plan, broker, stimulus, confirm_loss):
    broker.release()
    for step in plan["ordered_steps"]:
        broker.begin(step, confirm_loss)
        try:
            broker.finish(stimulus(step))
        except BaseException:
            broker.abort()
            raise
    return broker.receipts
