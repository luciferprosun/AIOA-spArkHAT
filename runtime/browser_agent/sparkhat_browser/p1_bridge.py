"""Host-side orchestration bridge: Core dispatcher -> Spark Browser P1 qualification.

LIVE-36. This module is the missing connection between the normal Core
dispatcher and ``ReviewedQualification``. It deliberately separates three
moments that must never be collapsed into one another:

1. a static, verifiable plan (no grant, no relay, no process),
2. owner authorization of that exact plan,
3. a short-lived real composition (one-shot grant <= 60 s, private AF_UNIX
   relay, exact ``composition_sha256``) that the owner confirms separately
   before dispatch.

Consent to the static plan is never treated as consent to an arbitrary later
composition. Expiry, mismatch or STOP at any gate fails closed and cleans up:
the relay socket is unlinked, the listener closed and the grant invalidated.
Nothing here declares LIVE success; the receipt reports exactly what the
qualification returned, and fixture results stay fixture results.
"""

import os
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from runtime.memory_patch.contracts.serialization import canonical_sha256

from .allowlist import BlockedUrl
from .download_sink import DEFAULT_MAX_BYTES
from .egress import PublicHttpsScope
from .p1_broker import ATTEMPTS, SECONDS
from .p1_launch import ATTEMPT_PLAN, PLAYWRIGHT_PIN, TARGET, ReviewedQualification, require_probe_plan

PLAN_CONSENT_SECONDS = 300
GRANT_SECONDS = 59  # PublicHttpsScope hard-caps grant lifetime at 60 s.
_HEX64 = re.compile(r"[a-f0-9]{64}\Z")


@dataclass(frozen=True)
class StaticPlan:
    """Everything the owner reviews before any grant or relay exists."""

    source: tuple
    private_site_sha256: str | None
    target: str = TARGET
    playwright: str = PLAYWRIGHT_PIN
    attempt_plan: tuple = ATTEMPT_PLAN
    limits: tuple = (("attempts", ATTEMPTS), ("seconds", SECONDS),
                     ("wire_bytes", DEFAULT_MAX_BYTES), ("max_tabs", 2),
                     ("ram_stop_below_kib", 400 * 1024), ("swap_stop_growth_above_kib", 300 * 1024))

    def evidence(self):
        data = {
            "kind": "spark_p1_static_plan",
            "source": self.source,
            "private_site_sha256": self.private_site_sha256,
            "target": self.target,
            "playwright": self.playwright,
            "attempt_plan": self.attempt_plan,
            "limits": dict(self.limits),
            "grant_max_seconds": 60,
            "relay": "AF_UNIX_PRIVATE_0600",
        }
        return {**data, "plan_sha256": canonical_sha256(data)}


@dataclass(frozen=True)
class PlanAuthorization:
    plan_sha256: str
    owner_session: str
    expires: float


@dataclass
class _Composition:
    reviewed: object
    listener: socket.socket
    relay_path: Path
    scope: PublicHttpsScope
    composition_sha256: str
    cancel: object = field(repr=False)


class P1QualificationBridge:
    """One-shot bridge. A bridge instance serves exactly one qualification."""

    def __init__(self, *, root, owner_root, source, private_site_sha256, owner_guard,
                 reviewed_factory=ReviewedQualification, clock=time.monotonic, fence=None,
                 session_expires=None):
        if not callable(owner_guard):
            raise BlockedUrl("P1_BRIDGE_OWNER_GUARD_REQUIRED")
        self._root = root
        self._owner_root = Path(owner_root)
        self._source = source
        self._private_site_sha256 = private_site_sha256
        self._owner_guard = owner_guard
        self._reviewed_factory = reviewed_factory
        self._clock = clock
        self._fence = fence if fence is not None else threading.RLock()
        self._session_expires = session_expires
        self._state = "EMPTY"
        self._plan = None
        self._authorization = None
        self._composition = None
        self._receipt = {"state": "EMPTY", "cleanup": "NOT_LAUNCHED"}

    # -- step 1: static plan -------------------------------------------------
    def prepare_plan(self):
        if self._state != "EMPTY":
            raise BlockedUrl("P1_BRIDGE_STATE_DENIED")
        require_probe_plan()
        if self._private_site_sha256 is not None and not _HEX64.fullmatch(self._private_site_sha256):
            raise BlockedUrl("P1_BRIDGE_PLAN_DENIED")
        self._plan = StaticPlan(source=tuple(self._source),
                                private_site_sha256=self._private_site_sha256)
        self._state = "PLANNED"
        return self._plan.evidence()

    # -- step 2: owner authorization of the exact plan -----------------------
    def authorize_plan(self, plan_sha256, owner_session):
        if self._state != "PLANNED" or plan_sha256 != self._plan.evidence()["plan_sha256"]:
            raise BlockedUrl("P1_BRIDGE_PLAN_CONSENT_DENIED")
        if type(owner_session) is not str or not _HEX64.fullmatch(owner_session):
            raise BlockedUrl("P1_BRIDGE_OWNER_SESSION_DENIED")
        self._owner_guard()  # authenticated owner session or fail closed
        self._authorization = PlanAuthorization(
            plan_sha256=plan_sha256, owner_session=owner_session,
            expires=self._clock() + PLAN_CONSENT_SECONDS)
        self._state = "AUTHORIZED"
        return {"state": "AUTHORIZED", "plan_sha256": plan_sha256,
                "consent_seconds": PLAN_CONSENT_SECONDS}

    # -- step 3: real short-lived composition --------------------------------
    def compose(self):
        if self._state != "AUTHORIZED":
            raise BlockedUrl("P1_BRIDGE_STATE_DENIED")
        try:
            self._owner_guard()
            if self._clock() >= self._authorization.expires:
                raise BlockedUrl("P1_BRIDGE_PLAN_CONSENT_EXPIRED")
            listener, relay_path = self._open_relay()
            try:
                expires = time.monotonic() + GRANT_SECONDS
                if self._session_expires is not None:
                    expires = min(expires, self._session_expires)
                scope = PublicHttpsScope(self._authorization.owner_session, secrets.token_hex(16), expires, (TARGET,))
                from runtime.mission.modular_connect import GuardedCancellation

                cancel = GuardedCancellation(self._owner_guard)
                reviewed = self._reviewed_factory(
                    root=self._root, owner_root=self._owner_root, listener=listener,
                    scope=scope, source=self._source,
                    cancel=cancel, fence=self._fence,
                    private_site_sha256=self._private_site_sha256)
                readback = reviewed.qualification_readback()
                composition_sha256 = readback["composition"]["composition_sha256"]
            except BaseException:
                listener.close()
                relay_path.unlink(missing_ok=True)
                raise
            self._composition = _Composition(reviewed, listener, relay_path, scope,
                                             composition_sha256, cancel)
            self._state = "COMPOSED"
            return {"state": "COMPOSED", "plan_sha256": self._authorization.plan_sha256,
                    "composition_sha256": composition_sha256,
                    "grant_seconds": max(0, int(scope.expires - time.monotonic())), "readback": readback}
        except BaseException:
            self._close("COMPOSE_FAILED")
            raise

    # -- step 4: owner confirms the exact composition, then dispatch ---------
    def confirm_and_dispatch(self, composition_sha256):
        with self._fence:
            if self._state != "COMPOSED":
                raise BlockedUrl("P1_BRIDGE_STATE_DENIED")
            composition = self._composition
            self._state = "DISPATCHING"
        receipt = {"plan_sha256": self._authorization.plan_sha256,
                   "composition_sha256": composition.composition_sha256}
        try:
            self._owner_guard()
            if composition_sha256 != composition.composition_sha256:
                raise BlockedUrl("P1_BRIDGE_COMPOSITION_CONSENT_DENIED")
            if time.monotonic() >= composition.scope.expires:
                raise BlockedUrl("P1_BRIDGE_GRANT_EXPIRED")
            composition.cancel.check(composition.scope.expires)
            result = composition.reviewed.dispatch_exact(composition_sha256)
            receipt.update(state="DISPATCHED", result=result, cleanup=result.get("cleanup", "UNKNOWN"))
        except BaseException as error:
            readback = composition.reviewed.qualification_readback()
            receipt.update(state="HELD", reason=str(error) if isinstance(error, BlockedUrl)
                           else getattr(error, "code", "P1_BRIDGE_DISPATCH_FAILED"),
                           cleanup=readback["cleanup"], budget=readback["budget"])
            raise
        finally:
            with self._fence:
                self._receipt = receipt
                self._close(receipt.get("state", "HELD"))
        return self.receipt()

    def stop(self):
        """Cancel in-flight work, or close the composed relay before launch."""
        with self._fence:
            if self._state == "DISPATCHING":
                self._composition.cancel.cancel()
                return {"state": "STOP_REQUESTED", "cleanup": "PENDING"}
            self._close("STOPPED")
            return self.receipt()

    def receipt(self):
        return dict(self._receipt)

    def _open_relay(self):
        root = self._owner_root
        info = root.stat()
        if (root.resolve() != root or info.st_uid != os.getuid()
                or (info.st_mode & 0o777) != 0o700):
            raise BlockedUrl("P1_BRIDGE_OWNER_ROOT_DENIED")
        relay_path = root / f"p1-relay-{secrets.token_hex(8)}.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(relay_path))
            os.chmod(relay_path, 0o600)
            listener.listen(1)
        except BaseException:
            listener.close()
            relay_path.unlink(missing_ok=True)
            raise
        return listener, relay_path

    def _close(self, state):
        composition, self._composition = self._composition, None
        if composition is not None:
            try:
                composition.listener.close()
            finally:
                composition.relay_path.unlink(missing_ok=True)
        if self._state != "CLOSED":
            self._state = "CLOSED"
            if self._receipt.get("state") in ("EMPTY", None):
                self._receipt = {"state": state, "cleanup": "BRIDGE_CLEANUP"}
