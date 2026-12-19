"""Exact owner review for networkless browser tool fixtures."""
from dataclasses import dataclass
import secrets
from threading import Lock
from types import MappingProxyType

from runtime.core_admission import Capability, CoreAdmission
from runtime.memory_patch.contracts.serialization import canonical_sha256, sha256_hex
from runtime.mobile_gateway.owner_delegation import (
    ApprovalBinding, ApprovalKeyChallenge, Delegation, ExactReview, LocalAdmissionFacts,
    OperationClass, ReviewWindow, verify_enrollment_proof, verify_fixture_review,
)

from .allowlist import AllowlistEntry
from .egress import LoopbackRequestPolicy
from .session_urls import SessionURLs

TOOL_FIELDS = MappingProxyType({
    "owner_browser_inspect": ("url",),
    "owner_browser_goto": ("url",),
    "owner_browser_click": ("url", "selector"),
    "owner_browser_download": ("url", "destination"),
})
_PORT = 18080
_START = f"http://127.0.0.1:{_PORT}/app"
_DETAILS = f"http://127.0.0.1:{_PORT}/details"
_FILE = f"http://127.0.0.1:{_PORT}/sample.txt"
_SCOPE = SessionURLs(frozenset({_START, _DETAILS, _FILE}), (AllowlistEntry.parse(f"127.0.0.1:{_PORT}"),))
_POLICY = LoopbackRequestPolicy(_PORT, _SCOPE)
_SELECTOR = "#preview"
_DESTINATION = "sample.txt"
_BODY = b"Synthetic Spark Browser sample.\n"
_MAX_ACTIONS = 8
_LIFETIME = 60
_OPERATION = OperationClass.BROWSER_TOOL_FIXTURE
_MODEL_READS = ("owner_browser_inspect", "owner_browser_goto")
_MODEL_STOP = "owner_browser_stop"


@dataclass(frozen=True)
class BrowserOperation:
    action: str
    url: str
    selector: str | None = None
    destination: str | None = None

    @classmethod
    def normalize(cls, action, fields):
        if (type(action) is not str or action not in TOOL_FIELDS or type(fields) is not dict
                or set(fields) != set(TOOL_FIELDS[action])):
            raise ValueError("OWNER_BROWSER_ARGUMENTS")
        url = _POLICY.exact_target(fields["url"])
        selector, destination = fields.get("selector"), fields.get("destination")
        if (("selector" in fields and type(selector) is not str)
                or ("destination" in fields and type(destination) is not str)):
            raise ValueError("OWNER_BROWSER_ARGUMENTS")
        if (action == "owner_browser_click" and (url, selector) != (_START, _SELECTOR)
                or action == "owner_browser_download" and (url, destination) != (_FILE, _DESTINATION)
                or action != "owner_browser_download" and url not in {_START, _DETAILS}):
            raise ValueError("OWNER_BROWSER_SCOPE")
        return cls(action, url, selector, destination)


class FixtureBrowserTools:
    """Local Core approval and one-use execution against fixed in-memory pages."""

    def __init__(self, core: CoreAdmission, principal, binding: ApprovalBinding, *, enrollment_generation: int):
        if type(core) is not CoreAdmission or core.has_deployment_store or type(binding) is not ApprovalBinding:
            raise ValueError("OWNER_BROWSER_FIXTURE_SCOPE")
        scope = core.require(principal, Capability.OWNER_APPROVAL)
        if (binding.owner_scope_digest != canonical_sha256(scope)
                or binding.core_instance != principal.actor_session_id):
            raise ValueError("OWNER_BROWSER_AUTHORITY")
        self._core, self._principal = core, principal
        self._lock = Lock()
        self._started = self._now()
        self._clock_floor = self._started
        self._expiry = min(self._started + _LIFETIME, int(principal.expires_at.timestamp()))
        self._session = secrets.token_hex(16)
        self._challenge = ApprovalKeyChallenge(
            binding, enrollment_generation, self._session, secrets.token_hex(32), self._started, self._expiry)
        self._grant = None
        self._pending = None
        self._stopped = False
        self._remaining = _MAX_ACTIONS
        self._url, self._clicked = _START, False

    @property
    def challenge(self):
        return self._challenge

    def _now(self):
        return int(self._core._clock().timestamp())

    def _require_active(self):
        self._core.require(self._principal, Capability.OWNER_APPROVAL)
        now = self._now()
        if self._stopped or not self._clock_floor <= now < self._expiry:
            raise ValueError("OWNER_BROWSER_SESSION_ENDED")
        self._clock_floor = now
        return now

    def enroll(self, signature):
        """Check possession of the operator-pinned fixture key."""
        with self._lock:
            now = self._require_active()
            if self._grant is not None:
                raise ValueError("OWNER_BROWSER_REPLAY")
            verify_enrollment_proof(self.challenge, signature, now=now)
            target = canonical_sha256({
                "session": self._session, "urls": sorted(_SCOPE.urls), "selector": _SELECTOR,
                "destination": _DESTINATION, "byte_limit": len(_BODY), "actions": _MAX_ACTIONS,
                "enrollment_generation": self.challenge.enrollment_generation,
            })
            self._grant = Delegation(
                secrets.token_hex(16), self.challenge.binding, (_OPERATION,), target, 0, 1, now, self._expiry)

    def prepare(self, principal, action, fields):
        """Create an exact review on the owner side of the fixture."""
        operation = BrowserOperation.normalize(action, fields)
        with self._lock:
            now = self._require_active()
            self._core.require(principal, Capability.OWNER_APPROVAL, scope=self._principal.scope)
            grant = self._grant
            if grant is None or self._remaining == 0 or self._pending is not None:
                raise ValueError("OWNER_BROWSER_REVIEW_UNAVAILABLE")
            expiry = min(self._expiry, int(principal.expires_at.timestamp()))
            operation_digest = canonical_sha256(operation)
            nonce = secrets.token_hex(16)
            fixture_intent = canonical_sha256({
                "schema": "aioa.spark-browser.fixture-intent.v1", "operation": operation_digest,
                "session": self._session, "nonce": nonce, "grant": grant.grant_id,
            })
            review = ExactReview(grant.grant_id, grant.binding, self._session, fixture_intent,
                                 _OPERATION, grant.target_digest, operation_digest, 0, 1, nonce, now, expiry)
            self._pending = review
            return review

    def dispatch(self, action, fields, signature, *, cancel, deadline):
        operation = BrowserOperation.normalize(action, fields)
        with self._lock:
            now = self._require_active()
            review = self._pending
            if review is None:
                raise ValueError("OWNER_BROWSER_REPLAY_OR_NO_REVIEW")
            if canonical_sha256(operation) != review.operation_digest:
                raise ValueError("OWNER_BROWSER_REVIEW_MISMATCH")
            local = LocalAdmissionFacts(review.binding, self._started, self._expiry, self._clock_floor, now)
            window = ReviewWindow(self._session, review.warrant_digest, self._expiry, review.expires_at)
            verify_fixture_review(self._grant, review, local, window, signature)
            self._require_active()
            self._pending = None
            self._remaining -= 1
            cancel.check(deadline)
            observation = self._apply(operation)
            cancel.check(deadline)
            self._require_active()
            return {
                "session": self._session, "tool": operation.action, "state": "OFFLINE_FIXTURE_OBSERVED",
                "review_sha256": canonical_sha256(review.payload()), "automatic_retry": False,
                "observation": observation, "observation_sha256": canonical_sha256(observation),
            }

    def _apply(self, operation):
        if operation.action == "owner_browser_goto":
            self._url = operation.url
            return {"url": self._url}
        if operation.action == "owner_browser_download":
            return {"name": _DESTINATION, "size": len(_BODY), "mime": "text/plain", "sha256": sha256_hex(_BODY)}
        if operation.url != self._url:
            raise ValueError("OWNER_BROWSER_PAGE_CHANGED")
        if operation.action == "owner_browser_click":
            self._clicked = True
        return {"url": self._url, "preview_clicked": self._url == _START and self._clicked}

    def model_definitions(self):
        """Only fixed synthetic reads and STOP are exposed to a model."""
        descriptions = {
            "owner_browser_inspect": "Read the current synthetic page in this exact session.",
            "owner_browser_goto": "Navigate to an owner-reviewed synthetic page.",
            _MODEL_STOP: "Cancel and stop the synthetic browser session.",
        }
        definitions = []
        for name in (*_MODEL_READS, _MODEL_STOP):
            fields = {} if name == _MODEL_STOP else {
                "url": {"type": "string", "enum": sorted((_START, _DETAILS))},
            }
            definitions.append({"type": "function", "function": {
                "name": name, "description": descriptions[name],
                "parameters": {"type": "object", "properties": fields, "required": list(fields),
                               "additionalProperties": False},
            }})
        return definitions

    def dispatch_model_read(self, action, fields, *, cancel, deadline, owner_signature=None):
        """Use host-provided exact review signatures, with independent STOP."""
        if action == _MODEL_STOP and type(fields) is dict and not fields:
            cancel.cancel()
            self.stop()
            return {"state": "OFFLINE_FIXTURE_STOPPED", "automatic_retry": False}
        if action not in _MODEL_READS:
            raise ValueError("OWNER_BROWSER_MODEL_ACTION_HELD")
        if type(owner_signature) is not str:
            raise ValueError("OWNER_BROWSER_REVIEW_UNAVAILABLE")
        return self.dispatch(action, fields, owner_signature, cancel=cancel, deadline=deadline)

    def stop(self):
        with self._lock:
            self._stopped = True
            self._pending = None
