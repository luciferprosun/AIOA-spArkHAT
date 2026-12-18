"""Private validation for the protected supervisor. Never authenticates or issues a grant.

The cookie digest must come from the backend's own live check. The trusted
supervisor still owns protected publication, STOP and the durable one-use slot.
"""
from threading import Lock
import json
import time

from h2_subject import _binding, _nonzero, _signed, a, h, linux, review_bytes
from hashlib import sha256
from runtime.host_authority_platform.wire import canonical_bytes, digest, require, uint
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _Offer, _CAPS


_PRESENTED = "aioa.live44.h2.agent-display-completion.v1"


class _CompletionWindow:
    def __init__(self, verifier, enrollment, qualification, pending, args, cookie_sha256):
        require(_nonzero(cookie_sha256), "H2_BACKEND_COOKIE_REQUIRED")
        self._lock = Lock()
        self._closed = False
        self._stopped = False
        self._verifier = verifier
        self._args = tuple(args)
        self._cookie = cookie_sha256
        self._snapshot = digest([enrollment, qualification, pending])
        proof, seal = _signed(verifier, enrollment["assessor_public_key"], a._QUALIFIED,
                              canonical_bytes(qualification))
        self._opened = time.monotonic_ns()
        _binding(pending, enrollment, proof, seal, self._args, linux.boot_id(), self._opened)

    def stop(self):
        with self._lock:
            self._stopped = True
            self._closed = True

    def reconcile(self, enrollment, qualification, pending, value, pam, owner, presentation):
        """One comparison, including on failure. Success returns no token."""
        with self._lock:
            require(not self._closed, "H2_COMPLETION_CLOSED")
            self._closed = True
        require(digest([enrollment, qualification, pending]) == self._snapshot, "H2_PENDING_CHANGED")
        pam = json.loads(canonical_bytes(pam))
        keys = a._check_enrollment(enrollment)
        now = time.monotonic_ns()
        seal = a._qualified(self._verifier, enrollment, keys, qualification, value, now)
        _binding(pending, enrollment, qualification["body"], seal, self._args, linux.boot_id(), now)
        offer = a._decode(_Offer, pending["offer"])
        approval = value.approval
        caps = (approval.uses, approval.chromium, approval.writers, approval.gets, approval.active_ns,
                approval.total_ns, approval.retries, approval.fallbacks, approval.usd)
        require(approval.scope == h._SCOPE and approval.decision == "AUTHORIZE_ONCE"
                and all(type(n) is int for n in caps) and caps == _CAPS
                and h._binding_hash(approval.execution) == offer.execution_sha256
                and approval.layout_sha256 == offer.layout_sha256
                and approval.h1_adoption_sha256 == offer.h1_adoption_sha256
                and offer == _Offer.from_readback(value, keys, seal, offer.challenge_sha256, offer.policy_epoch),
                "H2_RESPONSE_BINDING_CHANGED")
        a._verify_pam(self._verifier, enrollment, offer, value, pam, owner, keys, now)
        body = pam["body"]
        require(body["polkit_cookie_sha256"] == self._cookie
                and uint(body["authenticated_ns"], self._opened + 1, now)
                and time.monotonic_ns() < pending["deadline_ns"]
                and digest([enrollment, qualification, pending]) == self._snapshot, "H2_BACKEND_CHECK_CHANGED")
        # A separate domain binds the backend's account of rendering and
        # completion to precisely this login. The supervisor never signs it.
        details, _ = _signed(self._verifier, enrollment["pam_public_key"], _PRESENTED, presentation)
        shown = details.get("displayed_ns")
        expected = dict(schema=_PRESENTED, action=a._ACTION, pending_sha256=digest(pending),
                        displayed_sha256=sha256(review_bytes(pending)).hexdigest(),
                        offer_sha256=offer.digest(), challenge_sha256=offer.challenge_sha256,
                        session_sha256=value.execution.session_sha256, polkit_cookie_sha256=self._cookie,
                        pam_receipt_sha256=digest(pam), identity_uid=value.execution.host.uid,
                        displayed_ns=shown, authenticated_ns=body["authenticated_ns"])
        require(uint(shown, self._opened + 1, body["authenticated_ns"] - 1)
                and canonical_bytes(details) == canonical_bytes(expected)
                and digest([enrollment, qualification, pending]) == self._snapshot,
                "H2_PRESENTATION_CHANGED")
        with self._lock:
            require(not self._stopped and time.monotonic_ns() < pending["deadline_ns"], "H2_COMPLETION_CLOSED")
