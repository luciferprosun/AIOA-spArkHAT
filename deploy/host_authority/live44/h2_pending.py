"""Host review only. One pre-authentication challenge, never a LIVE grant.

The supervisor owns the publication. Its dedicated pinned link reaches the
existing Guardian in Core. Neither process accepts a warrant from that link.
There is no executable entry point, service installation or login fallback.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import asdict
from hashlib import sha256
import json
import os
from threading import Event, RLock
import pwd
import re
import stat
import subprocess
import time

from h2_subject import _binding, _check_process, _idle, _PENDING, _signed, a, h, linux, review_bytes
from h2_completion import _CompletionWindow
from runtime.browser_agent.sparkhat_browser._h2_issuer import _GuardianH2Issuer
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _Offer, _check_offer, _nonzero
from runtime.core_admission import Capability
from runtime.host_authority_platform.host_state import Publication
from h2_recovery import check_live, publish_once
from runtime.host_authority_platform.launch_contract import STATE
from runtime.host_authority_platform.supervisor import _root_directory, _root_json, _stamp
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint
from runtime.memory_patch.persistence._guardian_store import _require_supported_mount
from runtime.memory_patch.persistence.ports import TransactionContext, RecordKind
from runtime.mission.warrant import approval_digest

from release_target import require_target

_OP = "h-two-prompt-only"
_STAGES = ("reserve", "display", "authenticate", "verify", "finish")
_SPENT = STATE / "h2-prompt-history"


def _warrant(keys, offer, warrant):
    _check_offer(keys, offer, warrant, time.monotonic_ns())
    require(warrant.approval_digest == approval_digest(warrant)
            and warrant.authority_scope.monetary_ceiling.amount == 0
            and warrant.authority_scope.target_scope == warrant.target_fingerprint
            and warrant.authority_scope.task_scope == h._SCOPE, "H2_PROMPT_WARRANT_CHANGED")


def _binding_for(offer, warrant, pending):
    return digest([_OP, offer.digest(), warrant.digest(), pending])


class _PromptState:
    """Core-side strictly read-only endpoint on a separate supervisor channel."""
    def __init__(self, service, reader, offer, warrant):
        require(type(service) is _GuardianH2Issuer and type(offer) is _Offer,
                "H2_PROTECTED_ISSUER_REQUIRED")
        self.service, self.reader, self.offer, self.warrant = service, reader, offer, warrant
        self.index, self.snapshot, self.failed = 0, None, False
        self.used = set()

    def _reply(self, req):
        require(not self.failed and self.index < len(_STAGES), "H2_PROMPT_TERMINAL")
        self.failed = True
        fields(req, ("nonce", "offer_sha256", "payload"))
        payload = req["payload"]
        fields(payload, ("stage", "pending_sha256"))
        nonce, pending = req["nonce"], payload["pending_sha256"]
        require(_nonzero(nonce, pending) and nonce not in self.used
                and payload["stage"] == _STAGES[self.index] and req["offer_sha256"] == self.offer.digest(),
                "H2_PROMPT_ORDER_CHANGED")
        self.used.add(nonce)
        s, reader, offer, warrant = self.service, self.reader, self.offer, self.warrant
        with s._gate.hold():
            _warrant(s._signer.keys, offer, warrant)
            pep = s._authority(offer, reader)
            s._ledger._check(warrant)
            def unused(tx):
                key = s._ledger._key(warrant)
                return all(tx.get(k, key) is None for k in (RecordKind.APPROVAL, RecordKind.OPERATION))
            require(s._runner.run(TransactionContext(reader, Capability.READ), unused),
                    "H2_PROMPT_ATTEMPT_BUSY")
            current = (pending, pep, warrant.digest())
            require(self.snapshot in (None, current) and s._authority(offer, reader) == pep,
                    "H2_PROMPT_SNAPSHOT_CHANGED")
            self.snapshot = current
            result = a._state_reply(s._signer, a._CORE, _OP, req, offer, "PROMPT_ONLY",
                                    _binding_for(offer, warrant, pending))
            self.index += 1
            self.failed = False
            return result

    def serve_one(self, link):
        try:
            require(type(link) is a.ControlLink and link.peer == (os.getppid(), 0, 0)
                    and os.getppid() > 1 and os.getuid() != 0, "H2_SUPERVISOR_CHANNEL_REQUIRED")
            _, req, _ = link.receive(linux.boottime_ns() + self.offer_remaining(), kind=_OP)
            reply = self._reply(req)
            link.send("h-two-reply", {"request_sha256": digest([_OP, req]), "payload": reply},
                      a._live_deadline(self.offer.expires_ns))
        except BaseException:
            self.failed = True
            link.close()
            raise

    def offer_remaining(self):
        remaining = self.offer.expires_ns - time.monotonic_ns()
        require(remaining > 0, "H2_PROMPT_EXPIRED")
        return min(remaining, 60 * a.SECOND)


def _compose(verifier, enrollment, qualification, execution, offer, warrant, user, session):
    keys = a._check_enrollment(enrollment)
    require(type(execution) is h._Execution and require_target(execution,enrollment)
            and type(offer) is _Offer, "H2_PROMPT_RELEASE_CHANGED")
    _warrant(keys, offer, warrant)
    proof, seal = _signed(verifier, enrollment["assessor_public_key"], a._QUALIFIED,
                          canonical_bytes(qualification))
    now = time.monotonic_ns()
    record = dict(schema="aioa.live44.h2.pending.v1", action=a._ACTION, scope=h._SCOPE,
                  offer=asdict(offer), execution=json.loads(h._json_bytes(asdict(execution))),
                  user=user, seat="seat0", session_id=session, requested_ns=now,
                  deadline_ns=min(now + 60*a.SECOND, offer.expires_ns))
    record["display_sha256"] = sha256(review_bytes(record)).hexdigest()
    args = (str(execution.pid), user, session, "seat0", offer.digest(), digest(record))
    _binding(record, enrollment, proof, seal, args, linux.boot_id(), time.monotonic_ns())
    return record, args


def _session_data(ex, props):
    fields(props, ("Id", "Seat", "User", "Name", "Active", "Remote", "Type", "Class",
                   "VTNr", "TimestampMonotonic", "LockedHint"))
    require(props["Active"] is True and props["Remote"] is props["LockedHint"] is False
            and props["Type"] == "x11" and props["Class"] == "user"
            and uint(props["TimestampMonotonic"], 1) and uint(props["VTNr"], 1, 63)
            and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", props["Id"])
            and props["User"][0] == ex.host.uid and props["Seat"][0] == "seat0"
            and digest([ex.host.boot_id, props]) == ex.session_sha256, "H2_LOCAL_SESSION_CHANGED")
    return props["Name"], props["Id"]


def _session(ex, pidfd):
    def bus(path, iface, method, *args):
        data = subprocess.run(("/usr/bin/busctl", "--system", "--no-pager", "--auto-start=no",
                    "--timeout=2s", "--json=short", "call", "org.freedesktop.login1", path, iface,
                    method, *args), check=True, timeout=3, stdin=subprocess.DEVNULL,
                    capture_output=True, env={"PATH":"/usr/bin:/bin", "LC_ALL":"C"}).stdout
        return json.loads(data)["data"][0]
    peer = linux.PeerCredentials(ex.pid, ex.host.uid, ex.host.gid)
    _check_process(peer, ex.start_ticks, pidfd)
    path = bus("/org/freedesktop/login1", "org.freedesktop.login1.Manager", "GetSessionByPID", "u", str(ex.pid))
    require(re.fullmatch(r"/org/freedesktop/login1/session/[A-Za-z0-9_]+", path), "H2_LOGIN_SESSION_PATH")
    info = bus(path, "org.freedesktop.DBus.Properties", "GetAll", "s", "org.freedesktop.login1.Session")
    user, session = _session_data(ex, {k: info[k]["data"] for k in
        ("Id","Seat","User","Name","Active","Remote","Type","Class","VTNr","TimestampMonotonic","LockedHint")})
    account = pwd.getpwuid(ex.host.uid)
    require((account.pw_name, account.pw_uid, account.pw_gid) == (user, ex.host.uid, ex.host.gid),
            "H2_PROMPT_ACCOUNT_CHANGED")
    _check_process(peer, ex.start_ticks, pidfd)
    return user, session


@contextmanager
def _challenge(core, execution, offer, warrant):
    """Protected backend only. Yield the review bytes, policy details and single comparison.

    The caller must take the cookie digest from its current native request.
    A successful comparison returns None and does not issue authorization.
    """
    require(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0)
            and type(core) is a._Link, "H2_PROTECTED_BACKEND_REQUIRED")
    with ExitStack() as stack:
        pub = Publication()
        stack.callback(pub.close)
        _idle()
        require(_PENDING.name not in os.listdir(pub.directory), "H2_ORPHAN_RECONCILIATION_REQUIRED")
        history_fd = _root_directory(_SPENT)
        stack.callback(os.close, history_fd)
        _require_supported_mount(history_fd)
        require(stat.S_IMODE(os.fstat(history_fd).st_mode) == 0o700, "H2_PROMPT_HISTORY_PERMISSIONS")
        enrollment, qualification = _root_json(a._ENROLL), _root_json(a._QUALIFICATION)
        keys = a._check_enrollment(enrollment)
        require(core.link.peer[1] == enrollment["core_uid"], "H2_CORE_ROLE_CHANGED")
        verifier = a.SignatureVerifier(enrollment)
        pidfd = os.pidfd_open(execution.pid)
        stack.callback(os.close, pidfd)
        user, session = _session(execution, pidfd)
        pending, args = _compose(verifier, enrollment, qualification, execution, offer, warrant, user, session)
        sha = digest(pending)
        delta = linux.boottime_ns() - time.monotonic_ns()

        def verify(stage):
            pub.check()
            _idle()
            require(_session(execution, pidfd) == (user, session)
                    and digest(_root_json(a._ENROLL)) == keys.enrollment_sha256
                    and digest(_root_json(a._QUALIFICATION)) == offer.qualification_sha256,
                    "H2_PROMPT_DRIFT")
            if stage != "reserve":
                require(check_live(pub.directory, pending) == stamp == _stamp(_PENDING.lstat()) and digest(_root_json(_PENDING)) == sha
                        and _stamp((_SPENT/history).lstat()) == history_stamp
                        and _root_json(_SPENT/history) == marker, "H2_PROMPT_REPLACED")
            request, packet = core.request(_OP, offer, {"stage":stage, "pending_sha256":sha}, pending["deadline_ns"])
            actual = a._verify_state(verifier, keys.guardian_issuer, a._CORE, packet, request, offer,
                                     "PROMPT_ONLY", time.monotonic_ns())
            pub.check()
            _idle()
            if stage != "reserve":
                require(check_live(pub.directory, pending) == stamp
                        and _session(execution, pidfd) == (user, session)
                        and digest(_root_json(a._ENROLL)) == keys.enrollment_sha256
                        and digest(_root_json(a._QUALIFICATION)) == offer.qualification_sha256,
                        "H2_PROMPT_READBACK_DRIFT")
            _idle()
            require(actual == _binding_for(offer, warrant, sha) and digest(pending) == sha
                    and linux.boot_id() == offer.boot and time.monotonic_ns() < pending["deadline_ns"]
                    and abs(linux.boottime_ns() - time.monotonic_ns() - delta) < 10_000_000, "H2_PROMPT_CHANGED")

        verify("reserve")
        (history, marker, history_stamp), stamp = publish_once(stack, pub.directory, history_fd, offer, pending)
        verify("display")
        pending_window = _BackendWindow(verifier, enrollment, qualification, pending, args, verify)
        stack.callback(pending_window.close)
        details = {"aioa.offer_sha256": offer.digest(), "aioa.pending_sha256": sha}
        yield review_bytes(pending), details, pending_window


class _BackendWindow:
    """The actual backend binds its own cookie after dispatch and before PAM."""
    def __init__(self, verifier, enrollment, qualification, pending, args, verify):
        self._data = (verifier, enrollment, qualification, pending, args)
        self._lock = RLock()
        self._abort = Event()
        self._window = None
        self._terminal = False
        self._verify = verify

    def begin(self, cookie_sha256):
        with self._lock:
            try:
                require(not self._abort.is_set() and not self._terminal and self._window is None, "H2_PROMPT_TERMINAL")
                self._verify("authenticate")
                self._window = _CompletionWindow(*self._data, cookie_sha256)
                require(not self._abort.is_set(), "H2_PROMPT_CANCELLED")
            except BaseException:
                self.close()
                raise

    def close(self):
        self._abort.set()
        with self._lock:
            self._terminal = True
            if self._window is not None:
                self._window.stop()

    def reconcile(self, value, pam, owner, presentation):
        with self._lock:
            try:
                require(not self._abort.is_set() and not self._terminal and self._window is not None,
                        "H2_PROMPT_TERMINAL")
                self._terminal = True
                self._verify("verify")
                self._window.reconcile(*self._data[1:4], value, pam, owner, presentation)
                self._verify("finish")
                require(not self._abort.is_set(), "H2_PROMPT_CANCELLED")
            finally:
                self.close()
