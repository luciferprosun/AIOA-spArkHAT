"""Private H2 activation on the supervisor's pinned, unnamed control links.

Only root-published public material is consumed here. No keys, approval inputs,
network endpoints or alternate launch arguments are accepted from the operator.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, fields as model_fields
import os
from pathlib import Path
import socket
import threading
import time
from types import UnionType
from typing import get_args, get_origin, get_type_hints

from lab.archaioa.warrant import EffectWarrant
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.authentication import SignatureVerifier
from runtime.host_authority_platform.launch_channel import ControlLink, fd_numbers
from runtime.host_authority_platform.launch_contract import ETC, RUN
from runtime.host_authority_platform.linux import boot_id, boottime_ns, inherited_fd
from runtime.host_authority_platform.review import challenge
from runtime.host_authority_platform.supervisor import _root_json
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, uint
from runtime.mission.warrant import approval_digest

from ._h2_broker import ACTIVE_NS, SECOND, _limit_ns, _rechecking
from ._h2_host import _Readback, _SCOPE, _binding_hash, _json_bytes, _require
from ._h2_http import _Held
from ._h2_linux import _live_channel
from ._h2_native_evidence import (
    _EnrolledKeys, _Offer, _check_offer, _nonzero, _signed, _verify_claim, _verify_owner,
)

_ENROLL = ETC / "h2-enrollment.json"
_QUALIFICATION = ETC / "h2-qualification.json"
_LAUNCH = RUN / "h2-launch.json"
_ACTIVE = RUN / "h2-active.json"
_PAM = "aioa.live44.h2.polkit-receipt.v1"
_QUALIFIED = "aioa.live44.h2.qualification.v1"
_ACTION = "org.aioa.sparkhat.live44-h2-once"
_CORE = "aioa.live44.h2.core-state.v1"
_OBSERVER = "aioa.live44.h2.observer-state.v1"
_NO_ENTRY = "H2_REVIEWED_OWNER_HOST_ENTRY_UNAVAILABLE"
_NO_EFFECT = "H2_REVIEWED_EXECUTION_AND_OBSERVATION_UNAVAILABLE"


def _decode(cls, value):
    """The expected types come only from the closed local readback schema."""
    if cls in (str, int, bool):
        _require(type(value) is cls, "H2_NATIVE_VALUE_TYPE")
        return value
    if cls is Path:
        _require(type(value) is str and str(Path(value)) == value and Path(value).is_absolute()
                 and ".." not in Path(value).parts, "H2_NATIVE_PATH")
        return Path(value)
    origin, args = get_origin(cls), get_args(cls)
    if origin is UnionType:
        from ._h2_host import _H1Evidence, _XfceHistory
        if args == (_H1Evidence, _XfceHistory):
            _require(type(value) is dict and
                     (("native_approval_sha256" in value) != ("xfce_proof_sha256" in value)),
                     "H2_H1_EVIDENCE_TYPE")
            return _decode(_XfceHistory if "xfce_proof_sha256" in value else _H1Evidence, value)
    if origin is UnionType and args[1:] == (type(None),):
        return None if value is None else _decode(args[0], value)
    if origin is tuple:
        _require(type(value) is list, "H2_NATIVE_VECTOR")
        if args[-1] is Ellipsis:
            return tuple(_decode(args[0], item) for item in value)
        _require(len(value) == len(args), "H2_NATIVE_VECTOR")
        return tuple(_decode(t, item) for t, item in zip(args, value))
    fields(value, tuple(field.name for field in model_fields(cls)))
    return cls(**{name: _decode(t, value[name]) for name, t in get_type_hints(cls).items()})


def _readback(row):
    try:
        value = _decode(_Readback, row)
        _require(_json_bytes(asdict(value)) == canonical_bytes(row), "H2_NATIVE_ENCODING")
        return value
    except (PlatformHeld, TypeError, KeyError, ValueError, RecursionError, IndexError):
        raise _Held("H2_NATIVE_READBACK_SCHEMA") from None


def _check_enrollment(record):
    fields(record, ("schema", "keys", "assessor_public_key", "pam_public_key", "libcrypto_sha256",
                    "owner_sha256", "operator_uid", "operator_gid", "policy_sha256", "host_sha256",
                    "core_uid", "observer_uid", "sol_sha256", "muse_sha256"))
    public = record["keys"]
    fields(public, ("owner_platform", "guardian_issuer", "kernel_witness"))
    keys = _EnrolledKeys(digest(record), **public)
    uids = (record["operator_uid"], record["core_uid"], record["observer_uid"])
    identities = (record["sol_sha256"], record["muse_sha256"], record["owner_sha256"])
    _require(record["schema"] == "aioa.live44.h2.enrollment.v1"
             and all(uint(uid, 1, (1 << 32) - 2) for uid in uids) and len(set(uids)) == 3
             and uint(record["operator_gid"], 1, (1 << 32) - 2)
             and _nonzero(record["assessor_public_key"], record["pam_public_key"], *identities,
                          record["policy_sha256"], record["host_sha256"], record["libcrypto_sha256"])
             and len(set(identities)) == 3
             and len({*public.values(), record["pam_public_key"], record["assessor_public_key"]}) == 5,
             "H2_ENROLLMENT_INVALID")
    return keys


def _verify_pam(verifier, enrollment, offer, readback, envelope, owner_packet, keys, now):
    """Require the independent PAM agent's actual completion, not just pkcheck success."""
    body, signature = _signed(verifier, enrollment["pam_public_key"], _PAM, canonical_bytes(envelope))
    owner, receipt = _verify_owner(verifier, keys, offer, offer.digest(), owner_packet, now)
    execution = readback.execution
    host = execution.host
    subject = {"pid": execution.pid, "start_ticks": execution.start_ticks, "uid": host.uid,
               "gid": host.gid, "boot": host.boot_id, "session_sha256": execution.session_sha256,
               "owner_sha256": execution.owner_sha256}
    fields(body, ("schema", "action", "subject", "offer_sha256", "polkit_cookie_sha256",
                  "challenge_sha256", "policy_sha256", "pam_service", "identity_uid", "authenticated_ns",
                  "authentication", "cached", "fallback_admin", "active", "local"))
    _require(body["action"] == _ACTION and body["pam_service"] == "polkit-1"
             and canonical_bytes(body["subject"]) == canonical_bytes(subject)
             and uint(body["identity_uid"], 1) and body["identity_uid"] == host.uid == enrollment["operator_uid"]
             and host.gid == enrollment["operator_gid"] and execution.owner_sha256 == enrollment["owner_sha256"]
             and host.policy_sha256 == body["policy_sha256"] == enrollment["policy_sha256"]
             and host.host_sha256 == enrollment["host_sha256"] and body["offer_sha256"] == offer.digest()
             and body["challenge_sha256"] == offer.challenge_sha256 and _nonzero(body["polkit_cookie_sha256"])
             and body["authentication"] == "fresh_auth_self" and body["cached"] is body["fallback_admin"] is False
             and body["active"] is body["local"] is True and uint(body["authenticated_ns"], 1)
             and body["authenticated_ns"] == owner["authenticated_ns"]
             and signature == owner["platform_receipt_sha256"] and receipt == readback.approval.receipt_sha256,
             "H2_FRESH_PAM_PROOF_REQUIRED")


def _qualified(verifier, record, keys, qualification, value, now):
    proof, seal = _signed(verifier, record["assessor_public_key"], _QUALIFIED, canonical_bytes(qualification))
    fields(proof, ("schema", "scope", "enrollment_sha256", "head", "tree", "component_sha256",
                   "layout_sha256", "h1_adoption_sha256", "boot", "expires_ns", "write_close_mode", "evidence"))
    evidence = proof["evidence"]
    fields(evidence, ("platform", "core", "stop", "observer", "egress", "write_eof", "command",
                      "cleanup", "owner_h1", "sol_h1", "muse_h1"))
    execution, layout, h1 = value.execution, value.layout, value.h1
    _require(proof["scope"] == _SCOPE and proof["enrollment_sha256"] == keys.enrollment_sha256
             and (proof["head"], proof["tree"]) == (execution.release.head, execution.release.tree)
             and proof["component_sha256"] == execution.component_sha256
             and proof["layout_sha256"] == _binding_hash(layout)
             and proof["h1_adoption_sha256"] == _binding_hash(h1)
             and proof["write_close_mode"] == value.approval.write_close_mode
             and proof["boot"] == execution.host.boot_id == boot_id()
             and uint(proof["expires_ns"], now + 1) and proof["expires_ns"] >= value.approval.expires_ns
             and (layout.sol_sha256, layout.muse_sha256) == (record["sol_sha256"], record["muse_sha256"])
             and (evidence["owner_h1"], evidence["sol_h1"], evidence["muse_h1"]) ==
             (h1.decision_sha256, h1.sol.decision_sha256, h1.muse.decision_sha256)
             and evidence["command"] == _binding_hash(execution.invocation)
             and _nonzero(*evidence.values()), "H2_CURRENT_HOST_QUALIFICATION_REQUIRED")
    return seal


def _live_deadline(limit):
    # Sample the destination clock first so preemption cannot extend the wait.
    boot = boottime_ns()
    remaining = min(SECOND, _limit_ns(limit) - time.monotonic_ns())
    _require(remaining > 0, "H2_NATIVE_DEADLINE")
    # ControlLink uses CLOCK_BOOTTIME, while H2 binds the monotonic clock.
    return boot + remaining


class _SessionStop:
    """Keep the original event across OPEN. An observed STOP is irreversible."""
    def __init__(self, source):
        self.source = source
        self.latched = threading.Event()

    def is_set(self):
        if self.source.is_set():
            self.latched.set()
        return self.latched.is_set()


@contextmanager
def _locked(lock, limit, stop):
    until = min(_limit_ns(limit), time.monotonic_ns() + SECOND)
    while True:
        _require(stop is None or not stop.is_set(), "H2_SESSION_STOPPED")
        remaining = until - time.monotonic_ns()
        _require(remaining > 0, "H2_NATIVE_DEADLINE")
        if lock.acquire(timeout=min(remaining / SECOND, 0.05)):
            break
    try:
        _require(stop is None or not stop.is_set(), "H2_SESSION_STOPPED")
        _require(time.monotonic_ns() < until, "H2_NATIVE_DEADLINE")
        yield
    finally:
        lock.release()


def _live_publication(directory, name, expected, uid):
    """Require the very same root supervisor still holding the staged inode open for writing."""
    import fcntl
    import stat
    import struct
    from runtime.host_authority_platform.supervisor import _stamp
    layout = struct.Struct("@hhqqi4x")
    _require(os.uname().machine == "x86_64" and layout.size == 32, "H2_PUBLICATION_ABI")
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                 and stat.S_IMODE(info.st_mode) == 0o444 and 0 < info.st_size <= 1048576,
                 "H2_PUBLICATION_INODE")
        wanted = layout.pack(fcntl.F_RDLCK, os.SEEK_SET, 0, 0, 0)
        raw = os.pread(fd, info.st_size+1, 0)
        result = fcntl.fcntl(fd, getattr(fcntl, "F_OFD_GETLK", 36), wanted)
        _require(layout.unpack(result) == (fcntl.F_WRLCK, os.SEEK_SET, 0, 0, -1)
                 and raw == canonical_bytes(expected) and _stamp(info) == _stamp(os.fstat(fd))
                 == _stamp(os.stat(name,dir_fd=directory,follow_symlinks=False)), "H2_PUBLICATION_LEASE_LOST")
    finally:
        os.close(fd)


def _assert_running(launch_digest):
    for path in (RUN / "stop.json", RUN / "h2-stop.json"):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise _Held("H2_PLATFORM_INACTIVE_OR_STOPPED")
    from runtime.host_authority_platform.supervisor import _root_directory
    directory = _root_directory(RUN)
    try:
        launch = _root_json(_LAUNCH)
        _require(digest(launch) == launch_digest, "H2_PLATFORM_INACTIVE_OR_STOPPED")
        _live_publication(directory, _LAUNCH.name, launch, 0)
        _live_publication(directory, _ACTIVE.name, {"launch_sha256": launch_digest}, 0)
    finally:
        os.close(directory)


def _observer_ready(signer, offer, setup):
    """Verify the boot, dedicated service identity and signed qualification here too."""
    enrollment = _root_json(_ENROLL)
    keys = _check_enrollment(enrollment)
    launch = _root_json(_LAUNCH)
    _assert_running(digest(launch))
    _require(keys == signer.keys and os.getresuid() == (enrollment["observer_uid"],) * 3
             and launch["observer"]["pid"] == os.getpid() and offer.boot == boot_id(),
             "H2_OBSERVER_NOT_BOUND")
    value = _readback(launch["readback"])
    qualification = _root_json(_QUALIFICATION)
    seal = _qualified(signer.verifier, enrollment, keys, qualification, value, time.monotonic_ns())
    _require(seal == offer.qualification_sha256 and setup == qualification["body"]["evidence"]["observer"]
             and offer == _Offer.from_readback(value, keys, seal, launch["challenge_sha256"], launch["policy_epoch"]),
             "H2_OBSERVER_NOT_BOUND")


class _Link:
    """One outstanding request, kernel credentials, pidfd and a fresh challenge."""
    def __init__(self, spec, uid, stack, *, take_socket=False):
        fields(spec, ("pid", "uid", "gid", "pidfd", "socket_fd", "device", "inode"))
        _require(all(uint(n) for n in spec.values()) and spec["pid"] > 1 and spec["uid"] == uid
                 and min(spec["pidfd"], spec["socket_fd"]) > 2, "H2_ROLE_CHANNEL_DENIED")
        for fd in (spec["pidfd"], spec["socket_fd"]):
            inherited_fd(fd)
        # Only the operator's readiness channel takes ownership of an inherited
        # raw fd. Keeping it in place preserves the exact eight-descriptor set.
        number = spec["socket_fd"] if take_socket else os.dup(spec["socket_fd"])
        sock = stack.enter_context(socket.socket(fileno=number))
        peer = (spec["pid"], uid, spec["gid"])
        self.link = ControlLink(sock, peer, spec["pidfd"])
        _require((self.link.identity.device, self.link.identity.inode) == (spec["device"], spec["inode"]),
                 "H2_ROLE_CHANNEL_DENIED")
        self.lock = threading.Lock()
        self.closed = False

    def check(self, limit):
        _require(not self.closed, "H2_ROLE_CHANNEL_CLOSED")
        self.link._check(_live_deadline(limit))
        _live_channel(self.link.sock)

    def request(self, operation, offer, payload, limit, rights=()):
        limit = min(_limit_ns(limit), time.monotonic_ns() + SECOND)
        with _locked(self.lock, limit, self.link._stop):
            _require(not self.closed, "H2_ROLE_CHANNEL_CLOSED")
            try:
                deadline = _live_deadline(limit)
                request = {"nonce": challenge(), "offer_sha256": offer.digest(), "payload": payload}
                if operation in ("h-two-state", "h-two-claim"):
                    # The request digest also binds the caller's shorter case/claim window.
                    request["deadline_ns"] = limit
                self.check(limit)
                self.link.send(operation, request, deadline)
                if rights:
                    _require(operation == "h-two-ingress" and len(rights) == 1, "H2_INGRESS_FD_UNVERIFIED")
                    self.link.send("h-two-fd", {"request_sha256": digest([operation, request])}, deadline, rights)
                _, result, _ = self.link.receive(deadline, kind="h-two-reply")
                self.check(limit)
                fields(result, ("request_sha256", "payload"))
                binding = digest([operation, request])
                _require(result["request_sha256"] == binding and time.monotonic_ns() < limit
                         and boottime_ns() < deadline,
                         "H2_ROLE_REPLY_CHANGED")
                self.link._check(deadline)
                return binding, result["payload"]
            except BaseException:
                self.closed = True
                self.link.close()
                raise


def _verify_state(verifier, key, domain, packet, request, offer, expected, now):
    state, _ = _signed(verifier, key, domain, canonical_bytes(packet))
    fields(state, ("schema", "request_sha256", "offer_sha256", "state", "observed_ns", "binding_sha256"))
    _require(state["request_sha256"] == request and state["offer_sha256"] == offer.digest()
             and state["state"] == expected and _nonzero(state["binding_sha256"])
             and uint(state["observed_ns"], max(offer.issued_ns, now - SECOND), now)
             and now < offer.expires_ns, "H2_ROLE_STATE_NOT_CURRENT")
    return state["binding_sha256"]


class _OperatorOpening:
    """Keep the original anonymous channel across the Core readiness barrier."""
    def __init__(self, spec, uid, stack, stop):
        self.spec = dict(spec)
        self.channel = _Link(self.spec, uid, stack, take_socket=True)
        self.stop = _SessionStop(stop)
        self.channel.link.watch_stop(self.stop)
        self.pid = os.getpid()
        self.used = False

    def take(self, spec, uid, offer):
        # Linux can autobind the sender on the first sendmsg. A fresh
        # ControlLink would have no evidence of the initial unnamed pair.
        _require(not self.used, "H2_OPEN_REPLAY")
        self.used = True
        c = self.channel
        _require(type(offer) is _Offer and type(c) is _Link and type(c.link) is ControlLink
                 and not self.stop.is_set() and self.pid == os.getpid()
                 and canonical_bytes(spec) == canonical_bytes(self.spec)
                 and c.link.peer == (spec["pid"], uid, spec["gid"]) and spec["uid"] == uid
                 and c.link.pidfd == spec["pidfd"] and c.link.sock.fileno() == spec["socket_fd"]
                 and (c.link.identity.device, c.link.identity.inode) == (spec["device"], spec["inode"]),
                 "H2_OPEN_CHANNEL_CHANGED")
        c.check(offer.expires_ns)
        _, ready, _ = c.link.receive(_live_deadline(offer.expires_ns), kind="h-two-open")
        c.check(offer.expires_ns)
        _require(not self.stop.is_set() and ready == {"offer": offer.digest()}, "H2_OPEN_DRIFT")
        return c


class _InstalledAuthority:
    """No effect until all three roles and the canonical slot have been checked."""

    def __init__(self, stack, opening=None):
        _require(type(opening) is _OperatorOpening, _NO_ENTRY)
        self.stop = opening.stop
        self.lock = threading.RLock()
        self.claimed = self.claim_packet = None
        self.attempted = False
        self.enrollment = _root_json(_ENROLL)
        self.keys = _check_enrollment(self.enrollment)
        self.verifier = SignatureVerifier(self.enrollment)
        launch = _root_json(_LAUNCH)
        self.launch_digest = digest(launch)
        fields(launch, ("schema", "readback", "challenge_sha256", "policy_epoch", "warrant",
                        "owner", "pam", "core", "observer"))
        _require(launch["schema"] == "aioa.live44.h2.launch.v1", _NO_ENTRY)
        self.value = _readback(launch["readback"])
        execution = self.value.execution
        _require(os.getuid() == execution.host.uid and os.getpid() == execution.pid
                 and os.getuid() != 0 and execution == self.value.approval.execution,
                 "H2_OPERATOR_INVOCATION_CHANGED")
        qualification = _root_json(_QUALIFICATION)
        self.qualification = _qualified(self.verifier, self.enrollment, self.keys, qualification,
                                        self.value, time.monotonic_ns())
        self.observer_setup = qualification["body"]["evidence"]["observer"]
        self.offer = _Offer.from_readback(self.value, self.keys, self.qualification, launch["challenge_sha256"],
                                         launch["policy_epoch"])
        self.warrant = EffectWarrant.from_dict(launch["warrant"])
        self.owner = canonical_bytes(launch["owner"])
        _check_offer(self.keys, self.offer, self.warrant, time.monotonic_ns())
        _require(self.warrant.approval_digest == approval_digest(self.warrant), "H2_WARRANT_DIGEST_CHANGED")
        _verify_pam(self.verifier, self.enrollment, self.offer, self.value, launch["pam"],
                    self.owner, self.keys, time.monotonic_ns())
        channels = (launch["core"], launch["observer"])
        expected = {n: (role, seal) for n, role, seal in execution.invocation.operator.fds}
        fds = [item[k] for item in channels for k in ("socket_fd", "pidfd")]
        _require(len(set(fds)) == 4 and len({item["pid"] for item in channels} | {os.getpid()}) == 3
                 and len(set(fds) | {0, 1, 2, execution.writer.inherited_fd}) == len(expected) == 8
                 and fd_numbers() == set(expected), "H2_OPERATOR_DESCRIPTOR_CHANGED")
        for name in ("core", "observer"):
            for kind in ("socket_fd", "pidfd"):
                _require(expected[launch[name][kind]] == (name + "-" + kind, digest(launch[name])),
                         "H2_OPERATOR_DESCRIPTOR_CHANGED")
        _assert_running(self.launch_digest)
        self.core = _OperatorOpening.take(opening, launch["core"], self.enrollment["core_uid"], self.offer)
        self.observer = _Link(launch["observer"], self.enrollment["observer_uid"], stack)
        self.observer.link.watch_stop(self.stop)
        self.boundary = None
        self._active()

    def _active(self):
        _require(not self.stop.is_set(), "H2_SESSION_STOPPED")
        _assert_running(self.launch_digest)
        self.observer.check(self.offer.expires_ns)
        _require(digest(_root_json(_LAUNCH)) == self.launch_digest
                 and digest(_root_json(_ENROLL)) == self.keys.enrollment_sha256
                 and digest(_root_json(_QUALIFICATION)) == self.qualification
                 and boot_id() == self.offer.boot and time.monotonic_ns() < _limit_ns(self.offer.expires_ns)
                 and not self.stop.is_set(),
                 "H2_PLATFORM_INACTIVE_OR_STOPPED")

    def read(self):
        with _locked(self.lock, self.offer.expires_ns, self.stop):
            self._active()
            _require(not self.attempted or self.claimed is not None, "H2_GUARDIAN_CLAIM_UNKNOWN")
            request, packet = self.core.request("h-two-state", self.offer, {}, _limit_ns(self.offer.expires_ns))
            current = _verify_state(self.verifier, self.keys.guardian_issuer, _CORE, packet, request, self.offer,
                                    "ACTIVE" if self.claimed else "READY", time.monotonic_ns())
            if self.claimed:
                _require(current == self.claimed, "H2_GUARDIAN_CLAIM_CHANGED")
            else:
                _require(current == self.warrant.digest().removeprefix("sha256:"), "H2_GUARDIAN_WARRANT_CHANGED")
            self._active()
            return self.value

    def prepare(self):
        with _locked(self.lock, self.offer.expires_ns, self.stop):
            self._active()
            request, payload = self.observer.request("h-two-ready", self.offer, {}, _limit_ns(self.offer.expires_ns))
            binding = _verify_state(self.verifier, self.keys.kernel_witness, _OBSERVER, payload, request,
                                    self.offer, "READY", time.monotonic_ns())
            _require(binding == self.observer_setup and self.boundary in (None, binding), "H2_OBSERVER_CHANGED")
            self._active()
            self.boundary = binding

    def consume(self, grant_sha256, started_ns):
        until = min(self.offer.expires_ns, started_ns + ACTIVE_NS)
        with _rechecking(until), _locked(self.lock, until, self.stop):
            _require(not self.attempted and self.boundary is not None, _NO_EFFECT)
            self._active()
            self.attempted = True
            try:
                _, result = self.core.request("h-two-claim", self.offer,
                                             {"grant_sha256": grant_sha256, "started_ns": started_ns},
                                             _limit_ns(until))
                self._active()
                packet = canonical_bytes(result)
                claim = _verify_claim(self.verifier, self.keys, self.offer, self.warrant, self.owner,
                                      packet, time.monotonic_ns())
                self._active()
                self.claim_packet, self.claimed = packet, claim
                self.read()
            except Exception:
                raise _Held("H2_GUARDIAN_CLAIM_UNKNOWN") from None


def _installed(stack, opening=None):
    try:
        return _InstalledAuthority(stack, opening)
    except _Held:
        raise
    except (OSError, PlatformHeld, KeyError, ValueError, TypeError, IndexError, AttributeError, RecursionError):
        raise _Held(_NO_ENTRY) from None


def _state_reply(signer, domain, operation, request, offer, state, binding):
    from ._h2_issuer import _RoleSigner
    from ._h2_native_evidence import _ISSUER, _KERNEL
    import json

    _require(type(signer) is _RoleSigner and (signer.domain, domain) in ((_ISSUER, _CORE), (_KERNEL, _OBSERVER))
             and _nonzero(binding) and request["offer_sha256"] == offer.digest(), "H2_ROLE_STATE_DENIED")
    return json.loads(signer._seal(domain, {
        "schema": domain, "request_sha256": digest([operation, request]), "offer_sha256": offer.digest(),
        "state": state, "binding_sha256": binding, "observed_ns": time.monotonic_ns(),
    }))


class _CoreEndpoint:
    """One protected Core, pre-bound principals and one already reviewed warrant.

    This role never accepts principals, a signing key, a warrant or approval
    material from the operator link. Failure terminates this launch.
    """
    def __init__(self, issuer, offer, warrant, owner, authorization, *, reader, approver, committer):
        from ._h2_issuer import _GuardianH2Issuer
        from ._h2_broker import _AuthorizedStart
        from runtime.memory_patch.contracts.serialization import canonical_sha256

        _require(type(issuer) is _GuardianH2Issuer and type(authorization) is _AuthorizedStart
                 and offer.attempt == authorization.attempt_id and offer.head == authorization.source_head
                 and offer.tree == authorization.source_tree and offer.execution_sha256 == authorization.host_context_sha256
                 and offer.write_close_mode == authorization.write_close_mode
                 and authorization.expires_ns <= offer.expires_ns, "H2_PROTECTED_ISSUER_REQUIRED")
        self.issuer, self.offer, self.warrant, self.owner = issuer, offer, warrant, owner
        self.grant_sha256 = canonical_sha256(authorization)
        self.receipt = authorization.approval_sha256
        self.until = authorization.expires_ns
        self.reader, self.approver, self.committer = reader, approver, committer
        self.packet = None
        self.started_ns = self.active_ns = None
        self.consuming = False
        self.terminal = False
        self.seen = set()

    def _request(self, operation, request, *, recheck=None):
        import json
        from runtime.core_admission import Capability
        from runtime.memory_patch.persistence.ports import TransactionContext
        from runtime.memory_patch.persistence import ports

        fields(request, ("nonce", "offer_sha256", "payload", "deadline_ns"))
        service, offer, warrant = self.issuer, self.offer, self.warrant
        signer = service._signer
        now = time.monotonic_ns()
        _require(not self.terminal and not self.consuming and now < self.until
                 and uint(request["deadline_ns"], now + 1, offer.expires_ns)
                 and _nonzero(request["nonce"]) and request["nonce"] not in self.seen
                 and len(self.seen) < 32768 and request["offer_sha256"] == offer.digest(),
                 "H2_CORE_REQUEST_INACTIVE")
        self.seen.add(request["nonce"])
        offered = _check_offer(signer.keys, offer, warrant, now)
        _, received = _verify_owner(signer.verifier, signer.keys, offer, offered, self.owner, now)
        _require(received == self.receipt and approval_digest(warrant) == warrant.approval_digest,
                 "H2_CORE_REVIEW_CHANGED")
        if operation == "h-two-claim":
            body = request["payload"]
            fields(body, ("grant_sha256", "started_ns"))
            _require(self.packet is None and body["grant_sha256"] == self.grant_sha256
                     and uint(body["started_ns"], offer.issued_ns, now), "H2_CORE_CLAIM_DENIED")
            self.consuming = True
            self.started_ns = body["started_ns"]
            self.active_ns = min(self.until, self.started_ns + ACTIVE_NS)
            _require(now < self.active_ns, "H2_CORE_CLAIM_DENIED")
            self.packet = service.claim(offer, warrant, self.owner, reader=self.reader,
                                        approver=self.approver, committer=self.committer,
                                        recheck=recheck)
            self.consuming = False
            return json.loads(self.packet)
        _require(operation == "h-two-state" and request["payload"] == {}, "H2_CORE_OPERATION_DENIED")
        if self.packet is None:
            service._authority(offer, self.reader)
            service._ledger._check(warrant)
            def unused(tx):
                key = service._ledger._key(warrant)
                return tx.get(ports.RecordKind.OPERATION, key) is None and tx.get(ports.RecordKind.APPROVAL, key) is None
            _require(service._runner.run(TransactionContext(self.reader, Capability.READ), unused),
                     "H2_NONCE_ALREADY_CLAIMED")
            state, binding = "READY", warrant.digest().removeprefix("sha256:")
        else:
            _require(now < self.active_ns, "H2_CORE_REQUEST_INACTIVE")
            binding = service.check_active(offer, warrant, self.owner, self.packet, self.reader)
            state = "ACTIVE"
        return _state_reply(signer, _CORE, operation, request, offer, state, binding)

    def serve_one(self, link):
        _require(type(link) is ControlLink and not self.terminal, "H2_CORE_LINK_DENIED")
        try:
            deadline = _live_deadline(self.active_ns or self.until)
            operation, request, _ = link.receive(deadline)
            _require(uint(request["deadline_ns"], time.monotonic_ns()+1, self.offer.expires_ns),
                     "H2_NATIVE_DEADLINE")
            with _rechecking(request["deadline_ns"]), self.issuer._gate.hold():
                reply = self._request(operation, request)
                deadline = min(deadline, _live_deadline(self.active_ns or self.until))
                link.send("h-two-reply", {"request_sha256": digest([operation, request]), "payload": reply},
                          deadline)
        except BaseException:
            self.terminal = True
            link.close()
            raise
