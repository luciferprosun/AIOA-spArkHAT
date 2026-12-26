"""Review-only read-only predicate for the H2 PolicyKit challenge. No grants or PAM."""
import sys

_IMAGE = "/opt/aioa-direct-chat/image"
if __name__ == "__main__":
    if (len(sys.argv) != 7 or sys.argv[0] != _IMAGE + "/h2_subject.py"
            or sys.executable != "/usr/bin/python3.12" or not sys.flags.isolated
            or not sys.flags.no_site or not sys.flags.dont_write_bytecode):
        raise SystemExit(78)
    sys.path[:] = ["/usr/lib/python3.12", "/usr/lib/python3.12/lib-dynload", _IMAGE, _IMAGE + "/runtime"]

from hashlib import sha256
import os
import pwd
from h2_recovery import check_live
from runtime.host_authority_platform.supervisor import _root_directory
import re
import time
from runtime.browser_agent.sparkhat_browser import _h2_authority as a
from runtime.browser_agent.sparkhat_browser import _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_broker import ACTIVE_NS, CLEANUP_NS, ENGINE, TRANSPORT
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _Offer, _nonzero, _signed
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint

_PENDING = a.RUN / "h2-pending.json"
from release_target import require_target


def review_bytes(record):
    """Canonical bytes for the protected display. They are never a decision or a receipt."""
    offer = a._decode(_Offer, record["offer"])
    ex = a._decode(h._Execution, record["execution"])
    require((ACTIVE_NS, CLEANUP_NS) == (80 * a.SECOND, 90 * a.SECOND), "H2_LIMITS_CHANGED")
    mode = {ENGINE: "Only observe browser write closure. No transport shutdown.",
            TRANSPORT: "Allow one controlled SHUT_WR per admitted synthetic flow. No fallback."}
    lines = [
        b"AIOA LIVE44 H2 | isolated synthetic HTTP | one attempt",
        b"One non-root Chromium, 17 cases, at most 3 synthetic GETs. No external traffic.",
        b"80 seconds active, 90 seconds including cleanup. USD 0. No retry. STOP applies.",
        mode[offer.write_close_mode].encode("ascii"),
        canonical_bytes({"action":record["action"], "scope":record["scope"], "bindings":record["offer"],
                         "offer_sha256":offer.digest(), "command_sha256":h._binding_hash(ex.invocation),
                         "policy_sha256":ex.host.policy_sha256, "owner_sha256":ex.owner_sha256,
                         "session_sha256":ex.session_sha256, "user":record["user"], "uid":ex.host.uid,
                         "session":record["session_id"], "seat":record["seat"], "pid":ex.pid,
                         "start_ticks":ex.start_ticks, "requested_ns":record["requested_ns"],
                         "challenge_deadline_monotonic_ns":record["deadline_ns"]}),
    ]
    return b"\n".join(lines) + b"\n"


def _binding(record, enrollment, proof, seal, args, boot, now):
    """Match the supervisor's immutable request before any authentication response exists."""
    keys = a._check_enrollment(enrollment)
    fields(record, ("schema", "action", "scope", "offer", "execution", "user", "seat", "session_id",
                    "display_sha256", "requested_ns", "deadline_ns"))
    offer = a._decode(_Offer, record["offer"])
    ex = a._decode(h._Execution, record["execution"])
    fields(proof, ("schema", "scope", "enrollment_sha256", "head", "tree", "component_sha256",
                   "layout_sha256", "h1_adoption_sha256", "boot", "expires_ns", "write_close_mode", "evidence"))
    refs = proof["evidence"]
    fields(refs, ("platform", "core", "stop", "observer", "egress", "write_eof", "command", "cleanup",
                  "owner_h1", "sol_h1", "muse_h1"))
    require(record["schema"] == "aioa.live44.h2.pending.v1" and record["action"] == a._ACTION
            and record["scope"] == h._SCOPE == proof["scope"] and proof["schema"] == a._QUALIFIED
            and proof["write_close_mode"] == offer.write_close_mode
            and boot == offer.boot == ex.host.boot_id == proof["boot"]
            and keys.enrollment_sha256 == offer.enrollment_sha256 == proof["enrollment_sha256"]
            and offer.qualification_sha256 == seal and ex.component_sha256 == proof["component_sha256"]
            and ex.release.head == proof["head"] == offer.head and offer.tree == ex.release.tree == proof["tree"]
            and require_target(ex,enrollment)
            and offer.execution_sha256 == h._binding_hash(ex) and refs["command"] == h._binding_hash(ex.invocation)
            and offer.layout_sha256 == proof["layout_sha256"] and offer.h1_adoption_sha256 == proof["h1_adoption_sha256"]
            and _nonzero(*refs.values(), record["display_sha256"], ex.session_sha256, ex.context_sha256)
            and ex.host.host_sha256 == enrollment["host_sha256"] and ex.host.policy_sha256 == enrollment["policy_sha256"]
            and ex.owner_sha256 == enrollment["owner_sha256"] and ex.cases_sha256 == h.CASES_SHA256
            and ex.fixture_sha256 == h.FIXTURE_SHA256, "H2_SUBJECT_OFFER_CHANGED")
    start, end = record["requested_ns"], record["deadline_ns"]
    require(uint(start, 1) and uint(end, 1) and uint(proof["expires_ns"], 1)
            and offer.issued_ns <= start <= now < end <= offer.expires_ns <= proof["expires_ns"]
            and end - start <= 60 * a.SECOND, "H2_SUBJECT_EXPIRED")
    require(uint(ex.pid, 2, 2147483647) and uint(ex.start_ticks, 1)
            and ex.host.uid == enrollment["operator_uid"] and ex.host.gid == enrollment["operator_gid"]
            and record["seat"] == "seat0" and record["user"] != "root"
            and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", record["user"])
            and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", record["session_id"])
            and tuple(args) == (str(ex.pid), record["user"], record["session_id"], "seat0",
                                offer.digest(), digest(record)), "H2_SUBJECT_CHANGED")
    require(sha256(review_bytes(record)).hexdigest() == record["display_sha256"], "H2_DISPLAY_CHANGED")
    return linux.PeerCredentials(ex.pid, ex.host.uid, ex.host.gid), ex.start_ticks


def _check_process(peer, ticks, pidfd):
    linux._check_pidfd(pidfd, peer.pid)
    directory = os.open(f"/proc/{peer.pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(linux._start_ticks(linux._read_at(directory, "stat", 4096), peer.pid) == ticks,
                "H2_SUBJECT_RESTARTED")
        linux._require_credentials(linux._read_at(directory, "status", 16384), peer)
    finally:
        os.close(directory)
    linux._check_pidfd(pidfd, peer.pid)


def _idle():
    for path in (a.RUN / "stop.json", a.RUN / "h2-stop.json", a.RUN / "pending-go.json", a._ACTIVE, a._LAUNCH):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError("H2_SUBJECT_STOP_OR_BUSY")


def _main(args):
    _idle()
    require(os.getuid() != 0 and os.getresuid() == (pwd.getpwnam("polkitd").pw_uid,) * 3, "H2_POLICY_ROLE_DENIED")
    material = (_PENDING, a._ENROLL, a._QUALIFICATION)
    pending, enrollment, qualification = snapshot = tuple(a._root_json(path) for path in material)
    def lease():
        directory = _root_directory(a.RUN)
        try:
            return check_live(directory, pending)
        finally:
            os.close(directory)
    stamp = lease()
    a._check_enrollment(enrollment)
    proof, seal = _signed(a.SignatureVerifier(enrollment), enrollment["assessor_public_key"],
                          a._QUALIFIED, canonical_bytes(qualification))
    peer, ticks = _binding(pending, enrollment, proof, seal, args, linux.boot_id(), time.monotonic_ns())
    user = pwd.getpwnam(pending["user"])
    require((user.pw_name, user.pw_uid, user.pw_gid) == (pending["user"], peer.uid, peer.gid)
            and os.getuid() not in (peer.uid, enrollment["core_uid"], enrollment["observer_uid"]),
            "H2_POLICY_USER_CHANGED")
    pidfd = os.pidfd_open(peer.pid)
    try:
        _check_process(peer, ticks, pidfd)
        require(all(canonical_bytes(saved) == canonical_bytes(a._root_json(path))
                    for path, saved in zip(material, snapshot, strict=True)), "H2_SUBJECT_RECORD_CHANGED")
        _check_process(peer, ticks, pidfd)
        _idle()
        require(stamp == lease() and linux.boot_id() == proof["boot"] and time.monotonic_ns() < pending["deadline_ns"],
                "H2_SUBJECT_EXPIRED")
    finally:
        os.close(pidfd)


if __name__ == "__main__":
    try:
        _main(sys.argv[1:])
    except Exception:
        raise SystemExit(78) from None
    print("CHALLENGE_SELF")
