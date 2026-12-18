"""Private H2 admission through protected, enrolled host roles only."""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import asdict, dataclass, replace
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Protocol

from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256

from ._h2_broker import ACTIVE_NS, CLEANUP_NS, ENGINE, TRANSPORT, _AcceptedH1, _AuthorizedStart, _hex
from ._h2_http import CASES_SHA256, FIXTURE_SHA256, _Held
from ._h2_linux import _Pin, _identity, _private_directory


_H2_MARKER = Path("LIVE44-H2-EXECUTABLE-PREFLIGHT-PACK.run/control/h2-attempt.json")
_H2_HISTORY = ("h2-started.json", "h2-receipt.json", "h2-result.json")
_H1_MARKER = "h1-attempt.json"
_H1_RESULT = "operator-result.json"
_H1_PORT = "operator-port.json"
_H1_HISTORY = (
    "LIVE44-FINAL-QUALIFICATION-REBIND.run/control",
    "LIVE44-H1-HOST-CONTEXT.run/control",
    "LIVE44-H1-REMOTE-HOST-QUALIFICATION.prep",
    "LIVE44-H1-REMOTE-OPERATOR-BRIDGE.prep",
)
_H1_ARTIFACTS = (_H1_MARKER, _H1_RESULT, _H1_PORT, "operator-attempt.json", "started.json",
                 "socket-attempt.json", "qualification-receipt.json")
_H1_PHASES = (
    "listeners_before", "read_ephemeral_range", "select_ephemeral_range", "listener_socket",
    "listener_port_range", "bind", "verify_listener_port", "record_listener_port", "listen",
    "client_socket", "client_port_range", "connect", "verify_client_port", "accept", "verify_peer",
    "send", "receive", "compare", "close_accepted", "close_client", "close_listener", "listeners_after",
)
_REPOSITORY = "luciferprosun/AIOA-spArkHAT"
_PR_BRANCH = "integration/one-aioa-core-muse-mobile-20261101"
_REQUIRED_CI = frozenset({
    ("Core and native NonZero", "certify (3.11)"),
    ("Core and native NonZero", "certify (3.12)"),
    ("Core and native NonZero", "Installed packaging (3.11)"),
    ("Core and native NonZero", "Installed packaging (3.12)"),
    ("AIOA MCP Bridge", "MCP contract (3.11)"),
    ("AIOA MCP Bridge", "MCP contract (3.12)"),
    ("CodeQL", "Analyze (actions)"),
    ("CodeQL", "Analyze (c-cpp)"),
    ("CodeQL", "Analyze (javascript-typescript)"),
    ("CodeQL", "Analyze (python)"),
    ("", "CodeQL"),
})
_SCOPE = "LIVE44-H2-SYNTHETIC-HTTP-ONCE"
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
_UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
_LIMIT = 256 * 1024


@dataclass(frozen=True, slots=True)
class _Release:
    head: str
    tree: str
    publication_sha256: str
    ci_sha256: str
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class _HostContext:
    host_sha256: str
    boot_id: str
    uid: int
    gid: int
    policy_sha256: str


@dataclass(frozen=True, slots=True)
class _Writer:
    pid: int
    start_ticks: int
    device: int
    inode: int
    owner_fd: int
    inherited_fd: int
    lease_sha256: str


@dataclass(frozen=True, slots=True)
class _Command:
    argv: tuple[str, ...]
    executable_sha256: str
    # Complete descriptor table at the launch boundary: number, role, bound endpoint digest.
    fds: tuple[tuple[int, str, str], ...]


@dataclass(frozen=True, slots=True)
class _Invocation:
    cwd: str
    operator: _Command
    receiver: _Command
    browser: _Command
    driver: _Command
    chromium: _Command


@dataclass(frozen=True, slots=True)
class _Execution:
    release: _Release
    host: _HostContext
    owner_sha256: str
    session_sha256: str
    context_sha256: str
    pid: int
    start_ticks: int
    writer: _Writer
    invocation: _Invocation
    component_sha256: str
    cases_sha256: str
    fixture_sha256: str


@dataclass(frozen=True, slots=True)
class _Layout:
    center: Path
    ipc_root: Path
    private_site_sha256: str
    h2_directory_identity: tuple[int, int]
    publication: Path
    ci: Path
    manifest: Path
    h1_control: Path
    h1_probe: Path
    h1_card: Path
    h1_cleanup: Path
    sol_sha256: str
    muse_sha256: str


@dataclass(frozen=True, slots=True)
class _H1Evidence:
    release: _Release
    host: _HostContext
    attempt_id: str
    probe_sha256: str
    card_sha256: str
    approval_text_sha256: str
    native_approval_sha256: str
    attempt_sha256: str
    result_sha256: str
    port_sha256: str
    cleanup_sha256: str
    cleanup_observer_sha256: str


@dataclass(frozen=True, slots=True)
class _XfceHistory:
    release: _Release
    host: _HostContext
    attempt_id: str
    probe_sha256: str
    card_sha256: str
    approval_text_sha256: str
    xfce_proof_sha256: str
    attempt_sha256: str
    result_sha256: str
    port_sha256: str
    cleanup_sha256: str
    cleanup_observer_sha256: str


@dataclass(frozen=True, slots=True)
class _Review:
    reviewer_sha256: str
    evidence_sha256: str
    decision_sha256: str
    decision: str
    expires_ns: int


@dataclass(frozen=True, slots=True)
class _H1Transfer:
    """Review of a historical observation for exactly one different release."""

    target: _Release
    prior_adoption_sha256: str
    scope: str


@dataclass(frozen=True, slots=True)
class _AdoptedH1:
    evidence: _H1Evidence | _XfceHistory
    sol: _Review
    muse: _Review
    owner_sha256: str
    decision_sha256: str
    decision: str
    issued_ns: int
    expires_ns: int
    transfer: _H1Transfer | None = None


@dataclass(frozen=True, slots=True)
class _NativeApproval:
    execution: _Execution
    layout_sha256: str
    h1_adoption_sha256: str
    receipt_sha256: str
    attempt_id: str
    decision: str
    scope: str
    uses: int
    chromium: int
    writers: int
    gets: int
    active_ns: int
    total_ns: int
    retries: int
    fallbacks: int
    usd: int
    issued_ns: int
    expires_ns: int
    write_close_mode: str = ENGINE


@dataclass(frozen=True, slots=True)
class _Readback:
    layout: _Layout
    execution: _Execution
    h1: _AdoptedH1
    approval: _NativeApproval


class _NativeAuthority(Protocol):
    def read(self) -> _Readback:
        """Independently verify and read current native authority, within the attempt deadline.

        Authenticate H1 approval, result/cleanup provenance, SOL/MUSE decisions and separate
        Owner adoption. Authenticate a fresh, revocable one-use H2 Owner/platform decision
        bound to this invocation and the canonical durable claim. Measure current clean
        published source, required CI, manifest, executable/FD plan, security context and
        uninterrupted launcher lease. Return HELD on unavailable, revoked or ambiguous facts.
        All expiry values use the bound boot's monotonic clock. The read has no effects.
        """


def _native_authority(stack=None, opening=None) -> _NativeAuthority:
    from ._h2_authority import _installed
    _require(type(stack) is ExitStack, "H2_REVIEWED_OWNER_HOST_ENTRY_UNAVAILABLE")
    return _installed(stack, opening)


def _require(condition, reason):
    if not condition:
        raise _Held(reason)


def _uint(value, minimum=0):
    return type(value) is int and value >= minimum


def _digests(*values):
    return all(_hex(value) for value in values)


def _window(issued, expires, now):
    return _uint(issued, 1) and _uint(expires, 1) and issued <= now < expires


def _json_bytes(value):
    # Host bindings contain exact machine paths and argv. Preserve them in the digest.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False, default=os.fspath).encode("ascii")


def _binding_hash(value):
    return sha256(_json_bytes(asdict(value))).hexdigest()


def _read(authority):
    try:
        readback = authority.read()
    except _Held:
        raise
    except Exception:
        raise _Held("H2_NATIVE_AUTHORITY_READBACK_UNAVAILABLE") from None
    _require(type(readback) is _Readback and type(readback.layout) is _Layout
             and type(readback.execution) is _Execution and type(readback.h1) is _AdoptedH1
             and type(readback.approval) is _NativeApproval, "H2_NATIVE_AUTHORITY_READBACK_REQUIRED")
    return readback


def _check_layout(layout):
    _require(isinstance(layout.center, Path) and layout.center.is_absolute() and ".." not in layout.center.parts
             and all(isinstance(path, Path) and path.is_relative_to(layout.center) and ".." not in path.parts
                     for path in (layout.publication, layout.ci, layout.manifest, layout.h1_control,
                                  layout.h1_card, layout.h1_probe, layout.h1_cleanup))
             and isinstance(layout.ipc_root, Path) and layout.ipc_root.is_absolute()
             and _digests(layout.private_site_sha256, layout.sol_sha256, layout.muse_sha256)
             and type(layout.h2_directory_identity) is tuple and len(layout.h2_directory_identity) == 2
             and _uint(layout.h2_directory_identity[0]) and _uint(layout.h2_directory_identity[1], 1),
             "H2_REVIEWED_LAYOUT_REQUIRED")


def _check_command(command):
    _require(type(command) is _Command and _hex(command.executable_sha256)
             and type(command.argv) is tuple and command.argv
             and all(type(arg) is str and "\0" not in arg for arg in command.argv)
             and os.path.isabs(command.argv[0]) and type(command.fds) is tuple, "H2_ARGV_FD_PLAN_INVALID")
    numbers = set()
    for row in command.fds:
        _require(type(row) is tuple and len(row) == 3, "H2_ARGV_FD_PLAN_INVALID")
        fd, role, digest = row
        _require(_uint(fd) and fd not in numbers and type(role) is str and bool(role) and _hex(digest),
                 "H2_ARGV_FD_PLAN_INVALID")
        numbers.add(fd)
    _require({0, 1, 2} <= numbers, "H2_ARGV_FD_PLAN_INVALID")


def _role_fds(command, role):
    return tuple(number for number, name, _ in command.fds if name == role)


def _check_invocation(execution, receiver_argv, browser_argv):
    invocation = execution.invocation
    _require(type(invocation) is _Invocation and type(invocation.cwd) is str
             and os.path.isabs(invocation.cwd), "H2_INVOCATION_BINDING_CHANGED")
    for command in (invocation.operator, invocation.receiver, invocation.browser,
                    invocation.driver, invocation.chromium):
        _check_command(command)
    _require(_role_fds(invocation.operator, "writer") == (execution.writer.inherited_fd,),
             "H2_WRITER_FD_BINDING_CHANGED")
    for command, template in ((invocation.receiver, receiver_argv), (invocation.browser, browser_argv)):
        info = _role_fds(command, "bwrap-info")
        block = _role_fds(command, "bwrap-block")
        _require(type(template) is tuple and template and template[0] == "/usr/bin/bwrap"
                 and len(info) == len(block) == 1 and min(*info, *block) > 2 and info != block
                 and _role_fds(command, "stdin") == (0,)
                 and tuple(fd for fd, _, _ in command.fds if fd > 2) == info + block
                 and command.argv.count("--info-fd") == command.argv.count("--block-fd") == 1
                 and command.argv == (template[0], "--info-fd", str(info[0]),
                                      "--block-fd", str(block[0]), *template[1:]),
                 "H2_INVOCATION_BINDING_CHANGED")


def _absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise _Held("H2_CONFLICTING_ATTEMPT_EVIDENCE")


def _file_identity(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns


def _read_fd(fd):
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "H2_EVIDENCE_FILE_TYPE")
        data = stream.read(_LIMIT + 1)
        identity = _file_identity(info)
        _require(len(data) <= _LIMIT and identity == _file_identity(os.fstat(stream.fileno())),
                 "H2_EVIDENCE_FILE_CHANGED")
        return identity, data


def _file_bytes(path, digest):
    try:
        _require(path.resolve(strict=True) == path, "H2_EVIDENCE_PATH_CHANGED")
        identity, data = _read_fd(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW))
        _require(identity == _file_identity(path.lstat()) and sha256(data).hexdigest() == digest,
                 "H2_EVIDENCE_FILE_CHANGED")
    except OSError:
        raise _Held("H2_EXACT_EVIDENCE_FILE_UNAVAILABLE") from None
    return data


def _json_row(data):
    def unique(pairs):
        row = dict(pairs)
        _require(len(row) == len(pairs), "H2_EVIDENCE_JSON_INVALID")
        return row

    try:
        row = json.loads(data, object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError):
        raise _Held("H2_EVIDENCE_JSON_INVALID") from None
    _require(type(row) is dict, "H2_EVIDENCE_JSON_INVALID")
    return row


def _check_release_files(layout, release):
    publication = _json_row(_file_bytes(layout.publication, release.publication_sha256))
    ci = _json_row(_file_bytes(layout.ci, release.ci_sha256))
    _file_bytes(layout.manifest, release.manifest_sha256)
    pr, commit = publication.get("pr"), publication.get("commit")
    _require(publication.get("match") is True and type(pr) is dict and type(commit) is dict
             and pr.get("head") == _PR_BRANCH and pr.get("base") == "main" and pr.get("state") == "open"
             and pr.get("draft") is True and pr.get("head_sha") == commit.get("sha") == release.head and commit.get("tree") == release.tree
             and _hex(ci.get("parent"), 40) and commit.get("parents") == [ci["parent"]],
             "H2_PUBLICATION_RECORD_MISMATCH")
    checks = ci.get("required")
    passed, total = ci.get("required_passed"), ci.get("required_total")
    _require(ci.get("repository") == _REPOSITORY and ci.get("pr") == 95 and ci.get("result") == "SUCCESS"
             and ci.get("draft") is True and ci.get("head") == release.head and ci.get("tree") == release.tree
             and type(checks) is list and _uint(passed, 1) and _uint(total, 1)
             and passed == total == len(checks) == len(_REQUIRED_CI)
             and all(type(check) is dict and type(check.get("workflowName")) is str
                     and type(check.get("name")) is str and check.get("status") == "COMPLETED"
                     and check.get("conclusion") == "SUCCESS" for check in checks)
             and {(check["workflowName"], check["name"]) for check in checks} == _REQUIRED_CI,
             "H2_REQUIRED_CI_MISMATCH")


def _historical_cleanup(layout, evidence, cleanup, transfer):
    """Cross-check historical references. Native authentication remains separate."""
    origin = layout.h1_control
    _check_release_files(replace(layout, publication=origin / "github-readback.json",
                                 ci=origin / "ci-final.json", manifest=origin / "MANIFEST.sha256"),
                         evidence.release)
    original = layout.center / "LIVE44-H2-NATIVE-EXECUTION-FINAL.run/control/H1-OWNER-ADOPTION.json"
    adoption = _json_row(_file_bytes(original, transfer.prior_adoption_sha256))
    refs = adoption.get("evidence_sha256", {})
    sol = cleanup.get("independent_host_cleanup_source", {})
    row = cleanup.get("h1", {})
    reviews = adoption.get("reviews", {})
    _require(adoption.get("schema") == "live44.h1-owner-adoption.report.v1"
             and adoption.get("adoption") == "OWNER_ACCEPTED_H1_HOST_PASS"
             and adoption.get("h1_replayed") is False
             and adoption.get("head") == evidence.release.head and adoption.get("tree") == evidence.release.tree
             and cleanup.get("release", {}).get("head") == evidence.release.head
             and cleanup.get("release", {}).get("tree") == evidence.release.tree
             and refs.get("readback") == evidence.cleanup_sha256
             and row.get("status") == "H1_HOST_PASS" and row.get("route") == "XFCE_OPERATOR"
             and row.get("slot_consumed") is True and row.get("approval_id") == evidence.attempt_id
             and row.get("approval_text_sha256") == evidence.approval_text_sha256
             and row.get("probe_sha256") == evidence.probe_sha256 and row.get("card_sha256") == evidence.card_sha256
             and all(refs.get(name) == row.get(name + "_sha256") == getattr(evidence, name + "_sha256")
                     for name in ("result", "port", "attempt"))
             and sol.get("role") == "SOL" and layout.sol_sha256 == evidence.cleanup_observer_sha256
             and type(sol.get("review")) is str and sol.get("review") == reviews["SOL"]["url"]
             and sol.get("body_sha256") == reviews["SOL"]["body_sha256"]
             and _digests(sol.get("body_sha256"), reviews["MUSE"]["body_sha256"])
             and reviews["MUSE"]["body_sha256"] != sol.get("body_sha256")
             and sol.get("observations_reported") == ["probe process exited", "no probe listener",
                                                     "protected ports preserved", "writer free"],
             "H2_H1_HISTORICAL_READBACK_UNVERIFIED")


def _check_h1_files(layout, evidence, transfer=None):
    control = layout.h1_control
    for directory in dict.fromkeys((control, *(layout.center / name for name in _H1_HISTORY))):
        _private_directory(directory)
        for name in _H1_ARTIFACTS:
            if directory == control and name in (_H1_MARKER, _H1_RESULT, _H1_PORT):
                continue
            _absent(directory / name)
    _file_bytes(layout.h1_probe, evidence.probe_sha256)
    _file_bytes(layout.h1_card, evidence.card_sha256)
    marker = _json_row(_file_bytes(control / _H1_MARKER, evidence.attempt_sha256))
    result = _json_row(_file_bytes(control / _H1_RESULT, evidence.result_sha256))
    port = _json_row(_file_bytes(control / _H1_PORT, evidence.port_sha256))
    cleanup = _json_row(_file_bytes(layout.h1_cleanup, evidence.cleanup_sha256))
    release = evidence.release
    if (marker.get("status") is not None or marker.get("finished_utc") is not None
            or result.get("status") != "H1_HOST_PASS" or "first_failure" not in result
            or result["first_failure"] is not None or type(result.get("finished_utc")) is not str):
        raise _Held("H2_H1_HOST_PASS_REQUIRED")
    for key, value in (("head", release.head), ("tree", release.tree),
                       ("publication_readback_sha256", release.publication_sha256),
                       ("ci_readback_sha256", release.ci_sha256), ("mission_sha256", evidence.card_sha256),
                       ("probe_sha256", evidence.probe_sha256), ("approval_id", evidence.attempt_id),
                       ("approval_text_sha256", evidence.approval_text_sha256)):
        _require(marker.get(key) == result.get(key) == value, "H2_H1_EVIDENCE_BINDING_CHANGED")
    context = marker.get("context")
    host = evidence.host
    _require(type(context) is dict and context == result.get("context")
             and context.get("boot_id") == host.boot_id and context.get("uid") == host.uid
             and context.get("gid") == host.gid and _uint(context.get("pid"), 2)
             and _uint(context.get("start_ticks"), 1), "H2_H1_HOST_CONTEXT_CHANGED")
    phases = result.get("phases")
    _require(type(phases) is list and all(type(row) is dict and "errno" in row
                                        and row["errno"] is None and "error" not in row for row in phases)
             and tuple(row.get("phase") for row in phases) == _H1_PHASES
             and result.get("received_bytes") == len(b"AIOA-H1-LOOPBACK-V1"), "H2_H1_RESULT_INCOMPLETE")
    protected = result.get("protected_listeners_after")
    port_number = port.get("ephemeral_port")
    _require(port.get("approval_id") == evidence.attempt_id and port.get("pid") == context["pid"]
             and port.get("address") == "127.0.0.1" and _uint(port_number, 1)
             and port_number <= 65535 and port_number == result.get("ephemeral_port")
             and result.get("ephemeral_listeners_after") == 0
             and type(protected) is dict and set(protected) == {"40917", "40920", "40921"}
             and all(_uint(count) for count in protected.values())
             and result.get("protected_listeners_before") == protected,
             "H2_H1_RESULT_INCOMPLETE")
    if transfer is not None:
        try:
            _historical_cleanup(layout, evidence, cleanup, transfer)
        except (KeyError, AttributeError, TypeError):
            raise _Held("H2_H1_HISTORICAL_READBACK_UNVERIFIED") from None
        return
    _require(cleanup.get("attempt_sha256") == evidence.attempt_sha256
             and cleanup.get("result_sha256") == evidence.result_sha256
             and cleanup.get("observer_sha256") == evidence.cleanup_observer_sha256
             and cleanup.get("boot_id") == host.boot_id and cleanup.get("pid") == context["pid"]
             and cleanup.get("start_ticks") == context["start_ticks"]
             and all(cleanup.get(field) is True for field in (
                 "process_gone", "loopback_closed", "protected_ports_match", "writer_released",
             )), "H2_H1_INDEPENDENT_CLEANUP_REQUIRED")


def _h1_review_subject(evidence, transfer):
    if transfer is None:
        return _binding_hash(evidence)
    return sha256(_json_bytes(["live44.h1.transfer.v1", asdict(evidence), asdict(transfer)])).hexdigest()


def _validate(readback, root, component_sha256, receiver_argv, browser_argv, now):
    """Read-only binding validation. Even a valid fixture cannot produce a start token."""
    layout, execution, h1, approval = readback.layout, readback.execution, readback.h1, readback.approval
    release, host, writer = execution.release, execution.host, execution.writer
    _require(type(release) is _Release and _hex(release.head, 40) and _hex(release.tree, 40)
             and _digests(release.publication_sha256, release.ci_sha256, release.manifest_sha256),
             "H2_PUBLISHED_RELEASE_REQUIRED")
    _require(type(host) is _HostContext and _digests(host.host_sha256, host.policy_sha256)
             and type(host.boot_id) is str and _UUID.fullmatch(host.boot_id)
             and _uint(host.uid, 1) and _uint(host.gid), "H2_HOST_CONTEXT_REQUIRED")
    _require(type(writer) is _Writer and _uint(writer.pid, 2) and _uint(writer.start_ticks, 1)
             and _uint(writer.device) and _uint(writer.inode, 1) and _uint(writer.owner_fd, 3)
             and _uint(writer.inherited_fd, 3) and _hex(writer.lease_sha256), "H2_WRITER_BINDING_INVALID")
    _require(_digests(execution.owner_sha256, execution.session_sha256, execution.context_sha256,
                      execution.component_sha256) and _uint(execution.pid, 2) and _uint(execution.start_ticks, 1)
             and execution.component_sha256 == component_sha256 and execution.cases_sha256 == CASES_SHA256
             and execution.fixture_sha256 == FIXTURE_SHA256, "H2_SOURCE_BINDING_CHANGED")
    _check_invocation(execution, receiver_argv, browser_argv)
    _require(str(root) == execution.invocation.cwd, "H2_SOURCE_ROOT_CHANGED")
    _check_layout(layout)
    evidence = h1.evidence
    transfer = h1.transfer
    # No implicit conversion, missing receipt or fallback from v1.
    v2 = type(evidence) is _XfceHistory
    _require(type(evidence) is _H1Evidence or (v2 and type(transfer) is _H1Transfer),
             "H2_H1_EVIDENCE_TYPE")
    if v2:
        from ._h2_xfce import installed_proof
        subject = installed_proof(readback, now)
        separate = evidence.xfce_proof_sha256
    else:
        subject = _h1_review_subject(evidence, transfer)
        separate = evidence.native_approval_sha256
    _require(type(evidence.release) is _Release and evidence.host == host
             and ((transfer is None and evidence.release == release)
                  or (type(transfer) is _H1Transfer and transfer.target == release
                      and transfer.scope == "H1_QUALIFICATION_ONLY_NO_REPLAY"
                      and _hex(transfer.prior_adoption_sha256) and _hex(evidence.release.head, 40)
                      and _hex(evidence.release.tree, 40) and evidence.release.head != release.head
                      and _digests(evidence.release.publication_sha256, evidence.release.ci_sha256,
                                   evidence.release.manifest_sha256)))
             and type(evidence.attempt_id) is str and _UUID.fullmatch(evidence.attempt_id)
             and _digests(evidence.probe_sha256, evidence.card_sha256, evidence.approval_text_sha256,
                          separate, evidence.attempt_sha256, evidence.result_sha256,
                          evidence.port_sha256, evidence.cleanup_sha256, evidence.cleanup_observer_sha256),
             "H2_H1_EXACT_RELEASE_REQUIRED")
    owner_choice = "ADOPTED_H1_HOST_PASS" if transfer is None else "ADOPTED_H1_FOR_EXACT_TARGET_ONLY"
    review_choice = "EXACT_PASS" if transfer is None else "EXACT_TRANSFER_PASS"
    _require(h1.owner_sha256 == execution.owner_sha256 and h1.decision == owner_choice
             and _hex(h1.decision_sha256) and _window(h1.issued_ns, h1.expires_ns, now)
             and len({layout.sol_sha256, layout.muse_sha256, h1.owner_sha256}) == 3
             and evidence.cleanup_observer_sha256 != h1.owner_sha256, "H2_H1_OWNER_ADOPTION_REQUIRED")
    evidence_sha256 = subject
    for review, reviewer in ((h1.sol, layout.sol_sha256), (h1.muse, layout.muse_sha256)):
        _require(type(review) is _Review and review.reviewer_sha256 == reviewer
                 and review.evidence_sha256 == evidence_sha256 and _hex(review.decision_sha256)
                 and review.decision == review_choice and _uint(review.expires_ns, 1) and now < review.expires_ns,
                 "H2_H1_EXACT_REVIEW_REQUIRED")
    _require(h1.sol.decision_sha256 != h1.muse.decision_sha256, "H2_H1_EXACT_REVIEW_REQUIRED")
    if transfer is not None:
        _require(len({transfer.prior_adoption_sha256, h1.sol.decision_sha256, h1.muse.decision_sha256,
                      h1.decision_sha256, approval.receipt_sha256, separate,
                      evidence.approval_text_sha256}) == 7, "H2_H1_DECISIONS_NOT_SEPARATE")
    _require(type(approval.execution) is _Execution and _binding_hash(approval.execution) == _binding_hash(execution)
             and approval.layout_sha256 == _binding_hash(layout) and approval.h1_adoption_sha256 == _binding_hash(h1)
             and _hex(approval.receipt_sha256) and approval.receipt_sha256 not in (
                 h1.decision_sha256, separate, evidence.approval_text_sha256,
             ) and _hex(approval.attempt_id, 32) and approval.attempt_id != evidence.attempt_id.replace("-", "")
             and approval.decision == "AUTHORIZE_ONCE" and approval.scope == _SCOPE
             and approval.write_close_mode in (ENGINE, TRANSPORT)
             and _window(approval.issued_ns, approval.expires_ns, now), "H2_EXACT_NATIVE_APPROVAL_REQUIRED")
    caps = (approval.uses, approval.chromium, approval.writers, approval.gets, approval.active_ns,
            approval.total_ns, approval.retries, approval.fallbacks, approval.usd)
    _require(all(type(cap) is int for cap in caps) and caps == (1, 1, 1, 3, ACTIVE_NS, CLEANUP_NS, 0, 0, 0),
             "H2_APPROVED_SCOPE_CHANGED")
    _check_release_files(layout, release)
    _check_h1_files(layout, evidence, transfer)


def _check_flock(rows, device, inode, pid):
    key = f"{os.major(device):02x}:{os.minor(device):02x}:{inode}"
    entries = [row for row in map(str.split, rows) if key in row]
    _require(len(entries) == 1 and entries[0][1:] == ["FLOCK", "ADVISORY", "WRITE", str(pid), key, "0", "EOF"],
             "H2_EXCLUSIVE_WRITER_LEASE_LOST")


def _under_writer(pid, writer):
    for _ in range(32):
        if pid == writer:
            return True
        if pid <= 1:
            break
        proc_stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        pid = int(proc_stat.rsplit(")", 1)[1].split()[1])
    return False


class _WriterLease:
    """Observe the existing flock and its inherited open description without duplicating it."""

    def __init__(self, center, execution, stack):
        self.path = center / "writer.lock"
        self.execution = execution
        _require(hasattr(os, "pidfd_open"), "H2_WRITER_PIDFD_UNAVAILABLE")
        try:
            self.pin = _Pin(execution.writer.pid)
        except OSError:
            raise _Held("H2_WRITER_PIDFD_UNAVAILABLE") from None
        stack.callback(self.pin.close)

    def check(self):
        execution = self.execution
        writer, host = execution.writer, execution.host
        self.pin.check()
        invocation = _identity(os.getpid())
        _require((invocation.pid, invocation.start_ticks) == (execution.pid, execution.start_ticks)
                 and os.getresuid() == (host.uid,) * 3 and os.getresgid() == (host.gid,) * 3
                 and self.pin.identity.start_ticks == writer.start_ticks
                 and _BOOT_ID.read_text(encoding="ascii").strip() == host.boot_id
                 and _under_writer(invocation.pid, writer.pid),
                 "H2_WRITER_OR_INVOCATION_IDENTITY_CHANGED")
        _require(Path.cwd() == Path(execution.invocation.cwd)
                 and Path("/proc/self/cmdline").read_bytes() == b"\0".join(
                     os.fsencode(arg) for arg in execution.invocation.operator.argv) + b"\0",
                 "H2_OPERATOR_INVOCATION_CHANGED")
        info = self.path.lstat()
        _require(self.path.resolve(strict=True) == self.path and stat.S_ISREG(info.st_mode)
                 and (info.st_dev, info.st_ino) == (writer.device, writer.inode), "H2_WRITER_INODE_CHANGED")
        for proc, fd in ((Path(f"/proc/{writer.pid}"), writer.owner_fd), (Path("/proc/self"), writer.inherited_fd)):
            descriptor = (proc / "fd" / str(fd)).stat()
            _require((descriptor.st_dev, descriptor.st_ino) == (writer.device, writer.inode),
                     "H2_WRITER_DESCRIPTOR_CHANGED")
            lines = (proc / "fdinfo" / str(fd)).read_text(encoding="ascii").splitlines()
            _check_flock((line.removeprefix("lock:") for line in lines if line.startswith("lock:")),
                         writer.device, writer.inode, writer.pid)
        _check_flock(Path("/proc/locks").read_text(encoding="ascii").splitlines(),
                     writer.device, writer.inode, writer.pid)
        self.pin.check()


class _AttemptSlot:
    """Check the canonical slot read-only, then durably consume it at most once."""

    def __init__(self, center, expected_directory, stack):
        self.path = center / _H2_MARKER
        _private_directory(self.path.parent)
        self.directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, self.directory)
        self.expected_directory = expected_directory
        self._attempted = False
        self._claimed = None

    def check(self):
        _private_directory(self.path.parent)
        for info in (self.path.parent.lstat(), os.fstat(self.directory)):
            _require((info.st_dev, info.st_ino) == self.expected_directory, "H2_MARKER_DIRECTORY_CHANGED")
        for name in _H2_HISTORY:
            _absent(self.path.parent / name)
        if self._claimed is None:
            _require(not self._attempted, "H2_ATTEMPT_CLAIM_UNKNOWN")
            _absent(self.path)
            return
        kwargs = {"dir_fd": self.directory}
        try:
            info = os.stat(self.path.name, follow_symlinks=False, **kwargs)
            identity, data = _read_fd(os.open(self.path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, **kwargs))
        except OSError:
            raise _Held("H2_OWN_CONSUMED_MARKER_LOST") from None
        _require((identity, data) == self._claimed and _file_identity(info) == identity
                 and _file_identity(self.path.lstat()) == identity, "H2_OWN_CONSUMED_MARKER_CHANGED")

    def claim(self, authorization, grant_sha256, started_ns, execution):
        _require(not self._attempted, "H2_ATTEMPT_CONSUMED")
        self.check()
        self._attempted = True
        data = canonical_json_bytes({
            "schema": "live44-h2-attempt-v2", "authorization": authorization, "grant_sha256": grant_sha256,
            "started_monotonic_ns": started_ns, "boot_id": execution.host.boot_id,
            "uid": execution.host.uid, "pid": execution.pid, "start_ticks": execution.start_ticks,
        }) + b"\n"
        try:
            fd = os.open(self.path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=self.directory)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                identity = _file_identity(os.fstat(stream.fileno()))
            os.fsync(self.directory)
        except FileExistsError:
            raise _Held("H2_CONFLICTING_ATTEMPT_EVIDENCE") from None
        except OSError:
            raise _Held("H2_ATTEMPT_CLAIM_UNKNOWN") from None
        self._claimed = (identity, data)
        self.check()


def _require_effect_boundary(entry=None):
    from ._h2_authority import _InstalledAuthority
    authority = getattr(entry, "_authority", None)
    _require(type(entry) is _HostBinding and type(authority) is _InstalledAuthority,
             "H2_REVIEWED_EXECUTION_AND_OBSERVATION_UNAVAILABLE")
    return authority


class _HostBinding:
    """Production composition. It only opens the installed native authority path."""

    def __init__(self, root, component_seal, stack: ExitStack, *, opening=None):
        self._authority = _native_authority(stack, opening)
        self._initial = _read(self._authority)
        self._root, self._component_seal = root, component_seal
        layout = self._initial.layout
        _check_layout(layout)
        self.ipc_root = layout.ipc_root
        self.private_site_sha256 = layout.private_site_sha256
        self._stack = stack
        self._argv = None

    def bind_invocation(self, receiver, browser) -> _AuthorizedStart:
        _require(self._argv is None, "H2_INVOCATION_ALREADY_BOUND")
        self._argv = (receiver, browser)
        self._validate_current()
        layout = self._initial.layout
        self._writer = _WriterLease(layout.center, self._initial.execution, self._stack)
        self._slot = _AttemptSlot(layout.center, layout.h2_directory_identity, self._stack)
        return self.authorize()

    def _validate_current(self):
        current = _read(self._authority)
        _require(current == self._initial, "H2_NATIVE_AUTHORITY_OR_CONTEXT_CHANGED")
        _validate(current, self._root, self._component_seal(self._root), *self._argv, time.monotonic_ns())
        return current

    def authorize(self) -> _AuthorizedStart:
        self._writer.check()
        self._slot.check()
        current = self._validate_current()
        self._slot.check()
        self._writer.check()
        return _authorization(current)

    def claim_attempt(self, authorization, digest, started_ns):
        self.require_effect_boundary()
        _require(self.authorize() == authorization and canonical_sha256(authorization) == digest,
                 "H2_AUTHORIZATION_CHANGED")
        self._authority._active()
        self._slot.claim(authorization, digest, started_ns, self._initial.execution)
        self._writer.check()
        self._authority.consume(digest, started_ns)

    def verify_namespace_launch(self, role, argv, inherited, stdin):
        """Check the command and pass_fds actually realized by the launcher."""
        _require(role in ("receiver", "browser"), "H2_NAMESPACE_ROLE_INVALID")
        command = getattr(self._initial.execution.invocation, role)
        info = _role_fds(command, "bwrap-info")
        block = _role_fds(command, "bwrap-block")
        planned = tuple(number for number, _, _ in command.fds if number > 2)
        _require(argv == command.argv and len(info) == len(block) == 1
                 and inherited == planned == info + block and _role_fds(command, "stdin") == (0,)
                 and argv[1:5] == ("--info-fd", str(info[0]), "--block-fd", str(block[0])),
                 "H2_REALIZED_NAMESPACE_PLAN_MISMATCH")
        pipes = set()
        for fd, mode in ((info[0], os.O_WRONLY), (block[0], os.O_RDONLY), (stdin, os.O_RDONLY)):
            _require(_uint(fd, 3), "H2_REALIZED_NAMESPACE_PIPE_INVALID")
            meta = os.fstat(fd)
            _require(stat.S_ISFIFO(meta.st_mode) and not os.get_inheritable(fd)
                     and (fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_NONBLOCK)) == mode
                     and (meta.st_dev, meta.st_ino) not in pipes, "H2_REALIZED_NAMESPACE_PIPE_INVALID")
            pipes.add((meta.st_dev, meta.st_ino))
        _file_bytes(Path(argv[0]), command.executable_sha256)

    def require_effect_boundary(self):
        _require_effect_boundary(self).prepare()

    def arm_bootstrap(self, grant):
        from ._h2_observation import _ObserverSession
        authority = _require_effect_boundary(self)
        _require(not hasattr(self, "_session"), "H2_KERNEL_ALREADY_ARMED")
        self._session = _ObserverSession(authority, grant)
        self._session.bootstrap()

    def offer_leaders(self, grant, rows, rights, seal):
        _require_effect_boundary(self)
        _require(hasattr(self, "_session") and self._session.grant is grant, "H2_BOOTSTRAP_REQUIRED")
        self._session.offer_leaders(rows, rights, seal)

    def arm_observation(self, grant, pair_sha256):
        _require_effect_boundary(self)
        _require(hasattr(self, "_session") and self._session.grant is grant, "H2_BOOTSTRAP_REQUIRED")
        self._session.arm(pair_sha256)

    def before_chromium(self, grant, relay, receiver, browser_lifecycle, receiver_lifecycle):
        _require_effect_boundary(self)
        return self._session.before_chromium(grant, relay, receiver, browser_lifecycle, receiver_lifecycle)

    def observe(self, grant, topology, counts, receiver_sha256, case_id, phase, revoked):
        _require_effect_boundary(self)
        return self._session.observe(grant, topology, counts, receiver_sha256, case_id, phase, revoked)

    def read_closed_ingress(self, grant, topology, relay_fd, case_id, deadline_ns):
        _require_effect_boundary(self)
        return self._session.ingress(grant, topology, relay_fd, case_id, deadline_ns)

    def departure(self, grant, browser_lifecycle, receiver_lifecycle):
        _require_effect_boundary(self)
        return self._session.departure(grant, browser_lifecycle, receiver_lifecycle)


def _authorization(current):
    """Projection only. Call after complete admission and recheck all source receipts."""
    execution, h1, approval = current.execution, current.h1, current.approval
    release, evidence = execution.release, h1.evidence
    expires = min(approval.expires_ns, h1.expires_ns, h1.sol.expires_ns, h1.muse.expires_ns)
    _require(time.monotonic_ns() < expires, "H2_NATIVE_APPROVAL_EXPIRED")
    return _AuthorizedStart(
        release.head, release.tree, execution.component_sha256, execution.session_sha256,
        approval.attempt_id, approval.receipt_sha256, _binding_hash(execution.invocation),
        release.manifest_sha256, _binding_hash(execution),
        _AcceptedH1(release.head, release.tree, evidence.attempt_sha256, evidence.result_sha256,
                    evidence.cleanup_sha256, h1.sol.decision_sha256, h1.muse.decision_sha256, _binding_hash(h1)),
        expires, h1_observed_release=(evidence.release.head, evidence.release.tree),
        write_close_mode=approval.write_close_mode,
    )
