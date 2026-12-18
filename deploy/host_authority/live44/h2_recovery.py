"""Offline review. An abandoned H2 question can only be retired, never resumed.

Trusted directories are held under the existing supervisor's exclusive Publication
lock. No caller-supplied path, decision, callback, retry or effect in recovery.
"""
from contextlib import ExitStack
from dataclasses import asdict
import fcntl
import json
import os
import stat
import struct
import sys

from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _Offer, _nonzero
from runtime.host_authority_platform.host_state import Publication, _noreplace
from runtime.host_authority_platform.launch_contract import STATE, RUN
from runtime.host_authority_platform.linux import boot_id
from runtime.host_authority_platform.supervisor import _root_directory, _stamp
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require
from runtime.memory_patch.persistence._guardian_store import _require_supported_mount

_HISTORY = STATE / "h2-prompt-history"
_PENDING = "h2-pending.json"
_MAX = 1_048_576
_OPEN = os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
_LAYOUT = struct.Struct("@hhqqi4x")


def _lease(fd, kind, query=False):
    # Linux x86_64 struct flock. The minimal Python 3.11 build lacks the
    # constants. Values from asm-generic/fcntl.h on this ABI.
    require(sys.platform == "linux" and os.uname().machine == "x86_64"
            and _LAYOUT.size == 32 and struct.calcsize("P") == 8, "H2_OFD_ABI")
    op = getattr(fcntl, "F_OFD_GETLK", 36) if query else getattr(fcntl, "F_OFD_SETLK", 37)
    result = fcntl.fcntl(fd, op, _LAYOUT.pack(kind, os.SEEK_SET, 0, 0, 0))
    if query:
        require(_LAYOUT.unpack(result) == (fcntl.F_WRLCK, os.SEEK_SET, 0, 0, -1), "H2_PROMPT_NOT_LIVE")


def _attrs(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns]


def _snapshot(directory, name, fd, mode, owner):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == owner
            and stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= _MAX, "H2_PROMPT_FILE_INVALID")
    raw = os.pread(fd, _MAX + 1, 0)
    require(len(raw) == info.st_size and _stamp(info) == _stamp(os.fstat(fd))
            == _stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)), "H2_PROMPT_REPLACED")
    row = json.loads(raw.decode("ascii"))
    require(type(row) is dict and canonical_bytes(row) == raw, "H2_PROMPT_ENCODING")
    return row, info


def _read(directory, name, mode, owner):
    fd = os.open(name, os.O_RDONLY | _OPEN, dir_fd=directory)
    try:
        return _snapshot(directory, name, fd, mode, owner)
    finally:
        os.close(fd)


def check_live(directory, pending, owner=0):
    """Policy predicate only. An OFD lease is necessary and never sufficient."""
    fd = os.open(_PENDING, os.O_RDONLY | _OPEN, dir_fd=directory)
    try:
        row, info = _snapshot(directory, _PENDING, fd, 0o444, owner)
        require(canonical_bytes(row) == canonical_bytes(pending), "H2_PROMPT_REPLACED")
        _lease(fd, fcntl.F_RDLCK, query=True)
        return _stamp(info)
    finally:
        os.close(fd)


def _file(directory, name):
    return os.open(name, _OPEN | os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o400, dir_fd=directory)


def _write(fd, row, mode):
    raw = canonical_bytes(row)
    require(len(raw) <= _MAX and os.write(fd, raw) == len(raw), "H2_PROMPT_SHORT_WRITE")
    os.fchmod(fd, mode)
    os.fsync(fd)


def _durable(directory, name, row):
    fd = _file(directory, name)
    try:
        # Even a torn reservation must occupy the name. Never unlink it.
        os.fsync(directory)
        _write(fd, row, 0o400)
        os.fsync(directory)
        return _stamp(os.fstat(fd))
    finally:
        os.close(fd)


def _spent(offer, pending):
    require(type(offer) is _Offer and _nonzero(pending), "H2_PROMPT_REQUIRED")
    return {"schema": "aioa.h2.prompt-spent.v2", "attempt": offer.attempt,
            "offer": offer.digest(), "pending": pending, "boot": offer.boot}


def _remember(directory, offer, pending):
    value = _spent(offer, pending)
    name = offer.attempt + ".json"
    return name, value, _durable(directory, name, value)


def _pin(directory, info, history_info, marker):
    d = os.fstat(directory)
    return dict(schema="aioa.h2.pending-file.v1", directory=[d.st_dev, d.st_ino],
                inode=_attrs(info), marker_stamp=list(_stamp(history_info)), marker_sha256=digest(marker))


def _verified(directory, history, fd, offer, sha, name, owner):
    marker, old = _read(history, offer.attempt + ".json", 0o400, owner)
    pin, _ = _read(history, offer.attempt + ".pin", 0o400, owner)
    row, info = _snapshot(directory, name, fd, 0o444, owner)
    require(canonical_bytes(marker) == canonical_bytes(_spent(offer, sha))
            and digest(row) == sha and row.get("offer") == asdict(offer)
            and canonical_bytes(pin) == canonical_bytes(_pin(directory, info, old, marker)),
            "H2_PROMPT_REPLACED")
    return info


def _retire(directory, history, fd, offer, sha, name, owner):
    """Preserve the exact inode under a non-actionable name, never unlink unknown state."""
    before = _verified(directory, history, fd, offer, sha, name, owner)
    dest = ".h2-retired-" + offer.attempt
    require(_stamp(before) == _stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)),
            "H2_PROMPT_REPLACED")
    _noreplace(directory, name, dest)
    os.fsync(directory)
    _verified(directory, history, fd, offer, sha, dest, owner)


def _close_owned(directory, history, fd, offer, sha, owner):
    # Registered before the rename. If it never happened, the unexposed
    # staged file is retained as evidence. Never retry a rename.
    try:
        existing = os.stat(_PENDING, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    require(os.path.samestat(existing, os.fstat(fd)), "H2_PROMPT_REPLACED")
    _retire(directory, history, fd, offer, sha, _PENDING, owner)


def publish_once(stack, directory, history, offer, pending):
    """Under a protected supervisor lock. No display until both directories have synced."""
    owner = os.geteuid()
    sha = digest(pending)
    require(type(offer) is _Offer and pending.get("offer") == asdict(offer)
            and offer.boot == boot_id(), "H2_PROMPT_BINDING_CHANGED")
    reservation = _remember(history, offer, sha)
    staged = ".h2-stage-" + offer.attempt
    fd = _file(directory, staged)
    stack.callback(os.close, fd)
    _lease(fd, fcntl.F_WRLCK)
    _write(fd, pending, 0o444)
    os.fsync(directory)
    info = os.fstat(fd)
    marker, marker_info = _read(history, reservation[0], 0o400, owner)
    require(_stamp(marker_info) == reservation[2] and marker == reservation[1], "H2_RESERVATION_CHANGED")
    _durable(history, offer.attempt + ".pin", _pin(directory, info, marker_info, marker))
    _verified(directory, history, fd, offer, sha, staged, owner)
    stack.callback(_close_owned, directory, history, fd, offer, sha, owner)
    _noreplace(directory, staged, _PENDING)
    os.fsync(directory)
    info = _verified(directory, history, fd, offer, sha, _PENDING, owner)
    require(_stamp(info) == check_live(directory, pending, owner), "H2_PROMPT_LEASE_CHANGED")
    return reservation, _stamp(info)


def _recover(directory, history, offer, sha):
    """Retirement only. A missing, active, unbound or uncertain record stays held."""
    _spent(offer, sha)
    require(offer.boot == boot_id(), "H2_PROMPT_BOOT_CHANGED")
    fd = os.open(_PENDING, os.O_RDONLY | _OPEN, dir_fd=directory)
    try:
        _lease(fd, fcntl.F_RDLCK)  # Cannot acquire while the original writer is active.
        _retire(directory, history, fd, offer, sha, _PENDING, os.geteuid())
    finally:
        os.close(fd)
    return {"status":"HELD", "disposition":"ORPHAN_RETIRED", "replay":False, "authorized":False}


def reconcile_orphan(offer, pending_sha256):
    """Separate supervisor operation. Never invoked on startup or by the challenge."""
    require(os.getresuid() == os.getresgid() == (0,0,0), "H2_PROTECTED_BACKEND_REQUIRED")
    with ExitStack() as stack:
        pub = Publication()
        stack.callback(pub.close)
        history = _root_directory(_HISTORY)
        stack.callback(os.close, history)
        _require_supported_mount(history)
        require(stat.S_IMODE(os.fstat(history).st_mode) == 0o700 and
                not set(os.listdir(pub.directory)).intersection(("h2-active.json","h2-launch.json","h2-stop.json")),
                "H2_RECOVERY_BUSY")
        pub.check()
        result = _recover(pub.directory, history, offer, pending_sha256)
        pub.check()
        return result
