# Vendored verbatim from MUSE CONSULTATION 01 (aioa-sparkhat-muse-consultation-01,
# src/sparkhat_browser/profile.py). See runtime/browser_agent/sparkhat_browser/__init__.py.
"""Dedicated Chromium profile lifecycle.

One profile directory = one private Chromium user-data dir.
The profile directory holds, besides Chromium's own data:

* ``lock.json``   — held while a browser owns this profile; prevents a
  second concurrent launch (double-launch would corrupt the profile
  and could leak a session to a second window).
* ``status.json`` — machine-readable state: one of
  ``idle | owner_login | agent_active | logged_out | stopped``,
  plus the current URL, pid and timestamps.
* ``STOP``        — empty flag file; writing it asks a running
  session to stop cleanly at the next poll (the CLI ``stop``
  command writes it, then kills leftover processes).
* ``DONE``        — empty flag file created by the *owner* (or by
  the owner's automation) to signal "login finished".

A stale lock (pid no longer alive, and no Chromium process is
using the profile dir) is reclaimed; a live lock raises
:class:`ProfileLocked`.  Nothing here touches the user's repo or
the owner's computer — only the profile directory given to us.
"""
from __future__ import annotations

import fcntl
import json
import os
import select
import signal
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .session_urls import display_url

__all__ = ["ProfileLocked", "ProfileManager", "ProfileStopped", "STATES"]

STATES = ("idle", "owner_login", "resume_required", "agent_active", "logged_out", "stopped", "cleanup_unknown")


class ProfileLocked(RuntimeError):
    """Another live process already owns this profile."""


class ProfileStopped(RuntimeError):
    """The owner must explicitly resume this profile."""


@dataclass
class LockInfo:
    pid: int
    started_at: float
    owner: str = "sparkhat-browser"


class ProfileManager:
    def __init__(self, profile_dir: str | Path):
        self.profile_dir = Path(profile_dir).expanduser().absolute()
        if self.profile_dir.resolve() != self.profile_dir:
            raise ProfileLocked("OWNER_BROWSER_PROFILE_NOT_PRIVATE")
        self.profile_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock_path = self.profile_dir / "lock.json"
        self.guard_path = self.profile_dir / ".profile.guard"
        self.status_path = self.profile_dir / "status.json"
        self.stop_path = self.profile_dir / "STOP"
        self.done_path = self.profile_dir / "DONE"
        self._locked = False

    # -- lock ---------------------------------------------------------
    def acquire_lock(self) -> LockInfo:
        """Atomically claim the profile. Raises ProfileLocked if a
        live owner already holds it; reclaims a stale lock."""
        with self._guard():
            self.require_running()
            if self._locked:
                return self._read_lock()
            self._require_idle()
            self.lock_path.unlink(missing_ok=True)
            info = LockInfo(pid=os.getpid(), started_at=time.time())
            fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"pid": info.pid, "started_at": info.started_at, "owner": info.owner}, fh)
            self._locked = True
            return info

    @contextmanager
    def _guard(self):
        private = self.profile_dir.lstat()
        if not stat.S_ISDIR(private.st_mode) or private.st_uid != os.getuid() or private.st_mode & 0o077:
            raise ProfileLocked("OWNER_BROWSER_PROFILE_NOT_PRIVATE")
        fd = os.open(self.guard_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o077):
                raise ProfileLocked("OWNER_BROWSER_PROFILE_GUARD_DENIED")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _require_idle(self):
        if os.path.lexists(self.lock_path):
            info = self._read_lock()
            if info is None or self._is_live(info):
                raise ProfileLocked("OWNER_BROWSER_PROFILE_OWNED")
        if self.find_chromium_pids():
            raise ProfileLocked("OWNER_BROWSER_PROFILE_OWNED")

    def release_lock(self) -> None:
        if not self._locked:
            return
        with self._guard():
            info = self._read_lock()
            if info is not None and info.pid == os.getpid():
                self.lock_path.unlink(missing_ok=True)
            self._locked = False

    def _read_lock(self) -> LockInfo | None:
        try:
            fd = os.open(self.lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    return None
                data = json.loads(stream.read(1025))
            if type(data["pid"]) is not int or data["pid"] <= 1:
                return None
            return LockInfo(pid=data["pid"], started_at=float(data["started_at"]))
        except (OSError, ValueError, TypeError, KeyError):
            return None

    @staticmethod
    def _is_live(info: LockInfo) -> bool:
        try:
            os.kill(info.pid, 0)
            return True
        except ProcessLookupError:
            return False
        except OSError:
            return True

    # -- status -------------------------------------------------------
    def write_status(self, state: str, url: str = "", extra: dict | None = None) -> dict:
        if state not in STATES:
            raise ValueError(f"unknown state {state!r}, expected one of {STATES}")
        status = {
            "state": state,
            "profile_dir": str(self.profile_dir),
            "pid": os.getpid(),
            "url": display_url(url),
            "updated_at": time.time(),
        }
        if extra:
            status.update(extra)
        fd = os.open(self.status_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise ProfileLocked("OWNER_BROWSER_STATUS_UNSAFE")
            os.fchmod(stream.fileno(), 0o600)
            stream.truncate(0)
            json.dump(status, stream, indent=2)
        return status

    def read_status(self) -> dict | None:
        try:
            fd = os.open(self.status_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                    return None
                raw = stream.read(4097)
            value = json.loads(raw) if len(raw) <= 4096 else None
            if type(value) is not dict:
                return None
            if "url" in value:
                value["url"] = display_url(value["url"])
            return value
        except (OSError, ValueError, RecursionError):
            return None

    # -- STOP / DONE flags --------------------------------------------
    def request_stop(self) -> None:
        with self._guard():
            fd = os.open(self.stop_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            os.close(fd)

    def stop_requested(self) -> bool:
        return os.path.lexists(self.stop_path)

    def require_running(self) -> None:
        if self.stop_requested():
            raise ProfileStopped("OWNER_BROWSER_STOPPED")

    def authorize_resume(self) -> None:
        """Clear a previous STOP only at the explicit owner resume entry point."""
        with self._guard():
            self._require_idle()
            self.stop_path.unlink(missing_ok=True)

    def signal_done(self) -> None:
        """Owner-side signal: login finished. Created by the owner,
        never by the agent."""
        self.done_path.touch(exist_ok=True)

    def done_signalled(self) -> bool:
        return self.done_path.exists()

    def clear_done(self) -> None:
        try:
            self.done_path.unlink()
        except FileNotFoundError:
            pass

    # -- process cleanup ----------------------------------------------
    def find_chromium_pids(self) -> list[int]:
        """PIDs of *Chromium* processes using this profile dir.

        Match the exact profile flag and the executable of a process owned
        by the current operator.
        """
        return [int(entry.name) for entry in Path("/proc").iterdir()
                if entry.name.isdecimal() and self._owns_chromium(int(entry.name))]

    def _owns_chromium(self, pid):
        process = Path(f"/proc/{pid}")
        try:
            if process.stat().st_uid != os.getuid():
                return False
            exe = os.path.basename(os.readlink(process / "exe"))
            if exe not in ("chrome", "headless_shell", "chrome_crashpad_handler"):
                return False
            with (process / "cmdline").open("rb") as stream:
                raw = stream.read(16385)
            return (len(raw) <= 16384
                    and os.fsencode("--user-data-dir=" + str(self.profile_dir)) in raw.split(b"\0"))
        except OSError:
            return False

    def kill_chromium(self, timeout: float = 5.0) -> list[int]:
        """SIGTERM, then SIGKILL, every Chromium process using this
        profile. Returns the pids that were signalled."""
        handles = {}
        try:
            for pid in self.find_chromium_pids():
                try:
                    fd = os.pidfd_open(pid)
                except ProcessLookupError:
                    continue
                if not self._owns_chromium(pid):
                    os.close(fd)
                    continue
                handles[fd] = pid
                try:
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                except ProcessLookupError:
                    continue
            deadline = time.monotonic() + timeout
            for fd in handles:
                if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        continue
            return list(handles.values())
        finally:
            for fd in handles:
                os.close(fd)
