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

import json
import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

__all__ = ["ProfileLocked", "ProfileManager", "STATES"]

STATES = ("idle", "owner_login", "agent_active", "logged_out", "stopped")


class ProfileLocked(RuntimeError):
    """Another live process already owns this profile."""


@dataclass
class LockInfo:
    pid: int
    started_at: float
    owner: str = "sparkhat-browser"


class ProfileManager:
    def __init__(self, profile_dir: str | Path):
        self.profile_dir = Path(profile_dir).expanduser()
        self.profile_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock_path = self.profile_dir / "lock.json"
        self.status_path = self.profile_dir / "status.json"
        self.stop_path = self.profile_dir / "STOP"
        self.done_path = self.profile_dir / "DONE"
        self._locked = False

    # -- lock ---------------------------------------------------------
    def acquire_lock(self) -> LockInfo:
        """Atomically claim the profile. Raises ProfileLocked if a
        live owner already holds it; reclaims a stale lock."""
        if self._locked:
            return self._read_lock()
        while True:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                break
            except FileExistsError:
                info = self._read_lock()
                if info is not None and self._is_live(info):
                    raise ProfileLocked(
                        f"profile {self.profile_dir} is already in use "
                        f"by pid {info.pid} (started {info.started_at})"
                    )
                # Stale lock: the owner is gone — reclaim it.
                try:
                    self.lock_path.unlink()
                except FileNotFoundError:
                    pass
        info = LockInfo(pid=os.getpid(), started_at=time.time())
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(
                {"pid": info.pid, "started_at": info.started_at, "owner": info.owner},
                fh,
            )
        self._locked = True
        return info

    def release_lock(self) -> None:
        if not self._locked:
            return
        try:
            info = self._read_lock()
            if info is not None and info.pid == os.getpid():
                self.lock_path.unlink()
        except FileNotFoundError:
            pass
        self._locked = False

    def _read_lock(self) -> LockInfo | None:
        try:
            data = json.loads(self.lock_path.read_text(encoding="utf-8"))
            return LockInfo(pid=int(data["pid"]), started_at=float(data["started_at"]))
        except Exception:
            return None

    @staticmethod
    def _is_live(info: LockInfo) -> bool:
        try:
            os.kill(info.pid, 0)
            return True
        except (ProcessLookupError, PermissionError):
            return False
        except OSError:
            return False

    # -- status -------------------------------------------------------
    def write_status(self, state: str, url: str = "", extra: dict | None = None) -> dict:
        if state not in STATES:
            raise ValueError(f"unknown state {state!r}, expected one of {STATES}")
        status = {
            "state": state,
            "profile_dir": str(self.profile_dir),
            "pid": os.getpid(),
            "url": url,
            "updated_at": time.time(),
        }
        if extra:
            status.update(extra)
        self.status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")
        return status

    def read_status(self) -> dict | None:
        try:
            return json.loads(self.status_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    # -- STOP / DONE flags --------------------------------------------
    def request_stop(self) -> None:
        self.stop_path.touch(exist_ok=True)

    def stop_requested(self) -> bool:
        return self.stop_path.exists()

    def clear_stop(self) -> None:
        try:
            self.stop_path.unlink()
        except FileNotFoundError:
            pass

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

        ``pgrep -f`` alone would also match any shell / test runner
        whose command line merely *mentions* the profile path, so
        candidates are filtered by their executable: only
        ``chrome`` / ``headless_shell`` (and the crashpad handler)
        count."""
        try:
            out = subprocess.run(
                ["pgrep", "-f", str(self.profile_dir)],
                capture_output=True, text=True, timeout=10,
            ).stdout
        except Exception:
            return []
        pids = []
        for line in out.splitlines():
            line = line.strip()
            if not line.isdigit():
                continue
            pid = int(line)
            if pid == os.getpid():
                continue
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            name = os.path.basename(exe)
            if name in ("chrome", "headless_shell", "chrome_crashpad_handler"):
                pids.append(pid)
        return pids

    def kill_chromium(self, timeout: float = 5.0) -> list[int]:
        """SIGTERM, then SIGKILL, every Chromium process using this
        profile. Returns the pids that were signalled."""
        pids = self.find_chromium_pids()
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = [p for p in pids if self._pid_alive(p)]
            if not remaining:
                break
            time.sleep(0.2)
        for pid in pids:
            if self._pid_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
        return pids

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
