"""Unit tests for the vendored sparkhat_browser profile lifecycle — no browser.

Adapted from MUSE CONSULTATION 01 tests/test_profile.py (pytest) to
the repo's unittest discovery, with the import path changed to the
vendored location. No behaviour change.
"""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from runtime.browser_agent.sparkhat_browser.profile import ProfileLocked, ProfileManager, ProfileStopped


class ProfileTests(unittest.TestCase):
    def test_lock_prevents_second_acquire(self):
        with tempfile.TemporaryDirectory() as folder:
            mgr1 = ProfileManager(Path(folder) / "profile")
            mgr1.acquire_lock()
            mgr2 = ProfileManager(Path(folder) / "profile")
            with self.assertRaises(ProfileLocked):
                mgr2.acquire_lock()
            mgr1.release_lock()
            # After release, a new manager can acquire.
            mgr2.acquire_lock()
            mgr2.release_lock()

    def test_stale_lock_is_reclaimed(self):
        with tempfile.TemporaryDirectory() as folder:
            profile = Path(folder) / "profile"
            profile.mkdir(mode=0o700)
            # Fake a lock owned by a pid that does not exist.
            (profile / "lock.json").write_text(json.dumps({"pid": 999999, "started_at": time.time()}))
            mgr = ProfileManager(profile)
            info = mgr.acquire_lock()
            self.assertEqual(os.getpid(), info.pid)
            mgr.release_lock()

    def test_status_roundtrip(self):
        with tempfile.TemporaryDirectory() as folder:
            mgr = ProfileManager(Path(folder) / "profile")
            written = mgr.write_status("owner_login", url="http://127.0.0.1:1/login")
            self.assertEqual("owner_login", written["state"])
            self.assertEqual("http://127.0.0.1:1/login", mgr.read_status()["url"])
            with self.assertRaises(ValueError):
                mgr.write_status("not-a-state")

    def test_stop_and_done_flags(self):
        with tempfile.TemporaryDirectory() as folder:
            mgr = ProfileManager(Path(folder) / "profile")
            self.assertFalse(mgr.stop_requested())
            mgr.request_stop()
            self.assertTrue(mgr.stop_requested())
            mgr.authorize_resume()
            self.assertFalse(mgr.stop_requested())
            self.assertFalse(mgr.done_signalled())
            mgr.signal_done()
            self.assertTrue(mgr.done_signalled())

    def test_stop_cannot_be_cleared_while_profile_is_owned(self):
        with tempfile.TemporaryDirectory() as folder:
            owner = ProfileManager(Path(folder) / "profile")
            other = ProfileManager(owner.profile_dir)
            owner.acquire_lock()
            other.request_stop()
            with self.assertRaises(ProfileLocked):
                other.authorize_resume()
            with self.assertRaises(ProfileStopped):
                other.acquire_lock()
            owner.release_lock()
            other.authorize_resume()
            other.request_stop()
            with self.assertRaises(ProfileStopped):
                other.acquire_lock()
            other.authorize_resume()
            other.acquire_lock()
            other.release_lock()

    def test_no_chromium_pids_for_fresh_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            mgr = ProfileManager(Path(folder) / "profile")
            self.assertEqual([], mgr.find_chromium_pids())


if __name__ == "__main__":
    unittest.main()
