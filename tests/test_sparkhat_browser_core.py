"""Unit tests for the Core adapter (core.py) and the system egress
layer (egress.py) of the vendored sparkhat_browser package.

No Playwright, no browser, no network: consent records, the
owner-owned allowlist file, and egress wiring are all stdlib-only.
Browser construction is exercised only through the constructor's
root/egress guards, with ``os.geteuid`` patched where a session
object is needed (this VM runs as root; the production guard
refuses root, and that refusal is itself tested here).
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runtime.browser_agent.sparkhat_browser.allowlist import Allowlist
from runtime.browser_agent.sparkhat_browser.core import (
    OWNER_ALLOWLIST_REQUIRED,
    OWNER_BROWSER_ROOT_REQUIRED,
    OWNER_CONSENT_REQUIRED,
    OwnerBrowserSession,
    load_owner_allowlist,
    read_owner_consent,
    require_non_root,
    write_owner_consent,
)
from runtime.browser_agent.sparkhat_browser.egress import (
    EGRESS_PROXY_INVALID,
    SYSTEM_EGRESS_REQUIRED,
    EgressConfig,
    allowlist_needs_system_egress,
    chromium_flags,
)
from runtime.browser_agent.sparkhat_browser.profile import ProfileManager


class _NonRootSession(unittest.TestCase):
    """Base class: OwnerBrowserSession needs a non-root euid."""

    def setUp(self):
        self._euid = patch("os.geteuid", return_value=1000)
        self._euid.start()
        self.addCleanup(self._euid.stop)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.profile_dir = Path(self._tmp.name) / "profile"

    def _session(self, allowlist=None, **kwargs):
        return OwnerBrowserSession(
            profile_dir=self.profile_dir,
            allowlist=allowlist or Allowlist.from_strings(["127.0.0.1"]),
            **kwargs,
        )


class RequireNonRootTests(unittest.TestCase):
    def test_root_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, OWNER_BROWSER_ROOT_REQUIRED):
            require_non_root(euid=0)

    def test_non_root_passes(self):
        require_non_root(euid=1000)  # no raise


class OwnerAllowlistTests(unittest.TestCase):
    def test_missing_file_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(RuntimeError, OWNER_ALLOWLIST_REQUIRED):
                load_owner_allowlist(Path(folder) / "allowlist.json")

    def test_group_writable_file_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "allowlist.json"
            path.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"]}))
            os.chmod(path, 0o664)
            with self.assertRaisesRegex(RuntimeError, OWNER_ALLOWLIST_REQUIRED):
                load_owner_allowlist(path)

    def test_owner_only_file_loads(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "allowlist.json"
            path.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"]}))
            os.chmod(path, 0o600)
            allowlist = load_owner_allowlist(path)
            self.assertTrue(allowlist.is_allowed("http://127.0.0.1/"))


class ConsentRecordTests(_NonRootSession):
    def test_consent_record_roundtrip_holds_no_credential(self):
        record = write_owner_consent(self.profile_dir, login_url="https://example.com/login")
        self.assertTrue(record["owner_initiated"])
        self.assertEqual("https://example.com/login", record["login_url"])
        raw = (self.profile_dir / "owner_consent.json").read_text(encoding="utf-8")
        self.assertNotIn("password", raw.lower())
        self.assertNotIn("cookie", raw.lower())
        self.assertEqual(record, read_owner_consent(self.profile_dir))

    def test_missing_or_malformed_consent_is_no_consent(self):
        self.assertIsNone(read_owner_consent(self.profile_dir))
        self.profile_dir.mkdir(parents=True)
        (self.profile_dir / "owner_consent.json").write_text("not json")
        self.assertIsNone(read_owner_consent(self.profile_dir))
        (self.profile_dir / "owner_consent.json").write_text('{"owner_initiated": false}')
        self.assertIsNone(read_owner_consent(self.profile_dir))


class AgentReadyTests(_NonRootSession):
    def _activate_profile(self):
        """Fake the browser side: a running browser whose profile
        reports agent_active. The session object itself is real."""
        session = self._session()
        session._browser = _StubBrowser(self.profile_dir)
        session._browser.profile.write_status("agent_active", url="http://127.0.0.1/app")
        return session

    def test_cookie_url_or_done_alone_never_grant_consent(self):
        # The profile says agent_active (as if a cookie / URL / DONE
        # was observed) and a browser is running — but the owner
        # never started a session, so no consent exists.
        session = self._activate_profile()
        session._browser.profile.signal_done()
        self.assertIsNone(read_owner_consent(self.profile_dir))
        self.assertFalse(session.agent_ready())
        with self.assertRaisesRegex(RuntimeError, OWNER_CONSENT_REQUIRED):
            session.require_agent_ready()
        with self.assertRaisesRegex(RuntimeError, OWNER_CONSENT_REQUIRED):
            session.goto("http://127.0.0.1/app")
        write_owner_consent(self.profile_dir, login_url="http://127.0.0.1/login")
        self.assertFalse(session.agent_ready())

    def test_explicit_consent_plus_active_state_grants_readiness(self):
        session = self._activate_profile()
        session._consent = write_owner_consent(self.profile_dir, login_url="http://127.0.0.1/login")
        self.assertTrue(session.agent_ready())

    def test_stop_request_revokes_readiness(self):
        session = self._activate_profile()
        session._consent = write_owner_consent(self.profile_dir, login_url="http://127.0.0.1/login")
        self.assertTrue(session.agent_ready())
        session._browser.profile.request_stop()
        self.assertFalse(session.agent_ready())

    def test_stop_removes_the_consent_record(self):
        session = self._activate_profile()
        session._consent = write_owner_consent(self.profile_dir, login_url="http://127.0.0.1/login")
        session.stop()
        self.assertIsNone(read_owner_consent(self.profile_dir))
        self.assertFalse(session.agent_ready())


class _StubBrowser:
    """Minimal stand-in for SparkhatBrowser: only the profile and
    the running-state the adapter consults. No Playwright."""

    is_running = True

    def __init__(self, profile_dir):
        self.profile = ProfileManager(profile_dir)

    def stop(self):
        pass


class EgressTests(unittest.TestCase):
    def test_loopback_only_allowlist_needs_no_proxy(self):
        allowlist = Allowlist.from_strings(["127.0.0.1"])
        self.assertFalse(allowlist_needs_system_egress(allowlist))
        self.assertEqual([], chromium_flags(EgressConfig(), allowlist))

    def test_public_host_without_proxy_fails_closed(self):
        allowlist = Allowlist.from_strings(["example.com"])
        self.assertTrue(allowlist_needs_system_egress(allowlist))
        with self.assertRaisesRegex(ValueError, SYSTEM_EGRESS_REQUIRED):
            chromium_flags(EgressConfig(), allowlist)

    def test_public_host_with_proxy_is_wired(self):
        allowlist = Allowlist.from_strings(["example.com"])
        flags = chromium_flags(
            EgressConfig(proxy_url="http://127.0.0.1:8080"), allowlist)
        self.assertIn("--proxy-server=http://127.0.0.1:8080", flags)
        self.assertIn("--proxy-bypass-list=<-loopback>", flags)

    def test_invalid_proxy_is_rejected(self):
        allowlist = Allowlist.from_strings(["example.com"])
        for bad in ["example.com:8080", "socks5://127.0.0.1:1080",
                    "http://127.0.0.1", "http://user:pass@127.0.0.1:8080"]:
            with self.subTest(proxy=bad):
                with self.assertRaisesRegex(ValueError, EGRESS_PROXY_INVALID):
                    chromium_flags(EgressConfig(proxy_url=bad), allowlist)

    def test_explicit_opt_out_is_a_decision_not_a_default(self):
        # require_system_egress=False is an explicit owner decision;
        # the default (True) fails closed.
        allowlist = Allowlist.from_strings(["example.com"])
        self.assertEqual(
            [], chromium_flags(EgressConfig(require_system_egress=False), allowlist))


if __name__ == "__main__":
    unittest.main()
