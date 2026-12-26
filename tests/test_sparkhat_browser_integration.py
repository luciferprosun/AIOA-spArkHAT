"""Real integration tests: Playwright + local synthetic login server.

Adapted from MUSE CONSULTATION 01 tests/test_integration.py to the
repo's unittest discovery and the guarded Core resume path.

Headless here because CI has no display; the owner-login flow is
identical in headed mode (the only difference is ``headless=False``).
In these tests the *test harness* plays the owner: it fills the
synthetic demo form. The production agent code never fills a login
form — that is the point of the handover module.

Environment gate
----------------
Sandboxed Chromium needs (a) Playwright installed (the optional
``.[browser]`` extra — the Core certify job does not install it),
(b) a non-root user and (c) usable unprivileged user namespaces.
When any of those is missing the whole module is SKIPPED with an
explicit reason, and the reason is registered in the certify job's
``allowed_skips`` in ``.github/workflows/nonzero-pr.yml`` — a skip
is reported as a skip, never as a pass.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    import playwright  # noqa: F401  (the .[browser] extra)
except ImportError:
    raise unittest.SkipTest("Playwright is not installed")


def _sandbox_blocker() -> str | None:
    """Report an unavailable prerequisite for sandboxed Chromium.

    The probe is deliberately ``unshare --user --map-root-user``:
    plain ``unshare --user`` succeeds on the Muse VM, but Chromium's
    zygote must *write a uid/gid map* (and setgroups) for its
    sandbox namespace — and that write is what the host blocks
    (``unshare: write failed /proc/self/uid_map: Operation not
    permitted``; strace shows ``setgroups`` -> EACCES)."""
    if os.geteuid() == 0:
        return "sandboxed Chromium requires a non-root user"
    try:
        proc = subprocess.run(
            ["unshare", "--user", "--map-root-user", "true"],
            capture_output=True, timeout=10,
        )
        if proc.returncode:
            return (proc.stderr.decode(errors="replace").strip()
                    or f"unshare exited {proc.returncode}")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc)
    return None


if blocker := _sandbox_blocker():
    raise unittest.SkipTest(f"sandboxed Chromium unavailable: {blocker}")

from runtime.browser_agent.sparkhat_browser.allowlist import Allowlist, BlockedUrl
from runtime.browser_agent.sparkhat_browser.browser import SparkhatBrowser
from runtime.browser_agent.sparkhat_browser.core import OwnerBrowserSession, read_owner_consent
from runtime.browser_agent.sparkhat_browser.handover import (
    start_owner_login,
    wait_for_owner_login,
)
from synthetic_login_server import SESSION_COOKIE, SyntheticLoginServer

# SPARKHAT_CHROMIUM may point at another Chromium binary (e.g.
# /opt/meta-chromium/chrome). Default None = Playwright's bundled
# Chromium. The Hatch CVM binary at /opt/meta-chromium/chrome
# refuses to start outside the Hatch browser runtime, so it is
# NOT the default here.
CHROMIUM = os.environ.get("SPARKHAT_CHROMIUM") or None


class SparkhatBrowserIntegrationTests(unittest.TestCase):
    def _browser(self, tmp_path, server):
        allowlist = Allowlist.from_strings([f"127.0.0.1:{server.port}"])
        return SparkhatBrowser(
            profile_dir=Path(tmp_path) / "profile",
            allowlist=allowlist,
            executable_path=CHROMIUM,
            headless=True,
        )

    def _owner_logs_in(self, browser, server):
        """Test harness acting as the OWNER (not the agent): fills the
        synthetic demo credentials in the real browser window."""
        page = browser.page
        page.fill('input[name="username"]', "demo")
        page.fill('input[name="password"]', "demo123")
        page.click("#login-btn")

    def _login_flow(self, browser, server):
        """Launch, hand over and detect login. Resume remains pending. Returns
        the LoginResult. Caller owns stop()."""
        browser.launch()
        start_owner_login(browser, f"{server.base_url}/login")
        self._owner_logs_in(browser, server)
        result = wait_for_owner_login(
            browser,
            success_url_patterns=[r"/app"],
            session_cookie_names=[SESSION_COOKIE],
            timeout_s=30,
        )
        self.assertTrue(result.ok, f"owner login not detected: {result}")
        self.assertIn(result.method, ("success_url", "session_cookie"))
        return result

    def test_owner_login_handover_and_agent_action(self):
        with SyntheticLoginServer(persistent=True) as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                self.assertTrue(browser.current_url().endswith("/app"))
                with self.assertRaisesRegex(BlockedUrl, "OWNER_BROWSER_HANDOVER_ACTIVE"):
                    browser.inspect()
                self.assertIsNone(read_owner_consent(Path(tmp) / "profile"))
            finally:
                browser.stop()

            session = self._session(tmp, server)
            try:
                self.assertFalse(session.agent_ready())
                self.assertEqual(SESSION_COOKIE, self._resume(session, server))
                self.assertTrue(session.agent_ready())
                self.assertIn("Welcome to the synthetic app", session.inspect()["body_text"])
                session.click("#do-thing")
                self.assertIn("clicked: ok", session.inspect()["body_text"])
            finally:
                session.stop()
            self.assertIsNone(read_owner_consent(session.profile_dir))
            # STOP released the lock and left no Chromium on this profile.
            self.assertFalse((Path(tmp) / "profile" / "lock.json").exists())
            from runtime.browser_agent.sparkhat_browser.profile import ProfileManager

            self.assertEqual([], ProfileManager(Path(tmp) / "profile").find_chromium_pids())

    def test_session_persistence_across_relaunch(self):
        with SyntheticLoginServer(persistent=True) as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                self.assertEqual(SESSION_COOKIE, browser.has_session_cookie([SESSION_COOKIE]))
            finally:
                browser.stop()
            session = self._session(tmp, server)
            try:
                self.assertFalse(session.agent_ready())
                with self.assertRaisesRegex(RuntimeError, "OWNER_CONSENT_REQUIRED"):
                    session.inspect()
                self.assertEqual(SESSION_COOKIE, self._resume(session, server))
                self.assertEqual(f"{server.base_url}/app", session.current_url())
                self.assertIn("Welcome to the synthetic app", session.inspect()["body_text"])
                session.request_stop()
                self.assertFalse(session.agent_ready())
            finally:
                session.stop()
            self.assertIsNone(read_owner_consent(session.profile_dir))

    def _session(self, tmp, server):
        return OwnerBrowserSession(profile_dir=Path(tmp) / "profile",
                                   allowlist=Allowlist.from_strings([f"127.0.0.1:{server.port}"]),
                                   executable_path=CHROMIUM)

    def _resume(self, session, server):
        return session.resume(f"{server.base_url}/app", session_cookie_names=[SESSION_COOKIE])

    def test_session_cookie_without_lifetime_cannot_resume_after_closure(self):
        with SyntheticLoginServer() as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                self.assertEqual(SESSION_COOKIE, browser.has_session_cookie([SESSION_COOKIE]))
                self.assertIsNone(browser.persistent_session_cookie(f"{server.base_url}/app", (SESSION_COOKIE,)))
            finally:
                browser.stop()
            self._assert_handover_required(tmp, server)

    def test_server_revoked_cookie_cannot_resume(self):
        with SyntheticLoginServer(persistent=True) as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                self.assertEqual(SESSION_COOKIE, browser.persistent_session_cookie(
                    f"{server.base_url}/app", (SESSION_COOKIE,)))
            finally:
                browser.stop()
            server.revoke()
            self._assert_handover_required(tmp, server)

    def _assert_handover_required(self, tmp, server):
        session = self._session(tmp, server)
        try:
            self.assertIsNone(self._resume(session, server))
            self.assertFalse(session.agent_ready())
            self.assertIsNone(read_owner_consent(session.profile_dir))
            self.assertFalse((session.profile_dir / "lock.json").exists())
        finally:
            session.stop()

    def test_allowlist_blocks_navigation_and_subresource(self):
        with SyntheticLoginServer() as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                # (a) Navigation guard: blocked BEFORE any request.
                with self.assertRaises(BlockedUrl):
                    browser.goto(f"http://127.0.0.2:{server.port}/")
                with self.assertRaises(BlockedUrl):
                    browser.goto(f"http://[::1]:{server.port}/")
                # (b) Sub-resource: /app embeds an unapproved loopback address.
                # The route handler must abort it; the local image must load.
                browser.goto(f"{server.base_url}/app")
                browser.page.wait_for_timeout(1500)
                self.assertIn(f"http://127.0.0.2:{server.port}/blocked.png", browser.blocked_requests)
                self.assertTrue(browser.page.locator("#local-img").evaluate("el => el.complete && el.naturalWidth > 0"))
            finally:
                browser.stop()

    def test_logout_clears_session_and_stop_kills_processes(self):
        with SyntheticLoginServer(persistent=True) as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                browser.logout()
                self.assertIsNone(browser.has_session_cookie([SESSION_COOKIE]))
                # Protected page now redirects back to /login.
                browser.goto(f"{server.base_url}/app")
                browser.page.wait_for_url("**/login", timeout=5000)
                self.assertTrue(browser.current_url().endswith("/login"))
            finally:
                browser.stop()
            from runtime.browser_agent.sparkhat_browser.profile import ProfileManager

            mgr = ProfileManager(Path(tmp) / "profile")
            self.assertEqual("stopped", mgr.read_status()["state"])
            self.assertEqual([], mgr.find_chromium_pids())
            self._assert_handover_required(tmp, server)


if __name__ == "__main__":
    unittest.main()
