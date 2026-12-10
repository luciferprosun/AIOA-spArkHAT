"""Real integration tests: Playwright + local synthetic login server.

Adapted from MUSE CONSULTATION 01 tests/test_integration.py (pytest)
to the repo's unittest discovery, with the import path changed to the
vendored location. No behaviour change.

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


def _sandboxed_chromium_available() -> bool:
    """True only if this process could launch a *sandboxed*
    Chromium: non-root user + unprivileged user namespaces usable.

    The probe is deliberately ``unshare --user --map-root-user``:
    plain ``unshare --user`` succeeds on the Muse VM, but Chromium's
    zygote must *write a uid/gid map* (and setgroups) for its
    sandbox namespace — and that write is what the host blocks
    (``unshare: write failed /proc/self/uid_map: Operation not
    permitted``; strace shows ``setgroups`` -> EACCES)."""
    if os.geteuid() == 0:
        return False
    try:
        proc = subprocess.run(
            ["unshare", "--user", "--map-root-user", "true"],
            capture_output=True, timeout=10,
        )
        return proc.returncode == 0
    except Exception:
        return False


if not _sandboxed_chromium_available():
    raise unittest.SkipTest(
        "sandboxed Chromium unavailable: unprivileged user namespaces blocked")

from runtime.browser_agent.sparkhat_browser.allowlist import Allowlist, BlockedUrl
from runtime.browser_agent.sparkhat_browser.browser import SparkhatBrowser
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
        """Launch, hand over, owner logs in, agent resumes. Returns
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
        with SyntheticLoginServer() as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                self.assertTrue(browser.current_url().endswith("/app"))
                self.assertIn("Welcome to the synthetic app", browser.inspect()["body_text"])
                # Agent work after login: click a control on the post-login page.
                browser.click("#do-thing")
                browser.page.wait_for_function(
                    "document.getElementById('result').textContent === 'clicked: ok'",
                    timeout=5000,
                )
                self.assertEqual("clicked: ok", browser.page.locator("#result").inner_text())
            finally:
                browser.stop()
            # STOP released the lock and left no Chromium on this profile.
            self.assertFalse((Path(tmp) / "profile" / "lock.json").exists())
            from runtime.browser_agent.sparkhat_browser.profile import ProfileManager

            self.assertEqual([], ProfileManager(Path(tmp) / "profile").find_chromium_pids())

    def test_session_persistence_across_relaunch(self):
        with SyntheticLoginServer() as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                self.assertEqual(SESSION_COOKIE, browser.has_session_cookie([SESSION_COOKIE]))
            finally:
                browser.stop()
            # Relaunch with the SAME profile dir: still logged in, no re-login.
            browser2 = self._browser(tmp, server)
            try:
                browser2.launch()
                browser2.goto(f"{server.base_url}/app")
                self.assertTrue(browser2.current_url().endswith("/app"))
                self.assertIn("Welcome to the synthetic app", browser2.inspect()["body_text"])
                self.assertEqual(SESSION_COOKIE, browser2.has_session_cookie([SESSION_COOKIE]))
            finally:
                browser2.stop()

    def test_allowlist_blocks_navigation_and_subresource(self):
        with SyntheticLoginServer() as server, tempfile.TemporaryDirectory() as tmp:
            browser = self._browser(tmp, server)
            try:
                self._login_flow(browser, server)
                # (a) Navigation guard: blocked BEFORE any request.
                with self.assertRaises(BlockedUrl):
                    browser.goto("https://example.com/")
                with self.assertRaises(BlockedUrl):
                    browser.goto("https://evil.example.com/")
                # (b) Sub-resource: /app embeds http://example.com/blocked.png.
                # The route handler must abort it; the local image must load.
                browser.goto(f"{server.base_url}/app")
                browser.page.wait_for_timeout(1500)
                blocked = [u for u in browser.blocked_requests if "example.com" in u]
                self.assertTrue(blocked, f"expected a blocked example.com sub-resource, got {browser.blocked_requests}")
                self.assertTrue(browser.page.locator("#local-img").evaluate("el => el.complete && el.naturalWidth > 0"))
            finally:
                browser.stop()

    def test_logout_clears_session_and_stop_kills_processes(self):
        with SyntheticLoginServer() as server, tempfile.TemporaryDirectory() as tmp:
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


if __name__ == "__main__":
    unittest.main()
