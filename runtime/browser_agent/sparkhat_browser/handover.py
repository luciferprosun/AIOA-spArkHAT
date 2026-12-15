# Vendored verbatim from MUSE CONSULTATION 01 (aioa-sparkhat-muse-consultation-01,
# src/sparkhat_browser/handover.py), except for the consent note below.
# See runtime/browser_agent/sparkhat_browser/__init__.py.
"""Owner login handover.

The agent launches a *headed* browser to the login URL and then
stops. The owner — a human, in front of the real browser window —
types their own username, password and MFA code. The agent:

* NEVER types credentials,
* NEVER reads a password field (no password-field selector
  exists in this codebase),
* NEVER screenshots the login page (it could contain credentials),
* only *detects* that login finished, by one of three signals:
  (a) the page URL matches a success pattern, e.g. ``/app``,
  (b) a named session cookie appears,
  (c) the owner creates the DONE flag (``<profile>/DONE``) or
      presses Enter in the CLI.

``wait_for_owner_login`` polls those signals once a second and
returns which one fired. On timeout it returns ``{"ok": False}``
and the caller must NOT proceed as if logged in.

AIOA consent note: those three signals are observations of browser
state, NOT owner consent. A cookie, a URL or a DONE file never
authorises agent work on its own. Consent is the owner's explicit
act of resuming the session, recorded by
``core.OwnerBrowserSession`` as ``owner_consent.json`` in the
profile directory; agent actions require that record *and* the
``agent_active`` state *and* no STOP. See core.py.
"""
from __future__ import annotations

import re
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .session_urls import display_url

if TYPE_CHECKING:
    from .browser import SparkhatBrowser

__all__ = ["LoginResult", "start_owner_login", "wait_for_owner_login"]


@dataclass
class LoginResult:
    ok: bool
    method: str  # "success_url" | "session_cookie" | "done_file" | "timeout"
    url: str
    elapsed_s: float
    cookie_name: str | None = None


def start_owner_login(browser: SparkhatBrowser, login_url: str) -> None:
    """Navigate to the login page and hand control to the owner."""
    browser.allowlist.check(login_url)
    browser.goto(login_url)
    browser.profile.write_status("owner_login", url=display_url(browser.current_url()))
    print(
        "\n=== OWNER LOGIN — handover ===\n"
        "The browser window is now yours.\n"
        "Log in manually (username, password, MFA) in the real window.\n"
        "The agent is paused and will NOT type or read your credentials.\n"
        "When you are logged in, either just continue — the agent\n"
        "detects the login — or create the DONE signal.\n"
        "================================\n",
        flush=True,
    )


def wait_for_owner_login(
    browser: SparkhatBrowser,
    success_url_patterns: list[str] | None = None,
    session_cookie_names: list[str] | None = None,
    timeout_s: float = 600,
    poll_s: float = 1.0,
    allow_done_file: bool = True,
    allow_enter: bool = False,
) -> LoginResult:
    """Poll until login is detected or the timeout expires."""
    started = time.time()
    patterns = [re.compile(p) for p in (success_url_patterns or [])]
    names = session_cookie_names or []
    print(
        f"[handover] waiting for owner login (timeout {timeout_s:.0f}s) …",
        flush=True,
    )
    while True:
        elapsed = time.time() - started
        if elapsed > timeout_s:
            return LoginResult(False, "timeout", display_url(browser.current_url()), elapsed)
        if browser.profile.stop_requested():
            return LoginResult(False, "stopped", display_url(browser.current_url()), elapsed)

        url = browser.current_url()
        shown = display_url(url)
        for pat in patterns:
            if pat.search(url):
                browser.profile.write_status("resume_required", url=shown)
                return LoginResult(True, "success_url", shown, elapsed)
        cookie = browser.has_session_cookie(names) if names else None
        if cookie:
            browser.profile.write_status("resume_required", url=shown)
            return LoginResult(True, "session_cookie", shown, elapsed, cookie_name=cookie)
        if allow_done_file and browser.profile.done_signalled():
            browser.profile.write_status("resume_required", url=shown)
            return LoginResult(True, "done_file", shown, elapsed)
        if allow_enter and _enter_pressed():
            browser.profile.write_status("resume_required", url=shown)
            return LoginResult(True, "done_file", shown, elapsed)
        time.sleep(poll_s)


def _enter_pressed() -> bool:
    """Non-blocking Enter check on stdin (POSIX, best effort)."""
    try:
        import select

        if select.select([sys.stdin], [], [], 0)[0]:
            sys.stdin.readline()
            return True
    except Exception:
        pass
    return False
