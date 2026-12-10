# Vendored from MUSE CONSULTATION 01 (aioa-sparkhat-muse-consultation-01,
# src/sparkhat_browser/browser.py). One additive change for the AIOA
# integration: SparkhatBrowser accepts ``extra_chromium_args`` (see
# __init__), used by core.py to wire the owner-operated system egress
# proxy. Everything else is verbatim. See
# runtime/browser_agent/sparkhat_browser/__init__.py.
"""Chromium session: persistent profile + system-enforced allowlist.

Security notes (read before integrating)
-----------------------------------------
* The Chromium sandbox is NEVER disabled. There is no
  ``--no-sandbox`` / ``--disable-setuid-sandbox`` anywhere in this
  codebase — grep for it in CI. ``--disable-dev-shm-usage`` and
  ``--disable-gpu`` are not sandbox switches; they only avoid
  /dev/shm exhaustion and GPU initialisation in containers/VMs.
* The allowlist is enforced in *two* places, both in code, neither
  in a model prompt:
  1. ``goto()`` / ``navigate()`` — a navigation guard that raises
     :class:`BlockedUrl` *before* any request is issued.
  2. A Playwright route handler installed on the context
     (``context.route("**/*", ...)``) that aborts every request —
     navigation, XHR/fetch, images, scripts — whose URL is not
     allowlisted. This is in-process enforcement inside the
     browser-automation layer. It is NOT a kernel firewall: a
     compromised browser process could in principle bypass it.
     Production hardening must add an OS-level second layer
     (egress proxy / firewall allowing only the allowlisted hosts).
     See README.md, "Limitations".
* The agent NEVER types credentials. There is no password-typing
  helper in this module. ``type_text`` / ``click`` are for
  post-login application pages only; the handover module owns the
  owner-login phase.
* Session persistence comes from Playwright's persistent context:
  cookies / localStorage live in the profile directory and survive
  a browser restart with the same profile dir.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Callable

from playwright.sync_api import BrowserContext, Page, Playwright, sync_playwright

from .allowlist import Allowlist, BlockedUrl
from .profile import ProfileLocked, ProfileManager

__all__ = ["SparkhatBrowser", "BlockedUrl"]

DEFAULT_EXECUTABLE: str | None = None
# None = Playwright's bundled Chromium (downloaded with
# `python -m playwright install chromium`). Set SPARKHAT_CHROMIUM
# / --executable to use another binary, e.g.
# /opt/meta-chromium/chrome — NOTE: that Hatch CVM build refuses
# to start outside the Hatch browser runtime ("Hatch WebGL domain
# policy is required for browser startup"), so on this VM the
# bundled Chromium is the working binary. The owner's machine,
# where the real Hatch browser runs, is a different story — see
# README.md "Which Chromium binary?".

# Args that are safe to pass. Deliberately no --no-sandbox,
# no --disable-setuid-sandbox, no --disable-sandbox.
CHROMIUM_ARGS = [
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
]

# Playwright DISABLES the Chromium sandbox by default (it adds
# --no-sandbox itself, notably when running as root). We must
# opt back in explicitly — this is the single most important
# safety setting in this file.
CHROMIUM_SANDBOX = True


class SparkhatBrowser:
    """One Chromium session bound to one profile + one allowlist."""

    def __init__(
        self,
        profile_dir: str | Path,
        allowlist: Allowlist,
        executable_path: str | None = DEFAULT_EXECUTABLE,
        headless: bool = True,
        on_blocked: Callable[[str], None] | None = None,
        extra_chromium_args: list[str] | None = None,
    ):
        self.profile = ProfileManager(profile_dir)
        self.allowlist = allowlist
        self.executable_path = executable_path
        self.headless = headless
        self.on_blocked = on_blocked
        # AIOA integration: extra Chromium flags supplied by the Core
        # adapter (core.py), e.g. the owner-operated egress proxy from
        # egress.py. Anything that would disable the sandbox is
        # rejected here, never passed through.
        for arg in extra_chromium_args or []:
            if arg in ("--no-sandbox", "--disable-setuid-sandbox", "--disable-sandbox"):
                raise ValueError(f"sandbox-disabling Chromium arg refused: {arg!r}")
        self.extra_chromium_args = list(extra_chromium_args or [])
        self.blocked_requests: list[str] = []
        self._playwright: Playwright | None = None
        self._context: BrowserContext | None = None
        self._page: Page | None = None

    # -- lifecycle ----------------------------------------------------
    def launch(self, start_url: str | None = None) -> Page:
        """Launch a persistent context. Raises ProfileLocked if the
        profile is already in use. Returns the first page."""
        self.profile.acquire_lock()
        self.profile.clear_stop()
        self.profile.clear_done()
        try:
            self._playwright = sync_playwright().start()
            launch_kwargs: dict = {
                "user_data_dir": str(self.profile.profile_dir),
                "headless": self.headless,
                "args": CHROMIUM_ARGS + self.extra_chromium_args,
                "accept_downloads": False,
                # Opt back INTO the sandbox: Playwright disables it
                # by default (adds --no-sandbox itself).
                "chromium_sandbox": CHROMIUM_SANDBOX,
            }
            if self.executable_path:
                launch_kwargs["executable_path"] = self.executable_path
            self._context = self._playwright.chromium.launch_persistent_context(**launch_kwargs)
        except Exception:
            self.profile.release_lock()
            if self._playwright is not None:
                try:
                    self._playwright.stop()
                except Exception:
                    pass
            raise
        # Route handler: enforce the allowlist on EVERY request.
        self._context.route("**/*", self._route_handler)
        self.profile.write_status("agent_active")
        pages = self._context.pages
        self._page = pages[0] if pages else self._context.new_page()
        if start_url:
            self.goto(start_url)
        return self._page

    def _route_handler(self, route, request) -> None:  # type: ignore[no-untyped-def]
        url = request.url
        if self.allowlist.is_allowed(url):
            route.continue_()
        else:
            self.blocked_requests.append(url)
            if self.on_blocked:
                try:
                    self.on_blocked(url)
                except Exception:
                    pass
            route.abort()

    @property
    def page(self) -> Page:
        if self._page is None:
            raise RuntimeError("browser is not launched; call launch() first")
        return self._page

    @property
    def context(self) -> BrowserContext:
        if self._context is None:
            raise RuntimeError("browser is not launched; call launch() first")
        return self._context

    @property
    def is_running(self) -> bool:
        return self._context is not None

    # -- navigation / agent actions (post-login only) -----------------
    def goto(self, url: str, **kwargs) -> None:
        """Navigation guard: blocked URLs raise before any request."""
        self.allowlist.check(url)
        self.page.goto(url, **kwargs)
        self.profile.write_status("agent_active", url=self.page.url)

    def current_url(self) -> str:
        return self.page.url

    def title(self) -> str:
        return self.page.title()

    def inspect(self) -> dict:
        """Read-only snapshot of the current page (no credentials)."""
        return {
            "url": self.page.url,
            "title": self.page.title(),
            "body_text": self.page.locator("body").inner_text()[:2000],
        }

    def click(self, selector: str, timeout: float = 5000) -> None:
        self.page.click(selector, timeout=timeout)

    def type_text(self, selector: str, text: str, timeout: float = 5000) -> None:
        """Type into a field on a post-login page. Must NEVER be
        used for a password / login field — the owner types those."""
        self.page.fill(selector, text, timeout=timeout)

    def wait_for_url(self, pattern: str, timeout: float = 30_000) -> bool:
        try:
            self.page.wait_for_url(re.compile(pattern), timeout=timeout)
            return True
        except Exception:
            return False

    # -- session ------------------------------------------------------
    def cookies(self) -> list[dict]:
        return self.context.cookies()

    def has_session_cookie(self, names: list[str]) -> str | None:
        """Return the name of the first matching session cookie
        present, else None. Cookie *names* only — values are never
        logged or copied out."""
        present = {c["name"] for c in self.cookies()}
        for name in names:
            if name in present:
                return name
        return None

    def logout(self) -> None:
        """Clear cookies + storage for the whole profile, then
        report the logged-out state. The profile directory itself
        (and the lock) is left intact."""
        if self._context is None:
            raise RuntimeError("browser is not launched; call launch() first")
        self._context.clear_cookies()
        # clear_cookies() does not clear localStorage; do it per page.
        try:
            self.page.evaluate("() => { localStorage.clear(); sessionStorage.clear(); }")
        except Exception:
            pass
        self.profile.write_status("logged_out", url=self.page.url)

    # -- stop / cleanup ------------------------------------------------
    def stop(self) -> None:
        """Close the context (Playwright terminates Chromium),
        then make sure no Chromium process using this profile is
        left behind, then release the lock."""
        try:
            if self._context is not None:
                self._context.close()
        except Exception:
            pass
        finally:
            self._context = None
            self._page = None
        try:
            if self._playwright is not None:
                self._playwright.stop()
        except Exception:
            pass
        finally:
            self._playwright = None
        # Belt and braces: kill any stragglers bound to the profile.
        self.profile.kill_chromium(timeout=5.0)
        self.profile.write_status("stopped")
        self.profile.release_lock()

    def __enter__(self) -> "SparkhatBrowser":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
