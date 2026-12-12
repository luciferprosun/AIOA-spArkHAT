# Based on MUSE CONSULTATION 01. LIVE-27B changes are SPEC_IMPLEMENTATION.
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
  2. A context-wide route handler checks navigation and subresources
     intercepted by Playwright. Redirect coverage and mandatory network
     enforcement require a qualified system egress layer (egress.py).
* The agent NEVER types credentials. There is no password-typing
  helper in this module. ``type_text`` / ``click`` are for
  post-login application pages only; the handover module owns the
  owner-login phase.
* Chromium manages site state in its persistent context. Only an
  unexpired, site-issued persistent cookie can support Core resume.
"""
from __future__ import annotations

import re
import time
from collections import deque
from pathlib import Path
from typing import Callable

from playwright.sync_api import BrowserContext, Page, Playwright, sync_playwright

from .allowlist import Allowlist, BlockedUrl
from .download_sink import DownloadSink
from .egress import require_qualified_launch
from .profile import ProfileManager
from .session_urls import SessionURLs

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
    "--disable-quic",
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
        allowlist: Allowlist | SessionURLs,
        executable_path: str | None = DEFAULT_EXECUTABLE,
        headless: bool = True,
        on_blocked: Callable[[str], None] | None = None,
        extra_chromium_args: list[str] | None = None,
        *,
        download_sink: DownloadSink | None = None,
        download_ready: Callable[[], bool] | None = None,
    ):
        self.profile = ProfileManager(profile_dir)
        self.allowlist = (
            Allowlist(list(allowlist.entries)) if isinstance(allowlist, Allowlist) else allowlist
        )
        self.executable_path = executable_path
        self.headless = headless
        self.on_blocked = on_blocked
        self._download_sink = download_sink
        self._download_ready = download_ready
        # AIOA integration: extra Chromium flags supplied by the Core
        # adapter (core.py), e.g. the owner-operated egress proxy from
        # egress.py. Anything that would disable the sandbox is
        # rejected here, never passed through.
        for arg in extra_chromium_args or []:
            if arg.split("=", 1)[0] in ("--no-sandbox", "--disable-setuid-sandbox", "--disable-sandbox"):
                raise ValueError(f"sandbox-disabling Chromium arg refused: {arg!r}")
            if arg not in CHROMIUM_ARGS and not arg.startswith(("--proxy-server=", "--proxy-bypass-list=")):
                raise ValueError("OWNER_BROWSER_CHROMIUM_ARG_UNSUPPORTED")
        self.extra_chromium_args = tuple(extra_chromium_args or ())
        self.blocked_requests: deque[str] = deque(maxlen=32)
        self._playwright: Playwright | None = None
        self._context: BrowserContext | None = None
        self._page: Page | None = None

    # -- lifecycle ----------------------------------------------------
    def launch(self, start_url: str | None = None) -> Page:
        """Launch a persistent context. Raises ProfileLocked if the
        profile is already in use. Returns the first page."""
        require_qualified_launch(self.allowlist, exact_urls=isinstance(self.allowlist, SessionURLs),
                                 download_capture=self._download_sink is not None,
                                 proxy_configured=any(arg.startswith("--proxy-") for arg in self.extra_chromium_args))
        if self._context is not None:
            raise RuntimeError("OWNER_BROWSER_ALREADY_RUNNING")
        if start_url:
            self.allowlist.check(start_url)
        self.profile.acquire_lock()
        try:
            self.profile.clear_stop()
            self.profile.clear_done()
            self._playwright = sync_playwright().start()
            launch_kwargs: dict = {
                "user_data_dir": str(self.profile.profile_dir),
                "headless": self.headless,
                "args": [*CHROMIUM_ARGS, *self.extra_chromium_args],
                "accept_downloads": self._download_sink is not None,
                "service_workers": "block",
                # Opt back INTO the sandbox: Playwright disables it
                # by default (adds --no-sandbox itself).
                "chromium_sandbox": CHROMIUM_SANDBOX,
            }
            if self.executable_path:
                launch_kwargs["executable_path"] = self.executable_path
            self._context = self._playwright.chromium.launch_persistent_context(**launch_kwargs)
            self._context.route("**/*", self._route_handler)
            self._context.route_web_socket("**/*", lambda socket: socket.close(code=1008))
            if self._download_sink is not None:
                self._context.on("page", self._watch_downloads)
                for page in self._context.pages:
                    self._watch_downloads(page)
            self.profile.write_status("agent_active")
            pages = self._context.pages
            self._page = pages[0] if pages else self._context.new_page()
            if start_url:
                self.goto(start_url)
            return self._page
        except BaseException:
            try:
                self.stop()
            except Exception:
                # Preserve the launch error; stop releases the profile lock.
                pass
            raise

    def _watch_downloads(self, page: Page) -> None:
        page.on("download", self._handle_download)

    def _handle_download(self, download) -> None:
        def allowed():
            return (self._download_ready is not None and self._download_ready()
                    and not self.profile.stop_requested() and self.allowlist.is_allowed(download.url))

        self._download_sink.handle(download, allowed=allowed)

    def _request_allowed(self, request) -> bool:
        if self.profile.stop_requested():
            return False
        # Inspect redirect ancestors when Playwright delivers them. A redirect
        # hop that Playwright does not intercept must be fenced at system egress.
        for _ in range(16):
            if not self.allowlist.is_allowed(request.url):
                return False
            request = request.redirected_from
            if request is None:
                return True
        return False

    def _route_handler(self, route, request) -> None:  # type: ignore[no-untyped-def]
        url = request.url
        if self._request_allowed(request):
            route.continue_()
        else:
            self.blocked_requests.append(url[:2048] if isinstance(self.allowlist, Allowlist) else "SESSION_URL_BLOCKED")
            if self.on_blocked:
                try:
                    self.on_blocked(self.blocked_requests[-1])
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
        return self._page is not None and not self._page.is_closed()

    # -- navigation / agent actions (post-login only) -----------------
    def goto(self, url: str, **kwargs):
        """Navigation guard: blocked URLs raise before any request."""
        self.allowlist.check(url)
        if self.profile.stop_requested():
            raise BlockedUrl("OWNER_BROWSER_STOPPED")
        response = self.page.goto(url, **kwargs)
        self.profile.write_status("agent_active", url=self.page.url)
        return response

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

    def persistent_session_cookie(self, url: str, names: tuple[str, ...]) -> str | None:
        """Check only names and expiry of cookies applicable to this URL."""
        now = time.time()
        present = {cookie["name"] for cookie in self.context.cookies([url])
                   if cookie["expires"] > now}
        return next((name for name in names if name in present), None)

    def authenticated_navigation(self, url: str, response) -> bool:
        """A protected endpoint must answer directly and admit the request."""
        return (response is not None and 200 <= response.status < 300
                and response.request.redirected_from is None
                and response.url == self.current_url() == url
                and not self.profile.stop_requested())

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
        try:
            self.profile.kill_chromium(timeout=5.0)
            self.profile.write_status("stopped")
        finally:
            self.profile.release_lock()

    def __enter__(self) -> "SparkhatBrowser":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
