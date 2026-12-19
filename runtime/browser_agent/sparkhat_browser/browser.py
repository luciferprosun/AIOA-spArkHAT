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

from runtime.secret_redaction import contains_sensitive_material, redact_sensitive_text
from .allowlist import Allowlist, BlockedUrl
from .download_sink import DownloadSink
from .egress import manual_only, require_qualified_launch
from .profile import ProfileManager
from .session_urls import SessionURLs, display_url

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
FORBIDDEN_CHROMIUM_ARGS = ("--no-sandbox", "--disable-setuid-sandbox", "--disable-sandbox")
_PRIVATE_ELEMENTS = "form,input,textarea,select,[contenteditable],iframe,object,embed"
_VISIBLE_TEXT = """
excluded => {
    if (!document.body) return '';
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const parts = [];
    let remaining = 12000;
    for (let count = 0, node; count < 4000 && (node = walker.nextNode()); count++) {
        const element = node.parentElement;
        if (!element || element.closest(excluded + ',script,style,template,[hidden],[inert]') ||
                !element.checkVisibility({checkOpacity: true, checkVisibilityCSS: true})) continue;
        const value = node.textContent.trim();
        if (value.length > remaining) break;
        if (value) parts.push(value);
        remaining -= value.length + 1;
    }
    return parts.join('\\n');
}
"""
_ORDINARY_CONTROL = """
element => {
    if (!element.isConnected || element.closest('form,iframe,object,embed,[contenteditable]') ||
            element.form || element.ownerDocument.defaultView !== window ||
            window.top !== window) return false;
    const descriptors = ['id','name','type','role','autocomplete','aria-label','placeholder',
                         'data-testid','inputmode','aria-labelledby','title']
        .map(name => element.getAttribute(name) || '').join(' ');
    const label = Array.from(element.labels || []).map(node => node.textContent).join(' ');
    if (/(?:password|passwd|passcode|credential|secret|token|otp|mfa|2fa|captcha|login|sign.?in|user.?name|email|one.time|verification|recovery|pin\\b|\\buser\\b|api.?key)/i
            .test(descriptors + ' ' + label)) return false;
    if (element.matches('input'))
        return element.type === 'text' && ['','off'].includes(element.autocomplete);
    return !element.matches('a,button[type=submit],textarea,select,[role=textbox]');
}
"""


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
            if arg.split("=", 1)[0] in FORBIDDEN_CHROMIUM_ARGS:
                raise ValueError(f"sandbox-disabling Chromium arg refused: {arg!r}")
            if arg not in CHROMIUM_ARGS and not arg.startswith(("--proxy-server=", "--proxy-bypass-list=")):
                raise ValueError("OWNER_BROWSER_CHROMIUM_ARG_UNSUPPORTED")
        self.extra_chromium_args = tuple(extra_chromium_args or ())
        self.blocked_requests: deque[str] = deque(maxlen=32)
        self._playwright: Playwright | None = None
        self._context: BrowserContext | None = None
        self._page: Page | None = None
        self._qualification = None

    # -- lifecycle ----------------------------------------------------
    def launch(self, start_url: str | None = None, *, qualification=None) -> Page:
        """Launch a persistent context. Raises ProfileLocked if the
        profile is already in use. Returns the first page."""
        from .document import BrokerDocument
        document = type(qualification) is BrokerDocument
        flags = self.extra_chromium_args
        if qualification is None:
            require_qualified_launch(self.allowlist, exact_urls=isinstance(self.allowlist, SessionURLs),
                                     download_capture=self._download_sink is not None,
                                     proxy_configured=any(arg.startswith("--proxy-") for arg in flags))
        else:
            from .p1_launch import PrivateQualification

            if (type(qualification) not in (PrivateQualification, BrokerDocument) or start_url is not None or not self.headless
                    or flags or self._download_sink is not None
                    or self.executable_path != "/opt/google/chrome/chrome"):
                raise BlockedUrl("P1_LAUNCH_SCOPE_DENIED")
            qualification.check(self.profile.profile_dir)
            proxy = () if document else qualification.proxy
            flags = (*proxy, "--disable-background-networking", "--disable-component-update")
        if self._context is not None:
            raise RuntimeError("OWNER_BROWSER_ALREADY_RUNNING")
        if start_url:
            self.allowlist.check(start_url)
        self.profile.acquire_lock()
        try:
            self.profile.clear_done()
            self.profile.require_running()
            self._playwright = sync_playwright().start()
            self.profile.require_running()
            launch_kwargs: dict = {
                "user_data_dir": str(self.profile.profile_dir),
                "headless": self.headless,
                "args": [*CHROMIUM_ARGS, *flags],
                "accept_downloads": self._download_sink is not None,
                "service_workers": "block",
                # Opt back INTO the sandbox: Playwright disables it
                # by default (adds --no-sandbox itself).
                "chromium_sandbox": CHROMIUM_SANDBOX,
            }
            if self.executable_path:
                launch_kwargs["executable_path"] = self.executable_path
            if qualification is not None:
                # The single worker installs the private Fetch policy before
                # requesting any navigation. The relay cannot dial upstream
                # before its parent validates this live process.
                launch_kwargs.update(java_script_enabled=document, permissions=[],
                                     ignore_default_args=["--disable-popup-blocking"])
            self._context = self._playwright.chromium.launch_persistent_context(**launch_kwargs)
            if qualification is None:
                self._context.route("**/*", self._route_handler)
            elif document:
                self._context.route("**/*", qualification.route)
            self._context.route_web_socket("**/*", lambda socket: socket.close(code=1008))
            self.profile.require_running()
            if self._download_sink is not None:
                self._context.on("page", self._watch_downloads)
                for page in self._context.pages:
                    self._watch_downloads(page)
            self.profile.write_status("agent_active")
            pages = self._context.pages
            if qualification is not None and (len(pages) > 1 or any(page.url != "about:blank" for page in pages)):
                raise BlockedUrl("P1_INITIAL_PAGE_DENIED")
            self._page = pages[0] if pages else self._context.new_page()
            self._qualification = None if document else qualification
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
            self.blocked_requests.append(
                (display_url(url) or "REQUEST_BLOCKED") if isinstance(self.allowlist, Allowlist)
                else "SESSION_URL_BLOCKED")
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
        manual = (self.profile.read_status() or {}).get("state") == "owner_login"
        if not manual and manual_only(url):
            raise BlockedUrl("GOOGLE_MANUAL_ONLY")
        if self._qualification is not None:
            self._qualification.scope.check_url(url, allowed=lambda: not self.profile.stop_requested())
        self.allowlist.check(url)
        if self.profile.stop_requested():
            raise BlockedUrl("OWNER_BROWSER_STOPPED")
        response = self.page.goto(url, **kwargs)
        self.profile.require_running()
        self.allowlist.check(self.page.url)
        if not manual:
            self.profile.write_status("agent_active", url=display_url(self.page.url))
        return response

    def current_url(self) -> str:
        return self.page.url

    def title(self) -> str:
        return self.page.title()

    def inspect(self) -> dict:
        """Bounded, redacted projection. Page text is untrusted data."""
        self._require_observation()
        url, title, text = self._raw_observation()
        snapshot = {
            "url": display_url(url),
            "title": redact_sensitive_text(title)[:180],
            "body_text": redact_sensitive_text(text)[:2000],
        }
        self._require_observation()
        if self.page.url != url:
            raise BlockedUrl("OWNER_BROWSER_PAGE_CHANGED")
        return snapshot

    def _raw_observation(self):
        url = self.page.url
        self.allowlist.check(url)
        title, text = self.page.title(), self.page.evaluate(_VISIBLE_TEXT, _PRIVATE_ELEMENTS)
        if type(title) is not str or type(text) is not str or len(title) > 16000 or len(text) > 16000:
            raise BlockedUrl("OWNER_BROWSER_READBACK_DENIED")
        return url, title, text

    def _require_observation(self):
        self.profile.require_running()
        if (self.profile.read_status() or {}).get("state") in {"owner_login", "resume_required"}:
            raise BlockedUrl("OWNER_BROWSER_HANDOVER_ACTIVE")
        if manual_only(self.page.url):
            raise BlockedUrl("GOOGLE_MANUAL_ONLY")

    def _ordinary_control(self, selector, timeout):
        self._require_observation()
        if (type(selector) is not str or not 1 <= len(selector) <= 256
                or not selector.isprintable() or contains_sensitive_material(selector)):
            raise BlockedUrl("OWNER_BROWSER_CONTROL_HELD")
        self.allowlist.check(self.page.url)
        element = self.page.locator(selector).element_handle(timeout=timeout)
        if element is None:
            raise BlockedUrl("OWNER_BROWSER_CONTROL_HELD")
        try:
            if element.evaluate(_ORDINARY_CONTROL) is not True:
                raise BlockedUrl("OWNER_BROWSER_CONTROL_HELD")
            self.profile.require_running()
            self.allowlist.check(self.page.url)
        except BaseException:
            element.dispose()
            raise
        return element

    def click(self, selector: str, timeout: float = 5000) -> None:
        element = self._ordinary_control(selector, timeout)
        try:
            element.click(timeout=timeout)
            self.profile.require_running()
        finally:
            element.dispose()

    def type_text(self, selector: str, text: str, timeout: float = 5000) -> None:
        """Type into a field on a post-login page. Must NEVER be
        used for a password / login field — the owner types those."""
        if not isinstance(text, str) or not text.isprintable() or len(text) > 1024 or contains_sensitive_material(text):
            raise BlockedUrl("OWNER_BROWSER_VALUE_HELD")
        element = self._ordinary_control(selector, timeout)
        try:
            element.fill(text, timeout=timeout)
            self.profile.require_running()
        finally:
            element.dispose()

    def screenshot(self, *, timeout: float = 5000) -> bytes:
        """Capture a masked viewport. Bytes are for the existing private artifact boundary."""
        self._require_observation()
        before = self._raw_observation()
        if any(contains_sensitive_material(part) for part in before[1:]):
            raise BlockedUrl("OWNER_BROWSER_SCREENSHOT_HELD")
        image = self.page.screenshot(timeout=timeout, animations="disabled",
                                     mask=[self.page.locator(_PRIVATE_ELEMENTS)])
        self._require_observation()
        if self._raw_observation() != before:
            raise BlockedUrl("OWNER_BROWSER_PAGE_CHANGED")
        if type(image) is not bytes or len(image) > 2 * 1024 * 1024 or not image.startswith(b"\x89PNG\r\n\x1a\n"):
            raise BlockedUrl("OWNER_BROWSER_SCREENSHOT_LIMIT")
        return image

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
        self.profile.write_status("logged_out", url=display_url(self.page.url))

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
            self._qualification = None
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
            if self.profile.find_chromium_pids():
                self.profile.write_status("cleanup_unknown")
                raise RuntimeError("CHROME_CLEANUP_UNKNOWN")
            state = self.profile.read_status()
            resume_required = state and state.get("state") == "resume_required" and not self.profile.stop_requested()
            self.profile.write_status("resume_required" if resume_required else "stopped")
        finally:
            self.profile.release_lock()

    def __enter__(self) -> "SparkhatBrowser":
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
