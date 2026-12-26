"""Core-facing adapter for the vendored sparkhat_browser package.

This is the seam between the AIOA Core and the owner-login Chromium
session. It owns three things the vendored reference package does
not decide on its own:

1. Owner consent. A session cookie, a matching URL or a DONE file
   only *observe* that a login happened; none of them is owner
   consent. Consent is the owner's explicit act of starting (or
   resuming) a session, recorded here as ``owner_consent.json``
   inside the private profile directory. Agent actions
   (``goto``/``click``/``type_text``/``inspect``) require that
   record *and* the ``agent_active`` state *and* no STOP request.
   The record is created by :meth:`OwnerBrowserSession.begin_owner_login`
   or :meth:`OwnerBrowserSession.resume` and deleted by ``stop()``
   / ``logout()`` — it never survives a session.
2. Owner-owned configuration. The allowlist file belongs to the
   owner/operator, not to the model: :func:`load_owner_allowlist`
   refuses a file that is missing, not owned by the current user,
   or group/other-writable.
3. System egress. Sessions whose allowlist reaches beyond
   loopback must go through the owner-operated egress proxy (see
   ``egress.py``); otherwise the launch fails closed.

This module is stdlib-only at import time. Playwright (and the
vendored ``browser``/``handover`` modules) is imported lazily
inside the methods that launch a browser, so importing this
adapter — and unit-testing the consent/egress logic — never needs
Playwright installed. The browser itself must never run as root:
Chromium refuses to start sandboxed as root, and this adapter
fails fast with ``OWNER_BROWSER_ROOT_REQUIRED`` instead.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from pathlib import Path

from ._private_fs import absolute_path, open_directory, read_file
from .allowlist import Allowlist
from .download_sink import DownloadSink
from .egress import EgressConfig, chromium_flags, manual_only, require_qualified_launch
from .profile import ProfileManager
from .session_urls import SessionURLs, display_url, load_session_urls

__all__ = [
    "CONSENT_FILENAME",
    "DEFAULT_PROFILE_DIR",
    "OWNER_ALLOWLIST_REQUIRED",
    "OWNER_BROWSER_ROOT_REQUIRED",
    "OWNER_CONSENT_REQUIRED",
    "OwnerBrowserSession",
    "load_owner_allowlist",
    "read_owner_consent",
    "require_non_root",
    "write_owner_consent",
]

OWNER_CONSENT_REQUIRED = "OWNER_CONSENT_REQUIRED"
OWNER_BROWSER_ROOT_REQUIRED = "OWNER_BROWSER_ROOT_REQUIRED"
OWNER_ALLOWLIST_REQUIRED = "OWNER_ALLOWLIST_REQUIRED"
OWNER_TOOL_BINDING_UNVERIFIED = "OWNER_TOOL_BINDING_UNVERIFIED"

DEFAULT_PROFILE_DIR = Path.home() / ".local" / "state" / "aioa-browser-profile"
CONSENT_FILENAME = "owner_consent.json"


def require_non_root(euid: int | None = None) -> None:
    """Refuse to run the owner browser as root. Chromium will not
    start sandboxed as root; fail fast with a clear code instead
    of letting Playwright silently add ``--no-sandbox``."""
    if (os.geteuid() if euid is None else euid) == 0:
        raise RuntimeError(OWNER_BROWSER_ROOT_REQUIRED)


def load_owner_allowlist(path: str | Path) -> Allowlist:
    """Load the owner-owned allowlist file. The file must exist, be
    owned by the current user, and not be group/other-writable:
    the allowlist is owner policy, and a model or another user
    must not be able to widen it."""
    file = Path(path)
    try:
        info = file.lstat()
    except OSError:
        raise RuntimeError(OWNER_ALLOWLIST_REQUIRED) from None
    if (not stat.S_ISREG(info.st_mode) or file.is_symlink()
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise RuntimeError(OWNER_ALLOWLIST_REQUIRED)
    return Allowlist.from_file(file)


def write_owner_consent(profile_dir: str | Path, *, login_url: str) -> dict:
    """Record the owner's explicit act of starting/resuming this
    session. Contains no credential: only the fact of consent,
    the login URL the owner was shown, and timestamps."""
    record = {
        "owner_initiated": True,
        "login_url": display_url(login_url),
        "login_url_sha256": hashlib.sha256(login_url.encode()).hexdigest(),
        "started_at": time.time(),
    }
    root = absolute_path(profile_dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open_directory(root) as directory:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RuntimeError(OWNER_CONSENT_REQUIRED)
        fd = os.open(CONSENT_FILENAME, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise RuntimeError(OWNER_CONSENT_REQUIRED)
            os.fchmod(stream.fileno(), 0o600)
            stream.truncate(0)
            json.dump(record, stream, indent=2)
    return record


def read_owner_consent(profile_dir: str | Path) -> dict | None:
    """Return the consent record for this profile, or None. A
    malformed record is treated as no consent."""
    try:
        with read_file(absolute_path(profile_dir) / CONSENT_FILENAME) as (stream, directory):
            info, owner = os.fstat(stream.fileno()), os.fstat(directory)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o077 or owner.st_uid != os.getuid() or owner.st_mode & 0o077):
                return None
            raw = stream.read(4097)
            record = json.loads(raw) if len(raw) <= 4096 else None
    except (OSError, ValueError, RecursionError):
        return None
    if type(record) is not dict or record.get("owner_initiated") is not True:
        return None
    return record


def _clear_owner_consent(profile_dir: str | Path) -> None:
    try:
        with open_directory(absolute_path(profile_dir)) as directory:
            os.unlink(CONSENT_FILENAME, dir_fd=directory)
    except FileNotFoundError:
        pass


class OwnerBrowserSession:
    """One Core-owned browser session bound to one profile.

    The session is created by the Core, but it only becomes usable
    for agent work through an explicit owner act
    (:meth:`begin_owner_login` / :meth:`resume`). Until then — and
    after ``stop()`` / ``logout()`` — every agent action raises
    ``OWNER_CONSENT_REQUIRED``.
    """

    def __init__(
        self,
        *,
        profile_dir: str | Path = DEFAULT_PROFILE_DIR,
        allowlist: Allowlist,
        executable_path: str | None = None,
        headless: bool = True,
        egress: EgressConfig | None = None,
        session_urls_path: str | Path | None = None,
        download_sink: DownloadSink | None = None,
    ):
        require_non_root()
        self.profile_dir = Path(profile_dir)
        self.allowlist = (load_session_urls(session_urls_path, allowlist)
                          if session_urls_path is not None else Allowlist(list(allowlist.entries)))
        self.executable_path = executable_path
        self.headless = headless
        self.egress = egress or EgressConfig()
        self._download_sink = download_sink
        self._browser = None
        self._handover_pending = False
        self._consent = None
        self._resumed_auth = None

    # -- browser construction (Playwright needed only here) --------
    def _new_browser(self, *, owner_handover: bool = False):
        if self._browser is not None:
            raise RuntimeError("OWNER_BROWSER_ALREADY_RUNNING")
        flags = chromium_flags(self.egress, self.allowlist)
        require_qualified_launch(self.allowlist, exact_urls=isinstance(self.allowlist, SessionURLs),
                                 download_capture=self._download_sink is not None,
                                 proxy_configured=self.egress.proxy_url is not None)
        from .browser import SparkhatBrowser

        return SparkhatBrowser(
            profile_dir=self.profile_dir,
            allowlist=self.allowlist,
            executable_path=self.executable_path,
            headless=False if owner_handover else self.headless,
            extra_chromium_args=flags,
            download_sink=self._download_sink,
            download_ready=self.agent_ready,
        )

    # -- consent ----------------------------------------------------
    def agent_ready(self) -> bool:
        """True only when all of these hold: the owner explicitly
        started/resumed this session (consent record present), the
        profile reports ``agent_active``, the browser is running,
        and no STOP was requested. A session cookie, a matching
        URL or a DONE file alone never satisfies this."""
        browser = self._browser
        if (self._handover_pending or browser is None or not browser.is_running
                or browser.profile.stop_requested()):
            return False
        if self._consent is None or read_owner_consent(self.profile_dir) != self._consent:
            return False
        status = browser.profile.read_status()
        if type(status) is not dict or status.get("state") != "agent_active":
            return False
        if self._resumed_auth is not None:
            url, cookie = self._resumed_auth
            if browser.persistent_session_cookie(url, (cookie,)) is None:
                self.stop()
                return False
        return not browser.profile.stop_requested()

    def require_agent_ready(self) -> None:
        if not self.agent_ready():
            raise RuntimeError(OWNER_CONSENT_REQUIRED)

    # -- owner handover ----------------------------------------------
    def manual_handover(self, login_url: str, *, until, stop, cancel, revoked):
        """Owner-only handoff. DONE ends observation, never grants agent access."""
        from .manual_return import _check, wait_for_return

        _check(stop, cancel, revoked, until)
        if self._browser is not None or self._handover_pending or self._download_sink is not None:
            raise RuntimeError("HANDOVER_BUSY")
        self.allowlist.check(login_url)
        browser = self._new_browser(owner_handover=True)
        self._handover_pending = True
        try:
            _check(stop, cancel, revoked, until)
            browser.launch()
            self._browser = browser
            self._revoke_consent()
            _check(stop, cancel, revoked, until)
            browser.profile.write_status("owner_login", url="")
            browser.goto(login_url, timeout=8000, wait_until='commit')
            _check(stop, cancel, revoked, until)
            return wait_for_return(self, until=until, stop=stop, cancel=cancel, revoked=revoked)
        finally:
            try:
                self.stop()
            finally:
                self._handover_pending = False

    def begin_owner_login(
        self,
        login_url: str,
        *,
        success_url_patterns: list[str] | None = None,
        session_cookie_names: list[str] | None = None,
        timeout_s: float = 600,
    ):
        """Explicit owner act: launch headed, hand the window to the
        owner for manual login + MFA, wait for the login to be
        detected. The headed session closes at the end of handover.
        Agent actions require a subsequent explicit resume and its
        protected endpoint and persistent session checks."""
        self.allowlist.check(login_url)
        if manual_only(login_url):
            raise RuntimeError("GOOGLE_MANUAL_ONLY")
        browser = self._new_browser(owner_handover=True)
        from .handover import start_owner_login, wait_for_owner_login

        browser.launch()
        self._browser = browser
        self._handover_pending = True
        try:
            self._revoke_consent()
            start_owner_login(browser, login_url)
            result = wait_for_owner_login(
                browser,
                success_url_patterns=success_url_patterns or [],
                session_cookie_names=session_cookie_names or [],
                timeout_s=timeout_s,
            )
            if result.ok and browser.profile.stop_requested():
                result.ok, result.method = False, "stopped"
            return result
        finally:
            try:
                self.stop()
            finally:
                self._handover_pending = False

    def resume(self, app_url: str, *, session_cookie_names: list[str] | None = None):
        """Explicit owner act: relaunch headless with the saved
        profile and visit a site-configured, authentication-required
        endpoint. Requires a direct successful response and a scoped,
        unexpired persistent cookie. Returns the cookie name, or
        None when a new owner handover is required."""
        self.allowlist.check(app_url)
        if manual_only(app_url):
            raise RuntimeError("GOOGLE_MANUAL_ONLY")
        browser = self._new_browser()
        browser.profile.authorize_resume()
        browser.launch()
        self._browser = browser
        self._handover_pending = True
        try:
            names = tuple(session_cookie_names or ())
            cookie = browser.persistent_session_cookie(app_url, names) if names else None
            if cookie is not None:
                response = browser.goto(app_url, timeout=5000)
                if (not browser.authenticated_navigation(app_url, response)
                        or browser.persistent_session_cookie(app_url, (cookie,)) is None):
                    cookie = None
            # The profile serializes the final consent write with an owner STOP.
            with browser.profile._guard():
                if browser.profile.stop_requested() or self._browser is not browser:
                    cookie = None
                if cookie is not None:
                    self._resumed_auth = app_url, cookie
                    self._consent = write_owner_consent(self.profile_dir, login_url=app_url)
            if cookie is None:
                self.stop()
            return cookie
        except BaseException:
            self.stop()
            raise
        finally:
            self._handover_pending = False

    # -- guarded agent actions (post-login only) --------------------
    def goto(self, url: str, **kwargs) -> None:
        self.require_agent_ready()
        if manual_only(url):
            raise RuntimeError("GOOGLE_MANUAL_ONLY")
        response = self._browser.goto(url, **kwargs)
        if (self._resumed_auth is not None and url == self._resumed_auth[0]
                and not self._browser.authenticated_navigation(url, response)):
            self.stop()
            raise RuntimeError(OWNER_CONSENT_REQUIRED)

    def click(self, selector: str, timeout: float = 5000) -> None:
        self.require_agent_ready()
        self._browser.click(selector, timeout=timeout)

    def type_text(self, selector: str, text: str, timeout: float = 5000) -> None:
        self.require_agent_ready()
        self._browser.type_text(selector, text, timeout=timeout)

    def inspect(self) -> dict:
        self.require_agent_ready()
        return self._browser.inspect()

    def current_url(self) -> str:
        self.require_agent_ready()
        return self._browser.current_url()

    # -- logout / stop ------------------------------------------------
    def logout(self) -> None:
        """Clear cookies + storage, then end the session. The
        consent record is removed: a logged-out profile never
        authorises agent work until the owner starts a new
        session."""
        try:
            if self._browser is not None:
                self._browser.logout()
        finally:
            self.stop()

    def stop(self) -> None:
        """STOP: close the browser, kill leftover Chromium on this
        profile, release the lock, remove the consent record."""
        browser = self._browser
        if browser is not None:
            try:
                self._revoke_consent()
            finally:
                try:
                    browser.stop()
                finally:
                    self._browser = None

    def _revoke_consent(self) -> None:
        self._consent = None
        self._resumed_auth = None
        _clear_owner_consent(self.profile_dir)

    def request_stop(self) -> None:
        """Ask a running session to stop at the next poll."""
        ProfileManager(self.profile_dir).request_stop()
