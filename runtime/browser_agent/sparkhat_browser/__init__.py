"""sparkhat_browser — owner-login Chromium session, vendored into AIOA Core.

Vendored from MUSE CONSULTATION 01 (``aioa-sparkhat-muse-consultation-01``,
SHA-256 ``4a59ff9ee1ef8f54c64265b131b98e2b2da1be1c71059f4002b96995706e5da0``),
integrated as ``runtime.browser_agent.sparkhat_browser`` so the existing
Core, the bwrap capsule (which mounts ``runtime/`` read-only) and the
source seal in ``runtime.meta_hackathon.runtime_adapter`` cover it.

Public, interactive Chromium session with manual owner login + MFA and a
persistent private profile. The agent never types credentials and never
reads password fields; the owner logs in by hand in a headed window and
the agent resumes only after the handover detects the login.

This package imports only stdlib-only modules eagerly.
``browser`` and ``handover`` need
Playwright, which is an optional extra (``.[browser]``), so they are
resolved lazily: importing this package must never fail on a host
without Playwright.
"""
from __future__ import annotations

from .allowlist import Allowlist, BlockedUrl
from .download_sink import DownloadReceipt, DownloadRejected, DownloadSink
from .profile import ProfileLocked, ProfileManager
from .session_urls import SessionURLs, load_session_urls

__all__ = [
    "Allowlist",
    "BlockedUrl",
    "DownloadReceipt",
    "DownloadRejected",
    "DownloadSink",
    "LoginResult",
    "ProfileLocked",
    "ProfileManager",
    "SessionURLs",
    "SparkhatBrowser",
    "load_session_urls",
    "start_owner_login",
    "wait_for_owner_login",
]

__version__ = "0.1.0"


def __getattr__(name: str):
    if name == "SparkhatBrowser":
        from .browser import SparkhatBrowser

        return SparkhatBrowser
    if name in ("LoginResult", "start_owner_login", "wait_for_owner_login"):
        from .handover import LoginResult, start_owner_login, wait_for_owner_login

        return {"LoginResult": LoginResult,
                "start_owner_login": start_owner_login,
                "wait_for_owner_login": wait_for_owner_login}[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
