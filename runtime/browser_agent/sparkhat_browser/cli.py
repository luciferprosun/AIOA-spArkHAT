# Vendored verbatim from MUSE CONSULTATION 01 (aioa-sparkhat-muse-consultation-01,
# src/sparkhat_browser/cli.py). See runtime/browser_agent/sparkhat_browser/__init__.py.
"""CLI for the reference implementation.

    python -m runtime.browser_agent.sparkhat_browser.cli --help

Commands
--------
start   Launch the browser (headed by default for owner login),
        run the owner-login handover, then hold the session until
        STOP is requested or --hold-seconds expires.
login   Alias of start with the handover made explicit.
status  Print status.json for a profile (no browser launch).
resume  Relaunch headless with an existing profile and check that
        the session is still alive (cookie / protected page).
logout  Launch headless, clear cookies + storage, close.
stop    Write the STOP flag and kill Chromium processes bound to
        the profile; release the lock.
clean   stop, then delete the profile directory (needs --yes).

This CLI is a *reference* operator tool. In AIOA spArkHAT the same
classes (SparkhatBrowser / ProfileManager / handover) should be
driven by the Core as a long-lived service, not by short-lived
CLI invocations — see README.md.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

from .allowlist import Allowlist
from .browser import DEFAULT_EXECUTABLE, SparkhatBrowser
from .core import OwnerBrowserSession
from .handover import start_owner_login, wait_for_owner_login
from .profile import ProfileLocked, ProfileManager
from .session_urls import display_url


def _load_allowlist(path: str | None) -> Allowlist:
    if path:
        return Allowlist.from_file(path)
    return Allowlist.from_strings([])


def _browser(args) -> SparkhatBrowser:
    return SparkhatBrowser(
        profile_dir=args.profile_dir,
        allowlist=_load_allowlist(args.allowlist),
        executable_path=args.executable or DEFAULT_EXECUTABLE,
        headless=not args.headed,
    )


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--profile-dir", required=True, help="dedicated Chromium profile dir")
    p.add_argument("--allowlist", default=None, help="allowlist.json path")
    p.add_argument("--executable", default=None, help="Chromium executable path")


def cmd_status(args) -> int:
    mgr = ProfileManager(args.profile_dir)
    status = mgr.read_status()
    print(json.dumps(status or {"state": "unknown", "profile_dir": args.profile_dir}, indent=2))
    print(f"lock held: {mgr.lock_path.exists()}")
    print(f"chromium pids on this profile: {mgr.find_chromium_pids()}")
    return 0


def cmd_start(args) -> int:
    browser = _browser(args)
    try:
        browser.launch()
    except ProfileLocked as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: could not launch Chromium: {exc}", file=sys.stderr)
        return 1
    try:
        if args.login_url:
            start_owner_login(browser, args.login_url)
            result = wait_for_owner_login(
                browser,
                success_url_patterns=args.success_pattern or [],
                session_cookie_names=args.session_cookie or [],
                timeout_s=args.login_timeout,
                allow_enter=True,
            )
            print(f"[handover] ok={result.ok} method={result.method} url={result.url} "
                  f"elapsed={result.elapsed_s:.1f}s")
            if not result.ok:
                print("Owner login was not detected — stopping without agent work.", file=sys.stderr)
                return 3
        state = "Login detected. Explicit Resume required" if args.login_url else "Browser running"
        print(f"{state} at {display_url(browser.current_url())}; "
              f"holding for {args.hold_seconds}s or until STOP …")
        deadline = time.time() + args.hold_seconds
        while time.time() < deadline:
            if browser.profile.stop_requested():
                print("[agent] STOP requested.")
                break
            time.sleep(1)
        return 0
    finally:
        browser.stop()
        print("[agent] stopped, lock released.")


def cmd_resume(args) -> int:
    session = OwnerBrowserSession(
        profile_dir=args.profile_dir,
        allowlist=_load_allowlist(args.allowlist),
        executable_path=args.executable or DEFAULT_EXECUTABLE,
    )
    try:
        cookie = session.resume(args.app_url, session_cookie_names=args.session_cookie)
        if cookie is None:
            print("[resume] Owner login handover required.")
            return 4
        print("[resume] Protected endpoint and persistent session verified.")
        return 0
    except ProfileLocked as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: could not resume Chromium: {exc}", file=sys.stderr)
        return 1
    finally:
        session.stop()


def cmd_logout(args) -> int:
    browser = _browser(args)
    try:
        browser.launch()
    except ProfileLocked as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: could not launch Chromium: {exc}", file=sys.stderr)
        return 1
    try:
        browser.logout()
        print("[logout] cookies and storage cleared.")
        return 0
    finally:
        browser.stop()


def cmd_stop(args) -> int:
    mgr = ProfileManager(args.profile_dir)
    mgr.request_stop()
    pids = mgr.kill_chromium(timeout=5.0)
    print(f"[stop] STOP flag written; signalled chromium pids: {pids}")
    print(f"[stop] remaining chromium pids on profile: {mgr.find_chromium_pids()}")
    mgr.release_lock()
    return 0


def cmd_clean(args) -> int:
    if not args.yes:
        print("Refusing to delete the profile without --yes.", file=sys.stderr)
        return 2
    cmd_stop(args)
    shutil.rmtree(args.profile_dir, ignore_errors=True)
    print(f"[clean] removed {args.profile_dir}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sparkhat-browser")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("start", help="launch + owner login handover + hold")
    _add_common(s)
    s.add_argument("--login-url", default=None)
    s.add_argument("--success-pattern", action="append", default=[])
    s.add_argument("--session-cookie", action="append", default=[])
    s.add_argument("--login-timeout", type=float, default=600)
    s.add_argument("--hold-seconds", type=float, default=300)
    s.add_argument("--headed", action="store_true", help="headed browser (owner login)")
    s.set_defaults(func=cmd_start)

    lg = sub.add_parser("login", help="alias of start")
    _add_common(lg)
    lg.add_argument("--login-url", required=True)
    lg.add_argument("--success-pattern", action="append", default=[])
    lg.add_argument("--session-cookie", action="append", default=[])
    lg.add_argument("--login-timeout", type=float, default=600)
    lg.add_argument("--hold-seconds", type=float, default=300)
    lg.add_argument("--headed", action="store_true")
    lg.set_defaults(func=cmd_start)

    st = sub.add_parser("status", help="show profile status")
    _add_common(st)
    st.set_defaults(func=cmd_status)

    r = sub.add_parser("resume", help="relaunch and check the saved session")
    _add_common(r)
    r.add_argument("--app-url", required=True, help="authentication-required endpoint")
    r.add_argument("--session-cookie", action="append", required=True)
    r.set_defaults(func=cmd_resume)

    lo = sub.add_parser("logout", help="clear cookies/storage, close")
    _add_common(lo)
    lo.set_defaults(func=cmd_logout)

    sp = sub.add_parser("stop", help="STOP + kill chromium on this profile")
    _add_common(sp)
    sp.set_defaults(func=cmd_stop)

    c = sub.add_parser("clean", help="stop and delete the profile dir")
    _add_common(c)
    c.add_argument("--yes", action="store_true")
    c.set_defaults(func=cmd_clean)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
