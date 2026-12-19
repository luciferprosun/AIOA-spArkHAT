"""Passive Owner handover for a dedicated profile. No browser calls, decisions or Resume."""
from dataclasses import dataclass
import os
from pathlib import Path
import stat
from threading import get_ident
from time import monotonic_ns

from runtime.browser_agent.sparkhat_browser.core import (
    OwnerBrowserSession, DEFAULT_PROFILE_DIR, CONSENT_FILENAME)
from runtime.browser_agent.sparkhat_browser.profile import ProfileManager
from runtime.browser_agent.sparkhat_browser._private_fs import open_directory, stamp
from runtime.host_authority_platform.wire import require, uint


def _check(stop,cancel,revoked,until):
    require(not any(signal.is_set() for signal in (stop,cancel,revoked))
            and uint(until,monotonic_ns()+1),"HANDOVER_CANCELLED")


def _absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise RuntimeError("HANDOVER_CONFLICT")


def _private(directory):
    require(directory.is_absolute() and directory.resolve(strict=True)==directory
            and directory!=DEFAULT_PROFILE_DIR and os.getuid()!=0 and os.getresuid()==(os.getuid(),)*3,
            "HANDOVER_DEDICATED_PROFILE")
    with open_directory(directory) as fd:
        row=os.fstat(fd)
        require(stat.S_IMODE(row.st_mode)==0o700 and row.st_uid==os.getuid(),"HANDOVER_DIRECTORY")
        return row.st_dev,row.st_ino


def _metadata(path,*,empty=False):
    row=path.lstat()
    require(stat.S_ISREG(row.st_mode) and row.st_uid==os.getuid() and row.st_nlink==1
            and stat.S_IMODE(row.st_mode)&0o022==0 and (not empty or row.st_size==0),
            "HANDOVER_FILE_CHANGED")
    return stamp(row)


def _observe(profile):
    """No page, URL, token or cookie argument. No reads of the browser's storage."""
    require(type(profile) is ProfileManager and profile._locked,"HANDOVER_NOT_HELD")
    root=profile.profile_dir
    for actual,name in ((profile.status_path,"status.json"),(profile.lock_path,"lock.json"),
                        (profile.stop_path,"STOP"),(profile.done_path,"DONE")):
        require(actual==root/name,"HANDOVER_PATH_CHANGED")
    identity=_private(root)
    _absent(root/CONSENT_FILENAME)
    _absent(profile.stop_path)
    lock=_metadata(profile.lock_path)
    marker=_metadata(profile.status_path)
    owner=profile._read_lock()
    status=profile.read_status()
    require(owner is not None and owner.pid==os.getpid() and type(status) is dict
            and status.get("state")=="owner_login" and status.get("pid")==os.getpid()
            and status.get("profile_dir")==str(root) and status.get("url")==""
            and lock==_metadata(profile.lock_path) and marker==_metadata(profile.status_path)
            and identity==_private(root),"HANDOVER_STATE_CHANGED")
    return identity,lock,marker


@dataclass(frozen=True,slots=True)
class PauseResult:
    state: str = "SEPARATE_RESUME_REQUIRED"
    authentication_verified: bool = False
    can_dispatch: bool = False
    can_resume: bool = False


def _wait(profile,guard,stop,cancel,revoked,until):
    def current():
        _check(stop,cancel,revoked,until)
        guard()
        state=_observe(profile)
        _check(stop,cancel,revoked,until)
        return state
    original=current()
    _absent(profile.done_path)
    while True:
        require(current()==original,"HANDOVER_PROFILE_REPLACED")
        try:
            event=_metadata(profile.done_path,empty=True)
        except FileNotFoundError:
            remaining=(until-monotonic_ns())/10**9
            require(remaining>0,"HANDOVER_EXPIRED")
            stop.wait(min(remaining,0.050))
            continue
        require(current()==original and event==_metadata(profile.done_path,empty=True),
                "HANDOVER_EVENT_CHANGED")
        _absent(profile.stop_path)
        _check(stop,cancel,revoked,until)
        return PauseResult()


def wait_for_return(session,*,until,stop,cancel,revoked):
    """For the existing Core handover after consent revocation and an empty-URL status write.

    The caller retains the manual pause and owns verified cleanup. A request to return
    control cannot clear STOP, prove login or reactivate any grant.
    """
    require(type(session) is OwnerBrowserSession and session._handover_pending
            and session._browser is not None,"HANDOVER_NOT_PENDING")
    thread=get_ident()
    browser=session._browser
    profile=browser.profile
    def guard():
        require(get_ident()==thread and session._handover_pending and session._browser is browser
                and browser.profile is profile and profile.profile_dir==Path(session.profile_dir).absolute()
                and session._consent is None and session._resumed_auth is None
                and session._download_sink is None,"HANDOVER_ACCESS_DRIFT")
    return _wait(profile,guard,stop,cancel,revoked,until)
