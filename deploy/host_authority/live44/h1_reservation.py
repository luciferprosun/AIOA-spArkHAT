"""One local protected operation before a fresh H1 display. No decision or authorization."""
import os
import stat
import time

from h2_recovery import _durable, _read, _stamp, _require_supported_mount
from runtime.host_authority_platform.wire import require, digest, uint
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero
from runtime.browser_agent.sparkhat_browser import _h2_xfce as x


def _reserve(directory, request):
    challenge = request["challenge_sha256"]
    now = time.monotonic_ns()
    require(_nonzero(challenge) and request["action"] == x.ACTION and request["scope"] == x.SCOPE
            and request["boot"] == x.linux.boot_id() and uint(request["opened_ns"],1,now)
            and uint(request["deadline_ns"],now+1,request["opened_ns"]+60*x.SECOND),
            "H1_RESERVATION_DENIED")
    name = "xfce-"+challenge+".json"
    row = dict(schema=x.PREFIX+"spent.v2", request_sha256=digest(request), challenge_sha256=challenge,
               boot=request["boot"], reusable=False)
    stamp = _durable(directory,name,row)
    observed,info = _read(directory,name,0o400,os.geteuid())
    reserved = time.monotonic_ns()
    require(stamp==_stamp(info) and observed==row and digest(request)==row["request_sha256"]
            and reserved < request["deadline_ns"], "H1_RESERVATION_UNKNOWN")
    return dict(schema=x.BURN, request_sha256=digest(request), challenge_sha256=challenge,
                reserved_ns=reserved, history_sha256=digest(row), reusable=False)


def reserve_once(request):
    from runtime.host_authority_platform.host_state import Publication
    from runtime.host_authority_platform.launch_contract import STATE
    from runtime.host_authority_platform.supervisor import _root_directory
    from h2_subject import _idle, _PENDING
    require(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0), "H1_SUPERVISOR_REQUIRED")
    pub = Publication()
    try:
        pub.check()
        _idle()
        require(_PENDING.name not in os.listdir(pub.directory), "H1_PENDING_CONFLICT")
        fd = _root_directory(STATE/"h1-xfce-history")
        try:
            _require_supported_mount(fd)
            require(stat.S_IMODE(os.fstat(fd).st_mode)==0o700, "H1_HISTORY_PERMISSIONS")
            result = _reserve(fd,request)
            pub.check()
            _idle()
            return result
        finally:
            os.close(fd)
    finally:
        pub.close()

def _match_spent(directory,proof):
    request=proof["request"]
    sha=request["challenge_sha256"]
    require(_nonzero(sha) and proof["kind"]==x.KIND,"H1_HISTORY_INVALID")
    name="xfce-"+sha+".json"
    expected=dict(schema=x.PREFIX+"spent.v2", request_sha256=digest(request), challenge_sha256=sha,
                  boot=request["boot"], reusable=False)
    row,info=_read(directory,name,0o400,os.geteuid())
    require(row==expected and digest(row)==proof["reservation"]["body"]["history_sha256"],
            "H1_HISTORY_DRIFT")
    return _stamp(info)


def recheck_origin(value,verifier,enrollment,authority=None):
    """Supervisor's independent check, including the durable marker inaccessible to the operator."""
    from runtime.host_authority_platform.launch_contract import STATE
    from runtime.host_authority_platform.supervisor import _root_directory
    from runtime.browser_agent.sparkhat_browser import _h2_authority as a
    require(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),"H1_SUPERVISOR_REQUIRED")
    paths=(a.ETC/"h1-review-keys.json",a.ETC/"h1-xfce-proof.json")
    keys,proof=tuple(a._root_json(path) for path in paths)
    target=x.verify(value,verifier,enrollment,keys,proof,time.monotonic_ns())
    fd=_root_directory(STATE/"h1-xfce-history")
    try:
        _require_supported_mount(fd)
        require(stat.S_IMODE(os.fstat(fd).st_mode)==0o700,"H1_HISTORY_PERMISSIONS")
        from live44_decisions import archive_h1
        stamp=_match_spent(fd,proof)
        archive_h1(fd,proof,verifier,enrollment,authority=authority)
        require(digest(keys)==digest(a._root_json(paths[0])) and digest(proof)==digest(a._root_json(paths[1]))
                and stamp==_match_spent(fd,proof) and time.monotonic_ns()<value.h1.expires_ns,
                "H1_PROTECTED_HISTORY_CHANGED")
        return target,stamp
    finally:
        os.close(fd)
