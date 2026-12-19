"""Private LIVE44 H1 v2 prompt. Only a fresh Polkit challenge can be requested here."""
import sys

_HOME = "/opt/aioa-direct-chat"
_IMAGE = _HOME + "/image"
if __name__ == "__main__":
    if (len(sys.argv) != 7 or sys.argv[0] != _IMAGE + "/live44_prompt.py"
            or sys.executable != "/usr/bin/python3.12" or not sys.flags.isolated
            or not sys.flags.no_site or not sys.flags.dont_write_bytecode):
        raise SystemExit(78)
    sys.path[:] = ["/usr/lib/python3.12", "/usr/lib/python3.12/lib-dynload", _IMAGE, _IMAGE + "/runtime"]

from contextlib import contextmanager, ExitStack
from dataclasses import asdict, dataclass
import json
import socket
import threading
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import pwd
import re
import time

import h2_recovery as files
import live44_custody as custody
import live44_review as review
from h2_pending import _session
from h2_subject import _check_process
from native_flow import cookie_hash, policy_readback, pam_graph
from role_manager import _manager
from runtime.host_authority_platform import linux
from runtime.host_authority_platform.host_state import Publication, _noreplace
from runtime.host_authority_platform.launch_contract import RUN, STATE
from runtime.host_authority_platform.supervisor import _root_directory, _root_bytes, _stamp
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf, _h2_authority as a, _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _signed, _nonzero

NAME = "h1-xfce-pending.json"
RULE = "f8b25590591b7c0827bcf33204fb352f309dde0babdd5dc32eab9552730d344e"
POLICY = "58d57c7f78918b596b93f8ee56ad434e4f25108b5fa46556d01c737a234e1295"
RULE_PATH = Path("/etc/polkit-1/rules.d/49-aioa-live44-h1-xfce-adopt.rules")
ACTION_PATH = Path("/usr/share/polkit-1/actions") / (xf.ACTION + ".policy")


def _idle():
    review._idle_h1()
    for name in (*custody.STOP, "STOP.json", "p2-exact-get.json"):
        h._absent(RUN / name)


def _policy(record):
    # The supervisor checks all ordered rules, the H2 action, the real PAM graph and this H1 action.
    require(sha256(_root_bytes(RULE_PATH, 1 << 20)).hexdigest() == RULE
            and sha256(_root_bytes(ACTION_PATH, 1 << 20)).hexdigest() == POLICY
            and policy_readback(tuple(pam_graph())) == record["policy_sha256"], "H1_POLICY_DRIFT")


def details(row):
    """Public check details for the protected caller. No cookie, approval or password."""
    req = row["request"]
    require(req["action"] == xf.ACTION and req["scope"] == xf.SCOPE, "H1_SCOPE")
    return {"aioa.request_sha256": digest(req), "aioa.pending_sha256": digest(row),
            "polkit.message": "AIOA LIVE44 H1 | historical observation only | request " + digest(row)}


def check_args(ex, row, ident):
    """Build the existing GDBus CheckAuthorization payload without sending anything."""
    from native_gio import _gi, process_subject
    req = row["request"]
    require(type(ex) is h._Execution and (ex.pid, ex.start_ticks) == (row["pid"], row["start_ticks"])
            and (ex.host.uid, ex.host.gid, ex.host.boot_id) == (req["uid"], req["gid"], req["boot"])
            and ex.session_sha256 == req["session_sha256"] and ex.owner_sha256 == req["owner_sha256"]
            and digest(xf.subject(ex.release, ex.component_sha256)) == req["subject_sha256"]
            and type(ident) is str and 0 < len(ident) <= 128 and time.monotonic_ns() < req["deadline_ns"],
            "H1_CHECK_CONTEXT")
    GLib, *_ = _gi()
    return GLib.Variant("((sa{sv})sa{ss}us)", (process_subject(ex), xf.ACTION, details(row), 1, ident))


def begin_fields(row, caller_pid, args):
    """After native_gio.authority and sender checks. Only the cookie digest may leave the agent."""
    action, message, _icon, values, cookie, identities = args
    expected = {"polkit.caller-pid": str(caller_pid), "polkit.subject-pid": str(row["pid"])}
    require(uint(caller_pid, 2, 2147483647) and action == xf.ACTION
            and message == details(row)["polkit.message"] and values == expected
            and canonical_bytes(identities) == canonical_bytes([("unix-user", {"uid": row["request"]["uid"]})]),
            "H1_CALLBACK_CHANGED")
    return cookie_hash(cookie)


def _row(req, subject, pair, reservation, pid, ticks, user, session):
    require(uint(pid, 2, 2147483647) and uint(ticks, 1)
            and type(user) is str and user != "root" and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user)
            and type(session) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", session), "H1_LOCAL_OPERATOR")
    return dict(schema=xf.PREFIX + "xfce-pending.v2", request=req, reviews=pair, reservation=reservation,
                pid=pid, start_ticks=ticks, user=user, session_id=session, seat="seat0",
                displayed_sha256=sha256(xf.display(req, subject)).hexdigest())


def _match(row, subject, record, pair, burn, boot, now, args):
    """Structural checks on the already opened review pair and assessor reservation."""
    req = row["request"]
    issued = max(pair[k]["body"]["issued_ns"] for k in review.CODES)
    expires = min(pair[k]["body"]["expires_ns"] for k in review.CODES)
    require(uint(req["adoption_expires_ns"], now + 1, expires), "H1_REVIEW_WINDOW")
    target = review._adoption_material(record, subject, pair, req["session_sha256"], boot,
                                       req["adoption_expires_ns"])
    review._check_request(target, req, issued, now)
    stamp = dict(schema=xf.PREFIX+"spent.v2", request_sha256=digest(req),
                 challenge_sha256=req["challenge_sha256"], boot=boot, reusable=False)
    require(uint(burn["reserved_ns"], req["opened_ns"], now), "H1_RESERVATION_TIME")
    xf._equal(burn, dict(schema=xf.BURN, request_sha256=digest(req), challenge_sha256=req["challenge_sha256"],
                         reserved_ns=burn["reserved_ns"], history_sha256=digest(stamp), reusable=False))
    xf._equal(row, _row(req, subject, pair, row["reservation"], row["pid"], row["start_ticks"],
                        row["user"], row["session_id"]))
    check = details(row)
    require(tuple(args) == (str(row["pid"]), row["user"], row["session_id"], "seat0",
                            check["aioa.request_sha256"], check["aioa.pending_sha256"]),
            "H1_CALLER_CHANGED")
    return linux.PeerCredentials(row["pid"], record["operator_uid"], record["operator_gid"])


def _live(directory):
    fd = os.open(NAME, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=directory)
    try:
        # Only the root supervisor holds the live OFD write lock.
        files._lease(fd, fcntl.F_RDLCK, query=True)
        value, info = files._snapshot(directory, NAME, fd, 0o444, 0)
        files._lease(fd, fcntl.F_RDLCK, query=True)
        return value, _stamp(info)
    finally:
        os.close(fd)


def _same(row, stamp):
    fd = _root_directory(RUN)
    try:
        current, current_stamp = _live(fd)
        require(current_stamp == stamp and canonical_bytes(current) == canonical_bytes(row),
                "H1_PENDING_CHANGED")
    finally:
        os.close(fd)


def _predicate(args):
    """Read-only polkitd helper. It cannot issue, retain, or substitute a decision."""
    _idle()
    require(os.getuid() != 0 and os.getresuid() == (pwd.getpwnam("polkitd").pw_uid,)*3,
            "H1_POLICY_ACCOUNT")
    directory = _root_directory(RUN)
    try:
        pending, stamp = _live(directory)
    finally:
        os.close(directory)
    anchors, subject = custody.installed()
    custody.registry.installed_current(anchors).check()
    record, trust, profile, _ = anchors
    boot = linux.boot_id()
    pair, _ = review._pair(canonical_bytes(pending["reviews"]), record, trust, digest(subject),
                           boot, time.monotonic_ns())
    burn, _ = _signed(a.SignatureVerifier(record), record["assessor_public_key"], xf.BURN,
                      canonical_bytes(pending["reservation"]))
    peer = _match(pending, subject, record, pair, burn, boot, time.monotonic_ns(), args)
    account = pwd.getpwnam(pending["user"])
    taken = {peer.uid, record["core_uid"], record["observer_uid"]}
    for entry in profile["accounts"].values():
        taken.update((entry["service_uid"], entry["review_uid"]))
    require((account.pw_name, account.pw_uid, account.pw_gid) == (pending["user"], peer.uid, peer.gid)
            and os.getuid() not in taken, "H1_OPERATOR_DRIFT")
    pidfd = os.pidfd_open(peer.pid)
    try:
        _check_process(peer, pending["start_ticks"], pidfd)
        _same(pending, stamp)
        require(digest(anchors) == digest(custody.read_anchors()) and linux.boot_id() == boot,
                "H1_TRUST_DRIFT")
        _check_process(peer, pending["start_ticks"], pidfd)
        _idle()
        _same(pending, stamp)
        require(time.monotonic_ns() < pending["request"]["deadline_ns"], "H1_PROMPT_EXPIRED")
    finally:
        os.close(pidfd)


def _transport(ex, row, subject):
    """Reuse the scoped native listener. Keep the original H1 request and proof encoding."""
    req = row["request"]
    require(type(ex) is h._Execution and (ex.pid,ex.start_ticks)==(row["pid"],row["start_ticks"])
            and (ex.host.uid,ex.host.gid,ex.host.boot_id)==(req["uid"],req["gid"],req["boot"])
            and ex.session_sha256==req["session_sha256"] and ex.owner_sha256==req["owner_sha256"]
            and digest(xf.subject(ex.release,ex.component_sha256))==digest(subject)==req["subject_sha256"]
            and req["scope"]==xf.SCOPE and req["action"]==xf.ACTION, "H1_TRANSPORT_DRIFT")
    return dict(adoption=row,execution=json.loads(h._json_bytes(asdict(ex))),subject=subject,
                requested_ns=req["opened_ns"],deadline_ns=req["deadline_ns"],
                display_sha256=row["displayed_sha256"])


def adoption_display(pending):
    row = pending["adoption"]
    ex = a._decode(h._Execution,pending["execution"])
    xf._equal(pending,_transport(ex,row,pending["subject"]))
    shown = xf.display(row["request"],pending["subject"])
    require(sha256(shown).hexdigest()==pending["display_sha256"],"H1_VISIBLE_TEXT_DRIFT")
    return shown


def participant(pins,ex):
    """Independent root, seat and PAM readers of the same supervisor-held prompt."""
    from native_flow import Pins
    require(type(pins) is Pins and type(ex) is h._Execution,"H1_PINNED_EXECUTION")
    directory = _root_directory(RUN)
    try:
        row,stamp = _live(directory)
    finally:
        os.close(directory)
    anchors,subject = custody.installed()
    record,trust,profile,_ = anchors
    authority = custody.registry.installed_current(anchors)
    pins.check(ex,record)
    require(ex.host.host_sha256==record["host_sha256"] and ex.owner_sha256==record["owner_sha256"]
            and ex.host.policy_sha256==record["policy_sha256"]
            and digest(record)==row["request"]["enrollment_sha256"]
            and all(pins.agent_uid not in (v["review_uid"],v["service_uid"])
                    for v in profile["accounts"].values()),"H1_PAM_SEPARATION")
    boot = linux.boot_id()
    pair,_ = review._pair(canonical_bytes(row["reviews"]),record,trust,digest(subject),boot,time.monotonic_ns())
    burn,_ = _signed(a.SignatureVerifier(record),record["assessor_public_key"],xf.BURN,
                     canonical_bytes(row["reservation"]))
    args = (str(ex.pid),row["user"],row["session_id"],"seat0",digest(row["request"]),digest(row))
    _match(row,subject,record,pair,burn,boot,time.monotonic_ns(),args)
    pending = _transport(ex,row,subject)
    adoption_display(pending)
    frozen = digest(pending)
    def current():
        _idle()
        authority.check()
        _same(row,stamp)
        require(digest(pending)==frozen and time.monotonic_ns()<pending["deadline_ns"],
                "H1_PROMPT_CHANGED")
    current()
    return (pending,record,ex),current


def pam_body(pending,events):
    """Construct only after the actual agent, full display and supervisor return were authenticated."""
    row = pending["adoption"]
    req = row["request"]
    require(tuple(events)==("begin","paint","completed")
            and events["completed"]["gained"] is True
            and events["begin"]["cookie"]==events["paint"]["cookie"]==events["completed"]["cookie"]
            and events["paint"]["displayed_sha256"]==pending["display_sha256"]
            and events["begin"]["pending"]==digest(pending)
            and req["opened_ns"]<events["paint"]["shown"]<events["completed"]["authenticated"]<req["deadline_ns"],
            "H1_AGENT_SEQUENCE")
    return dict(schema=xf.PAM, action=xf.ACTION, request_sha256=digest(req),
                reservation_sha256=digest(row["reservation"]),displayed_sha256=pending["display_sha256"],
                displayed_ns=events["paint"]["shown"],authenticated_ns=events["completed"]["authenticated"],
                session_sha256=req["session_sha256"],polkit_cookie_sha256=events["begin"]["cookie"],
                identity_uid=req["uid"],active=True,local=True,cached=False,fallback_admin=False,
                authentication="fresh_auth_self")


class H1Window:
    """One H1 conversation on native_gio.Check. No H2 prompt or approval can be accepted here."""
    def __init__(self,pins,ex,pending,guard):
        self.pins,self.ex,self.pending,self.guard = pins,ex,pending,guard
        self.step,self.events,self.stop = "check",{},threading.Event()
        self.returned = None
        self.bound = digest(pending)

    def cancel(self):
        self.stop.set()

    def live(self):
        self.guard()
        require(not self.stop.is_set() and digest(self.pending)==self.bound
                and time.monotonic_ns()<self.pending["deadline_ns"],"H1_GIO_ABORT")

    def event(self,kind,data):
        from native_receipts import _events
        try:
            self.live()
            require(kind==self.step, "H1_GIO_ORDER")
            self.step = "busy"
            if kind=="check":
                require(data==self.bound,"H1_GIO_CONTEXT")
                self.step = "begin"
            elif kind in ("begin","paint","completed"):
                _events(kind,data,self.pins,self.ex,self.pending,self.events,time.monotonic_ns())
                if kind=="begin":
                    self.after=time.monotonic_ns()
                if kind=="paint":
                    require(data["shown"]>self.after,"H1_PREVIOUS_DISPLAY")
                self.events[kind]=data
                self.step={"begin":"paint","paint":"completed","completed":"result"}[kind]
            else:
                require(kind=="result","H1_GIO_CLOSED")
                xf._equal(data,(True,False,details(self.pending["adoption"])))
                self.returned=time.monotonic_ns()
                self.step="finish"
            self.live()
        except BaseException:
            self.cancel()
            raise


@dataclass(frozen=True,repr=False)
class NativeSeat:
    """Existing manager's private control link and Linux pins, never wire input from the operator."""
    pins: object
    link: object
    pam: linux.ProcessPin
    seat: linux.ProcessPin
    seat_pidfd: int


def preflight_seat(native,ex,platform,record):
    from native_flow import Pins
    from runtime.host_authority_platform.launch_channel import ControlLink
    _manager()
    require(type(native) is NativeSeat and type(native.pins) is Pins and type(native.link) is ControlLink
            and type(native.pam) is type(native.seat) is linux.ProcessPin,"H1_PROTECTED_SEAT")
    pins,agent=native.pins,native.link
    require(agent.peer[:2]==(pins.agent_pid,pins.agent_uid) and native.pam.peer==linux.PeerCredentials(*agent.peer)
            and len({native.pam.security_label,native.seat.security_label,platform.security_label})==3
            and native.pam.security_label.endswith(" (enforce)")
            and native.seat.security_label=="aioa-h2-seat (enforce)"
            and native.seat.peer==linux.PeerCredentials(pins.seat_pid,ex.host.uid,ex.host.gid)
            and native.seat.instance_sha256==pins.seat_sha256 and pins.supervisor_pid==os.getpid()
            and platform.instance_sha256==pins.platform_sha256 and platform.peer.uid!=pins.agent_uid
            and native.pam.launch_generation==native.seat.launch_generation==platform.launch_generation
            and native.pam.boot==native.seat.boot==platform.boot==ex.host.boot_id, "H1_NATIVE_ROLE_DRIFT")
    pins.check(ex,record)
    pam=linux.pin_process(native.pam,agent.pidfd)
    seat=linux.pin_process(native.seat,native.seat_pidfd)
    return pam,seat


def fresh_auth(native,ex,pending,platform,operator_pidfd,stop,guard):
    from native_gio import Check, dispatch_check, system_bus, until
    from native_receipts import _receive
    from runtime.browser_agent.sparkhat_browser._h2_linux import _live_channel
    _manager()
    pins,agent=native.pins,native.link
    (request,record,_),still=participant(pins,ex)
    pam,seat=preflight_seat(native,ex,platform,record)
    agent.watch_stop(stop)
    xf._equal(pending,request["adoption"])
    limit=request["deadline_ns"]
    binding=dict(pending=digest(request),seat=pins.seat_sha256)
    retiring=False
    def current():
        guard()
        still()
        require(not stop.is_set() and _session(ex,operator_pidfd)==(pending["user"],pending["session_id"]),
                "H1_XFCE_STOP")
        _policy(record)
        pam.check()
        if not retiring:
            seat.check()
        _live_channel(agent.sock)
    with ExitStack() as stack:
        stack.callback(agent.close)
        current()
        bus=system_bus(stack,pins)
        agent.send("native-prepare",binding,a._live_deadline(limit))
        xf._equal(_receive(agent,"native-ready",limit,current),binding)
        flow=H1Window(pins,ex,request,current)
        check=Check(bus,flow,agent)
        dispatch_check(stack,check)
        until(lambda:flow.step=="finish",flow.live)
        xf._equal(flow.events,check.events)
        agent.send("native-return",dict(pending=digest(request),events=digest(check.events),
                   returned=flow.returned),a._live_deadline(limit))
        proof=_receive(agent,"native-proof",limit,flow.live)
        fields(proof,("pam",))
        raw=canonical_bytes(proof["pam"])
        auth,_=_signed(a.SignatureVerifier(record),record["pam_public_key"],xf.PAM,raw)
        xf._equal(auth,pam_body(request,check.events))
        flow.live()
        retiring=True
        end=dict(pending=digest(request))
        agent.send("native-retire",end,a._live_deadline(limit))
        xf._equal(_receive(agent,"native-idle",limit,flow.live),end)
        agent.send("h-one-close",end,a._live_deadline(limit))
        xf._equal(_receive(agent,"h-one-closed",limit,flow.live),end)
        agent.sock.shutdown(socket.SHUT_WR)
    guard()
    return raw


def _retire(directory, fd, row, retired):
    # Preserve the marker even on cancellation. Never replace or delete an unknown file.
    original, info = files._snapshot(directory, NAME, fd, 0o444, 0)
    require(canonical_bytes(row) == canonical_bytes(original), "H1_RETIREMENT_UNKNOWN")
    require(_stamp(info) == _stamp(os.stat(NAME, dir_fd=directory, follow_symlinks=False)),
            "H1_RETIREMENT_CHANGED")
    _noreplace(directory, NAME, retired)
    os.fsync(directory)
    saved, _ = files._snapshot(directory, retired, fd, 0o444, 0)
    xf._equal(saved, row)


@contextmanager
def owner_window(ex, operator_pidfd, req, subject, pair, reservation, stop, history_stamp, guard):
    """After manager_adoption has verified both reviews and the signed durable reservation."""
    _manager()
    _idle()
    guard()
    anchors, actual = custody.installed()
    custody.registry.installed_current(anchors).check()
    record = anchors[0]
    require(type(ex) is h._Execution and type(stop) is a._SessionStop
            and ex.session_sha256 == req["session_sha256"] and not stop.is_set()
            and digest(actual) == digest(subject) == req["subject_sha256"]
            and digest(record) == req["enrollment_sha256"], "H1_SUPERVISOR_WINDOW")
    user, session = _session(ex, operator_pidfd)
    row = _row(req, subject, pair, reservation, ex.pid, ex.start_ticks, user, session)
    token = req["challenge_sha256"]
    require(_nonzero(token), "H1_NO_CHALLENGE")
    def current():
        _idle()
        guard()
        require(not stop.is_set() and linux.boot_id() == req["boot"]
                and digest(custody.read_anchors()) == digest(anchors)
                and review._history_stamp(req, reservation) == history_stamp,
                "H1_RESERVATION_DRIFT")
        _policy(record)
        require(_session(ex, operator_pidfd) == (user, session), "H1_SESSION_DRIFT")
        guard()
        _idle()
        require(not stop.is_set() and time.monotonic_ns() < req["deadline_ns"], "H1_PROMPT_STOP")
    with ExitStack() as stack:
        pub = Publication()
        stack.callback(pub.close)
        directory = pub.directory
        h._absent(RUN / NAME)
        pub.check()
        current()
        history = _root_directory(STATE/"h1-xfce-history")
        stack.callback(os.close, history)
        files._require_supported_mount(history)
        # One presentation per already reserved challenge. A torn marker is spent.
        files._durable(history, "display-"+token+".json",
                       dict(request_sha256=digest(req), pending_sha256=digest(row), reusable=False))
        stage = ".h1-stage-" + token
        fd = files._file(directory, stage)
        stack.callback(os.close, fd)
        files._lease(fd, fcntl.F_WRLCK)
        files._write(fd, row, 0o444)
        os.fsync(directory)
        current()
        pub.check()
        _noreplace(directory, stage, NAME)
        stack.callback(_retire, directory, fd, row, ".h1-retired-"+token)
        os.fsync(directory)
        stamp = _stamp(os.fstat(fd))
        _same(row, stamp)
        current()
        yield row
        current()
        pub.check()
        _same(row, stamp)


if __name__ == "__main__":
    try:
        _predicate(sys.argv[1:])
    except Exception:
        raise SystemExit(78) from None
    print("H1_CHALLENGE_SELF")
