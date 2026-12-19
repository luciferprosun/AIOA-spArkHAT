"""Host provisioning for a named, independent LIVE44 signatory. No local trust bootstrap."""
from dataclasses import dataclass
from hashlib import sha256
import os
import fcntl
import stat
from pathlib import Path
import select
import termios
import time

import live44_enrollment as reg
import live44_registry as registry
import release_target as image
from runtime.host_authority_platform import console, linux
from runtime.host_authority_platform.launch_contract import ETC, RUN
from runtime.host_authority_platform.review import challenge
from runtime.host_authority_platform.supervisor import _root_bytes, _root_json, _stamp
from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, require, uint
from runtime.browser_agent.sparkhat_browser import _h2_xfce as xf, _h2_authority as a, _h2_host as h
from runtime.browser_agent.sparkhat_browser._h2_native_evidence import _nonzero
from runtime.browser_agent.sparkhat_browser._h2_issuer import _GET_SEALS, _IMMUTABLE

LOCAL = ("reviewer_1", "reviewer_2", "owner_platform")
SERVICE = image.IMAGE
ROSTER = ETC / "live44-roles.json"
TRUST = ETC / "h1-review-keys.json"
MODULES = ("live44_enrollment.py", "live44_custody.py", "live44_review.py", "native_platform.py",
           "live44_prompt.py", "live44_registry.py", "live44_decisions.py")
STOP = ("STOP", "STOP_REQUESTED", "REVOKE", "stop.json", "h2-stop.json", "p2-stop.json")


def roster(record, trust, control, accounts, binding, files, boot):
    """Project public handoff data. This never approves a review or names a default signer."""
    fields(accounts, LOCAL)
    fields(files, MODULES)
    require(_nonzero(*files.values()) and _nonzero(boot), "ROLE_PACKAGE_MISSING")
    pubs, identities = reg.unpack(record, trust, control["h1_roles"])
    reg._confirmed(pubs, identities, control, binding)
    taken = {record["operator_uid"], record["core_uid"], record["observer_uid"], 0}
    custody = set()
    for role, row in accounts.items():
        fields(row, ("service_uid", "service_gid", "review_uid"))
        require(all(uint(n, 1, (1 << 32)-2) for n in row.values()), "ROLE_ACCOUNT_INCOMPLETE")
        service, reviewer = row["service_uid"], row["review_uid"]
        require(service != reviewer and not {service, reviewer}.intersection(taken), "ROLE_UID_ALIAS")
        taken.update((service, reviewer))
        holder = control["roles"][role]["custodian_sha256"]
        require(holder not in custody and holder != record["owner_sha256"], "ROLE_CUSTODY_ALIAS")
        custody.add(holder)
    return dict(control=control, accounts=accounts, modules=files, boot_sha256=boot,
                enrollment_sha256=digest(record), review_keys_sha256=digest(trust))


def read_anchors():
    paths = (a._ENROLL, TRUST, ROSTER, ETC/"h2-release.json")
    return tuple(_root_json(path) for path in paths)


def installed():
    require(Path(__file__) == SERVICE/"live44_custody.py"
            and os.statvfs(SERVICE).f_flag & os.ST_RDONLY, "ROLE_SERVICE_IMAGE")
    record, trust, profile, packet = anchors = read_anchors()
    a._check_enrollment(record)
    bound, body = image._read_bound_release(record)
    release = h._Release(**body["release"])
    from runtime.browser_agent.sparkhat_browser._h2_launch import _component_seal
    component = _component_seal(image.IMAGE)
    host = image._host_digest()
    expected = image.subject(release, component, host, digest(record))
    require(digest(packet) == digest(bound) and canonical_bytes(body) == canonical_bytes(expected),
            "ROLE_RELEASE_CHANGED")
    subject = xf.subject(release, component)
    binding = dict(head=release.head, tree=release.tree, component_sha256=component,
                   host_image_sha256=host, h1_subject_sha256=digest(subject))
    files = {f: sha256(_root_bytes(SERVICE/f, 1 << 20)).hexdigest() for f in MODULES}
    expected = roster(record, trust, profile["control"], profile["accounts"], binding, files,
                      sha256(linux.boot_id().encode("ascii")).hexdigest())
    require(canonical_bytes(profile) == canonical_bytes(expected)
            and digest(anchors) == digest(read_anchors()), "ROLE_TRUST_DRIFT")
    return anchors, subject


def _identity(profile, uid, gid):
    matches = [role for role, row in profile["accounts"].items()
               if (uid, gid) == (row["service_uid"], row["service_gid"])]
    require(len(matches) == 1 and matches[0] in LOCAL, "ROLE_SERVICE_ID")
    return matches[0]


def _credential_stamp(fd):
    info = linux.inherited_fd(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_size == 32
            and fcntl.fcntl(fd, _GET_SEALS) & _IMMUTABLE == _IMMUTABLE, "ROLE_CREDENTIAL_UNSEALED")
    return _stamp(info)


def _fresh_input(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    require(not poll.poll(0), "ROLE_UNSOLICITED_INPUT")


def _confirm(line, expected):
    require(type(line) is bytes and line == b"GO " + expected.encode("ascii") + b"\n",
            "ROLE_NO_EXPLICIT_DECISION")


@dataclass(frozen=True, repr=False)
class Seat:
    """Descriptors and measurements inherited from the authorized service manager only."""
    session: console.SessionPin
    person: linux.ProcessPin
    person_pidfd: int
    vt: int
    terminal: linux.FileIdentity

    def current(self, uid, boot):
        require(type(self.session) is console.SessionPin and type(self.person) is linux.ProcessPin
                and self.person.peer.uid == uid and self.person.boot == boot
                and self.person.peer.pid != os.getpid() and self.session.seat == "seat0",
                "ROLE_CONSOLE_IDENTITY")
        console._check_terminal(self.vt, self.terminal, self.session.vt)
        console.observe_local_session(self.session, self.person)
        flags = termios.tcgetattr(self.vt)[3]
        require(flags & termios.ICANON and os.tcgetpgrp(self.vt) == os.getpgrp(),
                "ROLE_CONSOLE_NOT_FOREGROUND")


class Custody:
    """One privileged-manager handoff to a single non-root role. No CLI, default, or file key."""
    def __init__(self, *, seat, credential, service, stop, deadline):
        require(type(service) is linux.ProcessPin and type(seat) is Seat
                and uint(deadline, time.monotonic_ns()+1) and not stop.is_set(), "ROLE_CONTEXT")
        fds = (credential, seat.person_pidfd, seat.vt)
        require(len(set(fds)) == 3 and all(uint(fd, 3) for fd in fds)
                and not set(fds).intersection({16, 17}), "ROLE_INHERITANCE")
        for fd in fds:
            linux.inherited_fd(fd)
        self.seat, self.credential, self.service = seat, credential, service
        self.stop, self.limit = a._SessionStop(stop), deadline
        self.offset = linux.boottime_ns() - time.monotonic_ns()
        self.boot = linux.boot_id()
        self.anchors, self.subject = installed()
        self.record, self.trust, self.profile, _ = self.anchors
        self.authority = registry.installed_current(self.anchors)
        self.role = _identity(self.profile, os.getuid(), os.getgid())
        self.user = self.profile["accounts"][self.role]["review_uid"]
        self.label = "aioa-h2-platform (enforce)" if self.role == "owner_platform" else (
            "aioa-h1-" + self.role.replace("_", "-") + " (enforce)")
        self.credential_stamp = _credential_stamp(credential)
        self.asked = self.used = False
        self._display = None
        self.verified = None
        self.alive()

    @property
    def retained(self):
        return frozenset((0, 1, 2, self.credential, self.seat.person_pidfd, self.seat.vt))

    def alive(self):
        self.authority.check()
        require(not self.stop.is_set() and time.monotonic_ns() < self.limit
                and self.boot == linux.boot_id()
                and abs(linux.boottime_ns() - time.monotonic_ns() - self.offset) < 10_000_000,
                "ROLE_STOP_OR_EXPIRED")
        for name in STOP:
            h._absent(RUN/name)
        s = self.service
        require(os.getuid() > 0 and os.getgid() > 0 and 0 not in os.getgroups()
                and os.getresuid() == (os.getuid(),)*3 and os.getresgid() == (os.getgid(),)*3
                and s.peer == linux.PeerCredentials(os.getpid(), os.getuid(), os.getgid())
                and s.boot == self.boot and s.security_label == self.label
                and Path("/proc/self/attr/current").read_text().strip() == self.label
                and _identity(self.profile, os.getuid(), os.getgid()) == self.role
                and _credential_stamp(self.credential) == self.credential_stamp,
                "ROLE_PROCESS_DRIFT")
        if self.verified is not None:
            self.verified.check()

    def recheck(self):
        self.alive()
        require(digest(read_anchors()) == digest(self.anchors), "ROLE_STATE_CHANGED")
        self.alive()

    def confirm(self, material, guard, deadline):
        require(not self.asked and uint(deadline, time.monotonic_ns()+1, self.limit), "ROLE_REVIEW_USED")
        self.asked = True
        self.limit = deadline
        actor = linux.pin_process(self.seat.person, self.seat.person_pidfd)
        def active():
            self.alive()
            guard()
            actor.check()
            self.seat.current(self.user, self.boot)
            self.alive()
        active()
        self.recheck()
        fd = self.seat.vt
        _fresh_input(fd)
        marker = challenge()
        raw = canonical_bytes(material)
        require(0 < len(raw) <= 16_384, "ROLE_DISPLAY_SIZE")
        data = (b"AIOA LIVE44 | " + self.role.encode("ascii") + b"\n" + raw
                + b"\nOnly the stated operation. Cancel with CANCEL. Confirm with GO "
                + marker.encode("ascii") + b"\n")
        while data:
            active()
            try:
                written = os.write(fd, data)
                require(0 < written <= len(data), "ROLE_DISPLAY_INCOMPLETE")
                data = data[written:]
            except BlockingIOError:
                linux.wait_fd(fd, select.POLLOUT, a._live_deadline(deadline))
        line = b""
        while b"\n" not in line:
            active()
            try:
                row = os.read(fd, 73-len(line))
                require(row and len(row)+len(line) <= 72, "ROLE_INPUT_LOST")
                line += row
            except BlockingIOError:
                linux.wait_fd(fd, select.POLLIN, a._live_deadline(deadline))
        _confirm(line, marker)
        _fresh_input(fd)
        active()
        self.recheck()
        require(canonical_bytes(material) == raw, "ROLE_DISPLAY_DRIFT")
        self._display = digest(material)

    def use(self, material, role):
        self.recheck()
        require(self.asked and not self.used and self.role == role
                and self._display == digest(material), "ROLE_DECISION_REQUIRED")
        self.used = True
        self.recheck()
