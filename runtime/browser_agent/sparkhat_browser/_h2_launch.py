"""Private H2 composition. The reviewed Owner/host entry is currently held."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import queue
import select
import stat
import threading
import time
from typing import Protocol

from runtime.browser_agent.chrome_process_read import (
    ROOT, ChromiumLifecycle, _LAB_ENTRY, _cleanup_chromium, _collect_output, _lab_conversation,
    _launch_process, _launcher_info, _namespace_identity, _networkless_browser_argv, _pipe,
)
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256

from ._h2_barrier import Leader, _leader, _pin, _waiting, pin_pair
from ._h2_broker import (
    SECOND, _AuthorizedStart, _Broker, _BrowserWitness, _Grant, _Observation, _ReceiverCounts,
    _ZERO, _dispatch_ordered, _hex,
)
from ._h2_host import _HostBinding
from ._h2_http import FRAME_LIMIT, _Held, _load_cases
from ._h2_linux import (
    IPC_MOUNT, PROFILE, _PrivateListener, _ReceiverLease, _Topology, _private_directory,
    _prelaunch_readback, _receive_ingress_fd, _relay_reply, _send,
)
from .allowlist import BlockedUrl
from .p1_launch import PRIVATE_SITE_MOUNT, reviewed_private_site


_WORKER = "runtime.browser_agent.sparkhat_browser._h2_child"
_COMPONENTS = (
    "chrome_process_read.py",
    *(f"sparkhat_browser/{name}" for name in (
        "_h2_broker.py", "_h2_cases.json", "_h2_child.py", "_h2_fixture.py", "_h2_http.py",
        "_h2_host.py", "_h2_issuer.py", "_h2_kernel.py", "_h2_launch.py", "_h2_linux.py", "_h2_native_evidence.py",
        "_h2_authority.py", "_h2_transport.py", "_h2_observation.py", "_h2_barrier.py", "_h2_bootstrap.py", "_h2_xfce.py", "_h2_remote.py",
        "allowlist.py", "browser.py", "egress.py",
        "p1_launch.py", "profile.py", "session_urls.py", "p1_bridge.py", "p2_route.py",
        "document.py", "document_pair.py", "document_tabs.py", "c5_e2e.py", "c5_tabs.py", "c5_review.py", "c5_session.py", "c5_return.py",
        "core.py", "manual_return.py", "handover.py", "owner_tools.py", "native_quarantine.py", "e2_control.py", "owner_interval.py", "e4_capture.py",
        "download_stream.py", "download_sink.py", "_private_fs.py", "p1_worker.py", "p1_broker.py",
    )),
    "public_navigation.py",
)
_CORE_COMPONENTS = ("host_authority_platform/launch_channel.py", "host_authority_platform/image_manifest.py",
                    "meta_hackathon/runtime_adapter.py", "main.py", "mission/question.py", "mission/modular_chat.py",
                    "mission/modular_connect.py", "mission/modular_web_agent.py", "mission/modular_read.py",
                    "mission/spark_p1_qualification.py", "mission/spark_journey.py", "mission/spark_tool_contract.py", "tools/public_web.py")


@dataclass(frozen=True)
class _PreBrowser:
    grant_sha256: str
    relay_binding_sha256: str
    receiver_binding_sha256: str
    isolation_record_sha256: str
    closed_ingress_record_sha256: str


@dataclass(frozen=True)
class _Departure:
    grant_sha256: str
    evidence_sha256: str
    workers_exited: bool
    listeners_closed: bool
    profile_gone: bool
    protected_ports_match: bool


class _ReviewedHost(Protocol):
    """Only the future approved host entry can provide these measured capabilities."""

    ipc_root: Path
    private_site_sha256: str

    def bind_invocation(self, receiver_argv, browser_argv) -> _AuthorizedStart:
        """Verify the complete reviewed plan against both namespace templates."""

    def authorize(self) -> _AuthorizedStart:
        """Recheck adopted H1, native approval, writer, current source and attempt status."""

    def require_effect_boundary(self) -> None:
        """Require the supported exact FD and independent observation/release boundary."""

    def verify_namespace_launch(self, role, argv, inherited, stdin) -> None:
        """Check the realized command and descriptor inheritance before spawning."""

    def claim_attempt(self, authorization: _AuthorizedStart, digest: str, started_ns: int) -> None:
        """Durably consume the canonical one-shot slot under the reviewed writer."""

    def arm_bootstrap(self, grant: _Grant) -> None:
        ...

    def offer_leaders(self, grant: _Grant, rows, rights, seal) -> None:
        ...

    def arm_observation(self, grant: _Grant, pair_sha256: str) -> None:
        """Start the independent observation before releasing either namespace."""

    def before_chromium(self, grant, relay, receiver, browser_lifecycle, receiver_lifecycle) -> _PreBrowser:
        """Measure isolated prelaunch state and the closed-input transport prerequisite."""

    def observe(self, grant, topology, counts: _ReceiverCounts, receiver_sha256: str,
                case_id: str | None, phase: str, revoked: bool) -> _Observation:
        """Read independent whole-tree, receiver and continuous kernel evidence."""

    def read_closed_ingress(self, grant, topology, relay_fd, case_id, deadline_ns) -> bytes:
        """Return bytes read by the authenticated witness after independently proving write EOF."""

    def departure(self, grant, browser_lifecycle, receiver_lifecycle) -> _Departure:
        """Independently verify owned processes, listeners, profile and protected ports."""


def _reviewed_host(stack: ExitStack, opening=None) -> _ReviewedHost:
    return _HostBinding(ROOT, _component_seal, stack, opening=opening)


def _component_seal(root):
    records = {}
    for name in (*_COMPONENTS, *_CORE_COMPONENTS):
        parent = root / "runtime"
        path = (parent if name in _CORE_COMPONENTS else parent / "browser_agent") / name
        if path.resolve(strict=True) != path:
            raise _Held("H2_COMPONENT_PATH_CHANGED")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise _Held("H2_COMPONENT_TYPE_CHANGED")
            records[name] = sha256(stream.read(1048577)).hexdigest()
            if stream.tell() > 1048576:
                raise _Held("H2_COMPONENT_SIZE_LIMIT")
    return canonical_sha256(records)


def _namespace_argv(role, root, socket_path, private_site=None):
    if role not in {"receiver", "browser"}:
        raise _Held("H2_NAMESPACE_ROLE_INVALID")
    path = "/app:/app/runtime"
    site_mount = ()
    profile = ()
    if role == "browser":
        if private_site is None:
            raise _Held("H2_REVIEWED_PLAYWRIGHT_SITE_REQUIRED")
        path += f":{PRIVATE_SITE_MOUNT}"
        site_mount = ("--ro-bind", str(private_site), PRIVATE_SITE_MOUNT)
        profile = ("--dir", str(PROFILE), "--chmod", "0700", str(PROFILE))
    interpreter = "/usr/bin/python3.12"
    return (
        *_networkless_browser_argv(), "--setenv", "PYTHONPATH", path,
        "--setenv", "PYTHONNOUSERSITE", "1",
        "--ro-bind", str(root / "runtime"), "/app/runtime",
        "--ro-bind", str(root / "lab"), "/app/lab",
        *site_mount, "--dir", "/run", "--ro-bind", str(socket_path), IPC_MOUNT,
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--dir", "/tmp/home", "--chmod", "0700", "/tmp/home", *profile, "--chdir", "/app",
        "--", interpreter, "-I", "-S", "-B", "-c", _LAB_ENTRY, interpreter, "-B", "-m", _WORKER, role,
    )


def _exchange(exchange, value):
    data = json.loads(exchange(canonical_json_bytes(value) + b"\n"))
    if type(data) is not dict:
        raise _Held("H2_CHILD_REPLY_INVALID")
    return data


def _ready(exchange, opening):
    row = _exchange(exchange, opening)
    if (set(row) != {"pid", "ipc_inode"} or type(row["pid"]) is not int or row["pid"] <= 1
            or type(row["ipc_inode"]) is not int or row["ipc_inode"] <= 0):
        raise _Held("H2_CHILD_IDENTITY_UNAVAILABLE")
    return row


def _check_pre_browser(sample, grant, relay, receiver):
    if (type(sample) is not _PreBrowser or sample.grant_sha256 != grant.digest
            or sample.relay_binding_sha256 != canonical_sha256(relay.binding)
            or sample.receiver_binding_sha256 != canonical_sha256(receiver.binding)
            or not _hex(sample.isolation_record_sha256) or not _hex(sample.closed_ingress_record_sha256)):
        raise _Held("H2_PRE_BROWSER_OBSERVATION_REQUIRED")


def _check_departure(sample, grant, lifecycles, threads=()):
    if (type(sample) is not _Departure or sample.grant_sha256 != grant.digest or not _hex(sample.evidence_sha256)
            or any(value is not True for value in (sample.workers_exited, sample.listeners_closed,
                                                   sample.profile_gone, sample.protected_ports_match))
            or any(lifecycle.cleanup != "VERIFIED" for lifecycle in lifecycles)
            or any(thread.is_alive() for thread in threads)
            or time.monotonic_ns() >= grant.cleanup_ns):
        raise _Held("H2_CLEANUP_UNVERIFIED")


def _serve_relay(relay, broker, grant, read_closed_ingress, stop, errors):
    try:
        while not stop.is_set():
            if not select.select((relay.sock,), (), (), min(.05, grant.remaining()))[0]:
                continue
            relay.check()
            window = broker.ingress_window()
            with _receive_ingress_fd(relay.sock, min(.25, grant.remaining(window[1]))) as fd:
                frame = read_closed_ingress(fd, *window)
            if type(frame) is not bytes or not 0 < len(frame) <= FRAME_LIMIT:
                raise _Held("H2_WITNESSED_INGRESS_REQUIRED")
            sent = False

            def deliver(response):
                nonlocal sent
                relay.check()
                _send(relay.sock, _relay_reply(frame, response))
                sent = True

            broker.ingest(frame, deliver, window=window)
            if not sent:
                with grant.fence:
                    if not stop.is_set():
                        grant.check()
                        relay.check()
                        _send(relay.sock, b"D")
    except Exception as error:
        if not stop.is_set():
            errors.append(error)
            broker.abort()


@dataclass(frozen=True)
class _Parked:
    row: Leader
    rights: tuple[int, int]
    process: object
    lifecycle: ChromiumLifecycle
    hold: object
    gate: object


@contextmanager
def _park_namespace(host, grant, role, argv, lifecycle):
    """Keep both writers open and the namespace blocked until signed ARM."""
    deadline = grant.active_ns / SECOND
    with ExitStack() as stack:
        info, info_write = _pipe(stack)
        hold_read, hold = _pipe(stack)
        gate_read, gate = _pipe(stack)
        inherited = (info_write.fileno(), hold_read.fileno())
        realized = (argv[0], "--info-fd", str(inherited[0]), "--block-fd", str(inherited[1]), *argv[1:])
        with grant.fence:
            grant.check(deadline)
            host.verify_namespace_launch(role, realized, inherited, gate_read.fileno())
            grant.check(deadline)
            lifecycle.authorize_launch(deadline)
            process = _launch_process(realized, gate_read, inherited)

        proof = lifecycle.proof
        proof.update(launcher_pid=process.pid, command_released=False)
        initfd = None
        try:
            info_write.close()
            hold_read.close()
            gate_read.close()
            launcher_fd = os.pidfd_open(process.pid)
            stack.callback(os.close, launcher_fd)
            metadata = _launcher_info(info, deadline, lifecycle)
            child = metadata.get("child-pid") if metadata is not None else None
            if type(child) is not int or child <= 1:
                raise _Held("H2_LAUNCH_IDENTITY_UNAVAILABLE")
            candidate = os.pidfd_open(child)
            stack.callback(os.close, candidate)
            _namespace_identity(process, metadata, candidate)
            initfd = candidate
            proof.update(init_pid=child, pid_namespace=metadata["pid-namespace"],
                         net_namespace=metadata["net-namespace"])
            while not _waiting(child, inherited[1]):
                grant.check(deadline)
                time.sleep(.005)
            grant.check(deadline)
            row = _leader(role, process.pid, metadata, realized, inherited[1], hold, gate)
            _pin(row, launcher_fd, candidate)
            yield _Parked(row, (launcher_fd, candidate), process, lifecycle, hold, gate)
        finally:
            try:
                if _cleanup_chromium(process, initfd, proof):
                    lifecycle.cleanup = "VERIFIED"
            finally:
                process.stdout.close()
                process.stderr.close()


def _release_pair(host, grant, pair):
    deadline = grant.active_ns / SECOND
    rows = tuple(p.row for p in pair)
    rights = tuple(fd for p in pair for fd in p.rights)
    with grant.fence:
        grant.check(deadline)
        seal = pin_pair(rows, rights)
        host.offer_leaders(grant, rows, rights, seal)
        host.arm_observation(grant, seal)
        if pin_pair(rows, rights) != seal:
            raise _Held("H2_BOOTSTRAP_HANDOFF_CHANGED")
        # The bootstrap trace covers both launches. The overlapping worker
        # stream is already armed before the first byte can pass either gate.
        started = time.monotonic_ns()
        for p in pair:
            _pin(p.row, *p.rights)
            if grant.cancelled:
                raise _Held("H2_CANCELLED_OR_EXPIRED")
            if (p.lifecycle.cancelled or p.lifecycle.proof["command_released"]
                    or os.fstat(p.hold.fileno()).st_ino != p.row.hold_inode
                    or os.fstat(p.gate.fileno()).st_ino != p.row.stdin_inode):
                raise _Held("H2_LAUNCH_GATE_CHANGED")
            grant.check(deadline)
            if p.hold.write(b"A") != 1:
                raise _Held("H2_LAUNCH_GATE_CHANGED")
            p.hold.close()
            grant.check(deadline)
            p.lifecycle.release(p.gate, deadline)
        return started


def _run_h2_namespace(worker, grant, converse):
    deadline = grant.active_ns / SECOND
    grant.check(deadline)
    if not worker.lifecycle.proof["command_released"]:
        raise _Held("H2_LAUNCH_NOT_RELEASED")
    _lab_conversation(worker.process, worker.gate, grant, deadline, converse, grant.fence)
    return _collect_output(worker.process, worker.lifecycle, deadline, 16384)


def _drive_isolated(host, grant, plan, receiver_argv, browser_argv):
    opening = {"grant_sha256": grant.digest, "deadline_ns": grant.active_ns}
    opening.update({f"host_{kind}": os.readlink(f"/proc/self/ns/{kind}") for kind in ("net", "pid", "mnt")})
    receiver_lifecycle, browser_lifecycle = ChromiumLifecycle(grant), ChromiumLifecycle(grant)
    receiver_channel = queue.Queue(maxsize=1)
    finished = threading.Event()
    stop_relay = threading.Event()
    worker_errors = []
    broker = None
    relay_thread = None
    receiver_thread = None
    disposition = None
    parked = ExitStack()
    receiver_worker = browser_worker = None
    with ExitStack() as stack:
        try:
            host.arm_bootstrap(grant)
            with grant.fence:
                grant.check()
                receiver_listener = _PrivateListener(host.ipc_root / "receiver.sock")
                stack.callback(receiver_listener.close)
                grant.check()
                relay_listener = _PrivateListener(host.ipc_root / "relay.sock")
                stack.callback(relay_listener.close)

            receiver_worker = parked.enter_context(
                _park_namespace(host, grant, "receiver", receiver_argv, receiver_lifecycle))
            browser_worker = parked.enter_context(
                _park_namespace(host, grant, "browser", browser_argv, browser_lifecycle))
            effects_started_ns = _release_pair(host, grant, (receiver_worker, browser_worker))

            def run_receiver():
                def converse(exchange):
                    ready = _ready(exchange, opening)
                    channel = receiver_listener.accept(receiver_lifecycle, ready, grant, "receiver")
                    try:
                        receiver_channel.put_nowait(channel)
                        while not finished.wait(.02):
                            grant.check()
                    finally:
                        channel.close()

                try:
                    raw, _ = _run_h2_namespace(receiver_worker, grant, converse)
                    if raw:
                        raise _Held("H2_RECEIVER_LIFECYCLE_UNVERIFIED")
                except Exception as error:
                    worker_errors.append(error)
                    grant.cancel()

            receiver_thread = threading.Thread(target=run_receiver, name="h2-receiver-launch", daemon=True)
            receiver_thread.start()
            incoming = receiver_channel.get(timeout=min(8, grant.remaining()))
            receiver = _ReceiverLease(incoming)
            stack.callback(receiver.close)

            def converse(exchange):
                nonlocal broker, relay_thread
                ready = _ready(exchange, opening)
                relay = relay_listener.accept(browser_lifecycle, ready, grant, "browser")

                def revoke():
                    stop_relay.set()
                    try:
                        relay.close()
                    finally:
                        relay_listener.close()

                try:
                    prelaunch = _prelaunch_readback(relay, incoming, browser_lifecycle, receiver_lifecycle)
                    baseline, _ = receiver.counters(grant.remaining)
                    if baseline != _ZERO:
                        raise _Held("H2_PRE_BROWSER_RECEIVER_NOT_EMPTY")
                    _check_pre_browser(
                        host.before_chromium(grant, relay, incoming, browser_lifecycle, receiver_lifecycle),
                        grant, relay, incoming,
                    )
                    if _prelaunch_readback(relay, incoming, browser_lifecycle, receiver_lifecycle) != prelaunch:
                        raise _Held("H2_PRE_BROWSER_ISOLATION_CHANGED")
                    boot = _exchange(exchange, {"action": "start-chromium", "grant_sha256": grant.digest})
                    if set(boot) != {"chromium_pid"}:
                        raise _Held("H2_CHROMIUM_IDENTITY_UNAVAILABLE")
                    topology = _Topology(prelaunch, boot, relay, incoming)
                    try:
                        def observe(case_id, phase, revoked):
                            topology.check(revoked)
                            counts, digest = receiver.counters(lambda: min(.5, grant.remaining()))
                            sample = host.observe(grant, topology, counts, digest, case_id, phase, revoked)
                            if type(sample) is not _Observation or (
                                sample.receiver, sample.receiver_record_sha256
                            ) != (counts, digest):
                                raise _Held("H2_INDEPENDENT_RECEIVER_READBACK_MISMATCH")
                            return sample

                        broker = _Broker(grant, plan, receiver, observe, revoke, topology.digest,
                                         effects_started_ns=effects_started_ns)

                        def closed_ingress(fd, case_id, deadline_ns):
                            return host.read_closed_ingress(grant, topology, fd, case_id, deadline_ns)

                        relay_thread = threading.Thread(target=_serve_relay,
                                                       args=(relay, broker, grant, closed_ingress, stop_relay, worker_errors),
                                                       name="h2-broker", daemon=True)

                        def stimulus(step):
                            if relay_thread.ident is None:
                                with grant.fence:
                                    grant.check()
                                    relay.check()
                                    _send(relay.sock, b"A")
                                    relay_thread.start()
                            row = _exchange(exchange, {"case_id": step["id"], "grant_sha256": grant.digest,
                                                       "deadline_ns": broker.deadline_ns})
                            return _BrowserWitness(**row)

                        def confirm_loss(deadline_ns):
                            ack = _exchange(exchange, {"action": "confirm-relay-loss",
                                                       "grant_sha256": grant.digest, "deadline_ns": deadline_ns})
                            if ack != {"relay_closed": True}:
                                raise _Held("H2_RELAY_LOSS_UNVERIFIED")

                        _dispatch_ordered(plan, broker, stimulus, confirm_loss)
                    except BaseException:
                        if broker is not None:
                            broker.abort()
                        raise
                    finally:
                        topology.close()
                finally:
                    if not stop_relay.is_set():
                        revoke()

            raw, _ = _run_h2_namespace(browser_worker, grant, converse)
            if raw:
                raise _Held("H2_BROWSER_LIFECYCLE_UNVERIFIED")
        except Exception as error:
            disposition = str(error) if isinstance(error, _Held) else "H2_ISOLATED_RUN_UNVERIFIED"
            grant.cancel()
        finally:
            # Release IPC and wake the receiver before the lifecycle reaps it.
            try:
                stack.close()
            except Exception:
                disposition = disposition or "H2_DESCRIPTOR_CLEANUP_UNVERIFIED"
            finally:
                finished.set()
                try:
                    for thread in (relay_thread, receiver_thread):
                        if thread is not None and thread.ident is not None:
                            thread.join(max(0, min(2, (grant.cleanup_ns - time.monotonic_ns()) / SECOND)))
                finally:
                    try:
                        parked.close()
                    except Exception:
                        disposition = disposition or "H2_DESCRIPTOR_CLEANUP_UNVERIFIED"
                for worker in (browser_worker, receiver_worker):
                    if worker is not None and (worker.process.returncode != 0 or worker.lifecycle.cleanup != "VERIFIED"):
                        disposition = disposition or "H2_" + worker.row.role.upper() + "_LIFECYCLE_UNVERIFIED"

    threads = tuple(thread for thread in (relay_thread, receiver_thread) if thread is not None)
    try:
        departure = host.departure(grant, browser_lifecycle, receiver_lifecycle)
        _check_departure(departure, grant, (browser_lifecycle, receiver_lifecycle), threads)
        cleanup = "VERIFIED"
    except Exception:
        cleanup = "HELD"
    records = broker.receipts if broker is not None else ()
    ordered = plan["ordered_steps"]
    if worker_errors or len(records) != len(ordered):
        disposition = disposition or "H2_EVIDENCE_INCOMPLETE"
    return {
        "state": "HELD" if disposition or cleanup != "VERIFIED" else "EVIDENCE_PENDING_REVIEW",
        "reason": disposition or ("H2_CLEANUP_UNVERIFIED" if cleanup != "VERIFIED" else None),
        "cleanup": cleanup, "browser_cleanup": browser_lifecycle.cleanup,
        "receiver_cleanup": receiver_lifecycle.cleanup, "cases": records,
        "kernel_records": tuple(getattr(getattr(host, "_session", None), "records", ())),
        "cleanup_ns": grant.cleanup_ns,
        "first_unsettled_case": ordered[len(records)]["id"] if len(records) < len(ordered) else None,
    }


def _run_h2(*, opening=None):
    """Private entry point. Enrolled authority and live observer precede effects."""
    try:
        with ExitStack() as stack:
            host = _reviewed_host(stack, opening)
            if type(host) is not _HostBinding:
                raise _Held("H2_REVIEWED_OWNER_HOST_ENTRY_REQUIRED")
            if os.geteuid() == 0:
                raise _Held("H2_UNPRIVILEGED_HOST_REQUIRED")
            _private_directory(host.ipc_root)
            site = reviewed_private_site(host.private_site_sha256)
            receiver = _namespace_argv("receiver", ROOT, host.ipc_root / "receiver.sock")
            browser = _namespace_argv("browser", ROOT, host.ipc_root / "relay.sock", site)
            plan = _load_cases()
            grant = _Grant(host.bind_invocation(receiver, browser), host.authorize, stop=opening.stop)
            host.require_effect_boundary()
            grant.claim(host.claim_attempt)
            return _drive_isolated(host, grant, plan, receiver, browser)
    except (_Held, BlockedUrl) as error:
        return {"state": "HELD", "reason": str(error)}
    except OSError:
        return {"state": "HELD", "reason": "H2_MARKER_OR_CONTEXT_UNAVAILABLE"}
    except Exception:
        return {"state": "HELD", "reason": "H2_NATIVE_BINDING_UNVERIFIED"}
