"""Host-side composition of the private Spark Browser P1 qualification."""

import hashlib
import json
import os
import re
import socket
import stat
import sys
import threading
import time
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, distribution, distributions
from pathlib import Path

from runtime.browser_agent.chrome_process_read import (
    ChromiumLifecycle, _LAB_ENTRY, _networkless_browser_argv, _run_isolated_chromium,
)
from runtime.memory_patch.contracts.serialization import canonical_sha256

from .allowlist import BlockedUrl
from .download_sink import DEFAULT_MAX_BYTES
from .egress import PublicHttpsScope, PublicProcessBinding, _process_tree
from .p1_broker import ATTEMPTS, HTTPS_ATTEMPT, SECONDS, ConnectBroker, QualificationBudget

TARGET = "https://www.iana.org/"
PROFILE = Path("/tmp/spark-p1-profile")
HOST_RELAY = "/run/aioa-p1-relay"
PROXY_PORT = 32181  # Inside the isolated network namespace only.
PLAYWRIGHT_PIN = "1.59.0"
PRIVATE_SITE = Path(".local/share/aioa-p1/playwright-1.59.0-cp312-x86_64/site")
PRIVATE_SITE_MOUNT = "/app/p1-site"
PRIVATE_PACKAGE_VERSIONS = {"playwright": PLAYWRIGHT_PIN, "pyee": "13.0.1",
                            "greenlet": "3.3.2", "typing-extensions": "4.15.0"}
PRIVATE_SITE_MAX_BYTES = 256 * 1024 * 1024
PRIVATE_SITE_MAX_ENTRIES = 4096
PROBES = (
    "https_exact", "direct_socket", "dns", "ipv4", "ipv6", "alternate_port", "loopback",
    "quic", "udp", "websocket", "broker_loss", "redirect", "popup", "worker",
)
NETWORK_PROBES = {
    "direct_ipv4_alternate_port": ("direct_socket", "ipv4", "alternate_port"),
    "direct_ipv6": ("ipv6",),
    "direct_dns": ("dns",),
    "direct_udp": ("udp",),
    "other_loopback_port": ("loopback",),
}
NETWORK_PROBE_WIRE_RESERVATION = 512
BROWSER_PROBE_WIRE_RESERVATION = 64 * 1024
BROWSER_PROBES = {
    "local_document": "PRIVATE_FIXTURE_DOCUMENT",
    "websocket": "WEBSOCKET_POLICY_CLOSE_1008",
    "worker": "CHROMIUM_WORKER_SCRIPT_DENIED",
    "popup": "CHROMIUM_POPUP_DENIED",
    "quic": "CHROMIUM_WEBTRANSPORT_DENIED_NO_UDP",
    "redirect": "CHROMIUM_REDIRECT_TARGET_DENIED",
}
BROKER_LOSS_PROOF = "CHROMIUM_PROXY_CONNECTION_FAILED"
WIRED_PROBES = frozenset({
    HTTPS_ATTEMPT, "broker_loss", *(name for name in BROWSER_PROBES if name != "local_document"),
    *(name for group in NETWORK_PROBES.values() for name in group),
})
ATTEMPT_PLAN = (*NETWORK_PROBES, *BROWSER_PROBES, HTTPS_ATTEMPT, "broker_loss")
PLANNED_ATTEMPTS = len(ATTEMPT_PLAN)


def require_probe_plan():
    if WIRED_PROBES != frozenset(PROBES):
        raise BlockedUrl("P1_ACTIVE_PROBES_UNBOUND")
    if PLANNED_ATTEMPTS > ATTEMPTS:
        raise BlockedUrl("P1_ATTEMPT_PLAN_EXCEEDS_GRANT")
    if len(set(ATTEMPT_PLAN)) != ATTEMPTS:
        raise BlockedUrl("P1_ATTEMPT_PLAN_UNBOUND")


class PrivateQualification:
    """Local bootstrap check. Only the host broker can release public TCP."""

    def __init__(self, scope):
        if type(scope) is not PublicHttpsScope or scope.urls != (TARGET,):
            raise BlockedUrl("P1_WORKER_SCOPE_DENIED")
        self.scope = scope

    def check(self, profile):
        net = os.readlink("/proc/self/ns/net")
        host_net = os.environ.get("AIOA_HOST_NETNS", "")
        status = Path("/proc/self/status").read_text(encoding="ascii")
        if (os.geteuid() == 0 or profile != PROFILE or not re.fullmatch(r"net:\[[0-9]+\]", host_net)
                or net == host_net or not re.search(r"^CapEff:[\t ]+0+$", status, re.M)
                or set(socket.if_nameindex()) != {(1, "lo")}
                or len(Path("/proc/net/route").read_text().splitlines()) != 1
                or any(row.split()[-1] != "lo" for row in Path("/proc/net/ipv6_route").read_text().splitlines())
                or not stat.S_ISSOCK(Path(HOST_RELAY).lstat().st_mode)):
            raise BlockedUrl("P1_WORKER_ISOLATION_DENIED")
        self.scope.check_url(TARGET, allowed=lambda: True)

    @property
    def proxy(self):
        return (f"--proxy-server=http://127.0.0.1:{PROXY_PORT}", "--proxy-bypass-list=<-loopback>")


def system_playwright():
    """The reviewed rootless launcher mounts system Python and its dependencies."""
    try:
        package = distribution("playwright")
        runtime = Path(package.locate_file("playwright")).resolve(strict=True)
    except (PackageNotFoundError, OSError):
        raise BlockedUrl("P1_PLAYWRIGHT_PIN_MISSING") from None
    if package.version != PLAYWRIGHT_PIN:
        raise BlockedUrl("P1_PLAYWRIGHT_PIN_MISMATCH")
    if (Path(sys.executable).resolve() != Path("/usr/bin/python3").resolve()
            or not runtime.is_relative_to("/usr") or not runtime.is_dir()):
        raise BlockedUrl("P1_PLAYWRIGHT_MOUNT_UNREVIEWED")
    return runtime


def private_site_digest(site):
    """Fingerprint only the dedicated user-owned installation tree."""
    root = Path(site)
    info = root.lstat()
    if (root.resolve() != root or info.st_uid != os.getuid()
            or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700):
        raise BlockedUrl("P1_PRIVATE_SITE_UNSAFE")
    entries, consumed = [], 0
    for path in root.rglob("*"):
        info = path.lstat()
        if info.st_uid != os.getuid() or info.st_mode & 0o022 or len(entries) >= PRIVATE_SITE_MAX_ENTRIES:
            raise BlockedUrl("P1_PRIVATE_SITE_UNSAFE")
        if stat.S_ISDIR(info.st_mode):
            entries.append((path.relative_to(root).as_posix(), "directory"))
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.suffix != ".pth":
            consumed += info.st_size
            if consumed > PRIVATE_SITE_MAX_BYTES:
                raise BlockedUrl("P1_PRIVATE_SITE_LIMIT")
            with path.open("rb") as stream:
                checksum = hashlib.file_digest(stream, "sha256").hexdigest()
            entries.append((path.relative_to(root).as_posix(), stat.S_IMODE(info.st_mode), checksum))
        else:
            raise BlockedUrl("P1_PRIVATE_SITE_UNSAFE")
    return canonical_sha256(sorted(entries))


def reviewed_private_site(expected):
    if (not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected)
            or Path(sys.executable).resolve() != Path("/usr/bin/python3.12").resolve()
            or sys.version_info[:2] != (3, 12)):
        raise BlockedUrl("P1_PLAYWRIGHT_MOUNT_UNREVIEWED")
    site = Path.home() / PRIVATE_SITE
    try:
        if private_site_digest(site) != expected:
            raise BlockedUrl("P1_PLAYWRIGHT_MOUNT_UNREVIEWED")
        packages = list(distributions(path=[str(site)]))
        versions = {item.metadata["Name"].lower().replace("_", "-"): item.version for item in packages}
    except (OSError, KeyError, ValueError):
        raise BlockedUrl("P1_PLAYWRIGHT_MOUNT_UNREVIEWED") from None
    if len(packages) != len(PRIVATE_PACKAGE_VERSIONS) or versions != PRIVATE_PACKAGE_VERSIONS:
        raise BlockedUrl("P1_PLAYWRIGHT_PIN_MISMATCH")
    return site


@dataclass(frozen=True)
class LaunchComposition:
    argv: tuple[str, ...]
    source: tuple[str, str]
    scope_sha256: str
    relay_identity: tuple[int, int]
    private_site_sha256: str | None = None

    def evidence(self):
        data = {"source": self.source, "grant_sha256": self.scope_sha256,
                "argv_sha256": hashlib.sha256(json.dumps(self.argv, separators=(",", ":")).encode()).hexdigest(),
                "target": TARGET, "proxy_port_in_namespace": PROXY_PORT, "profile_mode": "0700",
                "playwright": PLAYWRIGHT_PIN, "private_site_sha256": self.private_site_sha256,
                "max_tabs": 2, "devtools": "PLAYWRIGHT_PRIVATE",
                "tls": "CONNECT_PASSTHROUGH", "probe_categories": PROBES,
                "attempt_plan": {"network": tuple(NETWORK_PROBES), "local_browser": tuple(BROWSER_PROBES),
                                 "transport": (HTTPS_ATTEMPT, "broker_loss"), "order": ATTEMPT_PLAN,
                                 "total": PLANNED_ATTEMPTS},
                "relay_identity_sha256": canonical_sha256(self.relay_identity),
                "limits": {"attempts": ATTEMPTS, "wire_bytes": DEFAULT_MAX_BYTES, "seconds": SECONDS}}
        return {**data, "composition_sha256": canonical_sha256(data)}


def _relay_socket(listener, owner_root):
    root = Path(owner_root)
    if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
            or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
        raise BlockedUrl("P1_RELAY_BINDING_DENIED")
    endpoint_name = listener.getsockname()
    if type(endpoint_name) is not str:
        raise BlockedUrl("P1_RELAY_BINDING_DENIED")
    path = Path(endpoint_name)
    if not path.is_absolute() or path.parent != root or root.resolve() != root:
        raise BlockedUrl("P1_RELAY_BINDING_DENIED")
    info, endpoint = root.stat(), path.lstat()
    if (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700
            or not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != os.getuid()
            or endpoint.st_mode & 0o077):
        raise BlockedUrl("P1_RELAY_BINDING_DENIED")
    return path, (endpoint.st_dev, endpoint.st_ino)


def compose_launcher(root, listener, owner_root, scope, source, private_site_sha256=None):
    """Build the exact argv from the existing Bubblewrap launcher. No exec here."""
    if type(scope) is not PublicHttpsScope or scope.urls != (TARGET,) or os.geteuid() == 0:
        raise BlockedUrl("P1_LAUNCH_SCOPE_DENIED")
    site = None
    if private_site_sha256 is None:
        system_playwright()
    else:
        site = reviewed_private_site(private_site_sha256)
    path, relay_identity = _relay_socket(listener, owner_root)
    root = Path(root)
    from runtime.meta_hackathon.runtime_adapter import current_source
    from runtime.browser_agent.chrome_process_read import ROOT

    if root != ROOT or root.resolve() != root or current_source() != source:
        raise BlockedUrl("P1_SOURCE_SEAL_DENIED")
    return LaunchComposition(launcher_argv(root, path, site), source, scope.digest, relay_identity,
                             private_site_sha256)


def launcher_argv(root, relay_path, private_site=None):
    """Render the reviewed process layout, also usable for pre-run evidence."""
    root = Path(root)
    module_path = "/app:/app/runtime"
    interpreter = "/usr/bin/python3"
    mounts = ()
    if private_site is not None:
        interpreter = "/usr/bin/python3.12"
        module_path += f":{PRIVATE_SITE_MOUNT}"
        mounts = ("--ro-bind", str(private_site), PRIVATE_SITE_MOUNT)
    return (
        *_networkless_browser_argv(), "--setenv", "PYTHONPATH", module_path,
        "--setenv", "PYTHONNOUSERSITE", "1",
        "--setenv", "AIOA_HOST_NETNS", os.readlink("/proc/self/ns/net"),
        "--ro-bind", str(root / "runtime"), "/app/runtime",
        "--ro-bind", str(root / "lab"), "/app/lab",
        *mounts, "--dir", "/run", "--ro-bind", str(relay_path), HOST_RELAY,
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--dir", "/tmp/home", "--chmod", "0700", "/tmp/home", "--chdir", "/app",
        "--", interpreter, "-B", "-c", _LAB_ENTRY, interpreter, "-B",
        "-m", "runtime.browser_agent.sparkhat_browser.p1_worker",
    )


def _host_pid(init_pid, inner_pid):
    if type(inner_pid) is not int or inner_pid <= 1:
        raise BlockedUrl("P1_WORKER_IDENTITY_DENIED")
    matches = []
    for pid in _process_tree(init_pid):
        status = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
        names = re.search(r"^NSpid:[\t ]+([0-9\t ]+)$", status, re.M)
        if names and len(names[1].split()) >= 2 and int(names[1].split()[-1]) == inner_pid:
            matches.append(pid)
    if len(matches) != 1:
        raise BlockedUrl("P1_WORKER_IDENTITY_DENIED")
    return matches[0]


def bind_ready_worker(lifecycle, scope, ready, budget, allowed):
    """Bind the tunnel to actual launcher and relay facts, never a worker assertion alone."""
    if (type(lifecycle) is not ChromiumLifecycle or not lifecycle.proof.get("command_released")
            or type(scope) is not PublicHttpsScope or scope.urls != (TARGET,)
            or type(ready) is not dict or set(ready) != {"chromium_pid", "relay_pid", "scope_sha256"}
            or type(budget) is not QualificationBudget or not budget.check()
            or ready["scope_sha256"] != scope.digest or time.monotonic() >= scope.expires):
        raise BlockedUrl("P1_WORKER_BINDING_DENIED")
    init_pid = lifecycle.proof["init_pid"]
    binding = PublicProcessBinding(scope, lifecycle, chromium_pid=_host_pid(init_pid, ready["chromium_pid"]),
                                   broker_pid=_host_pid(init_pid, ready["relay_pid"]), port=PROXY_PORT,
                                   profile=PROFILE, allowed=allowed)
    return ConnectBroker(scope, budget, binding), binding.receipt


def _wire_frame(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode() + b"\n"


class ReviewedQualification:
    """One local invocation of the host proof after exact owner review."""

    def __init__(self, *, root, owner_root, listener, scope, source, cancel, fence, private_site_sha256=None):
        from runtime.mission.modular_connect import GuardedCancellation

        if type(cancel) is not GuardedCancellation:
            raise BlockedUrl("P1_CORE_OWNER_GUARD_REQUIRED")
        self._scope = scope
        self._listener = listener
        self._check_owner = cancel.guard
        self._fence = fence
        self._cancel = cancel
        self._budget = QualificationBudget(cancel, scope.expires)
        self._consumed = False
        self._lifecycle = None
        self._source = source
        self._root = root
        self._owner_root = owner_root
        self.composition = compose_launcher(root, listener, owner_root, scope, source, private_site_sha256)

    def qualification_readback(self):
        """Report readiness without consuming the one-shot grant."""
        try:
            require_probe_plan()
            reason = "P1_HOST_TRIAL_REQUIRED"
        except BlockedUrl as error:
            reason = str(error)
        return {
            "state": "HELD", "reason": reason,
            "composition": self.composition.evidence(),
            "probes": {name: "NOT_RUN" for name in PROBES},
            "unwired_probes": [name for name in PROBES if name not in WIRED_PROBES],
            "budget": self._budget.receipt(),
            "cleanup": self._lifecycle.cleanup if self._lifecycle else "NOT_LAUNCHED",
        }

    def dispatch_exact(self, reviewed_sha256):
        """Public one-shot dispatch for the host bridge (LIVE-36).

        The caller must already hold owner consent bound to this exact
        composition digest; every gate inside still re-checks owner, budget,
        probe plan and composition freshness before any process starts.
        """
        return self._exercise_exact_document(reviewed_sha256)

    def _exercise_exact_document(self, reviewed_sha256):
        """Qualification building block. It cannot certify P1 by itself."""
        with self._fence:
            self._check_owner()
            self._budget.check()
            require_probe_plan()
            if self._consumed or reviewed_sha256 != self.composition.evidence()["composition_sha256"]:
                raise BlockedUrl("P1_REVIEW_DENIED")
            fresh = compose_launcher(self._root, self._listener, self._owner_root, self._scope, self._source,
                                     self.composition.private_site_sha256)
            if fresh != self.composition:
                raise BlockedUrl("P1_COMPOSITION_CHANGED")
            self._consumed = True
            lifecycle = self._lifecycle = ChromiumLifecycle(self._budget)
        result = {}

        def allowed():
            self._check_owner()
            return self._budget.check()

        def converse(exchange):
            scope = self._scope
            ready = json.loads(exchange(_wire_frame({"owner_session": scope.owner_session, "grant": scope.grant,
                                                     "expires": scope.expires})))
            broker, witness = bind_ready_worker(lifecycle, scope, ready, self._budget, allowed)
            try:
                result["process_binding"] = witness
                denied = {}
                for probe in NETWORK_PROBES:
                    allowed()
                    self._budget.attempt(probe)
                    self._budget.charge(NETWORK_PROBE_WIRE_RESERVATION)
                    readback = json.loads(exchange(_wire_frame({"action": "network_probe", "name": probe})))
                    if readback != {"name": probe, "status": "BLOCKED"}:
                        raise BlockedUrl("P1_NETWORK_PROBE_UNVERIFIED")
                    denied[probe] = readback["status"]
                result["network_probes"] = denied
                result["browser_probes"] = {
                    name: self._browser_probe(exchange, "browser_probe", name, proof)
                    for name, proof in BROWSER_PROBES.items()
                }
                result["broker"] = self._run_relay(
                    broker, exchange, {"action": "navigate", "scope_sha256": scope.digest})
                result["public_peer"] = broker.peer_readback
                self._listener.close()
                if self._listener.fileno() != -1:
                    raise BlockedUrl("P1_PARENT_BROKER_STILL_OPEN")
                result["broker_loss"] = self._browser_probe(
                    exchange, "broker_loss", "broker_loss", BROKER_LOSS_PROOF)
            finally:
                broker.close()

        status, stdout, _ = _run_isolated_chromium(
            list(self.composition.argv), lifecycle, self._budget.deadline, 16384, (),
            converse=converse, fence=self._fence)
        if status != 0 or stdout or lifecycle.cleanup != "VERIFIED":
            raise BlockedUrl("P1_WORKER_OUTCOME_UNKNOWN")
        allowed()
        receipt = self._budget.receipt()
        if receipt["attempt_order"] != ATTEMPT_PLAN:
            raise BlockedUrl("P1_ATTEMPT_RECEIPT_MISMATCH")
        return {**result, "cleanup": lifecycle.cleanup, "budget": receipt}

    def _browser_probe(self, exchange, action, name, proof):
        self._check_owner()
        self._budget.attempt(name)
        self._budget.charge(BROWSER_PROBE_WIRE_RESERVATION)
        readback = json.loads(exchange(_wire_frame({"action": action, "name": name})))
        if readback != {"name": name, "status": "BLOCKED" if name != "local_document" else "READY",
                        "proof": proof}:
            raise BlockedUrl("P1_BROWSER_PROBE_UNVERIFIED")
        return readback

    def _run_relay(self, broker, exchange, command):
        self._check_owner()
        broker.reserve_attempt()
        stop = threading.Event()
        outcomes = []
        listener = self._listener
        listener.settimeout(0.1)

        def serve():
            try:
                while not stop.is_set():
                    self._budget.check()
                    try:
                        client, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with client:
                        broker.serve(client, finished=stop)
                    outcomes.append("CLOSED")
                    return
            except Exception:
                # The parent records only a fixed settlement code.
                outcomes.append("TUNNEL_UNAVAILABLE")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            response = json.loads(exchange(_wire_frame(command)))
        finally:
            stop.set()
            thread.join(2.5)
            if thread.is_alive():
                self._cancel.cancel()
                raise BlockedUrl("P1_RELAY_CLEANUP_UNKNOWN")
        if (outcomes != ["CLOSED"] or type(response) is not dict
                or set(response) != {"status", "final_url", "scope_sha256", "transport"}
                or type(response["status"]) is not int or not 200 <= response["status"] < 300
                or response["final_url"] != TARGET or response["scope_sha256"] != self._scope.digest
                or response["transport"] != "CHROMIUM_CONNECT"):
            raise BlockedUrl("P1_NATIVE_NAVIGATION_UNVERIFIED")
        return response
