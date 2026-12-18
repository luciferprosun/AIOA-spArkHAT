"""System-level network egress for the owner browser session.

The Playwright route handler in ``browser.py`` is in-process
enforcement only: it runs inside the browser-automation process,
so a compromised browser process could in principle bypass it.
An exact-URL owner session requires independent system containment
and an enforcement point that observes full HTTP request targets.

This module wires Chromium to that proxy and fails closed without
it. It does NOT implement the proxy itself: the proxy is an
owner-operated component (for example a filtering forward proxy
on loopback, or a firewall rule set owned by the operator). What
this module guarantees:

* A non-loopback allowlist requires independent host containment.
  The legacy configuration flag does not authorize launch.
* If a proxy is configured, Chromium is launched with
  ``--proxy-server`` with Chromium's implicit loopback bypass
  subtracted. These flags describe the intended transport.
  Owner-browser launch also requires the qualification gate below.
* The existing unproxied synthetic lane accepts literal loopback
  allowlists. It does not qualify exact-URL browser operations.

The proxy URL itself is owner configuration, never model output.
"""
from __future__ import annotations

import ipaddress
import math
import os
import re
import select
import stat
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from runtime.memory_patch.contracts.serialization import canonical_sha256

from .allowlist import BlockedUrl
from .session_urls import SessionURLs, _DNS_LABEL, _parse_url

__all__ = [
    "EGRESS_PROXY_INVALID",
    "DOWNLOAD_STAGING_UNVERIFIED",
    "SYSTEM_EGRESS_REQUIRED",
    "SYSTEM_EGRESS_UNVERIFIED",
    "EgressConfig",
    "LoopbackRequestPolicy",
    "PublicHttpsScope",
    "allowlist_needs_system_egress",
    "chromium_flags",
    "require_qualified_launch",
    "validate_proxy_url",
    "verify_public_processes",
]

SYSTEM_EGRESS_REQUIRED = "SYSTEM_EGRESS_REQUIRED"
EGRESS_PROXY_INVALID = "EGRESS_PROXY_INVALID"
SYSTEM_EGRESS_UNVERIFIED = "SYSTEM_EGRESS_UNVERIFIED"
DOWNLOAD_STAGING_UNVERIFIED = "DOWNLOAD_STAGING_UNVERIFIED"
_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+")
_HEX32 = re.compile(r"[a-f0-9]{32}")
_HEX64 = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class EgressConfig:
    """Owner-operated egress proxy for the browser session.

    ``proxy_url`` is e.g. ``http://127.0.0.1:8080``. ``None`` means
    no system-level egress layer is configured.
    """

    proxy_url: str | None = None
    require_system_egress: bool = True


def _is_loopback(host: str) -> bool:
    host = host.lower().rstrip(".")
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def manual_only(url):
    """Keep Google sign-in and search on the Owner side of the session."""
    host = (urlsplit(url).hostname or '').rstrip('.').lower()
    return bool(re.search(r'(?:^|\.)google(?:\.(?:com|[a-z]{2}|(?:co|com)\.[a-z]{2}))?$', host)
                or host == 'gmail.com' or host.endswith('.gmail.com'))


def allowlist_needs_system_egress(allowlist) -> bool:
    """True if any allowlisted host is not loopback, i.e. traffic
    could leave the machine and needs a system-level layer."""
    return any(entry.wildcard or not _is_loopback(entry.host) for entry in allowlist.entries)


def require_qualified_launch(allowlist, *, exact_urls: bool, download_capture: bool,
                             proxy_configured: bool = False) -> None:
    """Keep unqualified Architecture A operations held.

    A future host verifier must tie the mandatory controls to the live browser
    process tree, launch, policy, and network namespace before admitting a
    session. The request policy below supplies decisions for a broker only.
    Existing unscoped loopback fixtures can still launch.
    """
    if proxy_configured or exact_urls or allowlist_needs_system_egress(allowlist):
        raise ValueError(SYSTEM_EGRESS_UNVERIFIED)
    if download_capture:
        raise ValueError(DOWNLOAD_STAGING_UNVERIFIED)


def validate_proxy_url(proxy_url: str) -> str:
    """Validate an owner-supplied egress proxy URL. Returns the
    normalised URL. Only plain ``http://host:port`` proxies are
    accepted: the proxy itself is reached over loopback or the
    owner's LAN, and Chromium speaks plain HTTP to it."""
    try:
        if (type(proxy_url) is not str or len(proxy_url) > 512
                or any(ord(char) <= 32 or ord(char) >= 127 or char in "\\?#" for char in proxy_url)):
            raise ValueError
        parsed = urlsplit(proxy_url)
        host, port = parsed.hostname, parsed.port
        if parsed.scheme != "http" or not host or not port or parsed.path not in ("", "/"):
            raise ValueError
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if parsed.netloc.lower() != authority or "%" in host:
            raise ValueError
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
                raise ValueError from None
        return "http://" + authority
    except ValueError:
        raise ValueError(EGRESS_PROXY_INVALID) from None


@dataclass(frozen=True)
class PublicHttpsScope:
    """Split the HTTPS URL policy in Chromium from the TLS tunnel authority."""

    owner_session: str
    grant: str
    expires: float
    urls: tuple[str, ...]

    def __post_init__(self):
        from runtime.tools.public_web import page_url

        if (type(self.owner_session) is not str or not _HEX64.fullmatch(self.owner_session)
                or type(self.grant) is not str or not _HEX32.fullmatch(self.grant)
                or type(self.expires) not in (int, float) or not math.isfinite(self.expires)
                or not time.monotonic() < self.expires <= time.monotonic() + 60
                or type(self.urls) is not tuple or not 1 <= len(self.urls) <= 10
                or any(type(url) is not str for url in self.urls) or len(set(self.urls)) != len(self.urls)):
            raise BlockedUrl("PUBLIC_BROWSER_GRANT_DENIED")
        for url in self.urls:
            page_url(url, exact_query=True)

    @property
    def digest(self):
        return canonical_sha256(self)

    def check_url(self, url, *, allowed):
        if (time.monotonic() >= self.expires or type(url) is not str or url not in self.urls or not allowed()):
            raise BlockedUrl("PUBLIC_BROWSER_URL_DENIED")
        return url

    def admit_request(self, method, url, *, allowed):
        """Check the application request separately from its TLS tunnel."""
        if method != "GET":
            raise BlockedUrl("PUBLIC_BROWSER_METHOD_DENIED")
        return self.check_url(url, allowed=allowed)

    def admit_connect(self, method, authority, *, allowed):
        # CONNECT has no HTTPS path. Chromium must apply check_url to
        # navigation, any redirect and subrequests independently.
        if (method != "CONNECT" or type(authority) is not str
                or authority not in {f"{urlsplit(url).hostname}:443" for url in self.urls}
                or time.monotonic() >= self.expires or not allowed()):
            raise BlockedUrl("PUBLIC_BROWSER_TUNNEL_DENIED")
        return authority.removesuffix(":443")


def _process_parent(pid):
    status = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
    parent = re.search(r"^PPid:\s*([0-9]+)$", status, re.M)
    if parent is None:
        raise ValueError(SYSTEM_EGRESS_UNVERIFIED)
    return int(parent[1])


def _process_tree(pid):
    remaining = [pid]
    observed = set()
    while remaining:
        parent = remaining.pop()
        if parent in observed or len(observed) >= 128:
            raise ValueError(SYSTEM_EGRESS_UNVERIFIED)
        observed.add(parent)
        for task in Path(f"/proc/{parent}/task").iterdir():
            children = (task / "children").read_text(encoding="ascii").split()
            remaining.extend(int(child) for child in children)
        if len(remaining) + len(observed) > 128:
            raise ValueError(SYSTEM_EGRESS_UNVERIFIED)
    return tuple(sorted(observed))


def _private_net(proc, port, broker_proc):
    devices = (proc / "net/dev").read_text().splitlines()[2:]
    routes = (proc / "net/route").read_text().splitlines()[1:]
    routes6 = (proc / "net/ipv6_route").read_text().splitlines()
    if ({line.split(":", 1)[0].strip() for line in devices} != {"lo"} or routes
            or any(line.split()[-1] != "lo" for line in routes6)):
        raise ValueError(SYSTEM_EGRESS_UNVERIFIED)
    listeners = tuple(line.split() for line in (proc / "net/tcp").read_text().splitlines()[1:]
                      if line.split()[3] == "0A")
    if (len(listeners) != 1 or listeners[0][1] != f"0100007F:{port:04X}"
            or any(line.split()[3] == "0A" for line in (proc / "net/tcp6").read_text().splitlines()[1:])):
        raise ValueError(SYSTEM_EGRESS_UNVERIFIED)
    inode = f"socket:[{listeners[0][9]}]"
    for fd in (broker_proc / "fd").iterdir():
        try:
            if os.readlink(fd) == inode:
                return inode
        except FileNotFoundError:
            continue
    raise ValueError(SYSTEM_EGRESS_UNVERIFIED)


def verify_public_processes(scope: PublicHttpsScope, *, launcher_pid: int, chromium_pid: int,
                            broker_pid: int, port: int, profile: Path, allowed) -> dict:
    """Read live OS facts from a separately authorized private launcher.

    The result binds identities and policy. It does not replace the required
    active egress probes or unlock the launch gate.
    """
    try:
        if (type(scope) is not PublicHttpsScope or not scope.urls
                or any(type(pid) is not int or pid <= 1 for pid in (launcher_pid, chromium_pid, broker_pid))
                or len({launcher_pid, chromium_pid, broker_pid}) != 3 or type(port) is not int
                or not 1024 <= port <= 65535 or os.geteuid() == 0 or not isinstance(profile, Path)
                or not profile.is_absolute() or ".." in profile.parts):
            raise ValueError
        scope.check_url(scope.urls[0], allowed=allowed)
        pids = _process_tree(launcher_pid)
        if chromium_pid not in pids or broker_pid not in pids:
            raise ValueError
        paths = {pid: Path(f"/proc/{pid}") for pid in pids}
        with ExitStack() as stack:
            descriptors = []
            for pid in pids:
                fd = os.pidfd_open(pid)
                stack.callback(os.close, fd)
                descriptors.append(fd)
            network = os.readlink(paths[launcher_pid] / "ns/net")
            pid_namespace = os.readlink(paths[launcher_pid] / "ns/pid")
            mount_namespace = os.readlink(paths[launcher_pid] / "ns/mnt")
            if (network == os.readlink("/proc/self/ns/net")
                    or pid_namespace == os.readlink("/proc/self/ns/pid")
                    or mount_namespace == os.readlink("/proc/self/ns/mnt")
                    or any(os.readlink(proc / "ns/net") != network for proc in paths.values())
                    or any(proc.stat().st_uid != os.getuid() for proc in paths.values())):
                raise ValueError
            for proc in paths.values():
                status = (proc / "status").read_text(encoding="ascii")
                if not re.search(r"^CapEff:[\t ]+0+$", status, re.M):
                    raise ValueError
            for child in (chromium_pid, broker_pid):
                for _ in range(12):
                    child = _process_parent(child)
                    if child == launcher_pid:
                        break
                    if child <= 1:
                        raise ValueError
                else:
                    raise ValueError
            chrome = paths[chromium_pid]
            directory = (chrome / "root").joinpath(*profile.parts[1:]).lstat()
            if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
                    or stat.S_IMODE(directory.st_mode) != 0o700):
                raise ValueError
            with (chrome / "cmdline").open("rb") as stream:
                raw = stream.read(16385)
            args = raw.split(b"\0")
            proxy = os.fsencode(f"--proxy-server=http://127.0.0.1:{port}")
            required = {proxy, b"--proxy-bypass-list=<-loopback>", b"--disable-quic",
                        os.fsencode(f"--user-data-dir={profile}")}
            from .browser import FORBIDDEN_CHROMIUM_ARGS

            denied = {os.fsencode(arg) for arg in FORBIDDEN_CHROMIUM_ARGS}
            denied.update((b"--remote-debugging-port", b"--proxy-pac-url", b"--no-proxy-server"))
            if (len(raw) > 16384 or os.path.basename(os.readlink(chrome / "exe")) not in ("chrome", "headless_shell")
                    or not required <= set(args) or denied & {arg.split(b"=", 1)[0] for arg in args}
                    or [arg for arg in args if arg.startswith(b"--proxy-server=")] != [proxy]):
                raise ValueError
            listener = _private_net(chrome, port, paths[broker_pid])
            if select.select(descriptors, [], [], 0)[0] or _process_tree(launcher_pid) != pids:
                raise ValueError
            scope.check_url(scope.urls[0], allowed=allowed)
            evidence = {'scope_sha256': scope.digest, 'network_namespace': network, 'launcher_pid': launcher_pid,
                        'chromium_pid': chromium_pid, 'broker_pid': broker_pid, 'broker_port': port,
                        'pid_namespace': pid_namespace, 'mount_namespace': mount_namespace,
                        'listener': listener, 'processes': pids,
                        'chromium_argv_sha256': canonical_sha256(raw.hex())}
            return {**evidence, 'sha256': canonical_sha256(evidence)}
    except (ImportError, OSError, ValueError, IndexError):
        raise ValueError(SYSTEM_EGRESS_UNVERIFIED) from None


class PublicProcessBinding:
    """Recheck the live relay and namespace against the launcher-owned proof."""

    def __init__(self, scope, lifecycle, *, chromium_pid, broker_pid, port, profile, allowed):
        from runtime.browser_agent.chrome_process_read import ChromiumLifecycle

        if type(lifecycle) is not ChromiumLifecycle or not lifecycle.proof.get("command_released"):
            raise BlockedUrl(SYSTEM_EGRESS_UNVERIFIED)
        open_pidfd = getattr(os, "pidfd_open", None)
        if not callable(open_pidfd):
            raise BlockedUrl("P1_PIDFD_UNAVAILABLE")
        self._scope = scope
        self._lifecycle = lifecycle
        self._identities = (chromium_pid, broker_pid)
        self._port = port
        self._profile = profile
        self._allowed = allowed
        self._descriptors = []
        try:
            for pid in (lifecycle.proof["init_pid"], chromium_pid, broker_pid):
                if type(pid) is not int or pid <= 1:
                    raise BlockedUrl(SYSTEM_EGRESS_UNVERIFIED)
                self._descriptors.append(open_pidfd(pid))
            self._record = self._measure()
        except BaseException:
            self.close()
            raise

    def _active(self):
        return (not self._lifecycle.cancelled and self._lifecycle.cleanup == "UNKNOWN"
                and len(self._descriptors) == 3 and not select.select(self._descriptors, [], [], 0)[0]
                and self._allowed())

    def _measure(self):
        proof = self._lifecycle.proof
        result = verify_public_processes(
            self._scope, launcher_pid=proof["init_pid"], chromium_pid=self._identities[0],
            broker_pid=self._identities[1], port=self._port, profile=self._profile, allowed=self._active)
        if (result["network_namespace"] != f'net:[{proof["net_namespace"]}]'
                or result["pid_namespace"] != f'pid:[{proof["pid_namespace"]}]'):
            raise BlockedUrl(SYSTEM_EGRESS_UNVERIFIED)
        return result

    def admit_relay(self, peer_pid, scope):
        if scope is not self._scope or peer_pid != self._identities[1]:
            return False
        observed = self._measure()
        return all(observed[key] == self._record[key] for key in (
            "scope_sha256", "launcher_pid", "chromium_pid", "broker_pid", "broker_port", "listener",
            "network_namespace", "pid_namespace", "mount_namespace", "chromium_argv_sha256",
        ))

    def require_current(self):
        if not self._active():
            raise BlockedUrl(SYSTEM_EGRESS_UNVERIFIED)

    def close(self):
        descriptors, self._descriptors = self._descriptors, []
        for fd in descriptors:
            os.close(fd)

    @property
    def receipt(self):
        return self._record.copy()


@dataclass(frozen=True)
class LoopbackRequestPolicy:
    """Exact request admission for a single disposable HTTP fixture origin.

    The broker must parse the message at ingress, discard inbound headers
    upstream, use the fixed numeric peer and reapply admission on every hop.
    This policy opens no sockets and grants no browser launch authority.
    """

    port: int
    scope: SessionURLs

    def __post_init__(self):
        if (type(self.port) is not int or not 1024 <= self.port <= 65535
                or type(self.scope) is not SessionURLs or not self.scope.urls):
            raise ValueError("SYNTHETIC_BROKER_ORIGIN")
        for url in self.scope.urls:
            self.exact_target(url)

    def exact_target(self, target: str) -> str:
        try:
            canonical, host, port = _parse_url(target)
        except ValueError:
            raise BlockedUrl("SYNTHETIC_BROKER_TARGET") from None
        if (target != canonical or urlsplit(canonical).scheme != "http"
                or (host, port) != ("127.0.0.1", self.port)):
            raise BlockedUrl("SYNTHETIC_BROKER_TARGET")
        self.scope.check(canonical)
        return canonical

    def admit(self, method: str, target: str, headers: tuple[tuple[str, str], ...]) -> str:
        if method != "GET" or len(headers) > 32:
            raise BlockedUrl("SYNTHETIC_BROKER_REQUEST")
        seen_host = False
        for key, value in headers:
            key = key.lower()
            if (len(key) > 64 or not _HEADER.fullmatch(key) or len(value) > 2048
                    or any(ord(char) < 32 or ord(char) >= 127 for char in value)
                    or key in {"upgrade", "transfer-encoding", "content-length", "expect",
                               "authorization", "proxy-authorization", "cookie", "te", "trailer"}
                    or key.startswith("sec-websocket-")
                    or key in {"connection", "proxy-connection"} and value.lower() not in {"close", "keep-alive"}):
                raise BlockedUrl("SYNTHETIC_BROKER_REQUEST")
            if key == "host":
                if seen_host or value != f"127.0.0.1:{self.port}":
                    raise BlockedUrl("SYNTHETIC_BROKER_REQUEST")
                seen_host = True
        if not seen_host:
            raise BlockedUrl("SYNTHETIC_BROKER_REQUEST")
        return self.exact_target(target)

    def admit_redirect(self, location: str) -> str:
        """Check a Location before a broker can release or follow it."""
        if location.startswith("/") and not location.startswith("//"):
            location = f"http://127.0.0.1:{self.port}" + location
        return self.exact_target(location)


def chromium_flags(config: EgressConfig, allowlist) -> list[str]:
    """Chromium flags wiring the session to the system egress
    layer. Raises ``ValueError(SYSTEM_EGRESS_REQUIRED)`` instead
    of launching without one when the allowlist needs it."""
    if config.proxy_url is not None:
        proxy = validate_proxy_url(config.proxy_url)
        return [
            f"--proxy-server={proxy}",
            # Subtract Chromium's implicit loopback bypass for proxied runs.
            "--proxy-bypass-list=<-loopback>",
        ]
    if config.require_system_egress and allowlist_needs_system_egress(allowlist):
        raise ValueError(SYSTEM_EGRESS_REQUIRED)
    return []
