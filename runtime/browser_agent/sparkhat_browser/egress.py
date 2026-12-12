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

* If the allowlist contains any non-loopback host and no egress
  proxy is configured, launching raises ``SYSTEM_EGRESS_REQUIRED``
  instead of starting a browser that could reach the network
  with only in-process filtering. Set
  ``require_system_egress=False`` only by an explicit owner
  decision, recorded by the caller.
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
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .allowlist import BlockedUrl
from .session_urls import SessionURLs, _DNS_LABEL, _parse_url

__all__ = [
    "EGRESS_PROXY_INVALID",
    "DOWNLOAD_STAGING_UNVERIFIED",
    "SYSTEM_EGRESS_REQUIRED",
    "SYSTEM_EGRESS_UNVERIFIED",
    "EgressConfig",
    "LoopbackRequestPolicy",
    "allowlist_needs_system_egress",
    "chromium_flags",
    "require_qualified_launch",
    "validate_proxy_url",
]

SYSTEM_EGRESS_REQUIRED = "SYSTEM_EGRESS_REQUIRED"
EGRESS_PROXY_INVALID = "EGRESS_PROXY_INVALID"
SYSTEM_EGRESS_UNVERIFIED = "SYSTEM_EGRESS_UNVERIFIED"
DOWNLOAD_STAGING_UNVERIFIED = "DOWNLOAD_STAGING_UNVERIFIED"
_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+")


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
