"""System-level network egress for the owner browser session.

The Playwright route handler in ``browser.py`` is in-process
enforcement only: it runs inside the browser-automation process,
so a compromised browser process could in principle bypass it.
It is NOT system isolation, and it must never be presented as
such. A production owner session therefore needs a second,
system-level layer: an owner-operated egress proxy (or firewall)
that only lets the allowlisted hosts through.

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
* A loopback-only allowlist (synthetic login server, local Core)
  needs no proxy: loopback traffic never leaves the machine.

The proxy URL itself is owner configuration, never model output.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

__all__ = [
    "EGRESS_PROXY_INVALID",
    "DOWNLOAD_STAGING_UNVERIFIED",
    "SYSTEM_EGRESS_REQUIRED",
    "SYSTEM_EGRESS_UNVERIFIED",
    "EgressConfig",
    "allowlist_needs_system_egress",
    "chromium_flags",
    "require_qualified_launch",
    "validate_proxy_url",
]

SYSTEM_EGRESS_REQUIRED = "SYSTEM_EGRESS_REQUIRED"
EGRESS_PROXY_INVALID = "EGRESS_PROXY_INVALID"
SYSTEM_EGRESS_UNVERIFIED = "SYSTEM_EGRESS_UNVERIFIED"
DOWNLOAD_STAGING_UNVERIFIED = "DOWNLOAD_STAGING_UNVERIFIED"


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
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def allowlist_needs_system_egress(allowlist) -> bool:
    """True if any allowlisted host is not loopback, i.e. traffic
    could leave the machine and needs a system-level layer."""
    return any(entry.wildcard or not _is_loopback(entry.host) for entry in allowlist.entries)


def require_qualified_launch(allowlist, *, exact_urls: bool, download_capture: bool) -> None:
    """Keep 27B held until Architecture A can enforce and prove the session policy.

    Proxy flags alone establish neither mandatory egress nor filtering of
    redirects within a TLS tunnel. Even loopback exact-URL scopes need a
    redirect fence. Existing unscoped loopback fixtures can still launch.
    """
    if exact_urls or allowlist_needs_system_egress(allowlist):
        raise ValueError(SYSTEM_EGRESS_UNVERIFIED)
    if download_capture:
        raise ValueError(DOWNLOAD_STAGING_UNVERIFIED)


def validate_proxy_url(proxy_url: str) -> str:
    """Validate an owner-supplied egress proxy URL. Returns the
    normalised URL. Only plain ``http://host:port`` proxies are
    accepted: the proxy itself is reached over loopback or the
    owner's LAN, and Chromium speaks plain HTTP to it."""
    parsed = urlparse(proxy_url)
    if parsed.scheme != "http" or not parsed.hostname or parsed.port is None:
        raise ValueError(EGRESS_PROXY_INVALID)
    if parsed.username or parsed.password or parsed.path not in ("", "/"):
        raise ValueError(EGRESS_PROXY_INVALID)
    return f"http://{parsed.hostname}:{parsed.port}"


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
