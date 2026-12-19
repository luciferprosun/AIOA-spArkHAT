# Vendored verbatim from MUSE CONSULTATION 01 (aioa-sparkhat-muse-consultation-01,
# src/sparkhat_browser/allowlist.py). See runtime/browser_agent/sparkhat_browser/__init__.py.
"""Network allowlist — pure, testable, data-driven enforcement.

The allowlist is a *data file* (allowlist.json), not a model instruction.
``is_allowed(url)`` is the single decision point used both by the
navigation guard (before any ``goto``) and by the Playwright route
handler (for every request, including sub-resources).

Rules
-----
* Only ``http`` and ``https`` schemes are allowed. Everything else
  (``file:``, ``chrome:``, ``data:``, ``javascript:``, ...) is blocked.
* An entry is ``host`` or ``host:port``, optionally prefixed with
  ``*.`` to allow subdomains, e.g. ``*.example.com``.
* Host matching is exact (case-insensitive) unless the entry is a
  wildcard entry, in which case any subdomain matches, but the bare
  domain itself does not (``*.example.com`` does not allow
  ``example.com`` — add a separate entry for that).
* If an entry carries a port, the URL port must match it (default
  ports 80/443 are used when the URL has no explicit port). If an
  entry carries no port, any port is allowed for that host. This
  keeps the synthetic test server (ephemeral port) usable while
  still allowing strict ``host:port`` pinning in production.
* IP literals (``127.0.0.1``, ``::1``) are matched exactly.
* No entry ever allows a host by substring: ``evil-example.com``
  does not match ``example.com``.

This module has no Playwright / browser dependency so it can be
unit-tested in isolation and reused by the AIOA Core.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

__all__ = ["Allowlist", "AllowlistEntry", "BlockedUrl", "load_allowlist"]


class BlockedUrl(ValueError):
    """Raised by the navigation guard for a non-allowlisted URL."""


@dataclass(frozen=True)
class AllowlistEntry:
    """One allowlist entry, parsed from a string such as
    ``example.com``, ``*.example.com``, ``127.0.0.1:8765`` or
    ``[::1]:8080``."""

    raw: str
    host: str
    port: int | None = None
    wildcard: bool = False

    @classmethod
    def parse(cls, raw: str) -> "AllowlistEntry":
        text = raw.strip().lower()
        if not text:
            raise ValueError("empty allowlist entry")
        if "://" in text or "/" in text:
            raise ValueError(f"allowlist entry must be host[:port], got {raw!r}")
        wildcard = text.startswith("*.")
        if wildcard:
            text = text[2:]
            if not text or text.startswith("."):
                raise ValueError(f"invalid wildcard entry {raw!r}")
        host, _, port_text = text.rpartition(":")
        # IPv6 literals arrive as [::1] or [::1]:8080
        if text.startswith("["):
            m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", text)
            if not m:
                raise ValueError(f"invalid IPv6 allowlist entry {raw!r}")
            host, port_text = m.group(1), m.group(2) or ""
        elif port_text and not port_text.isdigit():
            # A single colon with a non-numeric suffix is not a port:
            # treat the whole thing as the host (and reject it below).
            host, port_text = text, ""
        elif not port_text:
            host = text
        port = int(port_text) if port_text else None
        if port is not None and not (1 <= port <= 65535):
            raise ValueError(f"invalid port in allowlist entry {raw!r}")
        if not host:
            raise ValueError(f"empty host in allowlist entry {raw!r}")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if wildcard and host.startswith("."):
                raise ValueError(f"invalid host in allowlist entry {raw!r}")
            if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*", host):
                raise ValueError(f"invalid host in allowlist entry {raw!r}")
        return cls(raw=raw.strip(), host=host, port=port, wildcard=wildcard)

    def matches(self, host: str, port: int | None) -> bool:
        host = host.lower().rstrip(".")
        if self.port is not None and port is not None and self.port != port:
            return False
        if self.port is not None and port is None:
            return False
        if self.wildcard:
            return host.endswith("." + self.host) and host != self.host
        return host == self.host


@dataclass
class Allowlist:
    """A loaded allowlist. Immutable after construction."""

    entries: list[AllowlistEntry] = field(default_factory=list)

    @classmethod
    def from_strings(cls, entries: list[str]) -> "Allowlist":
        return cls([AllowlistEntry.parse(e) for e in entries])

    @classmethod
    def from_file(cls, path: str | Path) -> "Allowlist":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            raw = data.get("allowed_hosts") or data.get("hosts") or []
        elif isinstance(data, list):
            raw = data
        else:
            raise ValueError("allowlist.json must be a list or an object with 'allowed_hosts'")
        if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
            raise ValueError("'allowed_hosts' must be a list of strings")
        return cls.from_strings(raw)

    def is_allowed(self, url: str) -> bool:
        """Return True only if *url* is allowlisted. Never raises for
        malformed input — a URL we cannot parse is blocked."""
        try:
            parsed = urlparse(url)
        except Exception:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is None:
            port = 443 if parsed.scheme == "https" else 80
        return any(entry.matches(host, port) for entry in self.entries)

    def check(self, url: str) -> None:
        """Raise :class:`BlockedUrl` unless *url* is allowed."""
        if not self.is_allowed(url):
            raise BlockedUrl(f"URL blocked by allowlist: {url}")


def load_allowlist(path: str | Path) -> Allowlist:
    return Allowlist.from_file(path)
