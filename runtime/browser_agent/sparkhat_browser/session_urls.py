"""Exact URL grants read once from owner configuration."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from runtime.secret_redaction import contains_sensitive_material

from ._private_fs import absolute_path, read_file, stamp
from .allowlist import Allowlist, AllowlistEntry, BlockedUrl

MAX_FILE_BYTES = 64 * 1024
MAX_URLS = 64
MAX_URL_LENGTH = 2048
OWNER_SESSION_URLS_REQUIRED = "OWNER_SESSION_URLS_REQUIRED"
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_URI_CHARS = re.compile(r"[a-zA-Z0-9:/?\[\]@!$&'()*+,;=.%_~-]+")
_UNSAFE_ESCAPE = re.compile(r"%(?![0-9a-f]{2})|%(?:[01][0-9a-f]|7f|2f|5c)", re.I)


def display_url(value):
    """Keep request credentials, query strings and fragments out of projections."""
    try:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None:
            return ""
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        return "" if contains_sensitive_material(unquote(url)) else url[:1024]
    except (TypeError, ValueError):
        return ""


def _parse_url(value: str) -> tuple[str, str, int]:
    if (type(value) is not str or len(value) > MAX_URL_LENGTH
            or not _URI_CHARS.fullmatch(value) or _UNSAFE_ESCAPE.search(value)
            or value.endswith("?")):
        raise ValueError("SESSION_URL_INVALID")
    parts = urlsplit(value)
    host = parts.hostname
    if parts.scheme not in ("https", "http") or not host or "@" in parts.netloc:
        raise ValueError("SESSION_URL_INVALID")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is None:
        labels = host.split(".")
        if (len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in labels)
                or re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1])):
            raise ValueError("SESSION_URL_INVALID")
        authority = host
    else:
        host = str(address)
        authority = f"[{host}]" if address.version == 6 else host
    if parts.scheme == "http" and not (host == "localhost" or address and address.is_loopback):
        raise ValueError("SESSION_URL_CLEARTEXT")
    explicit_port = parts.port
    # Match the entire authority, including brackets, to reject parser ambiguities.
    raw_host = f"[{parts.hostname}]" if address and address.version == 6 else parts.hostname
    raw_authority = raw_host if explicit_port is None else f"{raw_host}:{explicit_port}"
    if parts.netloc.lower() != raw_authority or explicit_port == 0:
        raise ValueError("SESSION_URL_INVALID")
    default_port = 443 if parts.scheme == "https" else 80
    port = default_port if explicit_port is None else explicit_port
    if port != default_port:
        authority = f"{authority}:{port}"
    path = parts.path or "/"
    if any(segment in (".", "..") for segment in re.sub(r"%2e", ".", path, flags=re.I).split("/")):
        raise ValueError("SESSION_URL_INVALID")
    query = "?" + parts.query if parts.query else ""
    return f"{parts.scheme}://{authority}{path}{query}", host, port


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("SESSION_URL_SCHEMA")
    return result


@dataclass(frozen=True)
class SessionURLs:
    """Immutable intersection of a scenario allowlist and explicit URL grants."""

    urls: frozenset[str]
    entries: tuple[AllowlistEntry, ...]

    def is_allowed(self, url: str) -> bool:
        try:
            canonical, _, _ = _parse_url(url)
        except ValueError:
            return False
        return canonical in self.urls

    def check(self, url: str) -> None:
        if not self.is_allowed(url):
            raise BlockedUrl("SESSION_URL_BLOCKED")


def load_session_urls(path: str | Path, scenario: Allowlist) -> SessionURLs:
    """Read an owner UID, mode 0600, regular JSON file without following links."""
    try:
        path = absolute_path(path)
        with read_file(path) as (source, parent):
            before = os.fstat(source.fileno())
            if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_uid != os.getuid() or before.st_nlink != 1
                    or not 0 < before.st_size <= MAX_FILE_BYTES):
                raise ValueError("SESSION_URL_FILE")
            data = source.read(MAX_FILE_BYTES + 1)
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if (len(data) != before.st_size or len(data) > MAX_FILE_BYTES
                    or stamp(before) != stamp(os.fstat(source.fileno()))
                    or stamp(before) != stamp(named)):
                raise ValueError("SESSION_URL_FILE_CHANGED")
        schema = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
        if (type(schema) is not dict or set(schema) != {"version", "urls"}
                or type(schema["version"]) is not int or schema["version"] != 1
                or type(schema["urls"]) is not list or not 0 < len(schema["urls"]) <= MAX_URLS):
            raise ValueError("SESSION_URL_SCHEMA")
        urls = set()
        origins = {}
        for value in schema["urls"]:
            url, host, port = _parse_url(value)
            if url in urls or not scenario.is_allowed(url):
                raise ValueError("SESSION_URL_SCOPE")
            urls.add(url)
            authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            origins[(host, port)] = AllowlistEntry.parse(authority)
        return SessionURLs(frozenset(urls), tuple(origins.values()))
    except (OSError, ValueError, RecursionError):
        raise ValueError(OWNER_SESSION_URLS_REQUIRED) from None
