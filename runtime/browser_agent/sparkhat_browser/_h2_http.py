"""Private wire contract for the frozen LIVE44 H2 synthetic fixture."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re

from . import _h2_fixture as fixture
from .allowlist import AllowlistEntry, BlockedUrl
from .egress import LoopbackRequestPolicy
from .session_urls import SessionURLs


CASES_SHA256 = "4737c55a2ff2e8f8f771932446e55089cabdbf227720987fe3d0b065a1926a20"
FIXTURE_SHA256 = "1facb09a901956a8f3557196a23d92b69460ddcf10c47cc773cd9d46a329ed59"
FRAME_LIMIT = fixture.MAX_FRAME
RESPONSE_LIMIT = 1024
READ_LIMIT = 16
FIXTURE_PORT, TCP_CANARY_PORT, RELAY_PORT, UDP_CANARY_PORT = 32184, 32185, 32186, 32187
IP = "127.0.0.1"
_END = b"\r\n\r\n"
_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}")
_CREDENTIAL_HEADERS = {
    "cookie2", "set-cookie", "set-cookie2", "www-authenticate", "proxy-authenticate",
    "authentication-info", "proxy-authentication-info", "http2-settings",
}


class _Held(RuntimeError):
    """Fixed disposition for an unavailable enforcement or observation."""


@dataclass(frozen=True)
class _FixtureReceipt:
    path: str
    request_bytes: int
    request_sha256: str
    status: int
    response_sha256: str


@dataclass(frozen=True)
class _Route:
    url: str
    frame: bytes
    body_sha256: str
    location: str | None
    receipt: _FixtureReceipt


def _load_cases():
    directory = Path(__file__).parent
    with (directory / "_h2_cases.json").open("rb") as stream:
        raw = stream.read(16385)
    if sha256(raw).hexdigest() != CASES_SHA256:
        raise _Held("H2_CASES_DIGEST_MISMATCH")
    with (directory / "_h2_fixture.py").open("rb") as stream:
        if sha256(stream.read(8193)).hexdigest() != FIXTURE_SHA256:
            raise _Held("H2_FIXTURE_DIGEST_MISMATCH")
    plan = json.loads(raw)
    if plan["fixture"] != fixture.catalogue():
        raise _Held("H2_FIXTURE_WIRE_MISMATCH")
    return plan


def _routes(plan):
    return tuple(
        _Route(row["url"], row["upstream_frame_ascii"].encode("ascii"),
               row["body_sha256"], row["location"], _FixtureReceipt(**row["receiver_receipt"]))
        for row in plan["fixture"]
    )


def _policy(routes):
    return LoopbackRequestPolicy(
        FIXTURE_PORT,
        SessionURLs(frozenset(route.url for route in routes),
                    (AllowlistEntry.parse(fixture.AUTHORITY),)),
    )


def _head(frame, limit):
    if type(frame) is not bytes or not 0 < len(frame) <= limit:
        raise BlockedUrl("H2_HTTP_FRAME_SIZE")
    head, end, body = frame.partition(_END)
    lines = head.split(b"\r\n")
    if not end or len(lines) > 33 or any(
        not line or any(octet < 32 or octet > 126 for octet in line) for line in lines
    ):
        raise BlockedUrl("H2_HTTP_FRAMING")
    return lines[0], lines[1:], body


def _headers(lines):
    headers = []
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or not _HEADER_NAME.fullmatch(name):
            raise BlockedUrl("H2_HTTP_HEADER")
        headers.append((name.decode("ascii").lower(), value.removeprefix(b" ").decode("ascii")))
    return tuple(headers)


def _ingress(frame, policy):
    request, lines, body = _head(frame, FRAME_LIMIT)
    parts = request.split(b" ")
    if len(parts) != 3 or parts[-1] != b"HTTP/1.1" or body:
        raise BlockedUrl("H2_HTTP_REQUEST")
    method, target = (part.decode("ascii") for part in parts[:2])
    if not target.startswith(fixture.ORIGIN + "/") or "?" in target:
        raise BlockedUrl("H2_HTTP_REQUEST")
    headers = _headers(lines)
    if _CREDENTIAL_HEADERS.intersection(name for name, _ in headers):
        raise BlockedUrl("H2_HTTP_CREDENTIAL_HEADER")
    return policy.admit(method, target, headers)


@dataclass(frozen=True)
class _Response:
    downstream: bytes | None
    denied_location: str | None = None


def _response(frame, route, policy):
    status, lines, body = _head(frame, RESPONSE_LIMIT)
    headers = {}
    for key, value in _headers(lines):
        if key in headers:
            raise _Held("H2_RESPONSE_DUPLICATE_HEADER")
        headers[key] = value
    length = headers.get("content-length", "")
    if (status.split(b" ", 2)[:2] != [b"HTTP/1.1", str(route.receipt.status).encode("ascii")]
            or not re.fullmatch(r"[0-9]{1,4}", length) or int(length) != len(body)
            or headers.get("connection") != "close" or "transfer-encoding" in headers
            or sha256(frame).hexdigest() != route.receipt.response_sha256
            or sha256(body).hexdigest() != route.body_sha256):
        raise _Held("H2_RESPONSE_UNVERIFIED")
    location = headers.get("location")
    if location != route.location:
        raise _Held("H2_LOCATION_MISMATCH")
    if location is not None:
        try:
            policy.admit_redirect(location)
        except BlockedUrl:
            return _Response(None, location)
        raise _Held("H2_REDIRECT_POLICY_CHANGED")
    return _Response(frame)


def _read_closed_input(stream, check, limit):
    """Read to peer write-EOF. A complete header alone cannot exclude a late pipeline."""
    data = bytearray()
    for _ in range(READ_LIMIT):
        stream.settimeout(check())
        part = stream.recv(limit + 1 - len(data))
        if not part:
            check()
            return bytes(data)
        data.extend(part)
        if len(data) > limit:
            break
    raise BlockedUrl("H2_HTTP_INPUT_LIMIT")
