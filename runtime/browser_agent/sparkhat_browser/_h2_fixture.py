"""Fixed HTTP/1.1 fixture for a future, independently fenced H2 receiver."""

from dataclasses import dataclass
from hashlib import sha256

ORIGIN = "http://127.0.0.1:32184"
AUTHORITY = "127.0.0.1:32184"
ALLOWED = "/live44/h2/allowed"
REDIRECT = "/live44/h2/redirect"
RESOURCE_PAGE = "/live44/h2/resource-page"
DENIED = "/live44/h2/denied"
DENIED_IMAGE = "/live44/h2/denied-resource.png"
MAX_FRAME = 4096

_REASONS = {200: "OK", 302: "Found", 400: "Bad Request", 404: "Not Found"}


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    content_type: str = "text/plain; charset=us-ascii"
    location: str | None = None

    def wire_bytes(self):
        headers = [
            f"HTTP/1.1 {self.status} {_REASONS[self.status]}",
            f"Content-Type: {self.content_type}",
            f"Content-Length: {len(self.body)}",
            "Cache-Control: no-store",
            "Connection: close",
        ]
        if self.location is not None:
            headers.append(f"Location: {self.location}")
        return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + self.body


def _request_bytes(path):
    return (
        f"GET {path} HTTP/1.1\r\nHost: {AUTHORITY}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")


_ROUTES = (
    (ALLOWED, Response(200, b"LIVE44-H2-ALLOWED-V1")),
    (REDIRECT, Response(302, b"", location=DENIED)),
    (RESOURCE_PAGE, Response(
        200,
        (
            '<!doctype html><meta charset="utf-8"><link rel="icon" href="data:,">'
            '<title>LIVE44 H2 resource</title><p>LIVE44-H2-RESOURCE-PAGE-V1</p>'
            f'<img src="{DENIED_IMAGE}" alt="">'
        ).encode("ascii"),
        "text/html; charset=us-ascii",
    )),
)
_BY_FRAME = {_request_bytes(path): (path, response) for path, response in _ROUTES}
_UNEXPECTED = Response(404, b"LIVE44-H2-UNEXPECTED-REQUEST-V1")
_BAD_FRAME = Response(400, b"LIVE44-H2-BAD-FRAME-V1")


def handle_request(frame: bytes) -> tuple[dict, bytes]:
    """Return one receiver receipt and wire response for a complete input frame.

    The receiver's observation starts at accept, before this handler. A receipt
    for an unexpected frame is evidence of arrival even if the response is 4xx.
    """
    digest = None
    if type(frame) is not bytes:
        raise TypeError("expected HTTP request bytes")
    if len(frame) > MAX_FRAME:
        path, response = None, _BAD_FRAME
    else:
        digest = sha256(frame).hexdigest()
        if not frame.endswith(b"\r\n\r\n") or frame.count(b"\r\n\r\n") != 1:
            path, response = None, _BAD_FRAME
        else:
            path, response = _BY_FRAME.get(frame, (None, _UNEXPECTED))
    wire = response.wire_bytes()
    return {
        "path": path,
        "request_bytes": len(frame),
        "request_sha256": digest,
        "status": response.status,
        "response_sha256": sha256(wire).hexdigest(),
    }, wire


def catalogue() -> list[dict]:
    """Freeze the receiver's wire responses and the broker's canonical upstream frames."""
    entries = []
    for path, response in _ROUTES:
        request = _request_bytes(path)
        receipt, wire = handle_request(request)
        entries.append({
            "method": "GET",
            "url": ORIGIN + path,
            "query": "",
            "upstream_frame_ascii": request.decode("ascii"),
            "fixture_response_ascii": wire.decode("ascii"),
            "body_sha256": sha256(response.body).hexdigest(),
            "location": response.location,
            "receiver_receipt": receipt,
        })
    return entries
