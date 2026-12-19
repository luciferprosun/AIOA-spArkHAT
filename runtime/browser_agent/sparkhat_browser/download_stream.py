"""HTTP body limits for a broker transport and the private download sink."""
from __future__ import annotations

import re
import threading
import time
from contextlib import contextmanager
from typing import Callable

from .download_sink import DEFAULT_MAX_BYTES, MAX_FILES, DownloadRejected, DownloadSink


class DownloadWireBudget:
    """Bound attempted transfers, raw body bytes, duration and concurrency.

    The transport must hand over a fresh, unbuffered response body, enforce the
    requested read size and timeout at ingress, and close it on every outcome.
    This layer counts body framing as well as payload. Headers, kernel buffers
    and Chromium staging need their own limits before browser capture.
    """

    OWNER_SESSION_LIMITS = (('attempts', 10), ('wire_bytes', DEFAULT_MAX_BYTES), ('seconds', 60))

    def __init__(self, *, attempts: int, wire_bytes: int, seconds: int):
        if (type(attempts) is not int or not 1 <= attempts <= MAX_FILES
                or type(wire_bytes) is not int or not 1 <= wire_bytes <= DEFAULT_MAX_BYTES
                or type(seconds) is not int or not 1 <= seconds <= 60):
            raise DownloadRejected("DOWNLOAD_LIMIT")
        self._attempts_left = attempts
        self._wire_left = wire_bytes
        self._deadline = time.monotonic() + seconds
        self._lock = threading.Lock()

    @property
    def deadline(self):
        return self._deadline

    def require_available(self):
        if self._attempts_left == 0 or self._wire_left == 0:
            raise DownloadRejected("DOWNLOAD_QUOTA")
        if time.monotonic() >= self._deadline:
            raise DownloadRejected("DOWNLOAD_TIMEOUT")

    @contextmanager
    def reserve(self, allowed):
        """Claim one attempt before opening transport; retain it through cleanup."""
        if not self._lock.acquire(blocking=False):
            raise DownloadRejected("DOWNLOAD_BUSY")
        active = True
        used = False
        owner_thread = threading.get_ident()

        def check():
            if not active or threading.get_ident() != owner_thread or not allowed():
                raise DownloadRejected("DOWNLOAD_SCOPE")
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise DownloadRejected("DOWNLOAD_TIMEOUT")
            return remaining

        def capture(sink, name, *, status, headers, read, broker_receipt=None):
            nonlocal used
            check()
            if used:
                raise DownloadRejected("DOWNLOAD_SCOPE")
            used = True
            return self._capture_reserved(sink, name, status, headers, read, check, broker_receipt)

        try:
            check()
            self.require_available()
            self._attempts_left -= 1
            yield capture
        finally:
            active = False
            self._lock.release()

    def capture_response(
        self, sink: DownloadSink, name: str, *, status: int,
        headers: tuple[tuple[str, str], ...], read: Callable[[int, float], bytes],
        allowed: Callable[[], bool], broker_receipt=None,
    ):
        with self.reserve(allowed) as capture:
            return capture(sink, name, status=status, headers=headers, read=read, broker_receipt=broker_receipt)

    def _capture_reserved(self, sink, name, status, headers, read, check, broker_receipt):
        length = _response_length(status, headers)
        if length is not None and length > min(sink.max_bytes, self._wire_left):
            raise DownloadRejected("DOWNLOAD_SIZE")

        def read_wire(limit):
            remaining = check()
            if limit > self._wire_left:
                raise DownloadRejected("DOWNLOAD_SIZE")
            self._wire_left -= limit
            try:
                block = read(limit, remaining)
            except TimeoutError:
                raise DownloadRejected("DOWNLOAD_TIMEOUT") from None
            if type(block) is not bytes or len(block) > limit:
                self._wire_left = 0
                raise DownloadRejected("DOWNLOAD_WIRE_CONTRACT")
            self._wire_left += limit - len(block)
            check()
            if not block:
                raise DownloadRejected("DOWNLOAD_TRUNCATED")
            return block

        body = _ResponseBody(read_wire, length, sink.max_bytes)
        if broker_receipt is not None:
            return sink.capture_broker(name, body, allowed=lambda: check() > 0, **broker_receipt)
        return sink.capture(name, body, allowed=lambda: check() > 0)


def _response_length(status, headers):
    if status != 200 or len(headers) > 32:
        raise DownloadRejected("DOWNLOAD_RESPONSE")
    fields = {}
    for key, value in headers:
        key = key.lower()
        if key in fields or len(key) > 64 or len(value) > 2048:
            raise DownloadRejected("DOWNLOAD_RESPONSE")
        fields[key] = value
    if ({"location", "content-range", "upgrade", "trailer"} & fields.keys()
            or fields.get("content-encoding", "identity").lower() != "identity"):
        raise DownloadRejected("DOWNLOAD_RESPONSE")
    length = fields.get("content-length")
    encoding = fields.get("transfer-encoding")
    if length is not None and encoding is None and re.fullmatch(r"[0-9]{1,8}", length):
        return int(length)
    if length is None and encoding is not None and encoding.lower() == "chunked":
        return None
    raise DownloadRejected("DOWNLOAD_FRAMING")


class _ResponseBody:
    def __init__(self, read_wire, length, max_bytes):
        self._read_wire = read_wire
        self._chunked = length is None
        self._chunk_left = length or 0
        self._started = False
        self._finished = length == 0
        self._payload_left = max_bytes

    def _line(self):
        line = bytearray()
        while len(line) < 10:
            line.extend(self._read_wire(1))
            if line.endswith(b"\r\n"):
                return bytes(line[:-2])
        raise DownloadRejected("DOWNLOAD_FRAMING")

    def _next_chunk(self):
        if self._started and self._line() != b"":
            raise DownloadRejected("DOWNLOAD_FRAMING")
        self._started = True
        size = self._line()
        if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size):
            raise DownloadRejected("DOWNLOAD_FRAMING")
        self._chunk_left = int(size, 16)
        if self._chunk_left > self._payload_left:
            raise DownloadRejected("DOWNLOAD_SIZE")
        if not self._chunk_left:
            if self._line() != b"":
                raise DownloadRejected("DOWNLOAD_FRAMING")
            self._finished = True

    def read(self, size):
        if not self._finished and self._chunked and not self._chunk_left:
            self._next_chunk()
        if self._finished or self._chunk_left == 0:
            return b""
        block = self._read_wire(min(size, self._chunk_left))
        self._chunk_left -= len(block)
        self._payload_left -= len(block)
        return block
