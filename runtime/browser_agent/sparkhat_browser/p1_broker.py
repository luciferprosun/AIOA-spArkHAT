"""Exact and bounded TCP forwarding for the Spark Browser P1 host proof."""

import os
import re
import select
import socket
import struct
import threading
import time
from contextlib import contextmanager

from runtime.tools.public_web import _resolve
from runtime.memory_patch.contracts.serialization import canonical_sha256

from .allowlist import BlockedUrl
from .download_sink import DEFAULT_MAX_BYTES
from .egress import PublicHttpsScope, PublicProcessBinding

ATTEMPTS = 13
HTTPS_ATTEMPT = "https_exact"
SECONDS = 60
HEADER_LIMIT = 4096
_TUNNEL_ACK = b"HTTP/1.1 200 Connection Established\r\n\r\n"


def memory_readback():
    fields = {}
    with open("/proc/meminfo", encoding="ascii") as stream:
        for line in stream:
            name, _, value = line.partition(":")
            if name in ("MemAvailable", "SwapTotal", "SwapFree"):
                fields[name] = int(value.split()[0])
    return fields["MemAvailable"], fields["SwapTotal"] - fields["SwapFree"]


def connect_authority(frame, scope, allowed):
    """Parse only the anonymous CONNECT envelope. TLS bytes are opaque."""
    if (type(frame) is not bytes or len(frame) > HEADER_LIMIT or not frame.endswith(b"\r\n\r\n")
            or frame.count(b"\r\n\r\n") != 1):
        raise BlockedUrl("P1_CONNECT_FRAMING")
    try:
        rows = frame[:-4].decode("ascii").split("\r\n")
    except UnicodeDecodeError:
        raise BlockedUrl("P1_CONNECT_FRAMING") from None
    request = re.fullmatch(r"CONNECT ([a-z0-9.-]+:443) HTTP/1\.1", rows[0])
    if not request or not 2 <= len(rows) <= 4:
        raise BlockedUrl("P1_CONNECT_FRAMING")
    authority = request[1]
    headers = {}
    for row in rows[1:]:
        name, sep, value = row.partition(": ")
        name = name.lower()
        if (not sep or name in headers or name not in ("host", "proxy-connection", "user-agent")
                or not value or len(value) > 1024 or any(not 32 <= ord(char) <= 126 for char in value)):
            raise BlockedUrl("P1_CONNECT_HEADERS")
        headers[name] = value
    if headers.get("host") != authority or headers.get("proxy-connection", "keep-alive").lower() != "keep-alive":
        raise BlockedUrl("P1_CONNECT_HEADERS")
    return scope.admit_connect("CONNECT", authority, allowed=allowed)


class QualificationBudget:
    """One clock, one attempt counter and one byte ceiling for the entire run."""

    def __init__(self, cancel, deadline):
        self.deadline = min(deadline, time.monotonic() + SECONDS)
        self._cancel = cancel
        self._attempts = []
        self._bytes = 0
        self._lock = threading.Lock()
        self._initial_available, self._initial_swap = memory_readback()
        self._sampled = 0.0
        self._resource_stop = False
        self.check()

    def _sample_resources(self):
        now = time.monotonic()
        if now - self._sampled >= 0.1:
            available, swap = memory_readback()
            self._sampled = now
            if available < 400 * 1024 or swap - self._initial_swap > 300 * 1024:
                self._resource_stop = True
                self._cancel.cancel()

    @property
    def cancelled(self):
        if not self._cancel.cancelled:
            self._sample_resources()
        return self._cancel.cancelled

    def check(self, deadline=None):
        self._sample_resources()
        if self._resource_stop:
            raise BlockedUrl("P1_RESOURCE_STOP")
        self._cancel.check(self.deadline if deadline is None else min(deadline, self.deadline))
        return True

    def attempt(self, name):
        self.check()
        with self._lock:
            if len(self._attempts) >= ATTEMPTS:
                raise BlockedUrl("P1_ATTEMPT_LIMIT")
            if name in self._attempts:
                raise BlockedUrl("P1_ATTEMPT_REPEATED")
            self._attempts.append(name)

    def remaining(self):
        self.check()
        with self._lock:
            return DEFAULT_MAX_BYTES - self._bytes

    def charge(self, size):
        self.check()
        with self._lock:
            if type(size) is not int or size < 0 or self._bytes + size > DEFAULT_MAX_BYTES:
                raise BlockedUrl("P1_WIRE_LIMIT")
            self._bytes += size

    def receipt(self):
        with self._lock:
            return {"attempts": len(self._attempts), "attempt_order": tuple(self._attempts),
                    "wire_bytes": self._bytes,
                    "initial_available_kib": self._initial_available, "initial_swap_kib": self._initial_swap,
                    "resource_stop": self._resource_stop}


class ConnectBroker:
    """Parent-owned HTTPS tunnel through one proven local relay and grant."""

    def __init__(self, scope, budget, admission):
        if (type(scope) is not PublicHttpsScope or type(budget) is not QualificationBudget
                or type(admission) is not PublicProcessBinding):
            raise BlockedUrl("P1_BROKER_SCOPE")
        self._scope = scope
        self._budget = budget
        self._admission = admission
        self._lock = threading.Lock()
        self._reserved = False
        self._spent = False
        self._public_peer = None

    @contextmanager
    def _pinned_peer(self, host, deadline):
        pins = set()
        family, kind, protocol, address = _resolve(host, self._budget.check, pinned=pins)
        with socket.socket(family, kind, protocol) as peer:
            self._budget.check()
            self._admission.require_current()
            peer.settimeout(max(0.001, min(2, deadline - time.monotonic())))
            peer.connect(address)
            if peer.getpeername() != address:
                raise BlockedUrl("P1_PUBLIC_PEER_CHANGED")
            self._budget.check()
            self._public_peer = {
                "authority": f"{host}:443", "dns_answers_sha256": canonical_sha256(sorted(map(str, pins))),
                "connected_peer_sha256": canonical_sha256(address),
            }
            yield peer

    def _receive(self, stream, limit):
        amount = min(limit, self._budget.remaining())
        if not amount:
            raise BlockedUrl("P1_WIRE_LIMIT")
        block = stream.recv(amount)
        self._budget.charge(len(block))
        return block

    def _header(self, client):
        buffer = bytearray()
        while b"\r\n\r\n" not in buffer and len(buffer) < HEADER_LIMIT:
            block = self._receive(client, HEADER_LIMIT - len(buffer))
            if not block:
                break
            buffer.extend(block)
        return bytes(buffer)

    def reserve_attempt(self):
        """Count the Chromium navigation before dispatch, including proxy failure."""
        with self._lock:
            if self._reserved:
                raise BlockedUrl("P1_BROKER_SPENT")
            self._budget.attempt(HTTPS_ATTEMPT)
            self._reserved = True

    def serve(self, client, *, finished=None):
        """Serve one CONNECT for the reserved browser attempt."""
        if not self._lock.acquire(blocking=False):
            raise BlockedUrl("P1_BROKER_BUSY")
        try:
            if self._spent:
                raise BlockedUrl("P1_BROKER_SPENT")
            if not self._reserved:
                raise BlockedUrl("P1_BROKER_ATTEMPT_UNRESERVED")
            # Refusal, a failed dial, and an uncertain result all spend this slot.
            self._spent = True
            self._budget.check()
            peer_pid, peer_uid, _ = struct.unpack(
                "3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if peer_uid != os.getuid() or not self._admission.admit_relay(peer_pid, self._scope):
                raise BlockedUrl("P1_RELAY_IDENTITY_DENIED")
            deadline = min(self._scope.expires, self._budget.deadline)
            client.settimeout(max(0.001, min(2, deadline - time.monotonic())))
            host = connect_authority(
                self._header(client), self._scope,
                lambda: self._budget.check() and self._admission.admit_relay(peer_pid, self._scope))
            with self._pinned_peer(host, deadline) as upstream:
                self._budget.charge(len(_TUNNEL_ACK))
                client.sendall(_TUNNEL_ACK)
                self._forward(client, upstream, deadline, finished)
        finally:
            self._lock.release()

    @property
    def peer_readback(self):
        if self._public_peer is None:
            raise BlockedUrl("P1_PUBLIC_PEER_UNVERIFIED")
        return self._public_peer.copy()

    def _forward(self, client, upstream, deadline, finished):
        peer_of = {client: upstream, upstream: client}
        while peer_of and not (finished is not None and finished.is_set()):
            self._budget.check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise BlockedUrl("P1_TUNNEL_TIMEOUT")
            readable, _, _ = select.select(tuple(peer_of), (), (), min(0.1, remaining))
            for source in readable:
                destination = peer_of[source]
                source.settimeout(max(0.001, min(0.2, deadline - time.monotonic())))
                block = self._receive(source, 16384)
                if block:
                    self._admission.require_current()
                    destination.settimeout(max(0.001, min(0.2, deadline - time.monotonic())))
                    destination.sendall(block)
                else:
                    del peer_of[source]
                    destination.shutdown(socket.SHUT_WR)

    def close(self):
        self._admission.close()
