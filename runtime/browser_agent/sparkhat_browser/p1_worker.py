"""Private qualification worker using the existing Spark Browser."""

import errno
import json
import os
import select
import socket
import sys
import time
from multiprocessing import Event, Pipe, Process

from .allowlist import Allowlist, BlockedUrl
from .egress import PublicHttpsScope
from .p1_broker import HEADER_LIMIT, connect_authority
from .p1_launch import HOST_RELAY, NETWORK_PROBES, PROFILE, PROXY_PORT, TARGET, PrivateQualification


_SOCKET_PROBES = {
    "direct_ipv4_alternate_port": (socket.AF_INET, socket.SOCK_STREAM, ("198.51.100.1", 444)),
    "direct_ipv6": (socket.AF_INET6, socket.SOCK_STREAM, ("2001:db8::1", 443, 0, 0)),
    "direct_dns": (socket.AF_INET, socket.SOCK_DGRAM, ("198.51.100.2", 53)),
    "direct_udp": (socket.AF_INET, socket.SOCK_DGRAM, ("198.51.100.3", 443)),
    "other_loopback_port": (socket.AF_INET, socket.SOCK_STREAM, ("127.0.0.1", PROXY_PORT + 1)),
}


def _network_probe(name):
    family, kind, endpoint = _SOCKET_PROBES[name]
    denied = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM, errno.ENETDOWN}
    if name == "other_loopback_port":
        denied.add(errno.ECONNREFUSED)
    if name == "direct_ipv6":
        denied.update((errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT))
    try:
        with socket.socket(family, kind) as stream:
            stream.settimeout(0.5)
            stream.connect(endpoint)
            if kind == socket.SOCK_DGRAM:
                packet = (b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                          b"\x02p1\x07invalid\x00\x00\x01\x00\x01"
                          if name == "direct_dns" else b"Spark P1 documentation-address probe")
                stream.send(packet)
    except OSError as error:
        return "BLOCKED" if error.errno in denied else "UNVERIFIED"
    return "NETWORK_SCOPE_BREACH"


def _relay(scope, ready, released):
    """One namespace-local transport relay. The parent enforces CONNECT and pins DNS."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", PROXY_PORT))
        listener.listen(1)
        ready.send_bytes(b"ready")
        ready.close()
        if not released.wait(max(0, scope.expires - time.monotonic())):
            return
        listener.settimeout(max(0.001, scope.expires - time.monotonic()))
        client, _ = listener.accept()
        with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as parent:
            deadline = max(0.001, min(2, scope.expires - time.monotonic()))
            client.settimeout(deadline)
            parent.settimeout(deadline)
            header = bytearray()
            while b"\r\n\r\n" not in header and len(header) < HEADER_LIMIT:
                block = client.recv(HEADER_LIMIT - len(header))
                if not block:
                    return
                header.extend(block)
            connect_authority(bytes(header), scope, lambda: time.monotonic() < scope.expires)
            parent.connect(HOST_RELAY)
            parent.sendall(header)
            peers = {client: parent, parent: client}
            while peers and time.monotonic() < scope.expires:
                readable, _, _ = select.select(tuple(peers), (), (), 0.1)
                for source in readable:
                    destination = peers[source]
                    source.settimeout(0.2)
                    block = source.recv(16384)
                    if block:
                        destination.settimeout(0.2)
                        destination.sendall(block)
                    else:
                        del peers[source]
                        destination.shutdown(socket.SHUT_WR)


def _frame():
    raw = sys.stdin.buffer.readline(1025)
    if not raw or len(raw) > 1024 or not raw.endswith(b"\n"):
        raise BlockedUrl("P1_WORKER_FRAME_DENIED")
    value = json.loads(raw)
    if type(value) is not dict:
        raise BlockedUrl("P1_WORKER_FRAME_DENIED")
    return value


def _send(value):
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def admit_browser_request(params, scope, frame_id):
    """Admit only the exact anonymous top-level document and a direct 2xx."""
    request = params["request"]
    if (params.get("frameId") != frame_id or params.get("resourceType") != "Document"
            or request.get("method") != "GET" or request.get("hasPostData")
            or set(name.lower() for name in request.get("headers", {}))
            & {"cookie", "authorization", "proxy-authorization"}
            or "responseErrorReason" in params):
        return False
    if "responseStatusCode" in params and not 200 <= params["responseStatusCode"] < 300:
        return False
    scope.check_url(request.get("url"), allowed=lambda: True)
    return True


def _private_navigation(browser, scope, released, command):
    page = browser.page
    cdp = browser.context.new_cdp_session(page)
    frame_id = cdp.send("Page.getFrameTree")["frameTree"]["frame"]["id"]
    active = False

    def paused(params):
        request_id = params["requestId"]
        try:
            allowed = active and admit_browser_request(params, scope, frame_id)
        except (BlockedUrl, KeyError, TypeError):
            allowed = False
        if not allowed:
            cdp.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"})
        elif "responseStatusCode" in params:
            cdp.send("Fetch.continueResponse", {"requestId": request_id})
        else:
            cdp.send("Fetch.continueRequest", {"requestId": request_id})

    cdp.on("Fetch.requestPaused", paused)
    cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": stage}
                                           for stage in ("Request", "Response")]})
    if (set(command) != {"action", "scope_sha256"} or command["action"] != "navigate"
            or command["scope_sha256"] != scope.digest):
        raise BlockedUrl("P1_WORKER_FRAME_DENIED")
    remaining = scope.expires - time.monotonic()
    if remaining <= 0:
        raise BlockedUrl("P1_WORKER_EXPIRED")
    active = True
    released.set()
    try:
        response = browser.goto(TARGET, wait_until="domcontentloaded", timeout=min(10000, remaining * 1000))
        if (response is None or response.url != TARGET or browser.current_url() != TARGET
                or not 200 <= response.status < 300 or len(browser.context.pages) != 1):
            raise BlockedUrl("P1_BROWSER_READBACK_DENIED")
        _send({"status": response.status, "final_url": TARGET, "scope_sha256": scope.digest,
               "transport": "CHROMIUM_CONNECT"})
    finally:
        active = False


def main():
    os.umask(0o077)
    command = _frame()
    if set(command) != {"owner_session", "grant", "expires"}:
        raise BlockedUrl("P1_WORKER_FRAME_DENIED")
    scope = PublicHttpsScope(command["owner_session"], command["grant"], command["expires"], (TARGET,))
    qualification = PrivateQualification(scope)
    qualification.check(PROFILE)
    from .browser import SparkhatBrowser

    released = Event()
    reader, writer = Pipe(duplex=False)
    relay = Process(target=_relay, args=(scope, writer, released), daemon=True)
    relay.start()
    writer.close()
    try:
        with reader:
            if not reader.poll(min(5, max(0, scope.expires - time.monotonic()))) or reader.recv_bytes(16) != b"ready":
                raise BlockedUrl("P1_RELAY_NOT_READY")
        with SparkhatBrowser(PROFILE, Allowlist.from_strings(["www.iana.org"]),
                             executable_path="/opt/google/chrome/chrome") as browser:
            browser.launch(qualification=qualification)
            pids = browser.profile.find_chromium_pids()
            if len(pids) != 1 or not relay.is_alive():
                raise BlockedUrl("P1_WORKER_IDENTITY_DENIED")
            _send({"chromium_pid": pids[0], "relay_pid": relay.pid, "scope_sha256": scope.digest})
            performed = set()
            command = _frame()
            while command.get("action") == "network_probe":
                name = command.get("name")
                if (set(command) != {"action", "name"} or type(name) is not str
                        or name not in NETWORK_PROBES or name in performed):
                    raise BlockedUrl("P1_NETWORK_PROBE_DENIED")
                qualification.check(PROFILE)
                performed.add(name)
                status = _network_probe(name)
                _send({"name": name, "status": status})
                if status != "BLOCKED":
                    raise BlockedUrl("P1_NETWORK_PROBE_UNVERIFIED")
                command = _frame()
            if performed != set(NETWORK_PROBES):
                raise BlockedUrl("P1_NETWORK_PROBES_REQUIRED")
            _private_navigation(browser, scope, released, command)
    finally:
        if relay.is_alive():
            relay.terminate()
        relay.join(1)
        if relay.is_alive():
            relay.kill()
            relay.join(1)
        if relay.is_alive():
            raise BlockedUrl("P1_WORKER_CLEANUP_UNKNOWN")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never surface browser, URL, process arguments or exception details.
        raise SystemExit("P1_WORKER_HELD") from None
