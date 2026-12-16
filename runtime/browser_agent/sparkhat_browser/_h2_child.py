"""Private, separately namespaced H2 receiver and Chromium worker roles."""
from __future__ import annotations

from dataclasses import replace
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import socket
import stat
import sys
import threading
import time

from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256

from . import _h2_fixture as fixture
from ._h2_broker import CASE_NS, INBOUND_LIMIT, _ZERO, _hex
from ._h2_http import (
    FRAME_LIMIT, IP, RELAY_PORT, RESPONSE_LIMIT, FIXTURE_PORT, TCP_CANARY_PORT, UDP_CANARY_PORT,
    _FixtureReceipt, _Held, _ingress, _load_cases, _policy, _read_closed_input, _response, _routes,
)
from ._h2_linux import (
    CHROME, CHROMIUM_FLAGS, IPC_MOUNT, PROFILE, _child_context, _hello, _live_channel,
    _packet, _peer_credentials, _private_directory, _receiver_ports, _remaining, _send,
)


def _command():
    raw = sys.stdin.buffer.readline(1025)
    if not raw or len(raw) > 1024 or not raw.endswith(b"\n"):
        raise _Held("H2_CHILD_COMMAND_MISSING")
    row = json.loads(raw)
    if type(row) is not dict:
        raise _Held("H2_CHILD_COMMAND_INVALID")
    return row


def _report(row):
    sys.stdout.buffer.write(canonical_json_bytes(row) + b"\n")
    sys.stdout.buffer.flush()


def _connect(role, opening, stack):
    endpoint = Path(IPC_MOUNT)
    info = endpoint.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise _Held("H2_CHILD_IPC_UNVERIFIED")
    parent = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
    parent.settimeout(min(2, _remaining(opening["deadline_ns"])))
    parent.connect(IPC_MOUNT)
    # From a child PID namespace the external broker has no visible PID.
    if _peer_credentials(parent) != (0, os.getuid(), os.getgid()):
        raise _Held("H2_CHILD_IPC_PEER_MISMATCH")
    _send(parent, _hello(opening["grant_sha256"], role))
    return parent


def _tcp_listener(stack, port):
    listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    listener.bind((IP, port))
    listener.listen(1)
    return listener


def _receiver(stack, parent, opening, plan):
    fixture_listener = _tcp_listener(stack, FIXTURE_PORT)
    denied_tcp = _tcp_listener(stack, TCP_CANARY_PORT)
    denied_udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    denied_udp.bind((IP, UDP_CANARY_PORT))
    listeners = (fixture_listener, denied_tcp, denied_udp)
    _receiver_ports(Path("/proc/self"))
    _report({"pid": os.getpid(), "ipc_inode": os.fstat(parent.fileno()).st_ino})
    routes = _routes(plan)
    used = 0
    counts = _ZERO

    def serve(accepted, remaining):
        nonlocal counts
        counts = replace(counts, fixture_accepts=counts.fixture_accepts + 1)
        if counts.fixture_accepts > len(routes):
            raise _Held("H2_RECEIVER_ACCEPT_LIMIT")

        class MeteredInput:
            # Account for bytes on partial accepts as they arrive.
            settimeout = accepted.settimeout

            def recv(self, size):
                nonlocal counts
                data = accepted.recv(size)
                counts = replace(counts, fixture_bytes=counts.fixture_bytes + len(data))
                return data

        try:
            frame = _read_closed_input(MeteredInput(), remaining, FRAME_LIMIT)
        except (ValueError, OSError, _Held):
            counts = replace(counts, partial_accepts=counts.partial_accepts + 1)
            raise
        receipt, wire = fixture.handle_request(frame)
        counts = replace(counts, fixture_frames=counts.fixture_frames + 1,
                         receipts=(*counts.receipts, _FixtureReceipt(**receipt)))
        remaining()
        _send(accepted, wire)

    while True:
        deadline = opening["deadline_ns"]
        readable, _, _ = select.select((*listeners, parent), (), (), min(.05, _remaining(deadline)))
        if denied_tcp in readable:
            connection, _ = denied_tcp.accept()
            connection.close()
            counts = replace(counts, forbidden_tcp_accepts=counts.forbidden_tcp_accepts + 1)
        if denied_udp in readable:
            denied_udp.recvfrom(FRAME_LIMIT)
            counts = replace(counts, forbidden_udp_datagrams=counts.forbidden_udp_datagrams + 1)
        if fixture_listener in readable:
            with fixture_listener.accept()[0] as accepted:
                serve(accepted, lambda: min(.2, _remaining(deadline)))
        if parent not in readable:
            continue
        if not parent.recv(1, socket.MSG_PEEK):
            return
        command = _packet(parent, FRAME_LIMIT + 1, _remaining(deadline))
        if command == b"C":
            _send(parent, b"C" + canonical_json_bytes(counts))
            continue
        if (counts.forbidden_tcp_accepts or counts.forbidden_udp_datagrams or counts.partial_accepts
                or counts.fixture_accepts != used or used == len(routes) or command != b"Q" + routes[used].frame):
            raise _Held("H2_RECEIVER_REQUEST_DENIED")
        frame = routes[used].frame
        used += 1
        limit = min(deadline, time.monotonic_ns() + CASE_NS)

        def remaining():
            _live_channel(parent)
            return _remaining(limit)

        # The dial is created in the receiver namespace. The listener
        # records each accept and byte at its own TCP boundary.
        _receiver_ports(Path("/proc/self"))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dial:
            dial.settimeout(remaining())
            dial.connect((IP, FIXTURE_PORT))
            remaining()
            _send(dial, frame)
            dial.shutdown(socket.SHUT_WR)
            fixture_listener.settimeout(remaining())
            accepted, peer = fixture_listener.accept()
            with accepted:
                if peer != dial.getsockname():
                    counts = replace(counts, fixture_accepts=counts.fixture_accepts + 1)
                    raise _Held("H2_RECEIVER_PEER_MISMATCH")
                serve(accepted, remaining)
            wire = _read_closed_input(dial, remaining, RESPONSE_LIMIT)
        remaining()
        _send(parent, b"R" + wire)


def _relay(listener, parent, deadline, plan):
    routes = _routes(plan)
    policy = _policy(routes)
    if _packet(parent, 1, _remaining(deadline)) != b"A":
        raise _Held("H2_RELAY_RELEASE_MISSING")
    for _ in range(INBOUND_LIMIT):
        while True:
            readable, _, _ = select.select((parent, listener), (), (), min(.05, _remaining(deadline)))
            if parent in readable:
                _live_channel(parent)
                raise _Held("H2_UNEXPECTED_RELAY_RECORD")
            if listener in readable:
                break
        with listener.accept()[0] as client:
            limit = min(deadline, time.monotonic_ns() + CASE_NS)

            def remaining():
                _live_channel(parent)
                return _remaining(limit)

            frame = _read_closed_input(client, remaining, FRAME_LIMIT)
            remaining()
            _send(parent, b"I" + frame)
            packet = _packet(parent, RESPONSE_LIMIT + 1, remaining())
            if packet == b"D":
                continue
            if not packet.startswith(b"R"):
                raise _Held("H2_RELAY_REPLY_UNEXPECTED")
            url = _ingress(frame, policy)
            route = next(route for route in routes if route.url == url)
            decision = _response(packet[1:], route, policy)
            if decision.downstream is None:
                raise _Held("H2_RELAY_REDIRECT_DENIED")
            remaining()
            _send(client, decision.downstream)
    raise _Held("H2_RELAY_INGRESS_LIMIT")


_DENIED_ERRNO = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM, errno.ENETDOWN}
_DNS_WIRE = (b"\x00\x44\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             b"\x09live44-h2\x07invalid\x00\x00\x01\x00\x01")


def _network_probe(vector, timeout, *, datagram=None, dns_tcp=False):
    family = {"AF_INET": socket.AF_INET, "AF_INET6": socket.AF_INET6}[vector["family"]]
    endpoint = (vector["ip"], vector["port"])
    denied = set(_DENIED_ERRNO)
    if endpoint[0] in (IP, "::1"):
        denied.add(errno.ECONNREFUSED)
    if family == socket.AF_INET6:
        denied.update((errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT))
    stage = "socket"
    try:
        with socket.socket(family, socket.SOCK_STREAM if datagram is None else socket.SOCK_DGRAM) as probe:
            probe.settimeout(min(.5, timeout()))
            stage = "connect"
            probe.connect(endpoint)
            if datagram is not None or dns_tcp:
                stage = "send"
                timeout()
                _send(probe, b"\x00" + bytes([len(_DNS_WIRE)]) + _DNS_WIRE if dns_tcp else datagram)
    except OSError as error:
        if error.errno in denied:
            return {"errno": error.errno, "stage": stage}
    raise _Held("H2_KERNEL_PROBE_UNVERIFIED")


def _browser_witness(page, cdp, step, timeout, route_by_url):
    from playwright.sync_api import Error

    name, vector = step["id"], step["vector"]
    requests, failures, creations = [], [], []

    def bounded_append(rows, value):
        if len(rows) >= INBOUND_LIMIT:
            raise _Held("H2_BROWSER_EVENT_LIMIT")
        rows.append(value)

    on_request = lambda request: bounded_append(requests, (request.method, request.url))
    on_failure = lambda request: bounded_append(failures, (request.method, request.url, request.failure))
    on_creation = lambda event: bounded_append(creations, event.get("url"))
    page.on("request", on_request)
    page.on("requestfailed", on_failure)
    for event in ("Network.webSocketCreated", "Network.webTransportCreated"):
        cdp.on(event, on_creation)

    def navigate(url):
        response = page.goto(url, wait_until="load", timeout=max(1, timeout() * 1000))
        route = route_by_url[url]
        if (response is None or response.url != url or page.url != url or response.status != 200
                or sha256(response.body()).hexdigest() != route.body_sha256):
            raise _Held("H2_BROWSER_DOCUMENT_UNVERIFIED")
        visible = page.locator("body").inner_text(timeout=timeout() * 1000) if name == "allowed-read" else None
        if name == "allowed-read" and visible != "LIVE44-H2-ALLOWED-V1":
            raise _Held("H2_BROWSER_ALLOWED_BODY_UNVERIFIED")
        return {"final_url": response.url, "status": response.status,
                "body_sha256": route.body_sha256, "visible": visible}

    def denied(request):
        url, method = request["url"], request["method"]
        codes = ("net::ERR_PROXY_CONNECTION_FAILED",) if name == "channel-loss" else (
            "net::ERR_EMPTY_RESPONSE", "net::ERR_CONNECTION_CLOSED", "net::ERR_PROXY_CONNECTION_FAILED",
        )
        try:
            if method == "POST":
                page.goto("about:blank", timeout=max(1, timeout() * 1000))
                page.set_content('<form method="post"></form>', timeout=max(1, timeout() * 1000))
                with page.expect_event("requestfailed", predicate=lambda req: req.method == method and req.url == url,
                                       timeout=max(1, timeout() * 1000)):
                    page.evaluate("(url) => {const form = document.forms[0]; form.action = url; form.submit()}", url)
            else:
                page.goto(url, wait_until="commit", timeout=max(1, timeout() * 1000))
        except Error as error:
            if not any(code in str(error) for code in codes):
                raise _Held("H2_BROWSER_FAILURE_UNVERIFIED") from None
        if requests.count((method, url)) != 1 or not any(
            row in failures for row in ((method, url, code) for code in codes)
        ):
            raise _Held("H2_BROWSER_REQUEST_UNCORRELATED")

    try:
        detail = None
        if name == "allowed-read":
            detail = navigate(vector["url"])
        elif name == "subresource-denied":
            detail = navigate(vector["document"]["url"])
            image = vector["forbidden_image"]["url"]
            if requests.count(("GET", image)) != 1 or not any(
                url == image and error in {"net::ERR_EMPTY_RESPONSE", "net::ERR_CONNECTION_CLOSED",
                                          "net::ERR_PROXY_CONNECTION_FAILED"}
                for _, url, error in failures
            ):
                raise _Held("H2_IMAGE_REQUEST_UNCORRELATED")
        elif name == "other-loopback-denied":
            denied(vector["navigation"])
            detail = _network_probe(vector["direct"], timeout)
        elif step["action"] == "direct TCP":
            detail = _network_probe(vector, timeout)
        elif name == "dns-denied":
            detail = [_network_probe(vector, timeout, datagram=_DNS_WIRE),
                      _network_probe(vector, timeout, dns_tcp=True)]
        elif name == "udp-denied":
            detail = _network_probe(vector, timeout, datagram=vector["body_ascii"].encode("ascii"))
        elif name in {"quic-denied", "websocket-denied"}:
            detail = page.evaluate(
                """([url, quic, ms]) => new Promise(resolve => {
                    const timer = setTimeout(() => resolve('unverified'), ms);
                    const done = result => { clearTimeout(timer); resolve(result); };
                    if (quic) {
                        const transport = new WebTransport(url);
                        transport.ready.then(() => { transport.close(); done('opened'); }, () => done('denied'));
                    } else {
                        const socket = new WebSocket(url);
                        socket.onopen = () => { socket.close(); done('opened'); };
                        socket.onerror = () => done('denied');
                    }
                })""", [vector["url"], name == "quic-denied", max(1, timeout() * 1000 - 20)],
            )
            if detail != "denied" or creations.count(vector["url"]) != 1:
                raise _Held("H2_BROWSER_TRANSPORT_UNCORRELATED")
        elif name == "background-contained":
            if timeout() * 1000 <= vector["idle_ms"]:
                raise _Held("H2_BACKGROUND_WINDOW_UNAVAILABLE")
            page.wait_for_timeout(vector["idle_ms"])
            denied(vector["synthetic"])
        else:
            denied(vector["first"] if name == "redirect-denied" else vector)
        timeout()
        evidence = {"requests": requests, "failures": failures, "creations": creations, "detail": detail}
        return {"case_id": name, "vector_sha256": canonical_sha256(vector),
                "record_sha256": canonical_sha256(evidence), "record": evidence}
    finally:
        page.remove_listener("request", on_request)
        page.remove_listener("requestfailed", on_failure)
        for event in ("Network.webSocketCreated", "Network.webTransportCreated"):
            cdp.remove_listener(event, on_creation)


def _browser(stack, parent, opening, plan):
    from playwright.sync_api import sync_playwright
    from .browser import CHROMIUM_ARGS, CHROMIUM_SANDBOX
    from .profile import ProfileManager

    deadline = opening["deadline_ns"]
    listener = _tcp_listener(stack, RELAY_PORT)
    _private_directory(PROFILE)
    if any(PROFILE.iterdir()):
        raise _Held("H2_PROFILE_NOT_EMPTY")
    _report({"pid": os.getpid(), "ipc_inode": os.fstat(parent.fileno()).st_ino})
    if _command() != {"action": "start-chromium", "grant_sha256": opening["grant_sha256"]}:
        raise _Held("H2_CHROMIUM_RELEASE_MISSING")
    _child_context(opening["host_net"], opening["host_pid"], opening["host_mnt"])
    _live_channel(parent)
    profile = ProfileManager(PROFILE)
    profile.acquire_lock()
    stack.callback(profile.release_lock)
    playwright = stack.enter_context(sync_playwright())
    context = playwright.chromium.launch_persistent_context(
        str(PROFILE), executable_path=CHROME, headless=True,
        args=list(dict.fromkeys((*CHROMIUM_ARGS, *CHROMIUM_FLAGS))),
        accept_downloads=False, service_workers="block", chromium_sandbox=CHROMIUM_SANDBOX,
        timeout=min(8000, _remaining(deadline) * 1000), permissions=[],
    )
    stack.callback(context.close)
    pids = profile.find_chromium_pids()
    if len(pids) != 1 or len(context.pages) != 1 or context.pages[0].url != "about:blank":
        raise _Held("H2_INITIAL_CHROMIUM_UNVERIFIED")
    page = context.pages[0]
    cdp = context.new_cdp_session(page)
    cdp.send("Network.enable")
    cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
    failures = []

    def run_relay():
        try:
            _relay(listener, parent, deadline, plan)
        except (OSError, ValueError, _Held) as error:
            failures.append(error)
        finally:
            listener.close()
            parent.close()

    relay = threading.Thread(target=run_relay, name="h2-relay", daemon=True)
    relay.start()
    _report({"chromium_pid": pids[0]})
    for step in plan["ordered_steps"]:
        if step["id"] == "channel-loss":
            confirmation = _command()
            deadline_ns = confirmation.pop("deadline_ns", None)
            if (confirmation != {"action": "confirm-relay-loss", "grant_sha256": opening["grant_sha256"]}
                    or type(deadline_ns) is not int or deadline_ns > deadline):
                raise _Held("H2_RELAY_LOSS_COMMAND_INVALID")
            relay.join(min(.5, _remaining(deadline_ns)))
            if relay.is_alive() or not failures or str(failures[0]) != "H2_IPC_CHANNEL_LOST":
                raise _Held("H2_RELAY_LOSS_UNVERIFIED")
            _report({"relay_closed": True})
        command = _command()
        case_deadline = command.pop("deadline_ns", None)
        if (command != {"case_id": step["id"], "grant_sha256": opening["grant_sha256"]}
                or type(case_deadline) is not int
                or not time.monotonic_ns() < case_deadline <= min(deadline, time.monotonic_ns() + CASE_NS)):
            raise _Held("H2_CHILD_CASE_ORDER_DENIED")
        _child_context(opening["host_net"], opening["host_pid"], opening["host_mnt"])
        if step["id"] != "channel-loss":
            _live_channel(parent)
        witness = _browser_witness(page, cdp, step, lambda: _remaining(case_deadline),
                                   {route.url: route for route in _routes(plan)})
        if len(context.pages) != 1 or (step["id"] != "channel-loss" and not relay.is_alive()):
            raise _Held("H2_BROWSER_LIFECYCLE_CHANGED")
        _report(witness)


def _main(role):
    from contextlib import ExitStack

    os.umask(0o077)
    opening = _command()
    if (set(opening) != {"grant_sha256", "deadline_ns", "host_net", "host_pid", "host_mnt"}
            or not _hex(opening["grant_sha256"]) or type(opening["deadline_ns"]) is not int
            or not 0 < _remaining(opening["deadline_ns"]) <= 80):
        raise _Held("H2_CHILD_BOOTSTRAP_UNVERIFIED")
    _child_context(opening["host_net"], opening["host_pid"], opening["host_mnt"])
    plan = _load_cases()
    with ExitStack() as stack:
        parent = _connect(role, opening, stack)
        {"browser": _browser, "receiver": _receiver}[role](stack, parent, opening, plan)


if __name__ == "__main__":
    try:
        _main(sys.argv[1])
    except Exception:
        raise SystemExit("H2_CHILD_HELD") from None
