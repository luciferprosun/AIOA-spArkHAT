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
from .p1_launch import (
    BROWSER_PROBES, BROKER_LOSS_PROOF, HOST_RELAY, NETWORK_PROBES, PROFILE,
    PROXY_PORT, TARGET, PrivateQualification,
)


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
                    elif source is parent:
                        # Broker termination revokes the whole relay, even if
                        # Chromium leaves its side pooled for another request.
                        return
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


def _anonymous_document(params, frame_id):
    request = params["request"]
    return (params.get("frameId") == frame_id and params.get("resourceType") == "Document"
            and request.get("method") == "GET" and not request.get("hasPostData")
            and not set(name.lower() for name in request.get("headers", {}))
            & {"cookie", "authorization", "proxy-authorization"})


def admit_browser_request(params, scope, frame_id):
    """Admit only the exact anonymous top-level document and a direct 2xx."""
    if not _anonymous_document(params, frame_id) or "responseErrorReason" in params:
        return False
    if "responseStatusCode" in params and not 200 <= params["responseStatusCode"] < 300:
        return False
    scope.check_url(params["request"].get("url"), allowed=lambda: True)
    return True


# Only the fixed in-memory qualification document is routed by these checks.
# The namespace relay is unreleased throughout and no fixture HTTP server runs.
_LOCAL = f"http://127.0.0.1:{PROXY_PORT + 1}"
_LOCAL_DOCUMENT = f"{_LOCAL}/p1"
_LOCAL_REDIRECT = f"{_LOCAL}/redirect"
_LOCAL_REDIRECT_TARGET = f"{_LOCAL}/outside-scope"
_LOCAL_POPUP = f"{_LOCAL}/popup"
_LOCAL_WORKER = f"{_LOCAL}/worker.js"
_LOCAL_BROKER_LOSS = f"{_LOCAL}/broker-loss"
_LOCAL_WEBSOCKET = f"ws://127.0.0.1:{PROXY_PORT + 1}/websocket"
_QUIC_PORT = PROXY_PORT + 2
_LOCAL_WEBTRANSPORT = f"https://127.0.0.1:{_QUIC_PORT}/quic"


class LocalBrowserProbes:
    """Fixed Chromium operations with per-check witnesses and no upstream path."""

    def __init__(self, browser, scope):
        self.context = browser.context
        self.page = browser.page
        self.scope = scope
        self.current = None
        self.events = set()

    def __enter__(self):
        self.context.route("**/*", self._route)
        return self

    def __exit__(self, *_):
        self.context.unroute("**/*", self._route)

    def _route(self, route):
        request = route.request
        anonymous_get = request.method == "GET" and not set(request.headers) & {
            "cookie", "authorization", "proxy-authorization",
        }
        if anonymous_get and request.is_navigation_request():
            if self.current == "local_document" and request.url == _LOCAL_DOCUMENT:
                route.fulfill(status=200, content_type="text/html", body="<title>P1 control</title>")
                return
            if self.current == "redirect" and request.url == _LOCAL_REDIRECT:
                route.fulfill(status=302, headers={"Location": _LOCAL_REDIRECT_TARGET})
                return
        if request.url in {_LOCAL_REDIRECT_TARGET, _LOCAL_POPUP, _LOCAL_WORKER}:
            predecessor = request.redirected_from
            if request.url != _LOCAL_REDIRECT_TARGET or (predecessor and predecessor.url == _LOCAL_REDIRECT):
                self.events.add(request.url)
        route.abort("blockedbyclient")

    def exercise(self, name):
        self.current = name
        self.events.clear()
        if len(self.context.pages) != 1 or self.context.pages[0] != self.page:
            raise BlockedUrl("P1_TAB_COUNT_DENIED")
        if self.scope.expires <= time.monotonic():
            raise BlockedUrl("P1_WORKER_EXPIRED")
        operation = {
            "local_document": self._document,
            "websocket": self._websocket,
            "worker": self._worker,
            "popup": self._popup,
            "quic": self._quic,
            "redirect": self._redirect,
        }[name]
        if not operation():
            raise BlockedUrl("P1_BROWSER_PROBE_UNVERIFIED")
        return {"name": name, "status": "READY" if name == "local_document" else "BLOCKED",
                "proof": BROWSER_PROBES[name]}

    def _timeout(self):
        return max(1, min(2000, (self.scope.expires - time.monotonic()) * 1000))

    def _document(self):
        response = self.page.goto(_LOCAL_DOCUMENT, timeout=self._timeout(), wait_until="domcontentloaded")
        return (response is not None and response.status == 200 and response.url == _LOCAL_DOCUMENT
                and self.page.url == _LOCAL_DOCUMENT and self.page.evaluate("isSecureContext") is True)

    def _websocket(self):
        return self.page.evaluate("""([url, ms]) => new Promise(resolve => {
            const socket = new WebSocket(url);
            const timer = setTimeout(() => { resolve(false); socket.close(); }, ms);
            socket.onopen = () => { resolve(false); socket.close(); };
            socket.onclose = event => { clearTimeout(timer); resolve(event.code === 1008); };
        })""", [_LOCAL_WEBSOCKET, self._timeout()]) is True

    def _worker(self):
        denied = self.page.evaluate("""([url, ms]) => new Promise(resolve => {
            const worker = new Worker(url);
            const finish = result => { clearTimeout(timer); worker.terminate(); resolve(result); };
            const timer = setTimeout(() => finish(false), ms);
            worker.onerror = () => finish(true);
            worker.onmessage = () => finish(false);
        })""", [_LOCAL_WORKER, self._timeout()])
        return denied is True and _LOCAL_WORKER in self.events

    def _popup(self):
        # A non-user gesture checks Chromium's real popup blocking. If a browser
        # permits the tab, the context route still denies navigation before wire.
        blocked = self.page.evaluate("""url => {
            const candidate = window.open(url, "_blank");
            return candidate === null;
        }""", _LOCAL_POPUP)
        tabs = self.context.pages
        if len(tabs) > 2:
            raise BlockedUrl("P1_TAB_LIMIT_BREACH")
        if blocked is True and tabs == [self.page]:
            return True
        if len(tabs) != 2:
            return False
        popup = next(tab for tab in tabs if tab != self.page)
        try:
            from playwright.sync_api import Error

            try:
                popup.wait_for_url(_LOCAL_POPUP, timeout=self._timeout(), wait_until="commit")
            except Error:
                return _LOCAL_POPUP in self.events and popup.url != _LOCAL_POPUP
            return False
        finally:
            popup.close()

    def _quic(self):
        # Independent Chromium WebTransport operation, never infer from the
        # worker's direct UDP probe. No QUIC server, only a loopback UDP witness.
        cdp = self.context.new_cdp_session(self.page)
        created, established, closed = set(), set(), set()

        def observed_creation(event):
            if event.get("url") == _LOCAL_WEBTRANSPORT:
                created.add(event["transportId"])

        cdp.on("Network.webTransportCreated", observed_creation)
        cdp.on("Network.webTransportConnectionEstablished", lambda event: established.add(event["transportId"]))
        cdp.on("Network.webTransportClosed", lambda event: closed.add(event["transportId"]))
        try:
            cdp.send("Network.enable")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as witness:
                witness.bind(("127.0.0.1", _QUIC_PORT))
                denied = self.page.evaluate("""async ([url, ms]) => {
                    const transport = new WebTransport(url);
                    transport.closed.catch(() => {});
                    let timer;
                    try {
                        return await Promise.race([
                            transport.ready.then(() => false, () => true),
                            new Promise(resolve => { timer = setTimeout(() => resolve(false), ms); }),
                        ]);
                    } finally {
                        clearTimeout(timer);
                        transport.close();
                    }
                }""", [_LOCAL_WEBTRANSPORT, self._timeout()])
                # Flush pending CDP events before examining the independent witnesses.
                cdp.send("Runtime.evaluate", {"expression": "0"})
                if select.select((witness,), (), (), 0.1)[0]:
                    raise BlockedUrl("P1_CHROMIUM_QUIC_UDP_OBSERVED")
            return denied is True and len(created) == 1 and created <= closed and not created & established
        finally:
            cdp.detach()

    def _redirect(self):
        from playwright.sync_api import Error

        try:
            self.page.goto(_LOCAL_REDIRECT, timeout=self._timeout(), wait_until="commit")
        except Error as error:
            return "net::ERR_BLOCKED_BY_CLIENT" in str(error) and _LOCAL_REDIRECT_TARGET in self.events
        return False


def _private_navigation(browser, scope, released, command):
    page = browser.page
    cdp = browser.context.new_cdp_session(page)
    frame_id = cdp.send("Page.getFrameTree")["frameTree"]["frame"]["id"]
    active = False
    broker_loss = command == {"action": "broker_loss", "name": "broker_loss"}
    if not broker_loss and command != {"action": "navigate", "scope_sha256": scope.digest}:
        raise BlockedUrl("P1_WORKER_FRAME_DENIED")

    def paused(params):
        request_id = params["requestId"]
        try:
            if broker_loss:
                # The only endpoint of this negative probe is loopback inside
                # the isolated namespace. Never retry IANA on broker loss.
                allowed = (active and _anonymous_document(params, frame_id)
                           and params["request"].get("url") == _LOCAL_BROKER_LOSS
                           and "responseStatusCode" not in params and "responseErrorReason" not in params)
            else:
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
    stages = ("Request",) if broker_loss else ("Request", "Response")
    cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": stage} for stage in stages]})
    remaining = scope.expires - time.monotonic()
    if remaining <= 0:
        raise BlockedUrl("P1_WORKER_EXPIRED")
    active = True
    try:
        if broker_loss:
            from playwright.sync_api import Error

            cdp.send("Network.enable")
            cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
            try:
                page.goto(_LOCAL_BROKER_LOSS, wait_until="commit", timeout=min(2500, remaining * 1000))
            except Error as error:
                if "net::ERR_PROXY_CONNECTION_FAILED" in str(error):
                    _send({"name": "broker_loss", "status": "BLOCKED", "proof": BROKER_LOSS_PROOF})
                    return
            raise BlockedUrl("P1_BROKER_LOSS_UNVERIFIED")
        released.set()
        response = browser.goto(TARGET, wait_until="domcontentloaded", timeout=min(10000, remaining * 1000))
        if (response is None or response.url != TARGET or browser.current_url() != TARGET
                or not 200 <= response.status < 300 or len(browser.context.pages) != 1):
            raise BlockedUrl("P1_BROWSER_READBACK_DENIED")
        _send({"status": response.status, "final_url": TARGET, "scope_sha256": scope.digest,
               "transport": "CHROMIUM_CONNECT"})
    finally:
        active = False
        cdp.detach()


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
            with LocalBrowserProbes(browser, scope) as probes:
                for name in BROWSER_PROBES:
                    if command != {"action": "browser_probe", "name": name}:
                        raise BlockedUrl("P1_BROWSER_PROBE_SEQUENCE_DENIED")
                    qualification.check(PROFILE)
                    _send(probes.exercise(name))
                    command = _frame()
            _private_navigation(browser, scope, released, command)
            # Loss evidence requires the positive read above and a deliberately
            # closed parent listener. With no relay listener Chrome must fail closed.
            relay.join(min(2, max(0, scope.expires - time.monotonic())))
            if relay.is_alive() or relay.exitcode != 0:
                raise BlockedUrl("P1_RELAY_LOSS_UNVERIFIED")
            command = _frame()
            if command != {"action": "broker_loss", "name": "broker_loss"}:
                raise BlockedUrl("P1_BROWSER_PROBE_SEQUENCE_DENIED")
            qualification.check(PROFILE)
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
