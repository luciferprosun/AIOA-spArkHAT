"""Private, one-use synthetic H2 write shutdown. No listener or operator command.

The independently pinned witness asks Core through its own inherited channel.
The reply proves an operation, never EOF, message completeness or browser intent.
"""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
import socket
import time

from runtime.host_authority_platform.launch_channel import ControlLink
from runtime.host_authority_platform.wire import canonical_bytes, digest, uint

from ._h2_authority import _CoreEndpoint, _live_deadline
from ._h2_broker import CASE_NS, INBOUND_LIMIT, TRANSPORT, _rechecking
from ._h2_host import _require
from ._h2_http import (
    CASES_SHA256, FRAME_LIMIT, IP, RELAY_PORT, _CREDENTIAL_HEADERS, _Held, _head, _headers,
    _ingress, _load_cases, _policy, _routes,
)
from ._h2_issuer import _RoleSigner
from ._h2_linux import _live_channel
from ._h2_native_evidence import (
    _FIN_ACK, _FIN_REQUEST, _KERNEL, _nonzero, _signed, _verify_fin_ack,
)
from .allowlist import BlockedUrl


def _candidate(case, frame):
    """Only frozen, empty-body test requests can trigger the supplemental action."""
    plan = _load_cases()
    step = next((row for row in plan["ordered_steps"] if row["id"] == case), None)
    _require(step is not None and case != "channel-loss", "H2_TRANSPORT_CASE_DENIED")
    vector = step["vector"]
    items = ([vector] if "method" in vector else
             [vector[key] for key in ("first", "document", "forbidden_image", "navigation", "synthetic")
              if key in vector])
    try:
        line, lines, body = _head(frame, FRAME_LIMIT)
        headers = _headers(lines)
        approved = [item for item in items if item["body_ascii"] == "" and line ==
                    f'{item["method"]} {item["url"]} HTTP/1.1'.encode("ascii")]
        _require(len(approved) == 1 and not body, "H2_TRANSPORT_FRAME_DENIED")
        item, names = approved[0], [k for k, _ in headers]
        _require(len(names) == len(set(names)) and dict(headers).get("host") == item["url"].split("/")[2]
                 and not set(names).intersection(_CREDENTIAL_HEADERS | {
                     "authorization", "proxy-authorization", "cookie", "te", "trailer", "upgrade",
                     "transfer-encoding", "expect",
                 }) and not any(k.startswith("sec-websocket-") for k in names)
                 and all(v.lower() in ("keep-alive", "close") for k, v in headers
                         if k in ("connection", "proxy-connection"))
                 and ("content-length" not in names or (case == "method-denied" and
                                                         dict(headers)["content-length"] == "0")),
                 "H2_TRANSPORT_HEADER_DENIED")
        if step["fixture_get"] and item["url"] == plan["origin"] + step["fixture_get"]:
            _require(_ingress(frame, _policy(_routes(plan))) == item["url"], "H2_TRANSPORT_FRAME_DENIED")
        return sha256(line).hexdigest()
    except BlockedUrl:
        raise _Held("H2_TRANSPORT_FRAME_DENIED") from None


def _same_flow(relay, peer, expected, isolated_cookie):
    from ._h2_kernel import _tcp_pin
    left, right = _tcp_pin(relay), _tcp_pin(peer)
    cookie, netns, local, remote = left
    _require(netns == isolated_cookie and local == (IP, RELAY_PORT) and remote[0] == IP
             and remote[1] not in (32184, 32185, RELAY_PORT, 32187, 40917, 40920, 40921)
             and right[0] != cookie and right[1:] == (netns, remote, local)
             and digest([left, right]) == expected, "H2_TRANSPORT_FLOW_CHANGED")
    for sock in (relay, peer):
        _require(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1) == b"\x01",
                 "H2_TRANSPORT_NOT_ESTABLISHED")
    try:
        relay.recv(1, socket.MSG_DONTWAIT | socket.MSG_PEEK)
    except BlockingIOError:
        return
    raise _Held("H2_TRANSPORT_EXTRA_DATA_OR_EOF")


class _TransportEndpoint:
    """On the admitted Core side only. A dedicated peer, never the operator link."""
    def __init__(self, core, witness_link, browser_netns_cookie):
        _require(type(core) is _CoreEndpoint and core.offer.write_close_mode == TRANSPORT
                 and type(witness_link) is ControlLink and uint(browser_netns_cookie, 1),
                 "H2_TRANSPORT_NOT_ADMITTED")
        self.core, self.link, self.cookie = core, witness_link, browser_netns_cookie
        self.flows, self.vectors = set(), set()

    def _apply(self, envelope, frame, relay, peer):
        core = self.core
        signer = core.issuer._signer
        body, request = _signed(signer.verifier, signer.keys.kernel_witness, _FIN_REQUEST, canonical_bytes(envelope))
        now = time.monotonic_ns()
        _require(not core.terminal and core.packet is not None and core.offer.write_close_mode == TRANSPORT
                 and body.keys() == {"schema", "offer_sha256", "grant_sha256", "cases_sha256", "case",
                                     "flow_sha256", "bytes", "frame_sha256", "last_payload_ns",
                                     "case_started_ns", "deadline_ns"}
                 and body["offer_sha256"] == core.offer.digest() and body["grant_sha256"] == core.grant_sha256
                 and body["cases_sha256"] == CASES_SHA256 and _nonzero(body["flow_sha256"])
                 and uint(body["bytes"], len(frame), len(frame)) and body["frame_sha256"] == sha256(frame).hexdigest()
                 and uint(body["case_started_ns"], core.started_ns, now)
                 and uint(body["last_payload_ns"], body["case_started_ns"], now)
                 and uint(body["deadline_ns"], now + 1, min(core.active_ns, body["case_started_ns"] + CASE_NS)),
                 "H2_TRANSPORT_REQUEST_DENIED")
        vector = (body["case"], _candidate(body["case"], frame))
        flow = body["flow_sha256"]
        _require(flow not in self.flows and vector not in self.vectors and len(self.flows) < INBOUND_LIMIT,
                 "H2_TRANSPORT_REPLAY")
        self.flows.add(flow)
        self.vectors.add(vector)
        with _rechecking(body["deadline_ns"]), core.issuer._gate.hold():
            def check():
                guard = getattr(core, "protected_recheck", None)
                _require(callable(guard), "H2_TRANSPORT_SUPERVISOR_REQUIRED")
                guard(self.link)
                core.issuer.check_active(core.offer, core.warrant, core.owner, core.packet, core.reader)
                self.link._check(_live_deadline(body["deadline_ns"]))
                _live_channel(self.link.sock)
                _require(not core.terminal and time.monotonic_ns() < body["deadline_ns"],
                         "H2_TRANSPORT_INACTIVE")
            check()
            _same_flow(relay, peer, flow, self.cookie)
            _require(time.monotonic_ns() < body["deadline_ns"], "H2_TRANSPORT_INACTIVE")
            peer.shutdown(socket.SHUT_WR)
            stamp = time.monotonic_ns()
            check()
            reply = {k: body[k] for k in ("grant_sha256", "case", "flow_sha256", "frame_sha256", "bytes")}
            reply.update(schema=_FIN_ACK, how="SHUT_WR", request_sha256=request, shutdown_ns=stamp)
            return json.loads(signer._seal(_FIN_ACK, reply)), body["deadline_ns"]

    def serve_one(self):
        try:
            _require(not self.core.terminal and self.core.packet is not None, "H2_TRANSPORT_INACTIVE")
            _, packet, rights = self.link.receive(_live_deadline(self.core.active_ns), kind="h-two-fin", count=2)
            with ExitStack() as stack:
                for fd in rights:
                    stack.callback(os.close, fd)
                _require(packet.keys() == {"request", "frame"} and type(packet["frame"]) is str
                         and len(packet["frame"]) <= FRAME_LIMIT * 2, "H2_TRANSPORT_FRAME_DENIED")
                frame = bytes.fromhex(packet["frame"])
                _require(frame.hex() == packet["frame"], "H2_TRANSPORT_FRAME_DENIED")
                relay, peer = [stack.enter_context(socket.socket(fileno=os.dup(fd))) for fd in rights]
                result, until = self._apply(packet["request"], frame, relay, peer)
                self.link.send("h-two-fin-ack", result, _live_deadline(until))
        except BaseException:
            self.core.terminal = True
            self.link.close()
            raise


class _CloseRequest:
    """A single case window in the independent witness process."""
    def __init__(self, signer, link, offer, grant, case, flow, started_ns, deadline_ns):
        _require(type(signer) is _RoleSigner and signer.domain == _KERNEL and type(link) is ControlLink
                 and grant.authorization.write_close_mode == offer.write_close_mode == TRANSPORT
                 and offer.attempt == grant.authorization.attempt_id and signer.keys.enrollment_sha256 ==
                 offer.enrollment_sha256 and uint(started_ns, grant.started_ns)
                 and uint(deadline_ns, started_ns + 1, min(grant.active_ns, started_ns + CASE_NS)),
                 "H2_TRANSPORT_NOT_ADMITTED")
        self.signer, self.link, self.grant = signer, link, grant
        self.case, self.flow, self.until = case, flow, deadline_ns
        self.start, self.offer, self.used = started_ns, offer, False

    def send(self, relay, peer, frame, stamp):
        _require(not self.used, "H2_TRANSPORT_REPLAY")
        self.used = True
        try:
            _candidate(self.case, frame)
            self.grant.remaining(self.until)
            body = dict(schema=_FIN_REQUEST, offer_sha256=self.offer.digest(), grant_sha256=self.grant.digest,
                        cases_sha256=CASES_SHA256, case=self.case, flow_sha256=self.flow,
                        bytes=len(frame), frame_sha256=sha256(frame).hexdigest(), last_payload_ns=stamp,
                        case_started_ns=self.start, deadline_ns=self.until)
            request = json.loads(self.signer._seal(_FIN_REQUEST, body))
            deadline = _live_deadline(self.until)
            self.link.send("h-two-fin", {"request": request, "frame": frame.hex()}, deadline,
                           rights=(relay.fileno(), peer.fileno()))
            _, ack, _ = self.link.receive(deadline, kind="h-two-fin-ack")
            _live_channel(self.link.sock)
            self.grant.remaining(self.until)
            _verify_fin_ack(self.signer.verifier, self.signer.keys.guardian_issuer, self.grant.digest,
                            dict(body, transport_ack=ack), time.monotonic_ns(), request=digest(request))
            return ack
        except BaseException:
            self.grant.cancel()
            self.link.close()
            raise
