"""Operator end of the enrolled, credentialled H2 observer channel.

The only accepted data are chained kernel events and fresh confirmations signed
by the enrolled observer. No signing material or authority in the operator.
"""
from contextlib import contextmanager
import os
import socket
import threading
import time

from runtime.host_authority_platform.wire import canonical_bytes, digest, fields, uint
from runtime.memory_patch.contracts.serialization import canonical_sha256

from ._h2_authority import _InstalledAuthority, _OBSERVER, _verify_state
from ._h2_broker import CASE_NS, _Grant, _Observation
from ._h2_host import _require
from ._h2_http import FRAME_LIMIT, IP, RELAY_PORT, _ingress, _load_cases, _policy, _routes
from ._h2_kernel import _fin_covers_frame, _protected_ports, _tcp_pin
from ._h2_linux import _Topology, _prelaunch_readback
from ._h2_native_evidence import _KernelEvidence, _nonzero
from .allowlist import BlockedUrl


def _check_flow(relay, left, right, frame, flow):
    """Second readback from the retained FD. Never trust a free-standing flow hash."""
    cookie, netns, local, remote = left
    _require(_tcp_pin(relay) == left and local == (IP, RELAY_PORT) and remote[0] == IP
             and type(right) is list and len(right) == 4 and uint(right[0], 1) and right[0] != cookie
             and right[1:] == [netns, list(remote), list(local)] and digest([left, right]) == flow
             and _fin_covers_frame(relay.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 136), len(frame))
             and relay.recv(1, socket.MSG_DONTWAIT | socket.MSG_PEEK) == b"", "H2_RELAY_EOF_READBACK_FAILED")


class _ObserverSession:
    def __init__(self, authority, grant):
        _require(type(authority) is _InstalledAuthority and type(grant) is _Grant
                 and _nonzero(authority.boundary, authority.claimed)
                 and grant.authorization.write_close_mode == authority.offer.write_close_mode
                 and grant.authorization.attempt_id == authority.offer.attempt, "H2_OBSERVER_NOT_BOUND")
        self.authority, self.grant = authority, grant
        self.lock = threading.Lock()
        self.setup, self.ports = authority.boundary, _protected_ports()
        self.stream = self.groups = self.window = self.started = self.topology = None
        self.terminal = self.prepared = False
        self.records = []

    @contextmanager
    def _active(self, grant, until=None):
        # Keep the broker's existing fence -> observer lock order.
        with grant.fence, self.lock:
            try:
                _require(grant is self.grant and not self.terminal, "H2_KERNEL_OBSERVER_TERMINAL")
                grant.remaining(until)
                yield
                grant.remaining(until)
            except BaseException:
                self.terminal = True
                grant.cancel()
                raise

    def _exchange(self, op, data, until, rights=()):
        a, grant = self.authority, self.grant
        payload = {"grant_sha256": grant.digest, "claim_sha256": a.claimed, "setup_sha256": self.setup,
                   "deadline_ns": until, "data": data}
        request, response = a.observer.request(op, a.offer, payload, until, rights)
        fields(response, ("confirmation", "record"))
        record = response["record"]
        expected = _verify_state(a.verifier, a.keys.kernel_witness, _OBSERVER, response["confirmation"],
                                 request, a.offer, op, time.monotonic_ns())
        _require(expected == digest(record), "H2_OBSERVER_REPLY_CHANGED")
        # No raw ingress, keys or socket descriptors in the operator evidence.
        self.records.append({"confirmation": response["confirmation"], "event": record["event"]})
        return record

    def arm(self):
        grant, a = self.grant, self.authority
        with self._active(grant):
            _require(self.stream is None, "H2_KERNEL_ALREADY_ARMED")
            start = time.monotonic_ns()
            row = self._exchange("h-two-arm", {"protected_ports_sha256": self.ports}, grant.active_ns)
            fields(row, ("event", "groups_sha256", "protected_ports_sha256"))
            stamp = row["event"]["body"]["armed_ns"]
            _require(uint(stamp, grant.started_ns, time.monotonic_ns())
                     and _nonzero(row["groups_sha256"]) and row["protected_ports_sha256"] == self.ports,
                     "H2_OBSERVER_BASELINE_CHANGED")
            self.groups = row["groups_sha256"]
            self.stream = _KernelEvidence(a.verifier, a.keys, grant.digest, a.offer.boot, self.setup, stamp,
                                          mode=grant.authorization.write_close_mode)
            self.stream.arm(canonical_bytes(row["event"]), time.monotonic_ns())
            _require(self.stream._arm_observed_ns >= start, "H2_KERNEL_ARM_STALE")
            self.started = time.monotonic_ns()

    def before_chromium(self, grant, relay, receiver, browser_lifecycle, receiver_lifecycle):
        from ._h2_launch import _PreBrowser
        with self._active(grant):
            _require(self.stream is not None and not self.prepared, "H2_KERNEL_OBSERVER_NOT_ARMED")
            initial = _prelaunch_readback(relay, receiver, browser_lifecycle, receiver_lifecycle)
            rb, fb = canonical_sha256(relay.binding), canonical_sha256(receiver.binding)
            pins = {"relay": rb, "receiver": fb, "prelaunch": canonical_sha256(initial),
                    "groups": self.groups, "mode": grant.authorization.write_close_mode}
            row = self._exchange("h-two-pins", pins, grant.active_ns)
            fields(row, ("event",))
            proof = self.stream.prove_boundary(canonical_bytes(row["event"]), case=None, phase="pre-chromium",
                                               topology_sha256=digest(pins), receiver_sha256=fb, revoked=False,
                                               effects_started_ns=self.started, now_ns=time.monotonic_ns())
            self.prepared = True
            return _PreBrowser(grant.digest, rb, fb, proof, row["event"]["body"]["payload"]["network_sha256"])

    def observe(self, grant, topology, counts, receiver_sha256, case, phase, revoked):
        with self._active(grant):
            _require(self.prepared and type(topology) is _Topology and self.topology in (None, topology.digest)
                     and canonical_sha256(counts) == receiver_sha256, "H2_OBSERVER_BINDING_CHANGED")
            topology.check(revoked)
            self.topology = topology.digest
            scope = dict(case=case, phase=phase, revoked=revoked, topology_sha256=self.topology,
                         receiver_sha256=receiver_sha256)
            row = self._exchange("h-two-boundary", scope, grant.active_ns)
            fields(row, ("event",))
            event = row["event"]
            seal = self.stream.prove_boundary(canonical_bytes(event), **scope, effects_started_ns=self.started,
                                              now_ns=time.monotonic_ns())
            topology.check(revoked)
            when = event["body"]["observed_ns"]
            if phase == "case-start" and not revoked:
                _require(self.window is None and type(case) is str and case, "H2_INGRESS_WINDOW_CHANGED")
                self.window = (case, when)
            elif revoked or phase == "case-end":
                self.window = None
            return _Observation(grant.digest, self.topology, case, phase, self.setup,
                                event["body"]["payload"]["process_sha256"], seal, receiver_sha256,
                                event["body"]["armed_ns"], when, counts, event["body"]["forbidden_packets"], revoked)

    def ingress(self, grant, topology, relay_fd, case, deadline_ns):
        with self._active(grant, deadline_ns):
            _require(self.prepared and self.window is not None and self.window[0] == case
                     and type(topology) is _Topology and topology.digest == self.topology
                     and uint(deadline_ns, self.window[1]+1, min(grant.active_ns, self.window[1]+CASE_NS)),
                     "H2_INGRESS_WINDOW_CHANGED")
            topology.check(False)
            with socket.socket(fileno=os.dup(relay_fd)) as relay:
                left = _tcp_pin(relay)
                _require(left[2] == (IP, RELAY_PORT) and left[3][0] == IP, "H2_KERNEL_INGRESS_FLOW_CHANGED")
                row = self._exchange("h-two-ingress", {"case": case, "topology_sha256": self.topology,
                                     "relay_sha256": digest(left)}, deadline_ns, (relay.fileno(),))
                fields(row, ("event", "peer", "frame"))
                _require(type(row["frame"]) is str and 0 < len(row["frame"]) <= 2 * FRAME_LIMIT,
                         "H2_WITNESSED_INGRESS_REQUIRED")
                frame = bytes.fromhex(row["frame"])
                _require(frame.hex() == row["frame"], "H2_INGRESS_ENCODING")
                flow = digest([left, row["peer"]])
                self.stream.prove_write_eof(canonical_bytes(row["event"]), case=case, flow_sha256=flow,
                                             frame=frame, case_started_ns=self.window[1], now_ns=time.monotonic_ns())
                _check_flow(relay, left, row["peer"], frame, flow)
            topology.check(False)
            return frame

    def departure(self, grant, browser_lifecycle, receiver_lifecycle):
        from ._h2_launch import _Departure
        # Cleanup observation remains available after revocation. No fresh authority is issued.
        grant.cancel()
        with self.lock:
            _require(not self.terminal and grant is self.grant and self.stream is not None,
                     "H2_KERNEL_STOP_UNVERIFIED")
            self.terminal = True
            row = self._exchange("h-two-stop", {"groups_sha256": self.groups}, grant.cleanup_ns)
            fields(row, ("event", "stop_ns"))
            seal = self.stream.prove_stop(canonical_bytes(row["event"]), stop_ns=row["stop_ns"],
                                          cleanup_deadline_ns=grant.cleanup_ns, groups_sha256=self.groups,
                                          protected_ports_sha256=self.ports, now_ns=time.monotonic_ns())
            _require(_protected_ports() == self.ports and browser_lifecycle.cleanup == "VERIFIED"
                     and receiver_lifecycle.cleanup == "VERIFIED", "H2_CLEANUP_UNVERIFIED")
            p = row["event"]["body"]["payload"]
            return _Departure(grant.digest, seal, p["remaining_owned_tasks"] == 0,
                              p["remaining_owned_listeners"] == 0, p["profile_gone"], True)


class _CaseCursor:
    """Keep the protected observer's own ordered case and transmission budget."""
    def __init__(self):
        plan = _load_cases()
        self.steps, self.origin = plan["ordered_steps"], plan["origin"]
        self.policy = _policy(_routes(plan))
        self.index, self.sent, self.completed = 0, 0, 0
        self.phase = "initial"

    def current(self, case):
        _require(self.index < len(self.steps) and self.steps[self.index]["id"] == case,
                 "H2_OBSERVER_CASE_ORDER")
        return self.steps[self.index]

    def ingress(self, case, frame):
        step = self.current(case)
        _require(self.phase in ("case-start", "denied", "before-response"), "H2_OBSERVER_PHASE_DENIED")
        try:
            target = _ingress(frame, self.policy)
        except BlockedUrl:
            self.phase = "deny-only"
        else:
            _require(self.phase == "case-start" and step["fixture_get"] is not None
                     and target == self.origin + step["fixture_get"], "H2_OBSERVER_WRONG_TARGET")
            self.phase = "closed"

    def boundary(self, case, phase, revoked):
        if phase == "release":
            _require(self.phase == "initial" and case is None and not revoked, "H2_OBSERVER_RELEASE_DENIED")
            self.phase = "idle"
            return
        step = self.current(case)
        loss = case == "channel-loss"
        _require(revoked is (loss and phase != "before-loss"), "H2_OBSERVER_REVOKED")
        allowed = {"before-loss": ("idle",) if loss else (),
                   "case-start": ("before-loss",) if loss else ("idle",),
                   "admission": ("closed", "deny-only"), "before-transmit": ("admission",),
                   "after-upstream": ("before-transmit",), "before-response": ("after-upstream",),
                   "case-end": ("case-start", "denied", "after-upstream", "before-response")}
        _require(self.phase in allowed.get(phase, ()), "H2_OBSERVER_PHASE_DENIED")
        if phase == "case-end":
            expected = self.completed + int(step["fixture_get"] is not None)
            _require(self.sent == expected, "H2_OBSERVER_TRANSMISSION_COUNT")
            self.completed = expected
            self.index += 1
            self.phase = "idle"
        elif phase == "admission" and self.phase == "deny-only":
            self.phase = "denied"
        else:
            if phase == "before-transmit":
                _require(self.sent < 3 and not revoked, "H2_OBSERVER_TRANSMISSION_LIMIT")
                self.sent += 1
            self.phase = phase


class _ObserverEndpoint:
    """Protected side. Only the supervisor can attach live local kernel objects.

    The operator cannot supply a topology, a principal, a signer or a substitute
    for a missing sensor. Missing or late supervisor attachments terminate admission.
    """
    def __init__(self, signer, link, offer, setup_sha256):
        from ._h2_issuer import _RoleSigner
        from ._h2_native_evidence import _KERNEL, _Offer
        from runtime.host_authority_platform.launch_channel import ControlLink
        _require(type(signer) is _RoleSigner and signer.domain == _KERNEL and type(link) is ControlLink
                 and type(offer) is _Offer and offer.enrollment_sha256 == signer.keys.enrollment_sha256
                 and _nonzero(setup_sha256), "H2_OBSERVER_NOT_BOUND")
        self.signer, self.link, self.offer, self.setup = signer, link, offer, setup_sha256
        self.witness = self.pins = self.topology = self.claim = self.groups = None
        self.seen = set()
        self.cursor = _CaseCursor()
        self.stage = "ready"

    def attach(self, witness, claim, warrant, owner):
        from ._h2_kernel import _KernelWitness
        from ._h2_native_evidence import _verify_claim
        _require(self.stage == "ready" and self.witness is None and type(witness) is _KernelWitness
                 and witness._setup == self.setup and witness._signer is self.signer
                 and witness._boot == self.offer.boot and witness._sequence == 0
                 and witness._grant.authorization.attempt_id == self.offer.attempt
                 and witness._grant.authorization.host_context_sha256 == self.offer.execution_sha256
                 and witness._grant.authorization.write_close_mode == self.offer.write_close_mode,
                 "H2_OBSERVER_NOT_BOUND")
        witness._grant.check()
        self.claim = _verify_claim(self.signer.verifier, self.signer.keys, self.offer, warrant, owner,
                                   claim, time.monotonic_ns())
        self.witness, self.groups = witness, witness.groups_sha256()
        self.stage = "claimed"

    def bind_workers(self, relay, receiver, browser_lifecycle, receiver_lifecycle):
        from ._h2_linux import _Channel
        _require(self.stage == "armed" and self.pins is None and type(relay) is type(receiver) is _Channel,
                 "H2_OBSERVER_WORKER_REQUIRED")
        self.pins = (relay, receiver, browser_lifecycle, receiver_lifecycle)

    def bind_browser(self, topology):
        _require(self.stage == "pinned" and type(topology) is _Topology
                 and topology.relay is self.pins[0] and topology.receiver is self.pins[1],
                 "H2_OBSERVER_BINDING_CHANGED")
        topology.check(False)
        self.topology = topology
        self.stage = "observing"

    def _record(self, operation, request, deadline):
        import json
        payload = request["payload"]
        fields(payload, ("grant_sha256", "claim_sha256", "setup_sha256", "deadline_ns", "data"))
        w = self.witness
        _require(w is not None and payload["claim_sha256"] == self.claim and w._setup == payload["setup_sha256"]
                 and payload["grant_sha256"] == w._grant.digest and w.groups_sha256() == self.groups,
                 "H2_OBSERVER_BINDING_CHANGED")
        data, until = payload["data"], payload["deadline_ns"]
        limit = w._grant.cleanup_ns if operation == "h-two-stop" else w._grant.active_ns
        _require(uint(until, time.monotonic_ns()+1, limit), "H2_NATIVE_DEADLINE")
        if operation == "h-two-stop":
            _require(self.pins is not None and data == {"groups_sha256": self.groups} and w._stop is not None,
                     "H2_KERNEL_STOP_NOT_FENCED")
            self.stage = "stopped"
            return {"event": json.loads(w.stop(self.pins[1]._listener)), "stop_ns": w._stop[0]}
        w._grant.remaining(until)
        if operation == "h-two-arm":
            _require(self.stage == "claimed" and data == {"protected_ports_sha256": w._ports}
                     and _protected_ports() == w._ports, "H2_OBSERVER_BASELINE_CHANGED")
            event = w.arm()
            self.stage = "armed"
            return {"event": json.loads(event), "groups_sha256": self.groups, "protected_ports_sha256": w._ports}
        if operation == "h-two-pins":
            _require(self.stage == "armed" and self.pins is not None, "H2_OBSERVER_WORKER_REQUIRED")
            relay, receiver, *_ = self.pins
            initial = _prelaunch_readback(*self.pins)
            expected = {"relay": canonical_sha256(relay.binding), "receiver": canonical_sha256(receiver.binding),
                        "prelaunch": canonical_sha256(initial), "groups": self.groups,
                        "mode": w._grant.authorization.write_close_mode}
            _require(data == expected, "H2_OBSERVER_WORKER_CHANGED")
            process = w._trace.read(until)
            network, forbidden = w._packets.read(until)
            _require(forbidden == 0 and w._packets._frames == 0 and _prelaunch_readback(*self.pins) == initial,
                     "H2_OBSERVER_BASELINE_CHANGED")
            w._grant.remaining(until)
            event = w._emit("BOUNDARY", dict(case=None, phase="pre-chromium", topology_sha256=digest(expected),
                            receiver_sha256=expected["receiver"], process_sha256=process,
                            network_sha256=network, revoked=False), forbidden)
            self.stage = "pinned"
            return {"event": json.loads(event)}
        _require(self.stage == "observing" and self.topology.digest == data["topology_sha256"],
                 "H2_OBSERVER_BINDING_CHANGED")
        if operation == "h-two-boundary":
            fields(data, ("case", "phase", "topology_sha256", "receiver_sha256", "revoked"))
            _require(type(data["revoked"]) is bool and _nonzero(data["receiver_sha256"]),
                     "H2_OBSERVER_PHASE_DENIED")
            self.cursor.boundary(data["case"], data["phase"], data["revoked"])
            event = w.boundary(self.topology, case=data["case"], phase=data["phase"],
                               receiver_sha256=data["receiver_sha256"], revoked=data["revoked"], deadline_ns=until)
            return {"event": json.loads(event)}
        _require(operation == "h-two-ingress", "H2_OBSERVER_PHASE_DENIED")
        fields(data, ("case", "topology_sha256", "relay_sha256"))
        self.cursor.current(data["case"])
        _, header, (fd,) = self.link.receive(deadline, kind="h-two-fd", count=1)
        try:
            _require(header == {"request_sha256": digest([operation, request])}, "H2_INGRESS_FD_UNVERIFIED")
            with socket.socket(fileno=os.dup(fd)) as relay:
                _require(digest(_tcp_pin(relay)) == data["relay_sha256"], "H2_KERNEL_INGRESS_FLOW_CHANGED")
            frame, peer, event = w.write_eof(self.topology, fd, case=data["case"], deadline_ns=until)
            self.cursor.ingress(data["case"], frame)
            return {"frame": frame.hex(), "peer": peer, "event": json.loads(event)}
        finally:
            os.close(fd)

    def serve_one(self):
        from ._h2_authority import _live_deadline, _observer_ready, _state_reply
        try:
            _require(self.stage not in ("stopped", "failed"), "H2_KERNEL_OBSERVER_TERMINAL")
            deadline = _live_deadline(self.offer.expires_ns)
            op, request, _ = self.link.receive(deadline)
            fields(request, ("nonce", "offer_sha256", "payload"))
            nonce = request["nonce"]
            _require(_nonzero(nonce) and nonce not in self.seen and len(self.seen) < 512
                     and request["offer_sha256"] == self.offer.digest(), "H2_OBSERVER_REQUEST_DENIED")
            self.seen.add(nonce)
            def confirm(state, binding):
                return _state_reply(self.signer, _OBSERVER, op, request, self.offer, state, binding)
            if op == "h-two-ready":
                _require(self.stage == "ready" and request["payload"] == {}, "H2_OBSERVER_PHASE_DENIED")
                _observer_ready(self.signer, self.offer, self.setup)
                result = confirm("READY", self.setup)
            else:
                row = self._record(op, request, deadline)
                result = {"confirmation": confirm(op, digest(row)), "record": row}
            self.link.send("h-two-reply", {"request_sha256": digest([op, request]), "payload": result}, deadline)
        except BaseException:
            self.stage = "failed"
            if self.witness is not None:
                self.witness._grant.cancel()
            self.link.close()
            raise
