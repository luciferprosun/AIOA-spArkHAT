"""Operator end of the enrolled, credentialled H2 observer channel.

The only accepted data are chained kernel events and fresh confirmations signed
by the enrolled observer. No signing material or authority in the operator.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import asdict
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
        self.bootstrap_sha = self.boot_ns = None
        self.offered = None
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
        audit = {"confirmation": response["confirmation"], "event": record["event"]}
        if op in ("h-two-arm", "h-two-stop"):
            audit.update(record)
        self.records.append(audit)
        return record

    def bootstrap(self):
        grant, a = self.grant, self.authority
        with self._active(grant):
            _require(self.bootstrap_sha is self.stream is None, "H2_KERNEL_ALREADY_ARMED")
            data = dict(grant_sha256=grant.digest, claim_sha256=a.claimed, setup_sha256=self.setup,
                        protected_ports_sha256=self.ports, deadline_ns=grant.active_ns)
            start = time.monotonic_ns()
            request, packet = a.observer.request("h-two-bootstrap", a.offer, data, grant.active_ns)
            self.bootstrap_sha = _verify_state(a.verifier, a.keys.kernel_witness, _OBSERVER, packet,
                                                request, a.offer, "BOOTSTRAP", time.monotonic_ns())
            self.boot_ns = packet["body"]["observed_ns"]
            _require(self.boot_ns >= start and self.ports == _protected_ports(), "H2_BOOTSTRAP_CHANGED")
            self.records.append({"confirmation": packet, "bootstrap": data})

    def _candidates(self, kind, body, rights):
        # Descriptors are untrusted hints. Both protected readers remeasure them.
        from ._h2_authority import _live_deadline
        observer = self.authority.observer
        with observer.lock:
            _require(not observer.closed and len(set(rights)) == len(rights) == 4,
                     "H2_HANDOFF_DESCRIPTOR_DRIFT")
            observer.link.send(kind, dict(grant=self.grant.digest, **body),
                               _live_deadline(self.grant.active_ns), rights)

    def offer_leaders(self, rows, rights, seal):
        from ._h2_barrier import pin_pair
        with self._active(self.grant):
            _require(self.offered is None and self.stream is None and _nonzero(self.bootstrap_sha)
                     and pin_pair(rows, rights) == seal, "H2_LEADER_HANDOFF_ORDER")
            self.offered = seal
            self._candidates("h-two-pair", dict(rows=[asdict(r) for r in rows], pair=seal), rights)

    def arm(self, pair_sha256):
        grant, a = self.grant, self.authority
        with self._active(grant):
            _require(self.stream is None, "H2_KERNEL_ALREADY_ARMED")
            _require(_nonzero(self.bootstrap_sha, pair_sha256) and self.bootstrap_sha != pair_sha256,
                     "H2_BOOTSTRAP_REQUIRED")
            _require(self.offered == pair_sha256, "H2_KERNEL_BASELINE_CHANGED")
            start = time.monotonic_ns()
            scope = dict(protected_ports_sha256=self.ports, bootstrap_sha256=self.bootstrap_sha,
                         pair_sha256=pair_sha256)
            row = self._exchange("h-two-arm", scope, grant.active_ns)
            fields(row, ("event", "groups_sha256", "overlap_sha256", *scope))
            stamp = row["event"]["body"]["armed_ns"]
            _require(uint(stamp, max(grant.started_ns, self.boot_ns), time.monotonic_ns())
                     and _nonzero(row["groups_sha256"], row["overlap_sha256"])
                     and all(row[k] == v for k, v in scope.items()) and self.ports == _protected_ports(),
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
            workers, rights = [], []
            for role, channel in (("receiver", receiver), ("browser", relay)):
                channel.check()
                ident, peer, accepted, path = channel.binding
                workers.append(dict(role=role, worker=ident.pid, peer_inode=peer,
                                    accepted_inode=accepted, path=path))
                rights.extend((channel._pin.fd, channel.sock.fileno()))
            self._candidates("h-two-peers", dict(workers=workers, groups=self.groups), tuple(rights))
            rb, fb = canonical_sha256(relay.binding), canonical_sha256(receiver.binding)
            pins = {"relay": rb, "receiver": fb, "prelaunch": canonical_sha256(initial),
                    "groups": self.groups, "mode": grant.authorization.write_close_mode}
            row = self._exchange("h-two-pins", pins, grant.active_ns)
            fields(row, ("event",))
            proof = self.stream.prove_boundary(canonical_bytes(row["event"]), case=None, phase="pre-chromium",
                                               topology_sha256=digest(pins), receiver_sha256=fb, revoked=False,
                                               effects_started_ns=self.started, now_ns=time.monotonic_ns())
            self.initial = initial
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
            # The operator's final post-boundary checks must finish before the
            # supervisor retires Core. No new case or authorization is possible.
            a = self.authority
            terminal = dict(grant=grant.digest, groups=self.groups, event=self.stream._previous,
                            claim=a.claimed)
            req, packet = a.observer.request("h-two-quiesced", a.offer, terminal, grant.cleanup_ns)
            seal = _verify_state(a.verifier, a.keys.kernel_witness, _OBSERVER, packet, req, a.offer,
                                 "QUIESCED", time.monotonic_ns())
            _require(seal == digest(terminal), "H2_RETIREMENT_TERMINAL_CHANGED")
            self.records.append({"confirmation": packet, "quiesced": terminal})
            row = self._exchange("h-two-stop", {"groups_sha256": self.groups}, grant.cleanup_ns)
            fields(row, ("event", "stop_ns", "retirement"))
            from ._h2_remote import retirement
            _require(self.initial is not None, "H2_PRELAUNCH_MISSING")
            retirement(self.authority.verifier, self.authority.enrollment, canonical_bytes(row["retirement"]),
                       grant=grant.digest, groups=self.groups, ports=self.ports, profile=self.initial.profile,
                       mount=int(self.initial.browser_init.mount[5:-1]),
                       fenced=row["event"]["body"]["payload"]["fenced_ns"], now=time.monotonic_ns())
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
        self.boot_stack = ExitStack()
        self.boot = self.boot_scope = self.bootstrap_sha = self.pair = None
        self.initial = self.retired = None
        self.admitted = None
        self.cursor = _CaseCursor()
        self.stage = "ready"

    def bind_claim(self, grant, claim, warrant, owner):
        """Local supervisor handoff only. The operator link cannot bind a claim."""
        from ._h2_authority import _observer_ready
        from ._h2_native_evidence import _verify_claim
        _require(self.stage == "ready" and self.admitted is None and self.boot is None
                 and type(grant) is _Grant and grant.authorization.attempt_id == self.offer.attempt
                 and grant.authorization.host_context_sha256 == self.offer.execution_sha256
                 and grant.authorization.write_close_mode == self.offer.write_close_mode
                 and grant.authorization.source_head == self.offer.head
                 and grant.authorization.source_tree == self.offer.tree
                 and grant.authorization.expires_ns <= self.offer.expires_ns, "H2_OBSERVER_NOT_BOUND")
        _observer_ready(self.signer, self.offer, self.setup)
        grant.check()
        seal = _verify_claim(self.signer.verifier, self.signer.keys, self.offer, warrant, owner,
                             claim, time.monotonic_ns())
        grant.check()
        self.admitted, self.claim = grant, seal

    def fail(self):
        self.stage = "failed"
        try:
            if self.admitted is not None:
                self.admitted.cancel()
        finally:
            try:
                self.link.close()
            finally:
                self.boot_stack.close()

    def _bootstrap(self, payload):
        from . import _h2_authority as auth
        from ._h2_bootstrap import _BootstrapTrace
        fields(payload, ("grant_sha256", "claim_sha256", "setup_sha256", "deadline_ns", "protected_ports_sha256"))
        _require(self.stage == "ready" and self.boot is None and self.witness is None and self.admitted is not None
                 and payload["claim_sha256"] == self.claim and payload["grant_sha256"] == self.admitted.digest
                 and payload["deadline_ns"] == self.admitted.active_ns
                 and payload["setup_sha256"] == self.setup and payload["protected_ports_sha256"] == _protected_ports()
                 and _nonzero(payload["grant_sha256"], payload["claim_sha256"])
                 and uint(payload["deadline_ns"], time.monotonic_ns()+1, self.offer.expires_ns),
                 "H2_BOOTSTRAP_CHANGED")
        self.admitted.check()
        auth._observer_ready(self.signer, self.offer, self.setup)
        enrollment = auth._root_json(auth._ENROLL)
        _require(auth._check_enrollment(enrollment) == self.signer.keys, "H2_BOOTSTRAP_CHANGED")
        self.boot = _BootstrapTrace(self.boot_stack, self.offer.attempt, self.link, enrollment)
        initial = self.boot.read(payload["deadline_ns"])
        auth._observer_ready(self.signer, self.offer, self.setup)
        self.admitted.check()
        self.boot_scope = dict(payload)
        self.bootstrap_sha = digest([self.offer.digest(), payload, initial])
        return self.bootstrap_sha

    def attach(self, witness, claim, warrant, owner, *, rows=None, rights=None):
        from ._h2_barrier import pin_pair
        from ._h2_kernel import _KernelWitness
        from ._h2_native_evidence import _verify_claim
        _require(self.stage == "ready" and self.boot is not None and self.witness is None
                 and type(witness) is _KernelWitness and witness._grant is self.admitted
                 and witness._setup == self.setup and witness._signer is self.signer
                 and witness._boot == self.offer.boot and witness._sequence == 0
                 and witness._grant.authorization.attempt_id == self.offer.attempt
                 and witness._grant.authorization.host_context_sha256 == self.offer.execution_sha256
                 and witness._grant.authorization.write_close_mode == self.offer.write_close_mode,
                 "H2_OBSERVER_NOT_BOUND")
        witness._grant.check()
        _require(self.claim == _verify_claim(self.signer.verifier, self.signer.keys, self.offer,
                                            warrant, owner, claim, time.monotonic_ns()),
                 "H2_BOOTSTRAP_CHANGED")
        _require(self.boot_scope == dict(grant_sha256=witness._grant.digest, claim_sha256=self.claim,
                 setup_sha256=self.setup, protected_ports_sha256=witness._ports,
                 deadline_ns=witness._grant.active_ns), "H2_BOOTSTRAP_CHANGED")
        self.rows, self.rights = tuple(rows), tuple(rights)
        self.pair = pin_pair(self.rows, self.rights)
        self.witness, self.groups = witness, witness.groups_sha256()
        self.stage = "claimed"

    def bind_workers(self, relay, receiver, browser_lifecycle, receiver_lifecycle):
        from ._h2_remote import WitnessChannel
        _require(self.stage == "armed" and self.pins is None and type(relay) is type(receiver) is WitnessChannel,
                 "H2_OBSERVER_WORKER_REQUIRED")
        self.pins = (relay, receiver, browser_lifecycle, receiver_lifecycle)

    def bind_browser(self, topology):
        _require(self.stage == "pinned" and type(topology) is _Topology
                 and topology.relay is self.pins[0] and topology.receiver is self.pins[1],
                 "H2_OBSERVER_BINDING_CHANGED")
        topology.check(False)
        self.topology = topology
        self.stage = "observing"

    def _quiesced(self, row):
        w = self.witness
        _require(self.stage == "fenced" and w is not None and w._stop is not None
                 and w._grant.cancelled and self.retired is None and self.cursor.index == 17
                 and self.cursor.sent == self.cursor.completed == 3 and self.cursor.phase == "idle"
                 and time.monotonic_ns() < w._grant.cleanup_ns
                 and row == dict(grant=w._grant.digest, groups=self.groups,
                                 event=w._previous, claim=self.claim), "H2_QUIESCENCE_REQUIRED")
        self.stage = "draining"
        return digest(row)

    def read_retirement(self, supervisor):
        from . import _h2_authority as auth
        from ._h2_remote import retirement
        from runtime.host_authority_platform.launch_channel import ControlLink
        _require(type(supervisor) is ControlLink and supervisor.peer == (os.getppid(),0,0)
                 and os.getppid()>1 and self.stage=="draining" and self.retired is None,
                 "H2_RETIREMENT_LINK")
        w = self.witness
        deadline = auth._live_deadline(w._grant.cleanup_ns)
        _, packet, _ = supervisor.receive(deadline, kind="h-two-retired")
        enrollment = auth._root_json(auth._ENROLL)
        _require(auth._check_enrollment(enrollment)==self.signer.keys,"H2_RETIREMENT_ROLE")
        receipt = retirement(self.signer.verifier, enrollment, canonical_bytes(packet), grant=w._grant.digest,
                             groups=self.groups, ports=w._ports, profile=self.initial.profile,
                             mount=self.rows[1].mount, fenced=w._stop[1], now=time.monotonic_ns())
        self.retired = (receipt,packet)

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
            _require(self.stage == "draining" and self.retired is not None, "H2_RETIREMENT_REQUIRED")
            seal, packet = self.retired
            _require(digest(packet) == seal, "H2_RETIREMENT_CHANGED")
            event = w.retire_remote(self.pins[1], seal)
            self.stage = "stopped"
            return {"event": json.loads(event), "stop_ns": w._stop[0], "retirement": packet}
        w._grant.remaining(until)
        if operation == "h-two-arm":
            from ._h2_authority import _observer_ready
            expected = dict(protected_ports_sha256=w._ports, bootstrap_sha256=self.bootstrap_sha,
                            pair_sha256=self.pair)
            _require(self.stage == "claimed" and self.boot is not None and data == expected
                     and _protected_ports() == w._ports, "H2_OBSERVER_BASELINE_CHANGED")
            _observer_ready(self.signer, self.offer, self.setup)
            event, overlap = self.boot.handoff(w, self.rows, self.rights, self.pair, until)
            self.boot_stack.close()
            _observer_ready(self.signer, self.offer, self.setup)
            w._grant.remaining(until)
            self.stage = "armed"
            return dict(event=json.loads(event), groups_sha256=self.groups, overlap_sha256=overlap, **expected)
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
            self.initial = initial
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
            if self.cursor.index == len(self.cursor.steps):
                _require(self.cursor.index == 17 and self.cursor.completed == self.cursor.sent == 3
                         and self.cursor.phase == "idle" and data["case"] == "channel-loss"
                         and data["revoked"] is True, "H2_CASES_INCOMPLETE")
                w.fence_remote(self.pins[0])
                self.stage = "fenced"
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
                _require(self.stage == "ready" and self.admitted is None and self.boot is None and request["payload"] == {},
                         "H2_OBSERVER_PHASE_DENIED")
                _observer_ready(self.signer, self.offer, self.setup)
                result = confirm("READY", self.setup)
            elif op == "h-two-quiesced":
                result = confirm("QUIESCED", self._quiesced(request["payload"]))
            elif op == "h-two-bootstrap":
                result = confirm("BOOTSTRAP", self._bootstrap(request["payload"]))
            else:
                row = self._record(op, request, deadline)
                result = {"confirmation": confirm(op, digest(row)), "record": row}
            self.link.send("h-two-reply", {"request_sha256": digest([op, request]), "payload": result}, deadline)
        except BaseException:
            self.fail()
            raise
