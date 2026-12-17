"""Verify the offline H2 issuer and kernel-witness contracts.

The installed H2 entry stays closed until a protected host composition supplies
the enrolled keys, independent measurements and authenticated live channels.
These verifiers do not issue grants, consume slots, observe the kernel or spawn.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from lab.archaioa.warrant import EffectWarrant, RevisionPolicy
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.authentication import SignatureVerifier
from runtime.host_authority_platform.wire import (
    MAX_PACKET_BYTES, canonical_bytes, digest, fields, reject_number, uint, unique_object,
)

from ._h2_broker import ACTIVE_NS, CLEANUP_NS, ENGINE, SECOND, TRANSPORT, _hex
from ._h2_host import _SCOPE, _UUID, _binding_hash, _require
from ._h2_http import FRAME_LIMIT, _Held


_OWNER = "aioa.live44.h2.owner-platform.v1"
_ISSUER = "aioa.live44.h2.guardian-claim.v1"
_KERNEL = "aioa.live44.h2.kernel-event.v1"
_FIN_REQUEST = "aioa.live44.h2.transport-request.v1"
_FIN_ACK = "aioa.live44.h2.transport-ack.v1"
_CAPS = (1, 1, 1, 3, ACTIVE_NS, CLEANUP_NS, 0, 0, 0)
_ZERO = "0" * 64


def _nonzero(*values):
    return all(_hex(value) and value != _ZERO for value in values)


def _signed(verifier, key, domain, packet):
    _require(type(verifier) is SignatureVerifier and type(packet) is bytes
             and 0 < len(packet) <= MAX_PACKET_BYTES, "H2_NATIVE_PACKET_REQUIRED")
    try:
        envelope = json.loads(packet.decode("ascii"), object_pairs_hook=unique_object,
                              parse_constant=reject_number, parse_float=reject_number)
        _require(packet == canonical_bytes(envelope), "H2_NATIVE_PACKET_NOT_CANONICAL")
        proof = verifier.open(domain, envelope, key)
        _require(proof.get("schema") == domain, "H2_NATIVE_PROOF_DOMAIN_CHANGED")
        return proof, digest(envelope)
    except (PlatformHeld, ValueError, RecursionError):
        raise _Held("H2_NATIVE_PACKET_UNVERIFIED") from None


@dataclass(frozen=True, slots=True)
class _EnrolledKeys:
    enrollment_sha256: str
    owner_platform: str
    guardian_issuer: str
    kernel_witness: str

    def __post_init__(self):
        keys = (self.owner_platform, self.guardian_issuer, self.kernel_witness)
        _require(_nonzero(self.enrollment_sha256, *keys) and len(set(keys)) == 3,
                 "H2_NATIVE_ROLES_NOT_INDEPENDENT")


@dataclass(frozen=True, slots=True)
class _Offer:
    """Exact reviewed data. The live launcher measures these bindings again."""

    boot: str
    attempt: str
    challenge_sha256: str
    enrollment_sha256: str
    qualification_sha256: str
    head: str
    tree: str
    execution_sha256: str
    layout_sha256: str
    h1_adoption_sha256: str
    policy_epoch: int
    issued_ns: int
    expires_ns: int
    write_close_mode: str = ENGINE

    @classmethod
    def from_readback(cls, readback, keys, qualification_sha256, challenge_sha256, policy_epoch):
        approval = readback.approval
        release = readback.execution.release
        return cls(readback.execution.host.boot_id, approval.attempt_id, challenge_sha256,
                   keys.enrollment_sha256, qualification_sha256, release.head, release.tree,
                   _binding_hash(readback.execution),
                   _binding_hash(readback.layout), _binding_hash(readback.h1), policy_epoch,
                   approval.issued_ns, approval.expires_ns, approval.write_close_mode)

    def __post_init__(self):
        _require(type(self.boot) is str and _UUID.fullmatch(self.boot)
                 and self.write_close_mode in (ENGINE, TRANSPORT)
                 and _hex(self.attempt, 32) and self.attempt != "0" * 32
                 and _hex(self.head, 40) and _hex(self.tree, 40)
                 and _nonzero(self.challenge_sha256, self.enrollment_sha256, self.qualification_sha256,
                              self.execution_sha256, self.layout_sha256, self.h1_adoption_sha256)
                 and uint(self.policy_epoch, 1) and uint(self.issued_ns, 1)
                 and uint(self.expires_ns, self.issued_ns + 1), "H2_NATIVE_OFFER_INVALID")

    def digest(self):
        return digest({"scope": _SCOPE, "limits": _CAPS, "bindings": asdict(self)})


def _check_offer(keys, offer, warrant, now_ns):
    _require(type(keys) is _EnrolledKeys and type(offer) is _Offer
             and offer.enrollment_sha256 == keys.enrollment_sha256
             and uint(now_ns, offer.issued_ns, offer.expires_ns - 1), "H2_NATIVE_OFFER_INACTIVE")
    offer_sha256 = offer.digest()
    _require(type(warrant) is EffectWarrant and warrant.operation_class == _SCOPE
             and warrant.task_id == _SCOPE and warrant.nonce == offer.attempt
             and warrant.operation_hash == "sha256:" + offer_sha256
             and warrant.target_fingerprint == "sha256:" + offer.execution_sha256
             and warrant.lease_epoch == offer.policy_epoch and warrant.expected_target_revision == offer.head
             and warrant.revision_policy is RevisionPolicy.REQUIRE
             and warrant.money_reservation_id == "NONE" and warrant.authority_scope.monetary_ceiling.currency == "USD"
             and warrant.authority_scope.operation_classes == (_SCOPE,), "H2_NATIVE_WARRANT_BINDING")
    return offer_sha256


def _verify_owner(verifier, keys, offer, offer_sha256, owner_packet, now_ns):
    owner, owner_sha = _signed(verifier, keys.owner_platform, _OWNER, owner_packet)
    try:
        fields(owner, ("schema", "offer_sha256", "authentication", "platform_receipt_sha256",
                       "authenticated_ns", "cached", "fallback_admin"))
    except PlatformHeld:
        raise _Held("H2_NATIVE_PROOF_FIELDS") from None
    _require(owner["offer_sha256"] == offer_sha256
             and owner["authentication"] == "fresh_auth_self" and owner["cached"] is False
             and owner["fallback_admin"] is False
             and _nonzero(owner["platform_receipt_sha256"])
             and uint(owner["authenticated_ns"], offer.issued_ns + 1, now_ns),
             "H2_NATIVE_OWNER_OR_PEP_MISMATCH")
    return owner, owner_sha


def _verify_claim(verifier, keys, offer, warrant, owner_packet, issuer_packet, now_ns, *, pep_sha256=None):
    """Read back one acknowledged consumption and its separate native Owner receipt."""
    offer_sha256 = _check_offer(keys, offer, warrant, now_ns)
    owner, owner_sha = _verify_owner(verifier, keys, offer, offer_sha256, owner_packet, now_ns)
    issuer, issuer_sha = _signed(verifier, keys.guardian_issuer, _ISSUER, issuer_packet)
    try:
        fields(issuer, ("schema", "offer_sha256", "owner_receipt_sha256", "pep_decision_sha256",
                        "warrant_receipt", "requested_ns", "consumed_ns"))
    except PlatformHeld:
        raise _Held("H2_NATIVE_PROOF_FIELDS") from None
    _require(issuer["offer_sha256"] == offer_sha256 and _nonzero(issuer["pep_decision_sha256"])
             and (pep_sha256 is None or issuer["pep_decision_sha256"] == pep_sha256)
             and issuer["owner_receipt_sha256"] == owner_sha
             and uint(issuer["requested_ns"], owner["authenticated_ns"], now_ns)
             and uint(issuer["consumed_ns"], issuer["requested_ns"], now_ns),
             "H2_NATIVE_OWNER_OR_PEP_MISMATCH")
    _require(issuer["warrant_receipt"] == {
        "kind": "WARRANT_CONSUMPTION_ONLY", "warrant_digest": warrant.digest(),
        "grants_replay": False, "effect_verified": False,
    } and all(issuer["warrant_receipt"][flag] is False for flag in ("grants_replay", "effect_verified")),
             "H2_NATIVE_CONSUMPTION_UNVERIFIED")
    return issuer_sha


def _verify_fin_ack(verifier, issuer, grant_sha256, proof, latest, *, request=None):
    """A transport ACK is an extra precondition. Only the kernel role can prove EOF."""
    envelope = proof["transport_ack"]
    _require(type(envelope) is dict, "H2_TRANSPORT_ACK_MISSING")
    ack, _ = _signed(verifier, issuer, _FIN_ACK, canonical_bytes(envelope))
    _require(ack.keys() == {"schema", "grant_sha256", "case", "flow_sha256", "frame_sha256",
                            "bytes", "request_sha256", "shutdown_ns", "how"}
             and ack["grant_sha256"] == grant_sha256 and ack["how"] == "SHUT_WR"
             and _nonzero(ack["request_sha256"]) and (request is None or ack["request_sha256"] == request)
             and all(ack[k] == proof[k] for k in ("case", "flow_sha256", "frame_sha256", "bytes"))
             and uint(ack["bytes"], 1, FRAME_LIMIT)
             and uint(ack["shutdown_ns"], proof["last_payload_ns"], latest),
             "H2_TRANSPORT_ACK_UNVERIFIED")


class _KernelEvidence:
    """Fail closed on any gap in a signed stream from the enrolled observer."""

    def __init__(self, verifier, keys, grant_sha256, boot, setup_sha256, armed_ns, *, mode=ENGINE):
        _require(type(keys) is _EnrolledKeys and _nonzero(grant_sha256, setup_sha256)
                 and type(boot) is str and _UUID.fullmatch(boot)
                 and mode in (ENGINE, TRANSPORT) and uint(armed_ns, 1), "H2_KERNEL_OBSERVER_BINDING")
        self._verifier = verifier
        self._mode, self._issuer = mode, keys.guardian_issuer
        self._key = keys.kernel_witness
        self._binding = (grant_sha256, boot, setup_sha256, armed_ns)
        self._previous = _ZERO
        self._sequence = 0
        self._observed_ns = armed_ns - 1
        self._arm_observed_ns = None
        self._terminal = False
        self._seen_flows = set()

    def _read(self, packet, kind, now_ns):
        _require(not self._terminal and uint(now_ns, 1), "H2_KERNEL_OBSERVER_TERMINAL")
        body, seal = _signed(self._verifier, self._key, _KERNEL, packet)
        try:
            fields(body, ("schema", "grant_sha256", "boot", "setup_sha256", "armed_ns", "kind", "sequence",
                          "previous_sha256", "observed_ns", "lost", "forbidden_packets", "payload"))
        except PlatformHeld:
            raise _Held("H2_KERNEL_PROOF_FIELDS") from None
        _require((body["grant_sha256"], body["boot"], body["setup_sha256"], body["armed_ns"]) == self._binding
                 and uint(body["armed_ns"], 1) and body["kind"] == kind
                 and uint(body["sequence"], self._sequence + 1, self._sequence + 1)
                 and body["previous_sha256"] == self._previous
                 and uint(body["observed_ns"], max(self._observed_ns + 1, now_ns - SECOND), now_ns)
                 and uint(body["lost"], 0, 0) and uint(body["forbidden_packets"], 0, 0)
                 and type(body["payload"]) is dict, "H2_KERNEL_CONTINUITY_UNVERIFIED")
        return body, seal

    def _accept(self, body, seal):
        self._sequence = body["sequence"]
        self._observed_ns = body["observed_ns"]
        self._previous = seal
        return seal

    def arm(self, packet, now_ns):
        try:
            body, seal = self._read(packet, "ARM", now_ns)
            _require(self._sequence == 0 and body["payload"] == {}, "H2_KERNEL_ARM_UNVERIFIED")
            self._arm_observed_ns = body["observed_ns"]
            return self._accept(body, seal)
        except _Held:
            self._terminal = True
            raise

    def prove_boundary(self, packet, *, case, phase, topology_sha256, receiver_sha256,
                       revoked, effects_started_ns, now_ns):
        """Correlate the witness with the broker's exact current case and readback."""
        try:
            body, seal = self._read(packet, "BOUNDARY", now_ns)
            p = body["payload"]
            _require(self._arm_observed_ns is not None
                     and uint(effects_started_ns, self._arm_observed_ns + 1, body["observed_ns"])
                     and p.keys() == {"case", "phase", "topology_sha256", "receiver_sha256",
                                      "process_sha256", "network_sha256", "revoked"}
                     and (p["case"], p["phase"], p["topology_sha256"], p["receiver_sha256"])
                     == (case, phase, topology_sha256, receiver_sha256)
                     and type(revoked) is bool and p["revoked"] is revoked
                     and _nonzero(topology_sha256, receiver_sha256, p["process_sha256"], p["network_sha256"]),
                     "H2_KERNEL_BOUNDARY_UNVERIFIED")
            return self._accept(body, seal)
        except _Held:
            self._terminal = True
            raise

    def prove_write_eof(self, packet, *, case, flow_sha256, frame, case_started_ns, now_ns):
        """Validate one flow before upstream. The independent stream pins both sockets."""
        try:
            body, seal = self._read(packet, "WRITE_EOF", now_ns)
            p = body["payload"]
            _require(self._sequence > 0 and p.keys() == {
                "case", "flow_sha256", "frame_sha256", "bytes", "last_payload_ns", "recv_eof_ns", "fin_confirmed_ns",
                "write_close_mode", "transport_ack", "peer_state_at_eof",
            } and type(case) is str and case and _nonzero(flow_sha256)
                     and p["write_close_mode"] == self._mode
                     and uint(p["peer_state_at_eof"], 4, 5)
                     and p["case"] == case and p["flow_sha256"] == flow_sha256
                     and flow_sha256 not in self._seen_flows
                     and type(frame) is bytes and 0 < len(frame) <= FRAME_LIMIT
                     and p["frame_sha256"] == sha256(frame).hexdigest()
                     and uint(p["bytes"], len(frame), len(frame))
                     and uint(case_started_ns, self._arm_observed_ns + 1, body["observed_ns"])
                     and uint(p["last_payload_ns"], case_started_ns, body["observed_ns"])
                     and uint(p["recv_eof_ns"], p["last_payload_ns"], body["observed_ns"])
                     and uint(p["fin_confirmed_ns"], p["recv_eof_ns"], body["observed_ns"]),
                     "H2_KERNEL_WRITE_EOF_UNVERIFIED")
            if self._mode == TRANSPORT:
                _verify_fin_ack(self._verifier, self._issuer, self._binding[0], p, p["recv_eof_ns"])
            else:
                _require(p["transport_ack"] is None, "H2_ENGINE_ORIGIN_UNVERIFIED")
            self._seen_flows.add(flow_sha256)
            return self._accept(body, seal)
        except _Held:
            self._terminal = True
            raise

    def prove_stop(self, packet, *, stop_ns, cleanup_deadline_ns, groups_sha256, protected_ports_sha256, now_ns):
        """Settle a revoked release and both independently drained owned process trees."""
        try:
            body, seal = self._read(packet, "STOP", now_ns)
            p = body["payload"]
            _require(self._sequence > 0 and p.keys() == {
                "stop_ns", "fenced_ns", "relay_closed_ns", "groups_empty_ns", "groups_sha256",
                "exits_sha256", "remaining_owned_tasks", "remaining_owned_listeners", "profile_gone",
                "protected_ports_sha256", "effects_after_fence",
            } and _nonzero(groups_sha256, protected_ports_sha256, p["exits_sha256"])
                     and p["groups_sha256"] == groups_sha256
                     and p["protected_ports_sha256"] == protected_ports_sha256
                     and uint(stop_ns, self._binding[3], body["observed_ns"])
                     and uint(p["stop_ns"], stop_ns, stop_ns)
                     and uint(p["fenced_ns"], stop_ns, body["observed_ns"])
                     and uint(p["relay_closed_ns"], p["fenced_ns"], body["observed_ns"])
                     and uint(p["groups_empty_ns"], p["relay_closed_ns"], body["observed_ns"])
                     and uint(cleanup_deadline_ns, 1)
                     and uint(now_ns, body["observed_ns"], cleanup_deadline_ns - 1)
                     and uint(p["remaining_owned_tasks"], 0, 0) and uint(p["remaining_owned_listeners"], 0, 0)
                     and uint(p["effects_after_fence"], 0, 0) and p["profile_gone"] is True,
                     "H2_KERNEL_STOP_UNVERIFIED")
            return self._accept(body, seal)
        finally:
            self._terminal = True
