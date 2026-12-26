"""Offline contract checks. The disposable keys do not belong to a host enrollment."""
import ctypes
from dataclasses import replace
from decimal import Decimal
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from lab_archaioa import test_warrant
import test_live44_h2_host
from lab.archaioa.authority import Money, RiskLevel
from runtime.browser_agent.sparkhat_browser import _h2_host as host, _h2_issuer as issuer, _h2_native_evidence as native
from runtime.browser_agent.sparkhat_browser._h2_http import _Held
from runtime.core_admission import (
    AdmissionError, Capability, CoreAdmission, DeploymentStoreBinding, DeploymentStoreMode,
    LocalOwnerAssignment, OwnerScope,
)
from runtime.host_authority_platform.authentication import LIBCRYPTO, SignatureVerifier
from runtime.host_authority_platform.wire import canonical_bytes, digest
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.errors import CommitOutcomeUnknown
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, TransactionContext, TransactionRunner
from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits
from runtime.mission.warrant import CoreWarrantLedger, WarrantError, approval_digest
from runtime.red_hat.native_stop_gate import NativeStopCasGate, bind_transaction_runner


_OPENSSL = "/usr/bin/openssl"


def _openssl(*args):
    return subprocess.run((_OPENSSL, *args), check=True, capture_output=True, timeout=10).stdout


class NativeEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys_directory = Path(cls.enterClassContext(TemporaryDirectory(prefix="live44-h2-not-live-keys-")))
        cls.private_keys = {}
        public_keys = []
        for role in ("platform", "guardian", "kernel"):
            path = cls.keys_directory / (role + ".pem")
            _openssl("genpkey", "-algorithm", "ED25519", "-out", path)
            cls.private_keys[role] = path
            spki = _openssl("pkey", "-in", path, "-pubout", "-outform", "DER")
            if len(spki) != 44 or spki[:12] != bytes.fromhex("302a300506032b6570032100"):
                raise AssertionError("Expected raw Ed25519 SubjectPublicKeyInfo")
            public_keys.append(spki[-32:].hex())
        cls.keys = native._EnrolledKeys(digest("offline enrollment"), *public_keys)
        # The sandbox maps root ownership to nobody. Match the bytes of the actual
        # verifier library while leaving production enrollment unopened.
        with patch("runtime.host_authority_platform.supervisor._root_bytes", return_value=LIBCRYPTO.read_bytes()):
            cls.verifier = SignatureVerifier({"libcrypto_sha256": sha256(LIBCRYPTO.read_bytes()).hexdigest()})

    def setUp(self):
        fixture = test_live44_h2_host.HostBindingTests(methodName="runTest")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self._bind_offer(fixture.readback)

    def _bind_offer(self, readback):
        self.readback = readback
        self.offer = native._Offer.from_readback(self.readback, self.keys, digest("qualification"),
                                                digest("challenge"), 1)
        self.now = self.offer.issued_ns + 15
        self.owner = OwnerScope("offline-tenant", "owner", "space", "slot")
        template = test_warrant.WarrantTests().fixture()
        scope_digest = canonical_sha256(self.owner)
        target = "sha256:" + self.offer.execution_sha256
        authority = replace(template.authority_scope, owner_scope=scope_digest, task_scope=host._SCOPE,
                            target_scope=target, operation_classes=(host._SCOPE,), risk_ceiling=RiskLevel.LOW,
                            monetary_ceiling=Money(Decimal(0), "USD"))
        warrant = replace(template, task_id=host._SCOPE, operation_class=host._SCOPE, owner_scope=scope_digest,
                          operation_hash="sha256:" + self.offer.digest(), target_fingerprint=target,
                          expected_target_revision=self.offer.head, lease_epoch=self.offer.policy_epoch,
                          authority_scope=authority, money_reservation_id="NONE", risk_reservation_id="NONE",
                          nonce=self.offer.attempt)
        self.warrant = replace(warrant, approval_digest=approval_digest(warrant))
        self.owner_body = {"schema": native._OWNER, "offer_sha256": self.offer.digest(),
                           "authentication": "fresh_auth_self", "platform_receipt_sha256": digest("AUTH_SELF"),
                           "authenticated_ns": self.offer.issued_ns + 1, "cached": False, "fallback_admin": False}
        self.grant = digest("kernel stream grant fixture")
        self.setup = digest("kernel image, group pins and baselines")
        self.effects_started = 103

    def _sign(self, role, body):
        with TemporaryDirectory(dir=self.keys_directory) as work:
            data = Path(work) / "message"
            data.write_bytes(canonical_bytes([body["schema"], body]))
            signature = _openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.private_keys[role], "-in", data)
        envelope = {"body": body, "signature": signature.hex()}
        return canonical_bytes(envelope), digest(envelope)

    def _claim_packets(self, receipt=None, *, owner_changes=None, issuer_changes=None):
        if receipt is None:
            receipt = {"kind": "WARRANT_CONSUMPTION_ONLY", "warrant_digest": self.warrant.digest(),
                       "grants_replay": False, "effect_verified": False}
        owner, owner_sha = self._sign("platform", {**self.owner_body, **(owner_changes or {})})
        body = {"schema": native._ISSUER, "offer_sha256": self.offer.digest(), "owner_receipt_sha256": owner_sha,
                "pep_decision_sha256": digest("exact protected PEP decision"), "warrant_receipt": receipt,
                "requested_ns": self.offer.issued_ns + 2, "consumed_ns": self.offer.issued_ns + 3}
        issuer, issuer_sha = self._sign("guardian", {**body, **(issuer_changes or {})})
        return owner, issuer, issuer_sha

    def _verify_claim(self, packets, *, offer=None, warrant=None, now=None):
        return native._verify_claim(self.verifier, self.keys, offer or self.offer, warrant or self.warrant,
                                    *packets[:2], self.now if now is None else now)

    def _protected_test_store(self):
        path = Path(self.enterContext(TemporaryDirectory(prefix="live44-h2-not-live-ledger-")))
        stop_path = self.enterContext(TemporaryDirectory(prefix="live44-h2-not-live-stop-"))
        gate = NativeStopCasGate(stop_path)
        self.addCleanup(gate.close)
        info = path.stat()
        store = DeploymentStoreBinding(self.owner, "h2-offline-test", "1" * 32, str(path),
                                       (info.st_dev, info.st_ino), DeploymentStoreMode.NEW_ONLY)
        core = CoreAdmission(LocalOwnerAssignment(self.owner, frozenset(Capability), frozenset({"guardian"}),
                                                 frozenset({"fixture/offline"}), operator_approved=True,
                                                 deployment_store=store), clock=lambda: self.warrant.issued_at)
        self.addCleanup(core.close)
        factory = LocalCoreRecordFactory.for_deployment(core, core.local_operator(Capability.MANAGE))
        runner = TransactionRunner(core, factory)
        self.addCleanup(runner.close)
        bind_transaction_runner(runner, gate)
        limits = Limits(0, 10)
        policy = GovernorPolicy(self.owner, store.deployment, limits, limits, limits)
        governor = CoreDualGovernor(core, runner, policy, clock=lambda: 1)
        ledger = CoreWarrantLedger(core, runner, self.owner, clock=lambda: self.warrant.issued_at)
        factory.bind_guardian(runner, governor, ledger)
        self.assertEqual(governor.start_epoch(core.local_operator(Capability.MANAGE)), 1)
        return core, ledger, governor

    def test_exact_native_receipts_bind_real_guardian_consumption_and_deny_replay(self):
        core, ledger, _ = self._protected_test_store()
        commit, read = core.local_operator(Capability.COMMIT), core.local_operator(Capability.READ)
        with self.assertRaises(WarrantError):
            ledger.consume(commit, self.warrant)
        with self.assertRaises(AdmissionError):
            ledger.approve(core.critic_candidate(), self.warrant)
        ledger.approve(core.local_operator(Capability.OWNER_APPROVAL), self.warrant)
        with ledger.runner.execution_gate.hold():
            ledger.runner.run(TransactionContext(read, Capability.READ),
                              lambda tx: ledger.require_active_in_transaction(tx, self.warrant))
            consumed = ledger.consume(commit, self.warrant)
        self.assertEqual(consumed, ledger.inspect(read, self.warrant))
        self.assertFalse(consumed["grants_replay"])
        packets = self._claim_packets(consumed)
        self.assertEqual(self._verify_claim(packets), packets[2])
        with self.assertRaisesRegex(WarrantError, "WARRANT_ALREADY_CONSUMED"):
            ledger.consume(commit, self.warrant)

    def test_guardian_revocation_precedes_consumption(self):
        core, ledger, _ = self._protected_test_store()
        owner = core.local_operator(Capability.OWNER_APPROVAL)
        ledger.approve(owner, self.warrant)
        ledger.revoke(owner, self.warrant)
        read = core.local_operator(Capability.READ)
        with self.assertRaisesRegex(WarrantError, "WARRANT_REVOKED"):
            ledger.runner.run(TransactionContext(read, Capability.READ),
                              lambda tx: ledger.require_active_in_transaction(tx, self.warrant))
        with self.assertRaisesRegex(WarrantError, "WARRANT_REVOKED"):
            ledger.consume(core.local_operator(Capability.COMMIT), self.warrant)

    def _role_signer(self, role, domain, *, sealed=True):
        private_der = _openssl("pkey", "-in", self.private_keys[role], "-outform", "DER")
        self.assertEqual(private_der[:16], bytes.fromhex("302e020100300506032b657004220420"))
        # Linux MFD_CLOEXEC | MFD_ALLOW_SEALING, used on both Python builds.
        fd = ctypes.CDLL(None, use_errno=True).memfd_create(b"h2-not-live-test-credential", 3)
        self.assertGreater(fd, 2)
        try:
            os.write(fd, private_der[-32:])
            if sealed:
                fcntl.fcntl(fd, 1033, issuer._IMMUTABLE)  # Linux F_ADD_SEALS.
            signer = issuer._RoleSigner(self.verifier, self.keys, domain, fd)
        finally:
            os.close(fd)
        self.addCleanup(signer.close)
        return signer

    def test_protected_issuer_performs_single_real_ledger_claim_and_stops_at_kill(self):
        core, ledger, governor = self._protected_test_store()
        service = issuer._GuardianH2Issuer(governor, ledger, self._role_signer("guardian", native._ISSUER))
        reader, owner, committer = (core.local_operator(purpose) for purpose in (
            Capability.READ, Capability.OWNER_APPROVAL, Capability.COMMIT,
        ))
        kwargs = {"reader": reader, "approver": owner, "committer": committer}
        owner_packet, _, _ = self._claim_packets()
        with patch.object(issuer.time, "monotonic_ns", return_value=self.now), patch.object(
            issuer, "boot_id", return_value=self.offer.boot,
        ):
            packet = service.claim(self.offer, self.warrant, owner_packet, **kwargs)
            expected = self._verify_claim((owner_packet, packet))
            self.assertEqual(service.check_active(self.offer, self.warrant, owner_packet, packet, reader), expected)
            self.assertTrue(ledger.inspect(reader, self.warrant))
            with self.assertRaisesRegex(WarrantError, "NONCE_ALREADY_REGISTERED"):
                service.claim(self.offer, self.warrant, owner_packet, **kwargs)
            governor.set_kill(core.local_operator(Capability.MANAGE), True)
            with self.assertRaisesRegex(_Held, "PEP_STOPPED"):
                service.check_active(self.offer, self.warrant, owner_packet, packet, reader)

    def test_unenrolled_or_mutable_issuer_key_is_refused(self):
        with self.assertRaisesRegex(_Held, "KEY_NOT_ENROLLED"):
            self._role_signer("platform", native._ISSUER)
        with self.assertRaisesRegex(_Held, "CREDENTIAL_UNPROTECTED"):
            self._role_signer("guardian", native._ISSUER, sealed=False)

    def test_issuer_does_not_sign_or_retry_on_unknown_consumption_ack(self):
        core, ledger, governor = self._protected_test_store()
        service = issuer._GuardianH2Issuer(governor, ledger, self._role_signer("guardian", native._ISSUER))
        reader, owner, committer = (core.local_operator(purpose) for purpose in (
            Capability.READ, Capability.OWNER_APPROVAL, Capability.COMMIT,
        ))
        kwargs = {"reader": reader, "approver": owner, "committer": committer}
        owner_packet, _, _ = self._claim_packets()
        consume = ledger.consume

        def lose_ack(principal, warrant):
            consume(principal, warrant)
            raise CommitOutcomeUnknown()

        with patch.object(issuer.time, "monotonic_ns", return_value=self.now), patch.object(
            issuer, "boot_id", return_value=self.offer.boot,
        ):
            with patch.object(ledger, "consume", side_effect=lose_ack):
                with self.assertRaisesRegex(_Held, "GUARDIAN_CLAIM_UNKNOWN"):
                    service.claim(self.offer, self.warrant, owner_packet, **kwargs)
            self.assertTrue(ledger.inspect(reader, self.warrant))
            with self.assertRaisesRegex(WarrantError, "NONCE_ALREADY_REGISTERED"):
                service.claim(self.offer, self.warrant, owner_packet, **kwargs)

    def test_source_boot_attempt_enrollment_or_exact_review_cannot_drift(self):
        packets = self._claim_packets()
        for field, altered in (
            ("boot", "11cdef00-abcd-0123-fedc-765432100000"),
            ("head", "e" * 40), ("tree", "f" * 40), ("attempt", "f" * 32),
            ("execution_sha256", digest("changed FD")), ("qualification_sha256", digest("changed card")),
            ("h1_adoption_sha256", digest("changed H1")), ("enrollment_sha256", digest("other enrollment")),
            ("layout_sha256", digest("changed slot")), ("challenge_sha256", digest("different challenge")),
            ("policy_epoch", 2),
        ):
            with self.subTest(field=field), self.assertRaises(_Held):
                self._verify_claim(packets, offer=replace(self.offer, **{field: altered}))
        with self.assertRaisesRegex(_Held, "INACTIVE"):
            self._verify_claim(packets, now=self.offer.expires_ns)

    def test_cached_other_owner_or_claim_without_pep_is_held_even_if_signed(self):
        for change in ({"cached": True}, {"fallback_admin": True}, {"authenticated_ns": self.now + 1},
                       {"authentication": "chat_accept"}, {"platform_receipt_sha256": native._ZERO}):
            with self.subTest(change=change), self.assertRaisesRegex(_Held, "OWNER_OR_PEP"):
                self._verify_claim(self._claim_packets(owner_changes=change))
        for change in ({"pep_decision_sha256": native._ZERO}, {"owner_receipt_sha256": digest("other")},
                       {"consumed_ns": self.offer.issued_ns}, {"requested_ns": self.now + 1}):
            with self.subTest(change=change), self.assertRaisesRegex(_Held, "OWNER_OR_PEP"):
                self._verify_claim(self._claim_packets(issuer_changes=change))
        for receipt in ({}, {"kind": "WARRANT_CONSUMPTION_ONLY", "warrant_digest": self.warrant.digest(),
                             "grants_replay": 0, "effect_verified": False}):
            with self.subTest(receipt=receipt), self.assertRaisesRegex(_Held, "CONSUMPTION_UNVERIFIED"):
                self._verify_claim(self._claim_packets(receipt))

    def test_independent_keys_domain_signature_and_canonical_bytes(self):
        with self.assertRaisesRegex(_Held, "ROLES_NOT_INDEPENDENT"):
            replace(self.keys, guardian_issuer=self.keys.owner_platform)
        owner, issuer, _ = self._claim_packets()
        body = json.loads(issuer)["body"]
        forged, _ = self._sign("platform", body)
        crossed, _ = self._sign("guardian", {**body, "schema": native._KERNEL})
        signature = json.loads(issuer)
        signature["body"]["consumed_ns"] += 1
        for packet in (forged, crossed, canonical_bytes(signature), issuer + b"\n",
                       issuer.replace(b'"body":', b'"body":{},"body":', 1)):
            with self.subTest(packet=len(packet)), self.assertRaises(_Held):
                self._verify_claim((owner, packet))

    def _event(self, kind, ordinal, prev_seal, stamp_ns, payload, **changes):
        return self._sign("kernel", {
            "schema": native._KERNEL, "grant_sha256": self.grant, "boot": self.offer.boot,
            "setup_sha256": self.setup, "armed_ns": 100, "kind": kind, "sequence": ordinal,
            "previous_sha256": prev_seal, "observed_ns": stamp_ns, "lost": 0, "forbidden_packets": 0,
            "payload": payload, **changes,
        })

    def _armed(self):
        stream = native._KernelEvidence(self.verifier, self.keys, self.grant, self.offer.boot, self.setup, 100)
        packet, seal = self._event("ARM", 1, native._ZERO, 101, {})
        self.assertEqual(stream.arm(packet, 102), seal)
        return stream, seal

    def _boundary(self, stream, previous, **changes):
        kwargs = {"case": "one-get", "phase": "before-transmit", "topology_sha256": digest("topology"),
                  "receiver_sha256": digest("receiver"), "revoked": False}
        body = {**kwargs, "process_sha256": digest("all tasks"), "network_sha256": digest("all packets")}
        packet, seal = self._event("BOUNDARY", 2, previous, 111, body, **changes)
        self.assertEqual(stream.prove_boundary(packet, **kwargs, effects_started_ns=self.effects_started,
                                               now_ns=112), seal)
        return seal

    def _eof_args(self):
        frame = b"GET http://fixture.invalid/live44/h2/allowed HTTP/1.1\r\n\r\n"
        kwargs = {"case": "one-get", "flow_sha256": digest("pinned pair of socket cookies"),
                  "frame": frame, "case_started_ns": 108, "now_ns": 121}
        body = {"case": kwargs["case"], "flow_sha256": kwargs["flow_sha256"], "bytes": len(frame),
                "frame_sha256": sha256(frame).hexdigest(), "last_payload_ns": 112, "recv_eof_ns": 114,
                "fin_confirmed_ns": 115, "write_close_mode": native.ENGINE, "transport_ack": None,
                "peer_state_at_eof": 5}
        return kwargs, body

    def _stop_args(self):
        kwargs = {"stop_ns": 125, "cleanup_deadline_ns": 200, "groups_sha256": digest("pinned cgroups"),
                  "protected_ports_sha256": digest("ports baseline"), "now_ns": 140}
        body = {"stop_ns": 125, "fenced_ns": 126, "relay_closed_ns": 127, "groups_empty_ns": 131,
                "groups_sha256": kwargs["groups_sha256"], "exits_sha256": digest("authenticated pidfd exit"),
                "remaining_owned_tasks": 0, "remaining_owned_listeners": 0, "effects_after_fence": 0,
                "profile_gone": True, "protected_ports_sha256": kwargs["protected_ports_sha256"]}
        return kwargs, body

    def test_signed_continuity_exact_eof_and_stop_settle_in_order(self):
        stream, arm = self._armed()
        boundary = self._boundary(stream, arm)
        kwargs, eof = self._eof_args()
        packet, seal = self._event("WRITE_EOF", 3, boundary, 120, eof)
        self.assertEqual(stream.prove_write_eof(packet, **kwargs), seal)
        cleanup, stop = self._stop_args()
        packet, stop_seal = self._event("STOP", 4, seal, 139, stop)
        self.assertEqual(stream.prove_stop(packet, **cleanup), stop_seal)
        with self.assertRaisesRegex(_Held, "TERMINAL"):
            stream.prove_stop(packet, **cleanup)

    def test_gap_loss_wrong_binding_or_foreign_packets_are_terminal(self):
        for drift in ({"sequence": 3}, {"lost": 1}, {"previous_sha256": digest("another event")},
                      {"forbidden_packets": 1}, {"grant_sha256": digest("another grant")},
                      {"boot": "11cdef00-abcd-0123-fedc-765432100000"}, {"setup_sha256": digest("other image")},
                      {"observed_ns": 100}):
            stream, arm = self._armed()
            with self.subTest(drift=drift), self.assertRaisesRegex(_Held, "CONTINUITY"):
                self._boundary(stream, arm, **drift)
            with self.assertRaisesRegex(_Held, "TERMINAL"):
                self._boundary(stream, arm)

    def test_wrong_bytes_flow_or_fin_order_do_not_prove_eof(self):
        for drift in ({"flow_sha256": digest("different socket")}, {"frame_sha256": digest("extra pipeline")},
                      {"bytes": 1}, {"recv_eof_ns": 111}, {"fin_confirmed_ns": 113}, {"rst": True}):
            stream, arm = self._armed()
            boundary = self._boundary(stream, arm)
            kwargs, payload = self._eof_args()
            packet, _ = self._event("WRITE_EOF", 3, boundary, 120, {**payload, **drift})
            with self.subTest(drift=drift), self.assertRaisesRegex(_Held, "WRITE_EOF_UNVERIFIED"):
                stream.prove_write_eof(packet, **kwargs)

    def test_eof_flow_cannot_be_used_twice_even_at_a_new_sequence(self):
        stream, arm = self._armed()
        boundary = self._boundary(stream, arm)
        kwargs, payload = self._eof_args()
        packet, first = self._event("WRITE_EOF", 3, boundary, 120, payload)
        self.assertEqual(stream.prove_write_eof(packet, **kwargs), first)
        packet, _ = self._event("WRITE_EOF", 4, first, 121, payload)
        with self.assertRaisesRegex(_Held, "WRITE_EOF_UNVERIFIED"):
            stream.prove_write_eof(packet, **kwargs)

    def test_stop_with_live_tasks_listeners_open_or_counters_moved_is_held(self):
        for drift in ({"remaining_owned_tasks": 1}, {"remaining_owned_listeners": 1},
                      {"protected_ports_sha256": digest("changed ports")}, {"groups_empty_ns": 126},
                      {"effects_after_fence": 1}, {"profile_gone": False}, {"exits_sha256": native._ZERO}):
            stream, arm = self._armed()
            boundary = self._boundary(stream, arm)
            kwargs, payload = self._stop_args()
            packet, _ = self._event("STOP", 3, boundary, 139, {**payload, **drift})
            with self.subTest(drift=drift), self.assertRaisesRegex(_Held, "STOP_UNVERIFIED"):
                stream.prove_stop(packet, **kwargs)

    def test_offline_material_cannot_open_either_installed_boundary(self):
        with self.assertRaisesRegex(_Held, "H2_REVIEWED_OWNER_HOST_ENTRY_UNAVAILABLE"):
            host._native_authority()
        with self.assertRaisesRegex(_Held, "H2_REVIEWED_EXECUTION_AND_OBSERVATION_UNAVAILABLE"):
            host._require_effect_boundary()
