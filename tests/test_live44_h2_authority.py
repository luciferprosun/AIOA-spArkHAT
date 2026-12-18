"""Non-LIVE tests. No host configuration, site, browser, TCP or production authority."""
from contextlib import ExitStack
import ctypes
from dataclasses import asdict, replace
import json
import os
import unittest
from unittest.mock import Mock, patch

import test_live44_h2_host as fixtures
import test_live44_h2_native_evidence as signed
from runtime.browser_agent.sparkhat_browser import (
    _h2_authority as auth, _h2_host as host, _h2_issuer as issuer, _h2_native_evidence as proofs,
)
from runtime.browser_agent.sparkhat_browser._h2_http import _Held
from runtime.core_admission import Capability
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.launch_channel import ControlLink, new_pair
from runtime.host_authority_platform.wire import digest


class AuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signed.NativeEvidenceTests.setUpClass()
        cls.addClassCleanup(signed.NativeEvidenceTests.doClassCleanups)

    def setUp(self):
        fixture = signed.NativeEvidenceTests(methodName="runTest")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f = fixture
        self.value = fixture.readback
        self.offer = fixture.offer
        self.keys = fixture.keys

    def test_strict_readback_no_coercion_or_field_injection(self):
        row = json.loads(host._json_bytes(asdict(self.value)))
        self.assertEqual(auth._readback(row), self.value)
        for key, wrong in (("uses", True), ("uses", "1"), ("new_field", True)):
            with self.assertRaises(_Held):
                auth._readback(dict(row, approval={**row["approval"], key: wrong}))
        with self.assertRaises(_Held):
            auth._readback(dict(row, layout=dict(row["layout"], center="/root/../tmp")))

    def test_no_protected_supervisor_no_authority(self):
        with patch.object(auth, "_root_json", side_effect=FileNotFoundError), ExitStack() as stack:
            with self.assertRaisesRegex(_Held, "OWNER_HOST_ENTRY_UNAVAILABLE"):
                host._native_authority(stack)
        with self.assertRaisesRegex(_Held, "OBSERVATION_UNAVAILABLE"):
            host._require_effect_boundary(self.value)

    def test_enrollment_rejects_duplicate_roles_and_user(self):
        keys = asdict(self.keys)
        del keys["enrollment_sha256"]
        enrollment = dict(schema="aioa.live44.h2.enrollment.v1", keys=keys, operator_uid=1000,
                          operator_gid=1000, core_uid=1001, observer_uid=1002, owner_sha256=digest("owner"),
                          sol_sha256=digest("SOL"), muse_sha256=digest("MUSE"), policy_sha256=digest("policy"),
                          host_sha256=digest("host"), libcrypto_sha256=digest("crypto"),
                          assessor_public_key=digest("assessor"), pam_public_key=digest("pam"))
        self.assertEqual(auth._check_enrollment(enrollment).enrollment_sha256, digest(enrollment))
        for change in (dict(core_uid=1000), dict(observer_uid=1001), dict(pam_public_key=self.keys.owner_platform),
                       dict(assessor_public_key=self.keys.kernel_witness), dict(operator_uid=0)):
            with self.assertRaises(_Held):
                auth._check_enrollment({**enrollment, **change})

    def test_one_exact_pam_completion_same_boot_process_session_and_identity(self):
        f = self.f
        ex = self.value.execution
        # A fourth disposable role, distinct from platform, issuer and witness.
        key = f.keys_directory / "test-pam.pem"
        signed._openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        public = signed._openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:].hex()
        f.private_keys["pam"] = key
        enrollment = dict(pam_public_key=public, operator_uid=ex.host.uid, operator_gid=ex.host.gid,
                          owner_sha256=ex.owner_sha256, host_sha256=ex.host.host_sha256,
                          policy_sha256=ex.host.policy_sha256)
        subject = {"pid": ex.pid, "uid": ex.host.uid, "gid": ex.host.gid, "start_ticks": ex.start_ticks,
                   "boot": ex.host.boot_id, "owner_sha256": ex.owner_sha256, "session_sha256": ex.session_sha256}
        body = dict(schema=auth._PAM, action=auth._ACTION, subject=subject, offer_sha256=f.offer.digest(),
                    polkit_cookie_sha256=digest("cookie"), challenge_sha256=f.offer.challenge_sha256,
                    policy_sha256=ex.host.policy_sha256, pam_service="polkit-1", identity_uid=ex.host.uid,
                    authenticated_ns=f.owner_body["authenticated_ns"], authentication="fresh_auth_self",
                    cached=False, fallback_admin=False, active=True, local=True)
        def verify(change, role="pam"):
            pam, seal = f._sign(role, {**body, **change})
            owner, receipt = f._sign("platform", dict(f.owner_body, platform_receipt_sha256=seal))
            value = replace(self.value, approval=replace(self.value.approval, receipt_sha256=receipt))
            auth._verify_pam(f.verifier, enrollment, f.offer, value, json.loads(pam), owner, self.keys, f.now)
        verify({})
        for change in (dict(identity_uid=0), dict(active=False), dict(local=False), dict(cached=True),
                       dict(fallback_admin=True), dict(action="other"), dict(challenge_sha256=digest("stale")),
                       dict(subject=dict(subject, pid=999)), dict(authenticated_ns=f.now + 1),
                       dict(subject=dict(subject, session_sha256=digest("other session")))):
            with self.assertRaises(_Held):
                verify(change)
        with self.assertRaises(_Held):
            verify({}, "platform")

    def endpoint(self, *, real_clock=False):
        f = self.f
        core, ledger, governor = f._protected_test_store()
        service = issuer._GuardianH2Issuer(governor, ledger, f._role_signer("guardian", proofs._ISSUER))
        packet, seal = f._sign("platform", f.owner_body)
        fixture = fixtures.HostBindingTests(methodName="runTest")
        fixture.readback = self.value
        token = replace(fixture._entry(), approval_sha256=seal, write_close_mode=self.offer.write_close_mode)
        self.authorization = token
        endpoint = auth._CoreEndpoint(
            service, self.offer, f.warrant, packet, token,
            reader=core.local_operator(Capability.READ), approver=core.local_operator(Capability.OWNER_APPROVAL),
            committer=core.local_operator(Capability.COMMIT))
        if not real_clock:
            self.enterContext(patch.object(issuer.time, "monotonic_ns", return_value=f.now))
        self.enterContext(patch.object(issuer, "boot_id", return_value=f.offer.boot))
        return endpoint

    def request(self, number, payload=None):
        return dict(nonce=digest(number), offer_sha256=self.offer.digest(), payload=payload or {},
                    deadline_ns=self.offer.expires_ns)

    def test_one_real_guardian_consumption_replay_stop_and_lease(self):
        e = self.endpoint()
        req = self.request(1)
        ready = e._request("h-two-state", req)
        self.assertEqual(auth._verify_state(self.f.verifier, self.keys.guardian_issuer, auth._CORE, ready,
                         digest(["h-two-state", req]), self.offer, "READY", self.f.now),
                         self.f.warrant.digest().removeprefix("sha256:"))
        with self.assertRaises(_Held):
            e._request("h-two-state", req)
        with self.assertRaises(_Held):
            auth._verify_state(self.f.verifier, self.keys.guardian_issuer, auth._CORE, ready, digest("stale"),
                               self.offer, "READY", self.f.now)
        claim = dict(grant_sha256=e.grant_sha256, started_ns=self.f.now)
        packet = e._request("h-two-claim", self.request(2, claim))
        state = e._request("h-two-state", self.request(3))
        self.assertEqual(state["body"]["binding_sha256"], digest(packet))
        self.assertEqual(state["body"]["state"], "ACTIVE")
        with self.assertRaises(_Held):
            e._request("h-two-claim", self.request(4, claim))
        governor = e.issuer._governor
        governor.set_kill(governor.core.local_operator(Capability.MANAGE), True)
        with self.assertRaisesRegex(_Held, "STOPPED"):
            e._request("h-two-state", self.request(5))

    def test_claim_ack_loss_is_terminal(self):
        e = self.endpoint()
        authority = object.__new__(auth._InstalledAuthority)
        authority.lock = auth.threading.RLock()
        authority.stop = auth._SessionStop(auth.threading.Event())
        authority.attempted, authority.boundary = False, digest("observer")
        authority.offer = self.offer
        authority._active = lambda: None
        class LostAck:
            def request(self, op, offer, payload, deadline):
                e._request(op, dict(nonce=digest("consume"), offer_sha256=offer.digest(), payload=payload,
                                    deadline_ns=deadline))
                raise TimeoutError
        authority.core = LostAck()
        with self.assertRaisesRegex(_Held, "CLAIM_UNKNOWN"):
            authority.consume(e.grant_sha256, self.f.now)
        self.assertTrue(e.issuer._ledger.inspect(e.reader, e.warrant))
        with self.assertRaises(_Held):
            authority.consume(e.grant_sha256, self.f.now)
        self.assertTrue(authority.attempted)

    def test_session_stop_survives_open_and_blocks_all_next_operations(self):
        source = auth.threading.Event()
        with patch.object(auth, "_Link") as link:
            opening = auth._OperatorOpening({}, 1000, None, source)
        link.return_value.link.watch_stop.assert_called_once_with(opening.stop)
        authority = object.__new__(auth._InstalledAuthority)
        authority.lock, authority.stop = auth.threading.RLock(), opening.stop
        authority.offer = replace(self.offer, expires_ns=auth.time.monotonic_ns()+10*auth.SECOND)
        authority.attempted, authority.boundary = False, digest("ready")
        authority.core, authority.observer = Mock(), Mock()
        source.set()
        for operation in (authority.prepare, authority.read,
                          lambda: authority.consume(digest("slot"), auth.time.monotonic_ns())):
            with self.assertRaisesRegex(_Held, "SESSION_STOPPED"):
                operation()
            source.clear()  # Never allow recovery from a STOP already observed.
        self.assertFalse(authority.attempted)
        authority.core.request.assert_not_called()
        authority.observer.request.assert_not_called()

    def test_shorter_recheck_bounds_contended_lock_before_any_send(self):
        channel = object.__new__(auth._Link)
        channel.link, channel.lock = Mock(), auth.threading.Lock()
        channel.link._stop = None
        now = auth.time.monotonic_ns()
        with channel.lock, auth._rechecking(now+20_000_000):
            with self.assertRaisesRegex(_Held, "NATIVE_DEADLINE"):
                channel.request("h-two-state", self.offer, {}, now+10*auth.SECOND)
        channel.link.send.assert_not_called()
        self.assertLess(auth.time.monotonic_ns()-now, auth.SECOND)

    def test_real_open_then_stop_interrupts_stalled_peer_without_a_second_frame(self):
        from runtime.host_authority_platform import launch_channel
        with ExitStack() as stack:
            left, right = new_pair()
            stack.enter_context(left)
            stack.enter_context(right)
            pidfd = ctypes.CDLL(None).pidfd_open(os.getpid(), 0)
            self.assertGreater(pidfd, 2)
            stack.callback(os.close, pidfd)
            peer = (os.getpid(), os.getuid(), os.getgid())
            remote = ControlLink(left, peer, pidfd)
            meta = os.fstat(right.fileno())
            spec = dict(pid=peer[0], uid=peer[1], gid=peer[2], pidfd=pidfd, socket_fd=right.detach(),
                        device=meta.st_dev, inode=meta.st_ino)
            source = auth.threading.Event()
            opening = auth._OperatorOpening(spec, peer[1], stack, source)
            offer = replace(self.offer, expires_ns=auth.time.monotonic_ns()+10*auth.SECOND)
            remote.send("h-two-open", {"offer": offer.digest()}, auth.boottime_ns()+auth.SECOND)
            channel = opening.take(spec, peer[1], offer)
            poll = launch_channel.wait_fd
            def stop_while_waiting(*args):
                source.set()
                poll(*args)
            with patch.object(launch_channel, "wait_fd", side_effect=stop_while_waiting) as wait:
                with self.assertRaisesRegex(PlatformHeld, "HOST_CONTROL_STOPPED"):
                    channel.link.receive(auth._live_deadline(offer.expires_ns))
            wait.assert_called_once()
            source.clear()
            with self.assertRaisesRegex(PlatformHeld, "HOST_CONTROL_STOPPED"):
                channel.check(offer.expires_ns)
            with self.assertRaises(BlockingIOError):
                left.recv(1)

    def test_autobind_never_accepts_an_unrelated_return_address(self):
        link = object.__new__(ControlLink)
        link.sock, link._autobound_peer = Mock(), None
        link.sock.getpeername.return_value = ""
        self.assertTrue(link._sender(None))
        for address in ("/tmp/test", b"\0abcde", b"\0abcdef", b"\0zzzzz"):
            self.assertFalse(link._sender(address))
        link.sock.getpeername.return_value = b"\0abcde"
        self.assertTrue(link._sender(b"\0abcde"))
        link.sock.getpeername.return_value = b"\0abcdf"
        self.assertFalse(link._sender(b"\0abcdf"))
        link.sock.getpeername.return_value = ""
        self.assertFalse(link._sender(None))

    def test_short_request_deadline_still_bounds_reply(self):
        cutoff = self.f.now + 10
        with patch.object(auth.time, "monotonic_ns", return_value=self.f.now) as clock, \
                patch.object(auth, "boottime_ns", return_value=5000), auth._rechecking(cutoff):
            self.assertEqual(auth._live_deadline(self.offer.expires_ns), 5010)
            clock.return_value = cutoff
            with self.assertRaisesRegex(_Held, "H2_NATIVE_DEADLINE"):
                auth._live_deadline(self.offer.expires_ns)

    def test_role_link_real_credentials_no_listener(self):
        # CLOCK_BOOTTIME is real. Bind the socket budget into the offer, warrant and request.
        approval = replace(self.value.approval, expires_ns=self.f.now + auth.SECOND)
        self.value = replace(self.value, approval=approval)
        self.f._bind_offer(self.value)
        self.offer = self.f.offer
        e = self.endpoint()
        with ExitStack() as stack:
            left, right = new_pair()
            stack.enter_context(left)
            stack.enter_context(right)
            pidfd = ctypes.CDLL(None).pidfd_open(os.getpid(), 0)  # Linux, also on the local 3.11 build.
            self.assertGreater(pidfd, 2)
            stack.callback(os.close, pidfd)
            peer = (os.getpid(), os.getuid(), os.getgid())
            sender = ControlLink(left, peer, pidfd)
            receiver = ControlLink(right, peer, pidfd)
            bad = ControlLink(right, (os.getpid()+10, peer[1], peer[2]), pidfd)
            req = self.request(1)
            self.assertEqual(req["deadline_ns"], self.f.now + auth.SECOND)
            self.assertEqual(e.until, req["deadline_ns"])
            deadline = auth.boottime_ns() + auth.SECOND
            sender.send("h-two-state", req, deadline)
            e.serve_one(receiver)
            _, row, _ = sender.receive(deadline, kind="h-two-reply")
            self.assertEqual(row["request_sha256"], digest(["h-two-state", req]))
            self.assertEqual(row["payload"]["body"]["state"], "READY")
            read_fd, write_fd = os.pipe()
            stack.callback(os.close, read_fd)
            stack.callback(os.close, write_fd)
            sender.send("h-two-fd", req, deadline, rights=(read_fd,))
            _, _, (received,) = receiver.receive(deadline, kind="h-two-fd", count=1)
            stack.callback(os.close, received)
            self.assertFalse(os.get_inheritable(received))
            self.assertEqual(os.fstat(read_fd), os.fstat(received))
            with self.assertRaises(PlatformHeld):
                bad._check(deadline)
