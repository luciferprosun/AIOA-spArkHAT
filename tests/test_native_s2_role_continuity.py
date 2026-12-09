"""Offline checks for authenticated management admission and cold successor proof."""

import hashlib
import importlib.util
import socket
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from runtime.memory_patch.contracts.serialization import canonical_json_bytes
from runtime.mobile_gateway.wire import unbase64
from runtime.red_hat.authenticated_boundary import _seal
from runtime.red_hat.broker_protocol import digest
from runtime.red_hat.role_storage import PersistentVolume, RoleStorage
from runtime.red_hat.s2_admission import WriterAdmission
from runtime.red_hat.s2_continuity import ColdSuccession, boot_hash
from runtime.red_hat.s2_receipt import ManagementEvidence, SCHEMA
from runtime.red_hat.verifier import verify_cold_role
from runtime.red_hat.writer_lifecycle import COMPLETION_STAGE
from scripts.unification.native_s2 import domain, storage
from test_native_s1_lifecycle import role_start
from test_redhat_broker_protocol import NOW, fixture_enrollment


class NativeS2RoleTests(unittest.TestCase):
    def setUp(self):
        self.enrollment, self.broker = fixture_enrollment()
        _, self.management = fixture_enrollment()
        _, self.verifier = fixture_enrollment()
        self.spki = self.management.spki.encode("ascii")
        self.volume = PersistentVolume("a" * 64, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 1,
                                       hashlib.sha256(self.spki).hexdigest())
        self.original, self.binding = role_start(self.enrollment, persistent=self.volume)
        self.successor = replace(self.original, mount_namespace=90,
                                 persistent=replace(self.volume, generation=2))

    def test_writer_management_channel_is_pinned_before_sending(self):
        client, server = socket.socketpair()
        with client, server:
            with patch.object(RoleStorage, "require_role"):
                with self.assertRaisesRegex(ValueError, "WRITER_PINS"):
                    WriterAdmission(client, self.broker.spki.encode("ascii")).check(self.original, self.binding)
            server.setblocking(False)
            with self.assertRaises(BlockingIOError):
                server.recv(1)

    def test_writer_admission_uses_one_challenge_against_exact_generation(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            disk = root / "disk.raw"
            disk.write_bytes(bytes(4096))
            disk.chmod(0o600)
            volume = self.volume.volume_sha256
            storage.initialize(root, volume)
            token = storage.advance(root, volume, 0)
            with closing(storage.Export(root, token)), patch.object(RoleStorage, "require_role") as role:
                storage.arm(root, volume, 1, boot_hash(), self.original.digest, self.original.exact_ref,
                            digest(self.binding.to_wire()))
                client, relay = socket.socketpair()
                with client, relay, ThreadPoolExecutor(max_workers=1) as pool:
                    response = pool.submit(storage.serve_writer_readback, relay, root, self.management)
                    WriterAdmission(client, self.spki).check(self.original, self.binding)
                    response.result(timeout=3)
                role.assert_called_once_with("broker")

    def test_vm_plan_joins_readonly_xml_and_the_attached_generation(self):
        plan = domain.LaunchPlan.from_dict({
            "vm_uuid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "session": "e" * 32, "case": "C4b",
            "volume": {name: getattr(self.volume, name) for name in (
                "volume_sha256", "filesystem_uuid", "generation", "authority_spki_sha256")},
            "authority_spki": self.spki.decode("ascii"), "boot_sha256": "b" * 64,
            "source_sha": "d" * 40, "tree": "f" * 40,
        })
        with tempfile.TemporaryDirectory() as work, socket.socket(socket.AF_UNIX) as backend:
            root = Path(work)
            disk = root / "disk.raw"
            disk.write_bytes(bytes(4096))
            disk.chmod(0o600)
            volume = self.volume.volume_sha256
            storage.initialize(root, volume)
            token = storage.advance(root, volume, 0, cold_read=True)
            nbd = root / "nbd.sock"
            backend.bind(str(nbd))
            def xml(readonly):
                posture = "<readonly/>" if readonly else ""
                return (f'<domain><uuid>{plan.vm_uuid}</uuid><devices>'
                        f'<channel type="unix"><source mode="bind" path="{root / "control.sock"}"/>'
                        f'<target name="{domain.CHANNEL}"/></channel>'
                        f'<disk type="network" device="disk"><driver type="raw" cache="none"/>{posture}'
                        f'<source protocol="nbd" name="{token}"><host transport="unix" socket="{nbd}"/>'
                        '</source></disk></devices></domain>').encode()
            with closing(storage.Export(root, token)):
                raw = xml(True)
                with self.assertRaisesRegex(ValueError, "XML_DOCTYPE"):
                    domain.config_digest(b'<!DOCTYPE domain [<!ENTITY x "x">]>' + raw)
                self.assertEqual(root / "control.sock", domain.inspect_xml(
                    raw, plan, domain.config_digest(raw), root, nbd, root, cold_read=True))
                wrong = xml(False)
                with self.assertRaisesRegex(ValueError, "XML_CHANGED"):
                    domain.inspect_xml(wrong, plan, domain.config_digest(raw), root, nbd, root, cold_read=True)
                with self.assertRaisesRegex(ValueError, "DOMAIN_POSTURE"):
                    domain.inspect_xml(wrong, plan, domain.config_digest(wrong), root, nbd, root, cold_read=True)
                with self.assertRaisesRegex(ValueError, "DOMAIN_ATTACHMENT"):
                    domain.inspect_xml(wrong, plan, domain.config_digest(wrong), root, nbd, root, cold_read=False)

    def test_nbd_adapter_advertises_and_enforces_cold_read_only(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            disk = root / "disk.raw"
            disk.write_bytes(bytes(4096))
            disk.chmod(0o600)
            volume = self.volume.volume_sha256
            storage.initialize(root, volume)
            token = storage.advance(root, volume, 0, cold_read=True)
            errors = []
            nbdkit = SimpleNamespace(export_name=lambda: token, set_error=errors.append)
            path = Path(storage.__file__).with_name("nbd_export.py")
            spec = importlib.util.spec_from_file_location("test_native_s2_nbd_export", path)
            module = importlib.util.module_from_spec(spec)
            with patch.dict(sys.modules, {"nbdkit": nbdkit}):
                spec.loader.exec_module(module)
            module.config("root", str(root))
            module.config_complete()
            with closing(module.open(False)) as handle:
                self.assertFalse(module.can_write(handle))
                self.assertFalse(module.can_multi_conn(handle))
                with self.assertRaisesRegex(storage.Fenced, "S2_READ_ONLY"):
                    module.pwrite(handle, b"wrong", 0, 0)
                self.assertEqual(1, len(errors))
                self.assertEqual(bytes(4096), disk.read_bytes())

    def test_signed_cold_receipt_must_match_closure_and_current_epoch(self):
        completion, witness = b"completion fixture", b"witness fixture"
        completion_hash = hashlib.sha256(completion).hexdigest()
        closure = {"completion_sha256": completion_hash}
        request = self.binding.request
        stage = {"schema": COMPLETION_STAGE, "binding": digest(self.binding.to_wire()),
                 "completion_sha256": completion_hash}
        projected = {
            "start_sha256": request.start_digest, "intent_sha256": request.intent_digest,
            "reservation_sha256": request.reservation_digest, "original_policy_epoch": request.core_epoch,
            "volume_sha256": self.volume.volume_sha256,
            "predecessor_boot_sha256": hashlib.sha256(self.binding.boot_id.encode("ascii")).hexdigest(),
            "predecessor_generation": 1, "predecessor_spki_sha256": self.enrollment.executor.key_id,
            "witness_sha256": hashlib.sha256(witness).hexdigest(), "completion_sha256": completion_hash,
            "writer_closed_sha256": digest(closure), "current_boot_sha256": "b" * 64,
            "current_generation": 2, "current_policy_epoch": request.core_epoch + 1,
            "reader_identity_sha256": hashlib.sha256(unbase64(self.verifier.spki)).hexdigest(),
            "challenge": "c" * 64,
        }
        receipt = _seal(self.management, {**projected, "schema": SCHEMA,
                                         "authority": "EXCLUSIVE_READBACK_PREDECESSOR_FENCED",
                                         "issued_at": NOW - 1, "expires_at": NOW + 1})
        expected = canonical_json_bytes(projected)
        evidence = ManagementEvidence(expected, hashlib.sha256(expected).hexdigest(),
                                      canonical_json_bytes(receipt), self.spki, self.volume.authority_spki_sha256)
        succession = ColdSuccession(self.original, evidence, self.verifier.spki)
        stage_record = _seal(self.broker, stage)
        mod = "runtime.red_hat.s2_continuity"

        def evidence_bytes(_fd, name, _uid, **_kwargs):
            return completion if name.startswith("completion-") else witness

        with (
            patch(f"{mod}._closed_records", return_value=closure),
            patch(f"{mod}._read", return_value=stage_record) as read,
            patch(f"{mod}.read_record", side_effect=evidence_bytes),
            patch(f"{mod}.open_dir"),
            patch(f"{mod}.require_named_directory"),
            patch(f"{mod}.boot_hash", return_value=projected["current_boot_sha256"]),
            patch(f"{mod}.time.time", return_value=NOW),
            patch.object(RoleStorage, "require_role") as role,
            patch.object(RoleStorage, "require_anchor"),
            patch.object(RoleStorage, "require_evidence"),
        ):
            epoch = projected["current_policy_epoch"]
            receipt_hash, actual = succession.proof(-1, self.successor, self.binding, self.enrollment,
                                                    current_epoch=epoch)
            self.assertEqual(completion_hash, actual)
            role.assert_called_once_with("verifier")
            with patch("runtime.red_hat.verifier._verify") as observer:
                with self.assertRaisesRegex(ValueError, "CHALLENGE_RECEIPT"):
                    verify_cold_role(-1, self.binding, self.enrollment, self.successor, succession,
                                     current_epoch=epoch, expected_receipt="d" * 64, now=NOW)
                observer.assert_not_called()
                verify_cold_role(-1, self.binding, self.enrollment, self.successor, succession,
                                 current_epoch=epoch, expected_receipt=receipt_hash, now=NOW)
                self.assertEqual(completion_hash, observer.call_args.kwargs["required_completion"])
            with self.assertRaisesRegex(ValueError, "S2_VOLUME_SUCCESSION"):
                succession.proof(-1, self.original, self.binding, self.enrollment, current_epoch=epoch)
            with self.assertRaisesRegex(ValueError, "S2_JOURNAL_OR_OBSERVATION_CHANGED"):
                succession.proof(-1, self.successor, self.binding, self.enrollment, current_epoch=epoch + 1)
            read.return_value = _seal(self.management, stage)
            with self.assertRaisesRegex(ValueError, "RH06_SIGNATURE"):
                succession.proof(-1, self.successor, self.binding, self.enrollment, current_epoch=epoch)
