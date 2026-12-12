"""Offline role-bound START and writer closure. Only the child pidfd is real."""

import os
import select
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from runtime.red_hat.authenticated_boundary import _seal
from runtime.red_hat.broker_protocol import digest
from runtime.red_hat.execution_binding import NativeExecutionBindingV1, NativeRoleExecutionBinding
from runtime.red_hat.fixture_repository import open_repository
from runtime.red_hat.verifier import verify_role
from runtime.red_hat.role_storage import DirectoryPin, RoleStorage, StorageActor
from runtime.red_hat.writer_lifecycle import COMPLETION_STAGE, OneShotWriter, require_writer_closed
from test_redhat_broker_protocol import NOW, fixture_enrollment, fixture_request


def role_start(enrollment, *, persistent=None):
    core = StorageActor(1101, 1101, "aioa-core (enforce)", "0::/native/core")
    cgroup = Path("/proc/self/cgroup").read_text().strip()
    if not cgroup.startswith("0::/") or cgroup == "0::/":
        cgroup = "0::/native/broker"
    broker = StorageActor(enrollment.executor.uid, 1102, "aioa-broker (enforce)", cgroup)
    verifier = StorageActor(1103, 1103, "aioa-verifier (enforce)", "0::/native/verifier")
    anchor, repo, refs, evidence, staging, state = (DirectoryPin(12, i, 7) for i in range(1, 7))
    capsule = "2" * 64
    exact_ref = "refs/heads/aioa/nz11-" + capsule[:32]
    storage = RoleStorage(core, broker, verifier, 1200, 17, exact_ref,
                          anchor, repo, refs, evidence, staging, "a" * 64, state,
                          DirectoryPin(14, 8, 9), **(dict(persistent=persistent) if persistent else {}))
    metadata = dict(operation_digest="1" * 64, capsule_digest=capsule, plan_digest="3" * 64,
                    source_digest="4" * 64, policy_digest="5" * 64, reservation_id_digest="6" * 64,
                    outbox_id_digest="7" * 64, storage_digest=storage.digest,
                    boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                    repository_mount=repo.mount, ref_parent_mount=refs.mount)
    request = fixture_request(challenge=digest(metadata), executor_key_id=enrollment.executor.key_id,
                              exact_ref=exact_ref, repository_dev=repo.device, repository_inode=repo.inode,
                              ref_directory_dev=refs.device, ref_directory_inode=refs.inode)
    return storage, NativeRoleExecutionBinding(request, **metadata)


class NativeWriterLifecycleTests(unittest.TestCase):
    def test_role_wire_requires_the_original_storage_and_has_a_separate_schema(self):
        storage, binding = role_start(fixture_enrollment()[0])
        self.assertEqual(NativeRoleExecutionBinding.from_wire(binding.to_wire()), binding)
        binding.require_role_storage(storage)
        with self.assertRaisesRegex(ValueError, "RH06_BINDING_SCHEMA"):
            NativeExecutionBindingV1.from_wire(binding.to_wire())
        with self.assertRaisesRegex(ValueError, "RH06_METADATA_BINDING"):
            NativeRoleExecutionBinding.from_wire({**binding.to_wire(), "storage_digest": "0" * 64})
        with self.assertRaisesRegex(ValueError, "START_MISMATCH"):
            binding.require_role_storage(replace(storage, mount_namespace=18))

    def test_role_verifier_checks_original_target_and_closed_writer_before_open(self):
        enrollment, _ = fixture_enrollment()
        storage, binding = role_start(enrollment)
        wrong = replace(storage, ref_parent=replace(storage.ref_parent, inode=99))
        with patch.object(RoleStorage, "require_role") as role:
            with self.assertRaisesRegex(ValueError, "ORIGINAL_TARGET"):
                with open_repository(-1, binding.request, enrollment.executor.uid, storage=wrong):
                    self.fail("unbound repository was opened")
            role.assert_not_called()
        with patch("runtime.red_hat.writer_lifecycle.require_writer_closed",
                   side_effect=ValueError("NATIVE_S1_WRITER_CLOSURE_UNAVAILABLE")), patch(
                       "runtime.red_hat.verifier.open_repository") as opened:
            with self.assertRaisesRegex(ValueError, "CLOSURE_UNAVAILABLE"):
                verify_role(-1, binding, enrollment, storage, now=NOW)
            opened.assert_not_called()

    def test_real_pidfd_and_authenticated_completion_required_for_closure(self):
        enrollment, signer = fixture_enrollment()
        _, foreign = fixture_enrollment()
        storage, binding = role_start(enrollment)
        records = {}

        def publish(_, name, value, _storage, **_kwargs):
            if name in records:
                raise FileExistsError(name)
            records[name] = value

        def read(_, name, _storage):
            try:
                return records[name]
            except KeyError:
                raise FileNotFoundError(name) from None

        facts = {"schema": COMPLETION_STAGE, "binding": digest(binding.to_wire()), "completion_sha256": "9" * 64}
        stage = _seal(signer, facts)
        mod = "runtime.red_hat.writer_lifecycle"
        with (
            patch(f"{mod}.os.geteuid", return_value=0),
            patch(f"{mod}._cgroup"),
            patch(f"{mod}._empty", return_value=True) as empty,
            patch(f"{mod}._publish", side_effect=publish),
            patch(f"{mod}._read", side_effect=read),
            patch(f"{mod}.time.time", return_value=NOW),
            patch.object(RoleStorage, "require_role") as require_role,
            patch.object(RoleStorage, "require_anchor"),
            OneShotWriter(-1, storage, -1) as writer,
        ):
            with self.assertRaises(FileExistsError):
                OneShotWriter(-1, storage, -1)
            with self.assertRaisesRegex(ValueError, "CLOSURE_UNAVAILABLE"):
                require_writer_closed(-1, storage, binding)
            child = subprocess.Popen([sys.executable, "-IBS", "-c", "import sys; sys.stdin.read()"],
                                     stdin=subprocess.PIPE)
            try:
                writer.register(child)
                with self.assertRaisesRegex(ValueError, "STILL_LIVE"):
                    writer.close_writer(binding, stage, enrollment)
                child.stdin.close()
                self.assertEqual(select.select([writer.pidfd], [], [], 3)[0], [writer.pidfd])
                empty.return_value = False
                with self.assertRaisesRegex(ValueError, "STILL_LIVE"):
                    writer.close_writer(binding, stage, enrollment)
                empty.return_value = True
                with self.assertRaisesRegex(ValueError, "RH06_SIGNATURE"):
                    writer.close_writer(binding, _seal(foreign, facts), enrollment)
                with self.assertRaisesRegex(ValueError, "COMPLETION_STAGE"):
                    writer.close_writer(binding, _seal(signer, {**facts, "binding": "a" * 64}), enrollment)
                writer.close_writer(binding, stage, enrollment)
                self.assertEqual(require_writer_closed(-1, storage, binding), "9" * 64)
                require_role.assert_called_with("verifier")
                with self.assertRaises(FileExistsError):
                    writer.close_writer(binding, stage, enrollment)
            finally:
                child.stdin.close()
                child.wait(timeout=3)
