"""HANDOFF-23: S1 START/STOP join composition tests.

Fixture-only: a real CoreAdmission + TransactionRunner in a temporary
directory, a real NativeStopCasGate in a private 0700 directory. No
journal is built here (START capture needs a full intent journal — the
existing Native witness tests cover CoreIntentAdapter); this file pins
the join's own contract: one gate, one runner install, one shutdown
path, fail-closed everywhere.

Teardown order matters and is part of the contract: the runner and the
Core must close while the gate is still open (both close under the
gate), and only then may the gate close. ``_tear_down`` enforces that
order; a second close of an already-closed runner/core is a no-op.
"""

import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path

from runtime.core_admission import (
    Capability,
    CoreAdmission,
    LocalOwnerAssignment,
    OwnerScope,
)
from runtime.memory_patch.persistence.ports import (
    LocalCoreRecordFactory,
    TransactionRunner,
)
from runtime.red_hat.broker_protocol import ProtocolError
from runtime.red_hat.host_join import NativeHostJoin
from runtime.red_hat.native_stop_gate import (
    NativeStopCasGate,
    StopGateUnavailable,
)


class _FakeRuntime:
    """Closes the test's runner + Core, like a real runtime close would."""

    def __init__(self, test):
        self.test = test
        self.closed = 0

    def close(self):
        self.closed += 1
        self.test.runner.close()
        self.test.core.close()


class HostJoinTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        scope = OwnerScope("handoff23-fixture", "local-owner", "coding-project", "fixture")
        self.core = CoreAdmission(
            LocalOwnerAssignment(scope, frozenset(Capability),
                                 frozenset({"coding"}),
                                 frozenset({"handoff23-fixture-model"}),
                                 operator_approved=True))
        factory = LocalCoreRecordFactory(self.root / "core.sqlite3", self.core)
        self.runner = TransactionRunner(self.core, factory)
        self.join = NativeHostJoin(str(self.root / "gate"))
        self.addCleanup(self._tear_down)

    def _tear_down(self):
        # Runner and Core close under the gate; the gate closes last.
        if not getattr(self.runner, "_closed", False):
            self.runner.close()
        if not getattr(self.core, "_closed", False):
            self.core.close()
        self.join.close()

    def test_gate_created_in_private_directory(self):
        info = os.stat(self.join.directory, follow_symlinks=False)
        self.assertTrue(stat.S_ISDIR(info.st_mode))
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        self.assertIs(type(self.join.gate), NativeStopCasGate)

    def test_missing_parent_fails_closed(self):
        with self.assertRaises(StopGateUnavailable):
            NativeHostJoin("/definitely/not/here/gate")

    def test_install_on_runner_binds_same_gate(self):
        gate = self.join.install_on_runner(self.runner)
        self.assertIs(gate, self.join.gate)
        self.assertIs(self.runner.execution_gate, self.join.gate)
        self.assertIs(self.core.execution_gate, self.join.gate)

    def test_install_twice_refuses(self):
        self.join.install_on_runner(self.runner)
        with self.assertRaises(StopGateUnavailable):
            self.join.install_on_runner(self.runner)

    def test_install_without_runner_or_journal_refuses(self):
        with self.assertRaises(StopGateUnavailable):
            self.join.install_on_runner()

    def test_hold_stop_is_reentrant_on_one_thread_and_exclusive(self):
        join = NativeHostJoin(str(self.root / "gate2"), timeout=0.2)
        errors = []

        def contend():
            try:
                with join.hold_stop():
                    pass
            except StopGateUnavailable as error:
                errors.append(error)

        try:
            with join.hold_stop():
                with join.hold_stop():
                    pass
                thread = threading.Thread(target=contend)
                thread.start()
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())
            self.assertEqual(len(errors), 1)
        finally:
            join.close()

    def test_capture_without_journal_refuses(self):
        with self.assertRaises(StopGateUnavailable):
            self.join.capture_role_start(None, None)

    def test_revalidate_without_journal_refuses(self):
        with self.assertRaises(StopGateUnavailable):
            self.join.revalidate_role_start(None, None)

    def test_verify_cold_successor_rejects_non_storage(self):
        with self.assertRaises(ProtocolError):
            self.join.verify_cold_successor(object(), object())

    def test_shutdown_closes_runtime_under_gate(self):
        runtime = _FakeRuntime(self)
        self.join.shutdown(runtime)
        self.assertEqual(runtime.closed, 1)
        self.assertTrue(self.join._closed)
        self.join.shutdown(runtime)
        self.assertEqual(runtime.closed, 1)

    def test_shutdown_without_runtime_just_closes_gate(self):
        self.join.shutdown()
        self.assertTrue(self.join._closed)
        with self.assertRaises(StopGateUnavailable):
            with self.join.hold_stop():
                pass

    def test_close_while_held_refuses(self):
        with self.join.hold_stop():
            with self.assertRaises(StopGateUnavailable):
                self.join.close()
        self.join.close()
        self.assertTrue(self.join._closed)


if __name__ == "__main__":
    unittest.main()
