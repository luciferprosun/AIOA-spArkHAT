"""NOT_LIVE. Pipe gates, synthetic sched records and signed handoff invariants."""
from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from runtime.browser_agent.sparkhat_browser import (
    _h2_barrier as barrier, _h2_bootstrap as boot, _h2_launch as launch,
)
from runtime.browser_agent.sparkhat_browser._h2_http import _Held
from runtime.host_authority_platform.wire import digest


def rows():
    return (barrier.Leader("receiver", 20, 21, 100, 101, 1000, 1000, 91, 92, 93, "a"*64, 5, 600, 601),
            barrier.Leader("browser", 30, 31, 102, 103, 1000, 1000, 94, 95, 96, "b"*64, 7, 602, 603))


def fork(tree, parent, child):
    tree.accept(parent, "sched_process_fork", f"comm=a pid={parent} child_comm=a child_pid={child}")


def trace():
    tree = boot._Forks(10)
    tree.verify(())
    for row in rows():
        fork(tree, 10, row.launcher)
        tree.accept(row.launcher, "sched_process_exec",
                    f"filename=/usr/bin/bwrap pid={row.launcher} old_pid={row.launcher}")
        fork(tree, row.launcher, row.leader)
    return tree


class BootstrapTests(unittest.TestCase):
    def test_exact_forks_and_observed_exec_required(self):
        tree = trace()
        tree.verify(rows())
        tree.executed.remove(20)
        with self.assertRaisesRegex(_Held, "TREE_CHANGED"):
            tree.verify(rows())

    def test_dead_transient_task_is_not_invisible(self):
        tree = trace()
        fork(tree, 21, 40)
        tree.accept(40, "sched_process_exit", "comm=a pid=40 prio=120")
        with self.assertRaisesRegex(_Held, "TREE_CHANGED"):
            tree.verify(rows())

    def test_different_parent_or_lost_leader(self):
        tree = trace()
        with self.assertRaises(_Held):
            tree.verify((replace(rows()[0], leader=31), replace(rows()[1], leader=21)))
        tree.accept(31, "sched_process_exit", "comm=a pid=31 prio=120")
        with self.assertRaises(_Held):
            tree.verify(rows())

    def test_unexpected_exec_or_early_worker(self):
        for task in (10, 20, 21):
            with self.assertRaises(_Held):
                trace().accept(task, "sched_process_exec", f"filename=/usr/bin/bwrap pid={task} old_pid={task}")
        tree = boot._Forks(10)
        fork(tree, 10, 20)
        with self.assertRaises(_Held):
            tree.accept(20, "sched_process_exec", "filename=/usr/bin/python3.12 pid=20 old_pid=20")

    def test_block_syscall_requires_exact_fd_and_size(self):
        with patch.object(Path, "read_text") as read:
            for record, expected in (("0 0x7 0x0 0x1", True), ("0 0x6 0x0 0x1", False),
                                     ("1 0x7 0x0 0x1", False), ("0 0x7 0x0 0x2", False), ("running", False)):
                read.return_value = record
                self.assertEqual(barrier._waiting(123, 7), expected)

    def test_overlap_event_comes_before_last_boot_barrier(self):
        obj = object.__new__(boot._BootstrapTrace)
        obj.rows, obj._number, obj._trace = (), 1, 200
        obj.link = SimpleNamespace(peer=(10, 1000, 1000))
        obj.empty_groups = [("receiver", 10), ("browser", 11)]
        witness = Mock()
        witness._trace._trace = 201
        witness._trace._groups = [
            (SimpleNamespace(directory=row.role, leader=row.leader, leader_pidfd=fd,
                             net_namespace=f"net:[{row.net}]", mount_namespace=f"mnt:[{row.mount}]"), i)
            for i, (row, fd) in enumerate(zip(rows(), (41, 43)), start=10)]
        witness.groups_sha256.return_value = digest("groups")
        order = []
        witness.arm.side_effect = lambda: order.append("arm") or b"event"
        obj.read = lambda until: order.append("last") or digest("trace")
        seal = digest("pair")
        with patch.object(boot, "pin_pair", return_value=seal) as pin, patch.object(
                os, "fstat", side_effect=lambda fd: SimpleNamespace(st_dev=1, st_ino=fd)):
            args = (witness, rows(), (40, 41, 42, 43), seal, 100)
            event, result = obj.handoff(*args)
            self.assertEqual(order, ["arm", "last"])
            self.assertEqual(event, b"event")
            self.assertEqual(result, digest([seal, digest("trace"), digest("groups")]))
            self.assertEqual(pin.call_count, 2)
            with self.assertRaises(_Held):
                obj.handoff(*args)
            obj.rows = ()
            witness._trace._groups[1][0].leader_pidfd = 42
            with self.assertRaises(_Held):
                obj.handoff(*args)
            witness.arm.assert_called_once()


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.g = SimpleNamespace(fence=threading.RLock(), check=Mock(), cancelled=False,
                                 active_ns=time.monotonic_ns()+10**10)
        self.host = Mock()
        self.pin = self.enterContext(patch.object(launch, "pin_pair", return_value=digest("rows")))
        self.enterContext(patch.object(launch, "_pin"))
        self.workers, self.inputs = [], []
        for row in rows():
            r, hold = launch._pipe(stack)
            s, gate = launch._pipe(stack)
            for stream in (r, s):
                os.set_blocking(stream.fileno(), False)
            self.inputs.append((r, s))
            row = replace(row, hold_inode=os.fstat(hold.fileno()).st_ino, stdin_inode=os.fstat(gate.fileno()).st_ino)
            lc = launch.ChromiumLifecycle(self.g)
            lc.cleanup = "UNKNOWN"
            lc.proof["command_released"] = False
            self.workers.append(launch._Parked(row, (1, 2), None, lc, hold, gate))

    def release(self):
        return launch._release_pair(self.host, self.g, self.workers)

    def untouched(self):
        for a, b in self.inputs:
            self.assertIsNone(a.read(1))
            self.assertIsNone(b.read(1))

    def test_arm_precedes_both_gates_and_no_second_release(self):
        self.host.arm_observation.side_effect = lambda *args: self.untouched()
        self.release()
        self.host.arm_observation.assert_called_once_with(self.g, digest("rows"))
        self.host.offer_leaders.assert_called_once_with(self.g, tuple(p.row for p in self.workers),
                                                       (1, 2, 1, 2), digest("rows"))
        for a, b in self.inputs:
            self.assertEqual(a.read(2), b"A")
            self.assertEqual(b.read(2), b"\x01")
        self.host.arm_observation.side_effect = None
        with self.assertRaises(_Held):
            self.release()

    def test_no_handoff_no_arm_or_worker(self):
        self.host.offer_leaders.side_effect = _Held("lost")
        with self.assertRaises(_Held):
            self.release()
        self.host.arm_observation.assert_not_called()
        self.untouched()

    def test_no_ack_no_worker(self):
        self.host.arm_observation.side_effect = _Held("lost")
        with self.assertRaisesRegex(_Held, "lost"):
            self.release()
        self.untouched()

    def test_pin_changed_while_waiting_for_arm(self):
        self.pin.side_effect = (digest("rows"), digest("different"))
        with self.assertRaisesRegex(_Held, "HANDOFF_CHANGED"):
            self.release()
        self.untouched()

    def test_revocation_between_block_and_stdin(self):
        self.g.check.side_effect = (None, None, _Held("stop"))
        with self.assertRaisesRegex(_Held, "stop"):
            self.release()
        self.assertEqual(self.inputs[0][0].read(2), b"A")
        self.assertIsNone(self.inputs[0][1].read(1))
        self.assertIsNone(self.inputs[1][0].read(1))
        self.assertIsNone(self.inputs[1][1].read(1))

    def test_same_session_stop_after_arm_never_opens_either_pipe(self):
        from test_live44_h2_broker import Clock, authorization
        from runtime.browser_agent.sparkhat_browser._h2_authority import _SessionStop
        source = threading.Event()
        token = replace(authorization(Clock()), expires_ns=time.monotonic_ns()+10**11)
        self.g = launch._Grant(token, lambda: token, stop=_SessionStop(source))
        self.g.claim(Mock())
        for worker in self.workers:
            worker.lifecycle._parent_cancel = self.g
        self.host.arm_observation.side_effect = lambda *args: source.set()
        with self.assertRaisesRegex(_Held, "CANCELLED_OR_EXPIRED"):
            self.release()
        self.untouched()
        source.clear()
        self.assertTrue(self.g.cancelled)

    def test_replaced_pipe_cannot_be_used(self):
        self.workers[0] = replace(self.workers[0], gate=self.workers[1].gate)
        with self.assertRaisesRegex(_Held, "GATE_CHANGED"):
            self.release()
        self.untouched()
