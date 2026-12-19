"""Sequence and socket-lineage tests with no tracefs or network activation."""
from contextlib import ExitStack
import os
import socket
import struct
import time
import unittest
from unittest.mock import Mock, patch

from runtime.browser_agent.sparkhat_browser import _h2_kernel as kernel
from runtime.browser_agent.sparkhat_browser._h2_http import _Held


class KernelWitnessTests(unittest.TestCase):
    def test_one_fin_waits_for_observed_ack_without_retry_or_deadline_extension(self):
        peer = Mock()
        with patch.object(kernel.time, "sleep"):
            peer.getsockopt.side_effect = [bytes([4]), bytes([5])]
            self.assertEqual(kernel._observe_fin_ack(peer, lambda: .05), 4)
            for states in ([4, 7], [7], [1], [4, 8]):
                peer.getsockopt.side_effect = [bytes([state]) for state in states]
                with self.assertRaises(_Held):
                    kernel._observe_fin_ack(peer, lambda: .05)
            peer.getsockopt.side_effect = [bytes([4]), bytes([5])]
            with self.assertRaises(_Held):
                kernel._observe_fin_ack(peer, lambda: 0)
        peer.shutdown.assert_not_called()

    def test_child_keeps_original_tree_after_parent_exits(self):
        tasks = kernel._TaskTree((101, 201), {"/approved/chromium"})
        tasks.accept(101, "sched_process_fork", "comm=browser pid=101 child_comm=browser child_pid=102")
        tasks.accept(102, "sched_process_exec", "filename=/approved/chromium pid=102 old_pid=102")
        tasks.accept(101, "sched_process_exit", "comm=browser pid=101 prio=120")
        self.assertEqual(tasks.live, {102: 101, 201: 201})
        tasks.accept(102, "sched_process_fork", "comm=browser pid=102 child_comm=thread child_pid=103")
        self.assertEqual(tasks.live[103], 101)
        tasks.accept(103, "sched_process_exit", "comm=thread pid=103 prio=120")
        tasks.accept(102, "sched_process_exit", "comm=browser pid=102 prio=120")
        tasks.accept(201, "sched_process_exit", "comm=receiver pid=201 prio=120")
        self.assertEqual(tasks.live, {})

    def test_namespace_reentry_unknown_exit_and_reused_pid_are_denied(self):
        tasks = kernel._TaskTree(iter((101, 201)), {"/approved/chromium"})
        rows = (
            (101, "sys_enter_setns", "fd: 0x4"),
            (102, "sched_process_exit", "comm=browser pid=102 prio=120"),
            (101, "sched_process_fork", "comm=browser pid=101 child_comm=browser child_pid=201"),
            (101, "sched_process_exec", "filename=/other/chromium pid=101 old_pid=101"),
            (101, "sched_process_exec", "filename=/approved/chromium pid=101 old_pid=110"),
        )
        for row in rows:
            with self.subTest(row=row), self.assertRaises(_Held):
                tasks.accept(*row)

    def test_peer_socket_scope_uses_reverse_tuple_and_chromium_lineage(self):
        tasks = kernel._TaskTree((101, 201), {"/approved/chromium"})
        tasks.accept(101, "sched_process_fork", "comm=root pid=101 child_comm=chrome child_pid=102")
        tasks.accept(102, "sched_process_fork", "comm=chrome pid=102 child_comm=network child_pid=103")
        tasks.accept(101, "sched_process_fork", "comm=root pid=101 child_comm=worker child_pid=104")
        self.assertEqual(tasks.live_descendants(102), {102, 103})
        local, peer = ("127.0.0.1", kernel.RELAY_PORT), ("127.0.0.1", 49000)
        server = f"0100007F:{local[1]:04X} 0100007F:{peer[1]:04X}"
        client = f"0100007F:{peer[1]:04X} 0100007F:{local[1]:04X}"
        table = "header\n" + f"0: {server} 08 0 0 0 1000 0 41\n"
        row = f"1: {client} 05 0 0 0 1000 0 42\n"
        self.assertEqual(kernel._peer_tcp_inode(table + row, local, peer), 42)
        with self.assertRaisesRegex(_Held, "SOCKET_AMBIGUOUS"):
            kernel._peer_tcp_inode(table, local, peer)
        with self.assertRaisesRegex(_Held, "SOCKET_AMBIGUOUS"):
            kernel._peer_tcp_inode(table + row + row.replace("42", "43"), local, peer)

    def test_trace_barrier_preserves_events_after_its_own_marker(self):
        with ExitStack() as stack:
            read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            stack.callback(os.close, read_fd)
            stack.callback(os.close, write_fd)
            trace = object.__new__(kernel._TraceTree)
            trace._pipes, trace._tails = {3: read_fd}, {3: b""}
            rows = []
            os.write(write_fd, (
                "browser-101 [003] .... 120.000000001: sched_process_fork: comm=browser pid=101 "
                "child_comm=browser child_pid=102\n"
                f"observer-{os.getpid()} [003] .... 120.000000002: tracing_mark_write: marker-now\n"
                "browser-102 [003] .... 120.000000003: sched_process_exit: comm=chrome pid=102 prio=120\n"
            ).encode("ascii"))
            self.assertTrue(trace._drain(3, "marker-now", rows))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][:3], (120000000001, 101, "sched_process_fork"))
            self.assertIn(b"pid=102", trace._tails[3])
            os.write(write_fd, (f"observer-{os.getpid()} [003] .... 120.000000004: "
                                "tracing_mark_write: marker-next\n").encode("ascii"))
            self.assertTrue(trace._drain(3, "marker-next", rows))
            self.assertEqual(rows[1][:3], (120000000003, 102, "sched_process_exit"))

    def test_ambiguous_marker_and_loss_lines_do_not_pass(self):
        with ExitStack() as stack:
            read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            stack.callback(os.close, read_fd)
            stack.callback(os.close, write_fd)
            trace = object.__new__(kernel._TraceTree)
            trace._pipes, trace._tails = {3: read_fd}, {3: b""}
            for record in (b"CPU:3 [LOST 3 EVENTS]\n", b"observer-99 [003] .... 120.01: tracing_mark_write: expected\n"):
                os.write(write_fd, record)
                with self.assertRaises(_Held):
                    trace._drain(3, "expected", [])

    def test_fin_state_counts_every_payload_byte_and_one_fin_sequence(self):
        packet = bytearray(136)
        struct.pack_into("=Q", packet, 128, 50)
        packet[0] = 8
        self.assertTrue(kernel._fin_covers_frame(packet, 49))
        self.assertFalse(kernel._fin_covers_frame(packet, 48))
        self.assertFalse(kernel._fin_covers_frame(packet[:128], 49))
        packet[0] = 7  # TCP_CLOSE
        self.assertFalse(kernel._fin_covers_frame(packet, 49))

    def test_meter_requires_real_readable_stream_and_eof(self):
        with ExitStack() as stack:
            read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            stack.callback(os.close, read_fd)

            class PipeStream:
                def fileno(self):
                    return read_fd

                def recv(self, size, flags):
                    return os.read(read_fd, size)

            os.write(write_fd, b"fixture")
            source = kernel._MeteredRead(PipeStream())
            source.settimeout(.01)
            try:
                self.assertEqual(source.recv(7), b"fixture")
                self.assertIsNone(source.eof_ns)
                with self.assertRaisesRegex(_Held, "WRITE_EOF_MISSING"):
                    source.recv(1)
            finally:
                os.close(write_fd)
            self.assertEqual(source.recv(1), b"")
            self.assertLessEqual(source.received_ns, source.eof_ns)
            self.assertLessEqual(source.eof_ns, time.monotonic_ns())
        with socket.socket(socket.AF_UNIX) as unsupported:
            with self.assertRaisesRegex(_Held, "INGRESS_SOCKET_REQUIRED"):
                kernel._tcp_pin(unsupported)

    def test_receiver_capture_scope_only_accepts_local_fixture_tcp(self):
        packet = bytearray(40)
        packet[0], packet[9] = 0x45, socket.IPPROTO_TCP
        packet[32] = 0x50
        struct.pack_into("!H2xH", packet, 2, len(packet), 0x4000)
        packet[12:20] = socket.inet_aton(kernel.IP) * 2
        struct.pack_into("!HH", packet, 20, kernel.FIXTURE_PORT, 49000)
        self.assertTrue(kernel._fixture_tcp(packet))
        for offset, value in ((6, 0x60), (9, socket.IPPROTO_UDP), (16, 8), (20, 0)):
            altered = bytearray(packet)
            altered[offset] = value
            self.assertFalse(kernel._fixture_tcp(altered))
