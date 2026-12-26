"""Verify the boundary between the final worker ACK and the independent cleanup frame without a child."""
from contextlib import ExitStack, nullcontext
import os
import select
import time
from types import SimpleNamespace
import unittest

from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent import chrome_process_read as chromium
from runtime.browser_agent.sparkhat_browser import c5_session
from runtime.host_authority_platform import PlatformHeld


class GateTests(unittest.TestCase):
    def setUp(self):
        stack = self.enterContext(ExitStack())
        self.commands, self.gate = chromium._pipe(stack)
        data, self.output = chromium._pipe(stack)
        errors, _ = chromium._pipe(stack)
        self.process = SimpleNamespace(stdout=data,stderr=errors)
        self.cancel = CancellationToken()

    def run_exchange(self,converse):
        chromium._lab_conversation(self.process,self.gate,self.cancel,time.monotonic()+1,
                                   converse,nullcontext(),terminal=True)

    def test_worker_end_must_follow_terminal_ack_and_parent_half_close(self):
        def converse(exchange):
            for frame in (b'{"n":1}\n', b'{"n":2}\n'):
                self.output.write(b'{"ack":true}\n')
                self.assertEqual(exchange(frame), b'{"ack":true}')
                self.assertEqual(self.commands.read(256),frame)
                self.assertFalse(select.select([self.commands],[],[],0)[0])
        self.run_exchange(converse)
        self.assertTrue(self.gate.closed)
        self.assertTrue(select.select([self.commands],[],[],0)[0])
        c5_session.await_terminal(self.commands.fileno())
        self.output.write(b'{"closed":true}\n')
        self.assertEqual(self.process.stdout.read(1024),b'{"closed":true}\n')

    def test_original_h2_channel_remains_under_its_own_lifetime(self):
        self.output.write(b'{}\n')
        chromium._lab_conversation(self.process,self.gate,self.cancel,time.monotonic()+1,
                                   lambda exchange:exchange(b'{}\n'),nullcontext())
        self.assertFalse(self.gate.closed)

    def test_early_result_not_treated_as_an_ack(self):
        self.output.write(b'{"ack":true}\n{"closed":true}\n')
        with self.assertRaisesRegex(chromium.BrowserReadError,'LAB_ACK_UNKNOWN'):
            self.run_exchange(lambda exchange:exchange(b'{}\n'))

    def test_late_command_cannot_be_a_clean_exit(self):
        self.gate.write(b'{}\n')
        self.gate.close()
        with self.assertRaises(PlatformHeld):
            c5_session.await_terminal(self.commands.fileno())

    def test_stop_never_releases_the_next_command(self):
        self.cancel.cancel()
        with self.assertRaises(ExactCallError):
            self.run_exchange(lambda exchange:exchange(b'{}\n'))
        self.assertFalse(select.select([self.commands],[],[],0)[0])
