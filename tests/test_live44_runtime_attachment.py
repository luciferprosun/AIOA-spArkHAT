"""S3-07 runtime and supervisor boundaries. No browser, signatures, enrolled roles or reviewer stand-ins."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from main import create_runtime
from providers.exact import ExactCallError
from runtime.core_admission import CoreAdmission
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.mission import modular_chat as web, spark_tool_contract as spark
from runtime.mission.spark_p1_qualification import CLAIM
from runtime.mission.spark_journey import CoreTurn

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]/'deploy/host_authority/live44'), *sys.path]):
    import p2_supervisor as host


class RuntimeBoundary(unittest.TestCase):
    def setUp(self):
        self.core = CoreAdmission()
        self.addCleanup(self.core.close)
        self.runtime = create_runtime(inspection_only=True, borrowed_admission=self.core)
        self.addCleanup(self.runtime.close)
        self.addCleanup(self.assertIsNone, self.runtime.executor)

    def test_unbound_runtime_cannot_use_dispatch_callbacks(self):
        self.assertIs(self.runtime._memory_patch_admission, self.core)
        self.assertFalse(self.runtime._owns_memory_patch_admission)
        self.assertIsNone(self.runtime._spark_turn)
        for obj in (None, {}, SimpleNamespace(session='a')):
            with self.subTest(obj=obj), self.assertRaisesRegex(ExactCallError, 'SPARK_PROGRAM_UNBOUND'):
                self.runtime.run_spark_program(obj, obj, 'a', {}, 0, self.fail, self.fail, self.fail)
            with self.assertRaisesRegex(ExactCallError, 'SPARK_PROGRAM_UNBOUND'):
                with self.runtime.bind_spark_program(obj, obj, watch=self.fail):
                    self.fail()
        self.assertIsNone(self.runtime._spark_turn)
        self.assertFalse(self.core.configured)

    def test_stop_on_release_and_revoke(self):
        stopped = Event()
        marker = SimpleNamespace(stop=stopped)
        detached = SimpleNamespace(runtime=self.runtime, program=marker)
        with self.assertRaisesRegex(ExactCallError, 'SPARK_PROGRAM_REVOKED'):
            CoreTurn.current(detached)
        self.assertTrue(stopped.is_set())
        self.runtime._spark_turn = SimpleNamespace(program=SimpleNamespace(stop=Event()))
        self.runtime.close()
        self.assertTrue(self.runtime._spark_turn.program.stop.is_set())
        self.assertFalse(self.core._closed)

    def test_local_checkout_refuses_native_entries_before_inspecting_anchors(self):
        with self.assertRaisesRegex(PlatformHeld, 'P2_INSTALLED_CORE'):
            host.CoreWatch(core=None, core_pidfd=None, observer=None, links={}, deadline=0)
        with self.assertRaisesRegex(PlatformHeld, 'P2_INSTALLED_SUPERVISOR'):
            host.supervise_program(pub=None, stages=(), pins={}, deadline=0, focus=None)
        with self.assertRaisesRegex(PlatformHeld, 'P2_CORE_REQUIRED'):
            host.serve_program(question=None, core=None, core_pidfd=None, observer=None,
                               links=dict.fromkeys(('read', 'click', 'render', 'witness', 'focus')),
                               model='', prompt_sha256='', profile='', lease='', deadline=0)


class LiveEpochTests(unittest.TestCase):
    def test_retained_guard_observes_kill_epoch_and_read_failure(self):
        from nv03_support import DurableFactory
        from runtime.core_admission import Capability
        from runtime.memory_patch.persistence.ports import TransactionRunner
        from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits
        from test_dual_governor import SCOPE, core

        # No program is armed. Exercise the periodic guard against real local governor transitions.
        for change in ('kill', 'epoch', 'close', 'replace'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                admission = core()
                runner = TransactionRunner(admission, DurableFactory(Path(directory)/'journal.json'))
                try:
                    limit = Limits(100, 10)
                    policy = GovernorPolicy(SCOPE, 'local-core', limit, limit, limit)
                    governor = CoreDualGovernor(admission, runner, policy)
                    manager = admission.local_operator(Capability.MANAGE)
                    epoch = governor.start_epoch(manager)
                    program = SimpleNamespace(stop=Event())
                    journal = SimpleNamespace(governor=governor)
                    ctx = SimpleNamespace(runtime=SimpleNamespace(), registry=SimpleNamespace(program=program),
                                          program=program, epoch=epoch, host=SimpleNamespace(journal=journal),
                                          reader=admission.local_operator(Capability.READ), governor=governor,
                                          _bound=lambda: None)
                    ctx.runtime._spark_turn = ctx
                    ctx._check_epoch = lambda: CoreTurn._check_epoch(ctx)
                    CoreTurn.current(ctx)
                    self.assertFalse(program.stop.is_set())
                    if change == 'kill':
                        governor.set_kill(manager, True)
                    elif change == 'epoch':
                        governor.start_epoch(manager)
                    elif change == 'close':
                        runner.close()
                    else:
                        journal.governor = None
                    with self.assertRaisesRegex(ExactCallError, 'SPARK_PROGRAM_REVOKED'):
                        CoreTurn.current(ctx)
                    self.assertTrue(program.stop.is_set())
                finally:
                    runner.close()
                    admission.close()


class SessionBoundary(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.chat = web.ModularChat(Path(directory.name), manager=None, allow_test=False,
                                    read_only=True, spark_p1_site_sha256=digest('test-site'))
        self.addCleanup(self.chat.close)
        self.session = digest('session')

    def request(self, body=None, session=None):
        return self.chat.request(session or self.session, web.SPARK_P1, body,
                                 session_expires=time.monotonic()+2, connect_guard=lambda: None)[1]

    def test_untrusted_receipt_cannot_project_current_session(self):
        path = self.chat.connect._claim_path(CLAIM)
        path.write_text('{"receipt":{"state":"HELD","current_session":true,"program_attached":true}}')
        result = self.request()
        self.assertTrue(result['trial_consumed'])
        self.assertFalse(result['current_session'])
        self.assertFalse(result['program_attached'])
        self.assertIsNone(self.chat.connect.program)
        self.assertFalse(self.chat.spark_p1.has_current_binding())
        with self.assertRaisesRegex(ExactCallError, 'P1_PLAN_UNAVAILABLE'):
            self.request({'action': 'plan'})

    def test_stop_does_not_invoke_owner_approval_or_cross_sessions(self):
        marker = SimpleNamespace(stop=Event(), session=self.session)
        self.chat.connect.program = marker
        try:
            self.request({'action': 'stop'}, digest('another session'))
            self.assertFalse(marker.stop.is_set())
            self.chat.request(self.session, web.SPARK_P1, {'action':'stop'}, connect_guard=self.fail)
            self.assertTrue(marker.stop.is_set())
            self.assertEqual(self.chat.connect.interlock.generation, 1)
        finally:
            self.chat.connect.program = None

    def test_disallow_web_attachment_and_private_fields(self):
        for body in ({'action': 'attach'}, {'action': 'stop', 'program': {}},
                     {'action': 'plan', 'links': []}, {'action': 'dispatch', 'watch': {}}):
            with self.subTest(body=body), self.assertRaisesRegex(ExactCallError, 'P1_REQUEST_DENIED'):
                self.request(body)
        self.assertIsNone(self.chat.connect.program)
        self.assertIsNone(self.chat.spark_p1.active)


def projections():
    """Only fields for the comparison function, intentionally not complete review packets."""
    def row(index, operation):
        return dict(egress={'test':1}, subject=dict(operation=operation),
                    request=dict(request_id=str(index)*32, owner_session_sha256=digest('test'),
                                 origin='https://example.test', url='https://example.test/'+str(min(index, 2))))
    first, second, render = row(1, spark.READ), row(2, spark.CLICK), row(3, host.route.PAIR)
    for i, reading in enumerate((first, second), 1):
        reading['command'] = dict(core_read=dict(outcome=i, frame=digest('frame'),
                                                task=digest('task'), review=digest(i)))
    second['material'] = dict(tab='1'*32, document=digest('dom'), source_snapshot=digest('snapshot'))
    render['command'] = dict(binding=dict(process=digest('process')),
                             retained=dict(task=digest('task'), frame=digest('frame'),
                                           records=[dict(tab='1'*32, dom=digest('dom')), dict(tab='2'*32)]))
    render['material'] = dict(rows=[dict(url=p['request']['url']) for p in (first,second)],
                              receipts=[[None, digest('snapshot')]])
    return first, second, render


class SequenceBoundary(unittest.TestCase):
    def test_prefix_is_only_a_comparison(self):
        sequence = projections()
        before = deepcopy(sequence)
        for n, packet in enumerate(sequence):
            self.assertIsNone(host._continue_program(sequence[:n], packet, digest('process')))
        self.assertEqual(sequence, before)
        for indices in ((1,), (2,), (0,0), (0,2), (0,1,1), (0,1,2,2)):
            with self.subTest(indices=indices), self.assertRaisesRegex(PlatformHeld, 'P2_PROGRAM_ORDER'):
                host._continue_program([sequence[i] for i in indices[:-1]], sequence[indices[-1]], digest('process'))

    def test_never_mix_egress_session_task_link_or_render(self):
        for index, path in (
                (1, ('egress','test')), (1, ('request','origin')), (1, ('request','owner_session_sha256')),
                (1, ('command','core_read','frame')), (1, ('command','core_read','task')),
                (1, ('material','tab')), (2, ('command','binding','process')), (2, ('request','url')),
                (2, ('command','retained','records',0,'dom')), (2, ('command','retained','records',1,'tab')),
                (2, ('material','rows',0,'url')), (2, ('material','receipts',0,1)),
                (2, ('command','retained','frame')), (2, ('command','retained','task'))):
            sequence = projections()
            target = sequence[index]
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = 'different'
            with self.subTest(path=path), self.assertRaises(PlatformHeld):
                host._continue_program(sequence[:index], sequence[index], digest('process'))
