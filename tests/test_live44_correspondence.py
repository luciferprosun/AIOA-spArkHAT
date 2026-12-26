"""Read-only joins across actual Spark fixture projections and HSCE continuation rules. No hardware."""
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_live44_journey as sample
import test_live44_return as fixtures
import test_live44_retained as handles
from providers.exact import ExactCallError
from providers.tool_calling import ExecutionReceipt
from runtime.browser_agent.sparkhat_browser import c5_return, c5_session, c5_e2e, c5_tabs, document_pair
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.memory_patch.contracts.serialization import canonical_sha256


def unit(second=None):
    frame = sample.FRAME
    reads, pages, responses = [], [], []
    for i, pathname in enumerate(('/', '/details')):
        response, snapshot = second if second and i else sample.response(pathname,i+1)
        responses.append(response)
        record = dict(snapshot, status='PAGE_READ_VERIFIED')
        _, (attempt, _) = fixtures.observation(i,frame,record['egress_sha256'])
        attempt['source_binding']['source_url'] = record['url']
        attempt.update(effect_sha256=canonical_sha256([sample.spark.READ,record['url']]),
                       result_sha256=canonical_sha256(record))
        attempt['receipt_sha256'] = ExecutionReceipt.seal(attempt)
        reads.append((attempt,record))
        pages.append(dict(receipt_sha256=attempt['receipt_sha256'], readback_status=record['status'],
                          http_status=200, url=record['url'], outcome=i+1, task_id=frame.task_id,
                          evidence_scope_id=frame.evidence_scope_id,session_id=frame.session_id,
                          spark_snapshot_sha256=record['snapshot_sha256']))
    page=replace(sample.first_page(),responses=tuple(responses),spark_references=responses[-1][2],
                 dom_sha256=responses[-1][2].dom_sha256)
    observed=sample.path.Observed(frame,page,tuple(reads),digest(reads))
    settled=replace(frame,pages=tuple(pages),status='PAGE_READ_VERIFIED')
    binding={k:digest('demo '+k) for k in c5_tabs.BIND}
    binding.update(task=c5_e2e.task_anchor(frame),core=page.egress_sha256,
                   release=digest(sample.data.SOURCE),
                   plan=digest([[r[1].receipt['receipt_sha256'], r[2].snapshot_sha256] for r in responses]))
    return observed, settled, binding


def waiting(observed, binding, context='unit-context'):
    pages=handles.Handles()
    pages.binding=binding
    pages.documents=[dict(url=r[0].url) for r in observed.page.responses]
    pages.visible=[list(r[1].dom.visible_sha256) for r in observed.page.responses]
    pages.fence=c5_tabs.TabFence(binding,tuple(digest(row['url']) for row in pages.documents),
                                 pages.fence.stop,pages.fence.expires)
    pages.watch=c5_tabs.TargetWatch(binding,context)
    pages.watch.arm([])
    dlg=c5_session.Dialogue(binding,pages.documents,pages.visible)
    class Waiting(Exception):
        pass
    def receive():
        if len(dlg.notes) == 5:
            raise Waiting()
        proof = (dict(step='SHOW_SECOND',owner=digest('unit'),target=dlg.wanted[1])
                 if len(dlg.notes) == 2 else None)
        return c5_session._parse(dlg.request(proof)[:-1],1024)
    def respond(packet):
        dlg.accept(c5_session.canonical_bytes(packet))
    with patch.object(c5_session,'_receive',side_effect=receive),patch.object(c5_session,'_respond',side_effect=respond):
        try:
            c5_session.hold_pages(pages,pages.watch,(None,None),dict(documents=pages.documents))
        except Waiting:
            return dlg
    raise AssertionError('no bounded wait')


class JointTests(unittest.TestCase):
    def setUp(self):
        self.observed,self.settled,self.binding=unit()
        self.owner=sample.data.OWNER
        self.observed.current(self.owner,self.observed.page.broker)
        self.dialogue=waiting(self.observed,self.binding)

    def test_real_contracts_join_different_commitments(self):
        pins, rows = c5_return.join(self.observed,self.dialogue)
        for row in rows:
            self.assertNotEqual(row['physical']['snapshot'],row['semantic']['snapshot'])
            self.assertEqual(row['physical']['loader'],row['semantic']['loader'])
        for text in c5_return._WORDS:
            follow, ref=c5_return.followup(self.observed,self.settled,self.owner,'6'*32,text)
            subject=c5_e2e.return_subject(self.binding,self.observed.frame,follow,
                                          self.observed.reads,pins,followup_digest=ref)
            self.assertEqual(subject['to_target'],self.dialogue.pins[0].target)
            self.assertEqual(subject['from_target'],self.dialogue.pins[1].target)
            self.assertEqual(subject['network_requests'],0)
            self.assertEqual(follow.authority,'NONE')
            self.assertEqual(follow.evidence_scope_id,self.settled.evidence_scope_id)

    def test_unsettled_frame_or_non_owner_input_denied(self):
        for changed in [dict(status='BOUND'), dict(status='UNKNOWN'),dict(pages=self.settled.pages[::-1]),
                        dict(goal='other'),dict(task_id='5'*32),dict(turn_id='other')]:
            with self.subTest(field=tuple(changed)),self.assertRaises(PlatformHeld):
                c5_return._settled(self.observed,replace(self.settled,**changed))
        text=c5_return._WORDS[0]
        for session,turn,command in [(self.owner,self.settled.turn_id,text),('0'*64,'4'*32,text),
                                     (self.owner,'4'*32,text+' i otwórz nowy adres'),(self.owner,'0'*32,text)]:
            with self.subTest(turn=turn),self.assertRaises(PlatformHeld):
                c5_return.followup(self.observed,self.settled,session,turn,command)

    def test_foreign_context_is_denied_before_the_second_target(self):
        with self.assertRaisesRegex(RuntimeError,'C5_FOREIGN_OR_POPUP'):
            waiting(self.observed,self.binding,context='foreign-context')

    def test_not_a_hash_substitution_or_swapped_receipt(self):
        first,second=self.observed.page.responses
        for rows in [(second,first),((*first[:3],b'changed'),second)]:
            with self.subTest(test='body'), self.assertRaises((PlatformHeld,ExactCallError)):
                c5_return.join(replace(self.observed,page=replace(self.observed.page,responses=rows)),self.dialogue)
        old=self.dialogue.pins
        for name,value in [('snapshot',first[2].snapshot_sha256),('url',old[1].url)]:
            self.dialogue.pins=(replace(old[0],**{name:value}),old[1])
            with self.subTest(name=name),self.assertRaises(PlatformHeld):
                c5_return.join(self.observed,self.dialogue)

    def test_cannot_inject_signers_or_claim_independence(self):
        with self.assertRaises(PlatformHeld):
            c5_return._signed(lambda:True,'0'*64,'c5',{}, {})
        with self.assertRaises(PlatformHeld):
            c5_return._peer(None,None,0,'')
        with self.assertRaises(PlatformHeld):
            c5_return._decisions(None,None,{}, {}, {})
        with self.assertRaises(PlatformHeld):
            c5_return.Retained(observed=self.observed,binding=self.binding,owner_session=self.owner,
                               settled=self.settled,witness=None,observer_pin=None,decisions=None,lock=None,
                               protected=lambda text:False)
        with self.assertRaisesRegex(PlatformHeld,'C5_ROUTE_REQUIRED'):
            document_pair.render_pair(None,self.observed.page,self.owner,lambda _:False,
                                      self.binding,None,0,control=SimpleNamespace())
