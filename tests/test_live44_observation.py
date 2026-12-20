"""Cross-check projections across UI, worker and supervisor without signing or launching anything."""
from copy import deepcopy
from pathlib import Path
import sys
from time import monotonic
import unittest
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1] / 'deploy/host_authority/live44'), *sys.path]):
    import live44_observation as host
import test_live44_journey as sample
import test_live44_correspondence as pair
from test_live44_owner_steps import response
import test_live44_return as fixtures
from test_live44_retained import Handles
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.launch_contract import control_frame, decode_control
from runtime.host_authority_platform.wire import digest, canonical_bytes
from runtime.browser_agent.sparkhat_browser import c5_return as ui, c5_session as worker
from runtime.browser_agent.sparkhat_browser import c5_e2e, c5_tabs, p2_route as route


def frame(kind,value):
    typ,row = decode_control(control_frame(kind,value))
    if typ != kind:
        raise RuntimeError()
    return row


class Exchange:
    """An unsigned unit projection. No P2, kernel or Owner decision is produced by this fixture."""
    def __init__(self):
        observed, settled, binding = pair.unit(response())
        self.observed,self.binding = observed,binding
        self.steps = ui.OwnerSteps(observed,settled,sample.data.OWNER,lambda text:False)
        self.material = route.material(None,route.PAIR,observed.page,{})
        cmd = dict(binding=binding,retained=ui.commitments(observed,settled,binding['task']))
        self.mock = {'fixture':'unsigned'}
        subject = dict(command_sha256=digest(cmd),pid=1234,boot='offline',issued_ns=1,expires_ns=701,
                       authority_sha256=digest('unit'),operation=route.PAIR,method='RENDER_ONLY')
        self.p2 = dict(command=cmd,material=self.material,subject=subject)
        self.host = host.Transcript(self.p2,self.mock)
        self.base = dict(boot=subject['boot'],route=digest(self.mock),authority=subject['authority_sha256'],
                         binding=digest(binding),read_set=observed.seal,expires_ns=700)
        pages = self.pages = Handles()
        pages.documents = self.material['rows']
        pages.visible = [r[1].dom.visible_sha256 for r in observed.page.responses]
        pages.fence = c5_tabs.TabFence(binding,tuple(digest(doc['url']) for doc in pages.documents),
                                       pages.fence.stop,pages.fence.expires)
        pages.watch = c5_tabs.TargetWatch(binding,'unit-context')
        pages.watch.arm([])
        self.dialogue = worker.Dialogue(binding,pages.documents,pages.visible)
        self.marks = []
        self.prior = c5_tabs.ZERO
        self.mark('armed',process=dict(launcher_pid=5,init_pid=6,net_namespace=7,pid_namespace=8))

    def mark(self,tag,**extra):
        value = frame('c-five-mark',dict(schema=ui.WITNESS,base=self.base,previous=self.prior,
                      sequence=len(self.marks),event=tag,**extra))
        self.prior = digest(['unsigned-test',value])
        self.host.mark(value,self.prior)
        self.marks.append((value,self.prior))

    def act(self,n):
        steps = self.steps
        steps.begin(self.dialogue,self.base,self.prior)
        body = dict(service='browser_document',action={2:'show_second',5:'return_first',6:'owner_stop'}[n],
                    id={2:'d',5:'e',6:'f'}[n]*32,review_digest=steps.pending['review_digest'])
        if n == 5:
            body['text'] = 'Wróć do pierwszej karty'
        steps.take(sample.data.OWNER,body,monotonic()+15)
        result = steps.consume(self.dialogue)
        if n != 5:
            return result
        follow, reference = result
        pins,joins = ui.join(self.observed,self.dialogue)
        self.joint = dict(binding=self.binding,frame=self.observed.frame,followup=follow,
                          reads=self.observed.reads,pins=pins,followup_digest=reference)
        detail = c5_e2e.return_subject(**self.joint)
        question = dict(**self.base,subject=digest(detail),witness=self.prior,join=digest(joins),
                        worker=self.dialogue.tip,owner_steps=digest(steps.entries),heading=digest(steps.heading),
                        after='OWNER_STOP_ONLY',uses=1,automatic_retry=False)
        self.request = frame('c-five-focus',dict(question=question,physical=joins,detail=detail,
                                                  entry=steps.entries[-1]))
        self.host.focus(self.request)
        self.host.bind_decision(digest('fixture only'))
        return self.host.proof

    def request_worker(self):
        n = len(self.dialogue.notes)
        self.proof = self.act(n) if n in (2,5,6) else None
        return worker._parse(self.dialogue.request(self.proof)[:-1],1024)

    def respond(self,value):
        n = len(self.dialogue.notes)
        self.dialogue.accept(canonical_bytes(value))
        extra = dict(owner=self.steps.entries[-1]) if n in (2,5,6) else {}
        if n == 5:
            extra['focus'] = self.proof
        self.mark(worker.MARKS[n],observation=self.dialogue.notes[-1],**extra)

    def run(self):
        pages = self.pages
        with patch.object(worker,'_receive',side_effect=self.request_worker), \
             patch.object(worker,'_respond',side_effect=self.respond):
            worker.hold_pages(pages,pages.watch,(None,None),dict(documents=pages.documents))
        self.mark('closed',result=digest('terminal fixture'),events=digest('terminal events'),
                  owner_steps=digest(self.steps.entries))
        self.rows = fixtures.sample()['rows']
        for n,row in enumerate(self.rows):
            row['context'] = digest(self.binding)
            if n < 7:
                sample_row = self.dialogue.notes[n]['sample']
                row.update(active=sample_row['active'],targets=sample_row['targets'])
        intent = self.request['detail']
        for n in (1,2):
            self.rows[n]['proof']['reference'] = intent['receipt_ids'][n-1]
        self.rows[5]['proof'].update(reference=intent['continuation'],subject_sha256=self.host.proof['subject'],
                      decision_sha256=self.host.proof['decision'],to_target=intent['to_target'],
                      from_target=intent['from_target'])
        fixtures.chain(self.rows)
        return self

    def replay(self,n):
        log = host.Transcript(self.p2,self.mock)
        for k,(body,ref) in enumerate(self.marks[:n]):
            if k == 6:
                log.focus(self.request)
                log.bind_decision(self.host.proof['decision'])
            log.mark(body,ref)
        return log


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.x = Exchange().run()

    def test_seven_steps_agree_without_authenticating_an_export(self):
        x = self.x
        final = x.host.ending(x.rows)
        review = c5_e2e.reconcile_return(**x.joint,rows=x.rows,witness_tip=final['tip'],
            subject_sha256=x.host.proof['subject'],decision_sha256=x.host.proof['decision'])
        self.assertEqual((review['state'],review['authority'],review['live_verified']),('HELD','NONE',False))
        self.assertEqual(x.host.worker.tip,x.dialogue.tip)
        self.assertEqual(final['owner_steps'],digest(x.steps.entries))
        self.assertEqual(final['heading'],digest('Public heading'))
        self.assertEqual(len(x.marks),9)
        self.assertNotIn(b'Public heading',canonical_bytes(x.request))
        self.assertNotIn(b'Public heading',canonical_bytes(x.marks))
        with self.assertRaises(PlatformHeld):
            x.host.ending(x.rows)

    def test_out_of_order_or_spliced_mark_is_terminal(self):
        for i,(observed,seal) in enumerate(self.x.marks):
            for bad in (dict(observed,sequence=True),dict(observed,previous=digest('other')),
                        dict(observed,base={**observed['base'],'read_set':digest('other')})):
                with self.subTest(i=i), self.assertRaises(PlatformHeld):
                    self.x.replay(i).mark(bad,seal)
        for i in (3,6,7):
            log = self.x.replay(i)
            mark,seal = self.x.marks[i]
            broken = deepcopy(mark)
            broken['owner']['question'] = digest('other')
            if i == 6:
                log.focus(self.x.request)
                log.bind_decision(self.x.host.proof['decision'])
            with self.assertRaises(PlatformHeld):
                log.mark(broken,seal)
            with self.assertRaises(PlatformHeld):
                log.mark(mark,seal)

    def test_drift_in_proposal_context_join_or_user_message(self):
        for key in ('entry','physical','question','detail'):
            value = self.x.request[key]
            for field in (value[0] if type(value) is list else value):
                broken = deepcopy(self.x.request)
                row = broken[key][0] if type(value) is list else broken[key]
                row[field] = True if type(row[field]) is int else digest('changed')
                with self.subTest(key=key,field=field), self.assertRaises(PlatformHeld):
                    self.x.replay(6).focus(broken)

    def test_rechained_witness_drift_rejected(self):
        for i in range(8):
            rows = deepcopy(self.x.rows)
            rows[i]['time_ns'] = 702+i
            fixtures.chain(rows)
            with self.subTest(i=i), self.assertRaises(PlatformHeld):
                self.x.replay(9).ending(rows)
        for i in (1,2,5):
            rows = deepcopy(self.x.rows)
            rows[i]['proof']['reference'] = digest('changed')
            fixtures.chain(rows)
            with self.subTest(i=i), self.assertRaises(PlatformHeld):
                self.x.replay(9).ending(rows)

    def test_real_supervision_needs_protected_image_and_live_keys(self):
        for action in (lambda:host.supervise(link=None,p2={},approval={},links={},pins={},enrollment={},
                    keys=None,verifier=None,deadline=0,verify=None,observed=[]),
                lambda:host.receive_focus(link=None,role='owner_platform',p2={},core=None,deadline=0),
                lambda:host._observed(self.x.host,{},None,None,None),
                lambda:ui.focus_prefix(None,None,None,{},())):
            with self.subTest(), self.assertRaises(PlatformHeld):
                action()
