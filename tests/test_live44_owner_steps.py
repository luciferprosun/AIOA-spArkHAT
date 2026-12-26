"""Offline owner steps only. Actual signatures, browser and credentials are neither obtained nor emulated here."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_live44_correspondence as pair
import test_live44_journey as sample
import test_live44_p2_route as data
from providers.exact import ExactCallError
from runtime.browser_agent.sparkhat_browser import c5_return as path, c5_session, document_pair
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.mission import modular_connect as mc

RAW = b'<title>Totally different</title><h1>Public <b>heading</b></h1>'


def response():
    req, _, rb = data.DocumentTests().example_read('/details',2)
    step = data.DocumentLinkStep(req.url,data.ORIGIN,semantic=True)
    step.used = True
    step.pins.add('offline-pin')
    step.observe(req.url,'text/html',RAW,lambda text:False)
    doc = replace(rb.document,title='Totally different',text='Public heading',document_sha256=sha256(RAW).hexdigest())
    dom = replace(rb.dom, document_sha256=doc.document_sha256)
    rc = data.nav._chromium_receipt(req,doc,'text/html',data.SOURCE,'SPARK_BROKERED_DOM',
                                    transport_scope=rb.transport_scope,dom=dom)
    rb = replace(rb, document=doc,dom=dom,receipt=rc)
    view,refs = data.spark.document_snapshot(req,doc,step,mission=sample.FRAME.task_id,
                                               protected=lambda text:False,rendered=rb)
    return (req,rb,refs,RAW),view


class OwnerTests(unittest.TestCase):
    def setUp(self):
        self.pair,self.settled,self.binding = pair.unit(response())
        self.dialogue = pair.waiting(self.pair,self.binding)
        self.dialogue_at_return = (list(self.dialogue.notes), self.dialogue.pins)
        self.dialogue.notes = self.dialogue.notes[:2]
        self.dialogue.pins = self.dialogue.pins[:1]
        self.steps = path.OwnerSteps(self.pair,self.settled,data.OWNER,lambda text: False)
        self.deadline = time.monotonic()+15
        self.base = dict(binding=digest(self.binding),read_set=self.pair.seal)
        self.begin()

    def begin(self):
        self.steps.begin(self.dialogue,self.base,digest(['unit',len(self.dialogue.notes)]))

    def question(self, n):
        view = self.steps.view(data.OWNER,self.deadline)
        self.assertTrue(view['remaining_ms'] > 0 and not view['automatic_retry'])
        self.assertEqual(view['state'],self.steps.STEPS[n][1])
        self.assertEqual(view['heading'],None if not n else 'Public heading')
        body = dict(service='browser_document',id='def'[n]*32, action=self.steps.STEPS[n][2],
                    review_digest=view['review_digest'])
        if n == 1:
            body.update(text='Wróć do pierwszej karty')
        return body

    def before_return(self):
        body = self.question(0)
        self.assertEqual(self.steps.take(data.OWNER,body,self.deadline)['state'],'REQUESTED')
        self.assertIsNone(self.steps.view(data.OWNER,self.deadline))
        with self.assertRaises(PlatformHeld):
            self.steps.take(data.OWNER,body,self.deadline)
        proof = self.steps.consume(self.dialogue)
        self.assertEqual(proof['step'],'SHOW_SECOND')
        self.assertEqual(proof['target'],self.dialogue.wanted[1])
        self.dialogue.notes,self.dialogue.pins = self.dialogue_at_return

    def test_explicit_stop_only_after_return(self):
        self.before_return()
        self.begin()
        body = self.question(1)
        self.assertEqual(self.steps.take(data.OWNER,body,self.deadline)['state'],'REVIEW_REQUIRED')
        frame,ref = self.steps.consume(self.dialogue)
        self.assertEqual(frame.authority,'NONE')
        self.assertEqual(frame.task_id,self.pair.frame.task_id)
        self.assertEqual(self.steps.entries[1]['followup'],ref)
        self.dialogue.notes.append(dict(sample=dict(active=self.dialogue.pins[0].target)))
        self.begin()
        stop = self.question(2)
        for override in ({'action':'return_first'},{'id':body['id']},{'review_digest':body['review_digest']}):
            with self.subTest(field=next(iter(override))),self.assertRaises(PlatformHeld):
                self.steps.take(data.OWNER,dict(stop,**override),self.deadline)
        self.assertEqual(self.steps.take(data.OWNER,stop,self.deadline)['state'],'STOP_REQUESTED')
        self.assertEqual(self.steps.consume(self.dialogue)['step'],'OWNER_STOP')
        with self.assertRaises(PlatformHeld):
            self.begin()
        self.assertEqual(len({entry['question'] for entry in self.steps.entries}),3)

    def test_wrong_session_expired_and_unpermitted_fields(self):
        body = self.question(0)
        for patch_ in ({'action':'return_first'}, {'action':'owner_stop'}, {'text':'OK'}, {'id':self.settled.turn_id},
                       {'id':'0'*32}, {'review_digest':digest('stale')}, {'url':'https://owner.example'},
                       {'service':'browser_login'}):
            with self.subTest(patch=patch_), self.assertRaises(PlatformHeld):
                self.steps.take(data.OWNER,dict(body,**patch_),self.deadline)
        for owner,limit in (('another',self.deadline),(data.OWNER,0),(data.OWNER,time.monotonic()+60)):
            with self.assertRaises(PlatformHeld):
                self.steps.take(owner,body,limit)
        self.steps.close()
        with self.assertRaises(PlatformHeld):
            self.steps.take(data.OWNER,body,self.deadline)
        self.assertFalse(self.steps.entries)

    def test_heading_must_match_live_descriptor(self):
        self.before_return()
        self.dialogue.notes[2]['detail']['heading'] = digest('Totally different')
        with self.assertRaisesRegex(PlatformHeld,'C5_HEADING_DRIFT'):
            self.begin()

    def test_strict_public_heading_parser(self):
        self.assertEqual(path._sealed_heading(RAW,'Public heading',lambda s:False),'Public heading')
        for raw in (b'<title>Secret</title>',b'<h1>Secret</h1>',b'<h1 hidden>Public heading</h1>',
                    b'<h1>Public heading</h1><h1></h1>',b'<h1>Public heading<input></h1>',
                    b'<h1>Public heading',b'<h1>Public <script>heading</script></h1>'):
            with self.subTest(raw=raw),self.assertRaises(PlatformHeld):
                path._sealed_heading(raw,'Public heading',lambda s:False)
        with self.assertRaises(ExactCallError):
            path._sealed_heading(RAW,'Public heading',lambda s:True)

    def test_owner_boundary_rechecks_actual_session_and_guard(self):
        with TemporaryDirectory() as state:
            lock = RLock()
            chat = SimpleNamespace(lock=lock,closed=False,state=Path(state),pending={})
            registry = mc.ConnectRegistry(chat,lambda *a:None)
            conn = registry._connection(data.OWNER,mc.Service.BROWSER_DOCUMENT)
            body = self.question(0)
            guard = []
            def check():
                guard.append('checked')
            def request():
                return registry.request(data.OWNER,body,self.deadline,lambda s:False,check)
            with self.assertRaises(ExactCallError):
                request()
            # Exercise only the UI adapter on a dry shell. No route, launcher, signature or attestation is created.
            target = object.__new__(path.Retained)
            target.lock,target.deadline,target.steps = lock,self.deadline,self.steps
            target.done,target.running = False,True
            target.current = check
            conn.controller = target
            conn.cancel = chat.pending[data.OWNER] = object()
            self.assertEqual(request()[0],202)
            with self.assertRaises(ExactCallError):
                request()
            self.assertEqual(len(guard),4)
            self.assertEqual(len(self.steps.entries),1)

    def test_isolated_world_reads_twice_and_detaches(self):
        for answers,ok in [(['Public heading','Public heading'],True),(['Public heading','Other'],False),
                           ([None],False),(['\u202eabc'],False)]:
            released = []
            def send(kind,obj):
                if kind == 'Page.createIsolatedWorld':
                    return {'executionContextId':7}
                self.assertIn("querySelectorAll('h1')",obj['expression'])
                self.assertEqual(obj['contextId'],7)
                return {'result':{'value':answers.pop(0)}}
            session = SimpleNamespace(send=send,detach=lambda:released.append(True))
            page = SimpleNamespace(main_frame=object(),is_closed=lambda:False)
            browser = SimpleNamespace(page=page,profile=SimpleNamespace(require_running=lambda:None),
                                     context=SimpleNamespace(new_cdp_session=lambda p:session))
            pages = document_pair._Pages(browser,SimpleNamespace(_live=lambda _:None,binding=digest('page')))
            pages.handles = [None,(page,SimpleNamespace(frame=page.main_frame),dict(url='https://owner.example/'))]
            with patch('runtime.browser_agent.sparkhat_browser.document._dom_pin',return_value=('a','b','c','d')):
                if ok:
                    self.assertEqual(pages.heading_digest(),digest('Public heading'))
                else:
                    with self.assertRaises(PlatformHeld):
                        pages.heading_digest()
            self.assertEqual(released,[True])
