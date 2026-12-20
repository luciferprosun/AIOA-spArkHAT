"""Private controlled pair preflight. No owner decision, receipt of a real action or external I/O."""
from dataclasses import replace
from hashlib import sha256
from ipaddress import ip_address
import json
from time import monotonic
from types import SimpleNamespace
import unittest

import test_live44_p2_route as data
import test_live44_prepare as preview
from providers.exact import ExactCallError
from runtime.browser_agent.sparkhat_browser import p2_route
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import spark_journey as path, spark_tool_contract as spark
from runtime.mission.modular_connect import BrowserPage
from runtime.mission.modular_hsce import TaskFrame, Outcome, Relation
from runtime.mission.modular_read import Review

FIRST, SECOND = (data.request('/'), data.request('/details',2))
PROMPT = f'Użyj Spark Browser. Odczytaj {FIRST.url} i odczytaj widoczny odnośnik {SECOND.url}'
FRAME = TaskFrame(FIRST.request_id, sha256(data.OWNER.encode()).hexdigest(), '2'*32, '3'*32, PROMPT,
                  frozenset(), relation=Relation.NEW_TASK, status='BOUND', authority='PUBLIC_READ',
                  original_input=PROMPT, outcomes=tuple(Outcome(r.url,spark.READ,'READ') for r in (FIRST,SECOND)))


def question(i, frame=FRAME, **changes):
    req = (FIRST,SECOND)[i-1]
    view = dict(binding=canonical_sha256(frame.journal()),tool=spark.READ,outcome=i,arguments={'url':req.url},
                provider='spark-brokered-dom',task=frame.task_id,turn=frame.turn_id,session=frame.session_id,
                scope=frame.evidence_scope_id)
    view.update(changes)
    return Review(json.dumps(view).encode(), b'{}', SimpleNamespace(operation_hash=digest(i),
                  digest=lambda: digest(['test',i])),{},None)


def response(pathname, idx):
    req, step, readback = data.DocumentTests().example_read(pathname,idx)
    snapshot,refs=spark.document_snapshot(req, readback.document, step, mission=FRAME.task_id,
                                         protected=preview.protect,rendered=readback)
    return (req,readback,refs,b'<a href="/details">Visible</a><a href="/hidden">Hidden by CSS</a>'),snapshot


def first_page():
    row,_=response('/',1)
    refs=row[2]
    return BrowserPage(digest('navigation'),data.ORIGIN,path.nav.CHROMIUM_TRANSPORT,object(),monotonic()+20,
                       (),frozenset({ip_address('8.8.8.8')}),refs,refs.dom_sha256,refs.egress_sha256,(row,))


class ExactJourneyTests(unittest.TestCase):
    def test_owner_bound_read_and_exact_link_preimage(self):
        for i,req,page in ((1,FIRST,None),(2,SECOND,first_page())):
            with self.subTest(step=i):
                anchor=path._exact(FRAME,data.OWNER,i,req.url)
                cmd,op,parent,effect=path._command(FRAME,i,req,page,question(i))
                self.assertEqual(anchor,cmd['core_read']['task'])
                self.assertEqual(cmd['core_read']['outcome'],i)
                self.assertEqual(op,(spark.READ,spark.CLICK)[i-1])
                material=p2_route.material(req,op,page,cmd)
                self.assertEqual((op,parent,effect),preview.host._effect(cmd,req,material,data.BINDING))
                other=dict(cmd,core_read={**cmd['core_read'],'outcome':3-i})
                with self.assertRaises(PlatformHeld):
                    preview.host._effect(other,req,material,data.BINDING)
        self.assertEqual(cmd['scope'],dict(method='GET',url=SECOND.url))
        self.assertNotEqual(material['parent'],page.responses[0][1].receipt['receipt_sha256'])
        self.assertEqual(material['parent'],page.receipt_sha256)

    def test_no_model_extension_of_scope(self):
        for change in (dict(session_id=data.OWNER),dict(relation=Relation.CONTINUE_TASK),
                       dict(authorization_constraints=frozenset({'no_public_tools'})),
                       dict(authority='NONE'),dict(original_input=FIRST.url),
                       dict(outcomes=FRAME.outcomes[::-1]),dict(selected_outcome=1)):
            with self.subTest(change=tuple(change)),self.assertRaises(ExactCallError):
                path._exact(replace(FRAME,**change),data.OWNER,2,SECOND.url)
        with self.assertRaises(ExactCallError):
            path._exact(FRAME,data.OWNER,2,data.ORIGIN+'/hidden')

    def test_changed_review_denied_before_use(self):
        page=first_page()
        for change in (dict(tool='web_fetch'),dict(scope='stale'),dict(session='swapped'),dict(outcome=1),
                       dict(binding=digest('other')),dict(arguments=dict(url=FIRST.url)),dict(turn='old')):
            with self.subTest(change=tuple(change)),self.assertRaises(ExactCallError):
                path._command(FRAME,2,SECOND,page,question(2,**change))

    def test_no_missing_or_changed_visible_link(self):
        page=first_page()
        for wrong in (None,replace(page,expires=0),replace(page,responses=page.responses*2),
                      replace(page,origin='https://example.org'),replace(page,dom_sha256=digest('other')),
                      replace(page,spark_references=replace(page.spark_references,links=()))):
            with self.subTest(sample=type(wrong)),self.assertRaises((ExactCallError,PlatformHeld)):
                path._command(FRAME,2,SECOND,wrong,question(2))
        with self.assertRaises(ExactCallError):
            path._command(FRAME,1,FIRST,page,question(1))

    def test_no_unsigned_pair_service_or_grant(self):
        with self.assertRaisesRegex(ExactCallError,'PRIVATE_LINK'):
            path.Journey(None,None,(),None,None,monotonic()+30)
        for link in (None,{},object()):
            with self.assertRaises(PlatformHeld):
                p2_route.ReviewChannel(link)
