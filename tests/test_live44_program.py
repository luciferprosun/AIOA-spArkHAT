"""Boundary checks for same-Core P1 -> P2 -> retained render. No launcher, credentials or signatures."""
from dataclasses import replace
from hashlib import sha256
from threading import RLock
import time
from types import SimpleNamespace
import unittest

import test_live44_journey as sample
import test_live44_correspondence as pair
from providers.exact import ExactCallError
from runtime.host_authority_platform.wire import digest
from runtime.mission import modular_chat as hub, modular_connect as mc, spark_journey as j

OWNER = sample.data.OWNER
TURN = sample.FRAME.turn_id
FORM = dict(id=TURN,prompt=sample.PROMPT,model='model',mode='AUTO')


def fake_chat():
    chat = SimpleNamespace(nosana=None,verified_sources={},projects={},read_only=True,private_lab=False,spark_p1=True,
        _mode_ready=lambda mode:True,web_agent=True,live=None,_spark_ready=lambda:True,
        operator_secret=None,coding_effects=None,read_host=object(),agent_progress={},lock=RLock(),closed=False)
    chat.connect = mc.ConnectRegistry(chat,None,browser_broker=SimpleNamespace(
        qualified_egress=lambda session: sample.data.BINDING))
    return chat


class ProgramTests(unittest.TestCase):
    def route(self,chat,body,**opts):
        return hub.ModularChat._route_unified(chat,OWNER,body,(),frozenset(),native_allowed=True,**opts)

    def test_pl_en_existing_intent_only_with_scoped_turn(self):
        for prompt in [sample.PROMPT,
                       f'Use Spark Browser. Read {sample.FIRST.url} and read the visible link {sample.SECOND.url}',
                       f'Użyj Spark Browser. Odczytaj {sample.FIRST.url} i pokaż mi widoczny link '
                       f'{sample.SECOND.url} do zatwierdzenia. Po mojej zgodzie odczytaj go w drugiej karcie.']:
            with self.subTest(prompt=prompt):
                chat = fake_chat()
                body = dict(FORM,prompt=prompt)
                _,intent,_ = self.route(chat,body)
                self.assertFalse(intent.native_auto)
                self.assertEqual(intent.issue,'MOD_EXACT_SOURCE_REQUIRED')
                chat.connect._pair_turns = {OWNER:(TURN,(),0)}
                request,intent,_ = self.route(chat,body,denies=frozenset({'no_github'}))
                self.assertTrue(intent.native_auto)
                self.assertEqual(request['mode'],'AGENT')
                self.assertEqual(j._two_urls(prompt),(sample.FIRST.url,sample.SECOND.url))

    def test_cannot_broaden_authority(self):
        chat = fake_chat()
        chat.connect._pair_turns = {OWNER:(TURN,(),0)}
        for variation in ({'id':'4'*32},{'prompt':sample.PROMPT.replace(sample.SECOND.url,'https://example.org/b')},
              {'prompt':sample.PROMPT.replace(sample.SECOND.url,'https://accounts.google.com/b')},
              {'prompt':sample.PROMPT.replace(sample.SECOND.url,sample.FIRST.url)},
              {'prompt':sample.PROMPT+' i https://example.org/more'},
              {'prompt':sample.PROMPT.replace('Spark Browser','agent')},
              {'prompt':sample.PROMPT+'?query=extra'},{'hat':'unsupported'}):
            with self.subTest(variation=variation), self.assertRaises(ExactCallError):
                self.route(chat,dict(FORM,**variation))
        with self.assertRaises(ExactCallError):
            self.route(chat,FORM,denies={'no_public_tools'})
        chat._spark_ready = lambda:False
        with self.assertRaises(ExactCallError):
            self.route(chat,FORM)

    def test_model_and_prompt_bound_before_exchange(self):
        scope = SimpleNamespace(session=OWNER,prompt_sha256=sha256(sample.PROMPT.encode()).hexdigest(),model='model')
        self.assertEqual(j.Program.match(scope,OWNER,FORM),(sample.FIRST.url,sample.SECOND.url))
        for change in (dict(mode='AGENT'),dict(model='different'),dict(prompt=sample.PROMPT+' '),
                       dict(credential='invalid'),dict(id='0'*32),dict(automatic_retry=True)):
            with self.subTest(field=next(iter(change))),self.assertRaises(ExactCallError):
                j.Program.match(scope,OWNER,{**FORM,**change})
        with self.assertRaises(ExactCallError):
            j.Program.match(scope,'9'*64,FORM)

    def test_generate_render_subject_from_two_sealed_reads(self):
        observed,_,binding = pair.unit()
        broker = fake_chat().connect.browser_broker
        observed = replace(observed,page=replace(observed.page,broker=broker))
        pins = tuple(binding[k] for k in ('observer','process','profile','lease'))
        body = j._pair_body(observed,OWNER,broker,*pins)
        self.assertEqual(body['binding'],binding)
        self.assertEqual(body['arguments'],dict(url=sample.SECOND.url,origin=sample.data.ORIGIN))
        self.assertEqual(body['operation'],'spark_browser.render_pair')
        self.assertNotIn(body['id'],[r[0].request_id for r in observed.page.responses])
        with self.assertRaises(ExactCallError):
            j._pair_body(observed,OWNER,broker,*([pins[0]]*4))
        with self.assertRaises(ExactCallError):
            j._pair_body(observed,digest('another'),broker,*pins)

    def test_read_only_surface_keeps_connections_closed_and_requires_active_context(self):
        chat = fake_chat()
        def step(path,body,owner=object()):
            return hub.ModularChat.request(chat,OWNER,path,body,connect_guard=lambda:None,owner=owner,
                                            session_expires=time.monotonic()+2)
        for action in ('owner_stop','return_first','show_second'):
            body = dict(action=action,id='4'*32,service='browser_document',review_digest='1'*64)
            with self.subTest(action=action):
                with self.assertRaisesRegex(ExactCallError,'READ_PROFILE_DENIED'):
                    step(hub.CONNECTIONS,body)
                with self.assertRaisesRegex(ExactCallError,'C5_OWNER_REQUIRED'):
                    step(hub.SPARK_P1,body,None)
                with self.assertRaisesRegex(ExactCallError,'C5_NOT_WAITING'):
                    step(hub.SPARK_P1,body)
        self.assertEqual(step(hub.PROGRESS,None),(200,{'task_id':None,'events':[]}))

    def test_neither_web_payload_nor_arbitrary_links_arm_program(self):
        chat = fake_chat()
        with self.assertRaises(ExactCallError):
            with chat.connect.arm_program(SimpleNamespace()):
                self.fail()
        with self.assertRaises(ExactCallError):
            j.Program(session=OWNER,prompt_sha256=digest('example'),model='model',channels=(object(),)*3,
                      witness=None,observer_pin=None,decisions=None,process=digest('p'),profile=digest('r'),
                      lease=digest('lease'),until_ns=time.monotonic_ns()+10**9)
        self.assertIsNone(chat.connect.program)
