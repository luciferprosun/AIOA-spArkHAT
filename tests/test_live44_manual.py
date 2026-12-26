"""E1 and E3 offline dispatch exclusion. No browser, profile storage, login, signing or external service."""
from pathlib import Path
import os
from tempfile import TemporaryDirectory
from threading import RLock
import time
from types import SimpleNamespace
import unittest

from providers.exact import ExactCallError
from runtime.browser_agent.sparkhat_browser import owner_interval as oi
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.mission import modular_chat,modular_connect
from runtime.mission.question import QuestionMission


class ManualTests(unittest.TestCase):
    def setUp(self):
        state = Path(self.enterContext(TemporaryDirectory()))
        fd = os.open(state/'writer.lock',os.O_CREAT|os.O_RDWR|os.O_EXCL,0o600)
        self.addCleanup(os.close,fd)
        self.chat = SimpleNamespace(lock=RLock(),closed=False,pending={},projects={},documents={},state=state,
            writer=fd,read_only=True,private_lab=False,swarm=None,read_host=None,coding_thread=None,spark_p1=None,coding_effects=None,
            operator_secret=None,web_agent=True)
        self.registry = self.chat.connect = modular_connect.ConnectRegistry(self.chat,None)
        self.gate = self.registry.interlock
        self.session = digest('session reference')
        self.profile = digest('separate profile')
        self.nonce = digest('test challenge')
        self.deadline = time.monotonic_ns()+10**10

    def interval(self, lane=oi.CONTROLLED):
        return oi.Interval(self.gate,self.session,lane,self.profile,self.nonce,self.deadline)

    def simulate(self, item, i, detail):
        q = item.question()
        self.assertEqual(q['action'],oi.STAGES[i])
        self.assertFalse(any(q['limits'].values()))
        item.record(q,digest(['unit only',i]),detail)

    def paused(self):
        item = self.interval()
        self.gate.enter(item)
        self.simulate(item,0,dict(authority='NONE',agent_detached=True))
        self.simulate(item,1,dict(signal='DONE'))
        return item

    def test_inflight_or_foreign_session_cannot_be_interrupted(self):
        with self.gate.traffic('POST','/api/mod/chat'):
            with self.assertRaises(PlatformHeld):
                self.interval()
        self.chat.pending['other'] = object()
        with self.assertRaises(PlatformHeld):
            self.interval()
        self.chat.pending.clear()
        self.registry._connection(digest('another'),modular_connect.Service.BROWSER_DOCUMENT)
        with self.assertRaises(PlatformHeld):
            self.interval()
        self.assertIsNone(self.gate.active)

    def test_prior_grant_revoked_no_restoration_and_no_unsigned_resume(self):
        connection = self.registry._connection(self.session,modular_connect.Service.BROWSER_DOCUMENT)
        connection.grant,connection.page,connection.result = object(),object(),{'old':True}
        connection.verified = True
        item = self.paused()
        self.assertFalse(any((connection.page,connection.grant,connection.verified,connection.result)))
        self.assertEqual(item.state,'SEPARATE_RESUME_REQUIRED')
        self.assertFalse(item.result.can_dispatch or item.result.can_resume or item.result.authentication_verified)
        proof = dict(manual_profile_closed=True,empty=True,new_profile_sha256=digest('clean'),
                     independent_measurement_sha256=digest('distinct'))
        for change in (dict(empty=False),dict(new_profile_sha256=self.profile),dict(manual_profile_closed=False),
                       dict(independent_measurement_sha256=proof['new_profile_sha256'])):
            with self.subTest(field=next(iter(change))),self.assertRaises(PlatformHeld):
                self.simulate(item,2,{**proof,**change})
        self.simulate(item,2,proof)
        self.assertEqual(item.state,'RESUME_REQUIRED')
        self.simulate(item,3,dict(authority='NONE',new_profile_sha256=item.clean,grants_restored=0))
        with self.assertRaises(PlatformHeld):
            self.gate.leave(item,SimpleNamespace(completed=True))
        with self.assertRaises(ExactCallError):
            self.gate.guard()
        self.assertFalse(connection.grant or connection.page)

    def test_google_is_passive_and_no_content_is_admitted(self):
        item = self.interval(oi.GOOGLE)
        self.gate.enter(item)
        self.simulate(item,0,dict(authority='NONE',agent_detached=True))
        for name in ('url','image','cookie','otp','form','account','text','logged_in'):
            with self.subTest(field=name),self.assertRaises(PlatformHeld):
                self.simulate(item,1,{'signal':'DONE',name:'unexpected'})
        self.assertEqual(item.state,'MANUAL_ONLY')
        self.assertEqual(self.gate.status(self.session)['tools'],'HELD')
        self.assertNotIn('lane',self.gate.status('someone else'))
        for method,path in [('POST','chat'),('POST','connections'),('GET','read-approval'),('POST','read-approval'),
                            ('GET','catalog'),('GET','status'),('POST','coding'),('POST','modules'),('POST','mode')]:
            with self.subTest(method=method,path=path),self.assertRaisesRegex(ExactCallError,'OWNER_MANUAL_ONLY'):
                with self.gate.traffic(method,'/api/mod/'+path):
                    self.fail()
        with self.assertRaises(ExactCallError):
            self.registry.request(self.session,None,None,None,None)
        name = modular_chat.ModularChat
        status,result = name.request(self.chat,self.session,modular_chat.PROGRESS,None)
        self.assertEqual(status,200)
        self.assertFalse(result['events'] or result['owner_pause']['authentication_verified'])
        stop,result = name.request(self.chat,self.session,'/api/mod/stop',{})
        self.assertEqual(stop,200)
        self.assertTrue(item.stop.is_set())
        with self.assertRaises(PlatformHeld):
            item.question()

    def test_prune_or_stop_is_irreversible(self):
        item = self.paused()
        self.registry.prune(set())
        self.assertTrue(item.stop.is_set())
        with self.assertRaises(PlatformHeld):
            self.gate.check(item)
        with self.assertRaises(ExactCallError):
            self.gate.guard()

    def test_scope_drift_retained_and_same_writer_required(self):
        for lane in ('GOOGLE','RESUME','auto',True,None):
            with self.subTest(lane=lane), self.assertRaises(PlatformHeld):
                self.interval(lane)
        item = self.interval()
        (self.chat.state/'writer.lock').rename(self.chat.state/'spent')
        (self.chat.state/'writer.lock').touch(mode=0o600)
        with self.assertRaises(PlatformHeld):
            self.gate.enter(item)

    def test_no_web_approval_or_account_claim(self):
        with self.assertRaisesRegex(ExactCallError,'OWNER_PROTECTED_LINK'):
            QuestionMission.manual_interval(None,None,lane=oi.GOOGLE,profile_sha256=self.profile,
                                            until_ns=self.deadline,channel=None)
        with self.assertRaises(PlatformHeld):
            oi.ProtectedInterval(gate=self.gate,session=self.session,lane=oi.CONTROLLED,
                profile=self.profile,until=self.deadline,channel=None,guard=lambda:True)
        self.assertIsNone(self.gate.active)
