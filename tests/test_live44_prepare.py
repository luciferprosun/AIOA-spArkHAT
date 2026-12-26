"""Verify the frozen no-effect half of a D3 review. Never supply a signed decision."""
from contextlib import ExitStack
from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock
from types import SimpleNamespace
import json
import time
import unittest
from unittest.mock import patch, PropertyMock

import sys
import test_live44_p2_route as data
with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1]/'deploy/host_authority/live44'), *sys.path]):
    import p2_supervisor as host
from providers.exact import ExactCallError
from runtime.browser_agent import public_navigation as nav
from runtime.browser_agent.sparkhat_browser import c5_tabs, document_pair, p2_route as p2
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission import modular_connect as connect, spark_tool_contract as spark


def protect(_):
    return False


class PreparationTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack()
        self.addCleanup(stack.close)
        self.temp=Path(stack.enter_context(TemporaryDirectory()))
        self.chat=SimpleNamespace(state=self.temp,lock=RLock(),closed=False,pending={},swarm=None,coding_thread=None)
        self.enrollment=dict(owner_sha256=digest('Owner'),policy_sha256=digest('policy'),host_sha256=digest('host'))
        stack.enter_context(patch.object(nav,'_source',return_value=data.SOURCE))
        self.broker=nav.PublicNavigationBroker(chromium=True)
        self.registry=connect.ConnectRegistry(self.chat,None,browser_broker=self.broker)
        self.conn=self.registry._connection(data.OWNER,connect.Service.BROWSER_DOCUMENT)
        self.deadline=time.monotonic()+80
        req=data.request('/')
        self.body=dict(service='browser_document',id=req.request_id,action='read',navigation='spark_p2_pair',
                       operation=nav.CHROMIUM_OPERATION,arguments=dict(url=req.url,origin=req.origin))
        self.held=stack.enter_context(patch.object(p2,'_current',side_effect=FileNotFoundError))
        self.mocks=[stack.enter_context(patch.object(obj,f,side_effect=AssertionError('unexpected effect')))
                    for obj,f in ((self.broker,'render'),(self.broker,'read'),(self.registry,'_claim'),
                                  (document_pair,'render_pair'))]
        self.addCleanup(self.no_effect)
        # Isolate input projection. Never exercise any live service, effect or release.
        stack.enter_context(patch.object(nav.PublicNavigationBroker,'spark_enabled',new_callable=PropertyMock,return_value=True))
        self.egress=stack.enter_context(patch.object(self.broker,'qualified_egress',return_value=data.BINDING))
        stack.enter_context(patch.object(p2,'_enrolled',return_value=(self.enrollment,None)))
        stack.enter_context(patch.object(p2,'_authority_pin',return_value=digest('registry')))
        stack.enter_context(patch.object(p2,'_RECORD',self.temp/'record.json'))

    def no_effect(self):
        for mock in self.mocks:
            mock.assert_not_called()
        self.assertFalse(any(self.temp.iterdir()))

    def prepare(self,body=None):
        return json.loads(self.registry.prepare_spark(data.OWNER,body or self.body,self.deadline,protect,lambda:None))

    def test_exact_get_does_not_consume_or_send(self):
        info=self.prepare()
        self.assertEqual(info['request_sha256'],data.request('/').digest)
        self.assertEqual(info['operation'],spark.READ)
        self.assertEqual((info['method'],info['uses'],info['retries'],info['cost_usd']),('GET',1,0,0))
        self.assertLessEqual(info['expires_ns']-info['issued_ns'],60_000_000_000)
        self.held.assert_not_called()
        with self.assertRaisesRegex(ExactCallError,'PENDING'):
            self.prepare()
        with self.assertRaisesRegex(ExactCallError,'AUTHORIZATION_REQUIRED'):
            self.registry.request(data.OWNER,self.body,self.deadline,protect,lambda:None)
        self.assertIsNone(self.conn.review)
        with self.assertRaisesRegex(ExactCallError,'PREPARATION_REQUIRED'):
            self.registry.request(data.OWNER,self.body,self.deadline,protect,lambda:None)
        self.held.assert_called_once()

    def test_replacement_stop_replay_and_expiry(self):
        for change in ('page','session','args','binding','time'):
            with self.subTest(change=change):
                self.conn.page=None
                self.egress.return_value=data.BINDING
                self.prepare()
                command=self.body.copy()
                if change=='page':
                    self.conn.page=object()
                elif change=='session':
                    self.registry.stop(data.OWNER)
                elif change=='args':
                    command['navigation']='spark_p2'
                elif change=='binding':
                    self.egress.return_value=replace(data.BINDING)
                elif change=='time':
                    self.conn.review=replace(self.conn.review,deadline_ns=1)
                with self.assertRaisesRegex(ExactCallError,'PREPARATION'):
                    self.registry.request(data.OWNER,command,self.deadline,protect,lambda:None)
                self.assertIsNone(self.conn.review)
        self.held.assert_not_called()

    def test_no_request_or_authority_injection(self):
        for extra in ({'url':'https://example.org/'},{'signature':'x'},{'action':'grant'},
                      {'operation':spark.TYPE},{'id':'0'*32},{'navigation':'open'}):
            with self.subTest(extra=extra), self.assertRaises(ExactCallError):
                self.prepare({**self.body,**extra})
        self.assertIsNone(self.conn.review)

    def test_pair_needs_two_distinct_real_slots(self):
        helper=data.DocumentTests()
        def response(path,index,prior=None):
            req,step,rb=helper.example_read(path,index)
            _,refs=spark.document_snapshot(req,rb.document,step,mission=data.request('/').request_id,
                                           protected=protect,previous=prior,rendered=rb)
            return req,rb,refs,b'<a href="/details">Visible</a><a href="/hidden">Hidden by CSS</a>'
        first=response('/',1)
        second=response('/details',2)
        def page(rows):
            _,rb,refs,_=rows[-1]
            return connect.BrowserPage(rb.receipt['receipt_sha256'],data.ORIGIN,nav.CHROMIUM_TRANSPORT,
                  self.broker,self.deadline,(),frozenset([ip_address('8.8.8.8')]),refs,refs.dom_sha256,refs.egress_sha256,rows)
        self.conn.page=page((first,))
        link=dict(action='approve',service='browser_document',operation=spark.CLICK,
                  id=second[0].request_id,scope={'method':'GET','url':second[0].url},
                  arguments=dict(observation_sha256=first[2].snapshot_sha256,reference=first[2].links[0][0]))
        with self.assertRaises(ExactCallError):
            self.prepare(dict(link,scope={'method':'GET','url':data.ORIGIN+'/hidden'}))
        proposal=self.prepare(link)
        packet=self.check_projection(link, proposal)
        for change in (dict(target_tab='0'*32),dict(dns_sha256=digest('other')),
                       dict(reads=2),dict(parent=digest('other navigation')),dict(generation=True)):
            with self.subTest(key=tuple(change)), self.assertRaises(PlatformHeld):
                self.project({**packet,'material':{**packet['material'],**change}})
        self.assertEqual(proposal['parent_snapshot_sha256'],first[2].snapshot_sha256)
        self.assertEqual(proposal['request_sha256'],second[0].digest)
        self.registry.stop(data.OWNER)
        pair_request=data.request('/details',3)
        binding={k:digest('example '+k) for k in c5_tabs.BIND}
        binding.update(release=digest(data.SOURCE),core=canonical_sha256(data.BINDING),
                       task=digest([data.OWNER,first[2].mission]),
                       plan=digest([[obj[1].receipt['receipt_sha256'],obj[2].snapshot_sha256] for obj in (first,second)]))
        command=dict(action='approve',service='browser_document',operation=p2.PAIR,id=pair_request.request_id,
                     arguments=dict(origin=data.ORIGIN,url=pair_request.url),binding=binding)
        self.conn.page=page((first,response('/details',2,first[2])))
        with self.assertRaises(ExactCallError):
            self.prepare(command)
        self.conn.page=page((first,second))
        proposal=self.prepare(command)
        packet=self.check_projection(command,proposal)
        with self.assertRaises(PlatformHeld):
            self.project({**packet,'material':{**packet['material'],'rows':packet['material']['rows'][::-1]}})
        self.assertEqual(proposal['method'],'RENDER_ONLY')
        self.assertEqual(proposal['network_requests'],0)
        self.assertEqual(proposal['tabs'],2)
        self.assertEqual(proposal['parent_snapshot_sha256'],second[2].snapshot_sha256)

    def check_projection(self, command, expected):
        packet = self.conn.review.packet(command)
        self.assertEqual(self.project(packet), expected)
        return packet

    def project(self, packet, **changes):
        pin = dict(record=self.enrollment, stamp=digest('registry'), source=data.SOURCE,
                   boot=p2.linux.boot_id(), pid=data.BINDING.process_id, now=time.monotonic_ns(),
                   ticks=p2.linux._start_ticks(Path('/proc/self/stat').read_bytes(),data.BINDING.process_id))
        return host.project(packet, **{**pin, **changes})

    def test_private_projection_and_wrong_principal(self):
        value = self.prepare()
        packet = self.check_projection(self.body, value)
        for kwargs in [dict(boot='restarted'), dict(stamp=digest('revoked')), dict(ticks=1),
                       dict(pid=0), dict(now=value['issued_ns'] - 1), dict(now=value['expires_ns']),
                       dict(source=(data.SOURCE[0],digest('wrong capsule')))]:
            with self.subTest(key=tuple(kwargs)), self.assertRaises(PlatformHeld):
                self.project(packet, **kwargs)
        for change in (dict(command=dict(self.body,navigation='spark_p2')),
                       dict(subject=dict(value,uses=True)),dict(subject=dict(value,retries=1)),
                       dict(subject=dict(value,cost_usd=1)),dict(subject=dict(value,method='POST')),
                       dict(request=dict(packet['request'],url=data.ORIGIN+'/another')),
                       dict(egress=dict(packet['egress'],result_sha256=digest('other P1'))),
                       dict(egress=dict(packet['egress'],owner_session='0'*64)),
                       dict(material={}),dict(extra=True)):
            with self.subTest(key=tuple(change)), self.assertRaises(PlatformHeld):
                self.project({**packet,**change})

    def test_never_write_from_uninstalled_service(self):
        with patch.object(host, '_root_directory', side_effect=AssertionError), \
                patch.object(host, '_file', side_effect=AssertionError):
            with self.assertRaisesRegex(PlatformHeld, 'P2_INSTALLED_SUPERVISOR'):
                host.supervise_once(pub=None,links={},pins={},deadline=1)
            with self.assertRaisesRegex(PlatformHeld, 'P2_PUBLICATION'):
                with host._publication(None, {}, None):
                    self.fail('unexpected record')
            with self.assertRaisesRegex(PlatformHeld, 'P2_ROLE_LINK'):
                host.receive_question(link=None, role='owner_platform', core=None, deadline=1)
            with self.assertRaisesRegex(PlatformHeld, 'P2_ROLE_ORDER'):
                host.role_question('guardian_issuer', {}, [], anchors=None, live=None, source=None, core=None)

    def test_command_is_signed_and_preview_cannot_change(self):
        pair = self.prepare()
        preview = self.conn.review
        self.assertEqual(preview.packet(self.body)['request']['url'], data.request('/').url)
        self.assertEqual(pair['command_sha256'], digest(self.body))
        self.assertEqual(p2.next_body(pair, 'assessor', None)['schema'], 'aioa.live44.p2.assessor.v1')
        self.assertEqual(pair['format'], 'aioa.live44.p2.instruction.v2')
        self.registry.stop(data.OWNER)
        single = dict(self.body, navigation='spark_p2')
        single_subject = self.prepare(single)
        self.assertEqual(pair['request_sha256'], single_subject['request_sha256'])
        self.assertNotEqual(pair['command_sha256'], single_subject['command_sha256'])
        with self.assertRaises(PlatformHeld):
            preview.packet(single)

    def test_stop_during_prepare_or_review(self):
        for stop_at in (1, 2):
            counter = []
            def stop():
                counter.append(1)
                if len(counter) == stop_at:
                    self.registry.stop(data.OWNER)
            with self.subTest(stop_at=stop_at), self.assertRaisesRegex(ExactCallError, 'PREPARATION_CHANGED'):
                self.registry.prepare_spark(data.OWNER, self.body, self.deadline, protect, stop)
            self.assertIsNone(self.conn.review)
        from contextlib import contextmanager
        channel = object.__new__(p2.ReviewChannel)

        @contextmanager
        def private(review, command, current):
            self.assertFalse(self.chat.lock._is_owned())
            self.assertIs(review, self.conn.review)
            current()
            self.registry.stop(data.OWNER)
            yield digest('not a grant')

        with patch.object(channel, 'publication', side_effect=private), self.assertRaisesRegex(ExactCallError,'REVOKED'):
            self.registry.review_and_dispatch(data.OWNER, self.body, self.deadline, protect, lambda: None, channel)
        self.assertIsNone(self.conn.review)
        self.held.assert_not_called()

    def test_channel_loss_clears_review_without_retry(self):
        for other in (None, {}, lambda: True):
            with self.subTest(channel=type(other)), self.assertRaisesRegex(ExactCallError, 'PRIVATE_LINK'):
                self.registry.review_and_dispatch(data.OWNER, self.body, self.deadline, protect, lambda: None, other)
        channel = object.__new__(p2.ReviewChannel)
        with patch.object(channel, 'publication', side_effect=BrokenPipeError) as send, \
                self.assertRaisesRegex(ExactCallError,'REVOKED'):
            self.registry.review_and_dispatch(data.OWNER, self.body, self.deadline, protect, lambda: None, channel)
        send.assert_called_once()
        self.assertIsNone(self.conn.review)
        self.held.assert_not_called()

    def test_prefix_rejects_bad_order_or_unverified_material(self):
        info=self.prepare()
        body=p2.next_body(info,'assessor',None)
        self.assertEqual(body['decision'],'EXACT_GET_ONCE')
        for role,prior in [('owner_platform',None),('guardian_issuer','0'*64),('assessor',digest('wrong')),('other',None)]:
            with self.assertRaises(PlatformHeld):
                p2.next_body(info,role,prior)
        with self.assertRaises(PlatformHeld):
            p2.review_prefix(None,None,None,info,())
