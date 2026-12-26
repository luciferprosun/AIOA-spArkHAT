"""Offline E2 control and event protocol. No Chromium, site publication or approval."""
from html.parser import HTMLParser
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

from providers.exact import ExactCallError
from runtime.browser_agent.sparkhat_browser import e2_control as e2
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.mission import modular_connect, spark_tool_contract as spark


def meta():
    return dict(url='https://owner.example/check',binding=digest('unit only'),mime='text/html',digest=e2.CONTENT,
                expires_ns=time.monotonic_ns()+2*10**9)


class Page:
    """Fixed test surface. Intentionally no scripting, navigation, downloads or transport."""
    def __init__(self):
        self.opened = self.duplicate = self.unknown = False
        self.visible = True
        self.attempts = []
        self.url = meta()['url']
        self.page = self
        self.context = SimpleNamespace(pages=[self])
        self.identity = digest('page route')

    def opener(self):
        return None

    def evaluate(self, expression):
        assert expression == 'document.visibilityState'
        return 'visible' if self.visible else 'hidden'

    def dom(self, *_):
        text = e2.LABEL
        if self.opened:
            text += ' '+e2.RESULT
        return (self.url,'',text),dict(target_sha256=self.identity,visible_sha256=[])

    def locator(self, selector):
        if selector not in (e2.SELECTOR,'main > details#proof','main > details#proof > p#result'):
            return SimpleNamespace(count=lambda:0)
        return SimpleNamespace(count=lambda:2 if self.duplicate else 1,
            is_visible=lambda:selector == e2.SELECTOR or self.opened,
            inner_text=lambda **_:e2.LABEL if selector == e2.SELECTOR else e2.RESULT,
            get_attribute=lambda *a,**k:'' if self.opened else None)

    def click(self, selector, timeout):
        self.attempts.append(selector)
        assert selector == e2.SELECTOR and timeout == 500
        self.opened = not self.unknown


class DisclosureTests(unittest.TestCase):
    def setUp(self):
        self.data = meta()
        self.page = Page()
        self.outputs = []
        self.stopped = False

    def step(self, *, interrupt=None, **kw):
        def current():
            if self.stopped:
                raise RuntimeError('STOP')
        def receive():
            result = dict(binding=self.data['binding'],claim=digest('offline unit only'),
                          state=digest(self.outputs[0]['before']),action='OPEN_DISCLOSURE_ONCE')
            result.update(kw)
            if interrupt:
                interrupt()
            return result
        with patch.object(e2,'_dom_evidence',side_effect=self.page.dom):
            return e2._step(self.page,None,self.data,receive,self.outputs.append,current)

    def test_exact_static_source(self):
        class Contents(HTMLParser):
            tags = []
            def handle_starttag(self,tag,attrs):
                self.tags.append(tag)
                for key,val in attrs:
                    if (tag,key,val) == ('meta','name','viewport'):
                        continue
                    if key.startswith('on') or key in ('href','src','srcset','action','name'):
                        raise AssertionError('not inert')
        parser = Contents()
        parser.feed(e2.BODY.decode())
        parser.close()
        self.assertEqual(parser.tags.count('summary'),1)
        self.assertEqual(parser.tags.count('details'),1)
        self.assertFalse(set(parser.tags)&{'script','a','form','input','iframe','video','button'})
        self.assertNotIn(b'url(',e2.BODY)
        self.assertEqual(e2._input(self.data,e2.BODY).body,e2.BODY)
        for modification,raw in (({},e2.BODY+b' '),({'url':'https://accounts.google.com/'},e2.BODY),
                                 ({'selector':'#other'},e2.BODY),({'expires_ns':1},e2.BODY),
                                 ({'digest':'0'*64},e2.BODY),({'mime':'text/plain'},e2.BODY)):
            with self.subTest(field=str(modification)),self.assertRaises(PlatformHeld):
                e2._input(dict(self.data,**modification),raw)

    def test_one_control_and_closed_to_open_observation(self):
        summary = self.step()
        before,after = self.outputs[0]['before'],self.outputs[1]['after']
        self.assertEqual(self.page.attempts,[e2.SELECTOR])
        self.assertEqual(e2.transition(before,after),summary['transition'])
        call = e2._decision(self.data,before)
        self.assertEqual(call.name,spark.CLICK)
        self.assertTrue(call.valid())
        self.assertEqual(set(dict(call.arguments)),{'observation_sha256','reference'})
        with self.assertRaises(PlatformHeld):
            self.step()
        self.assertEqual(self.page.attempts,[e2.SELECTOR])

    def test_no_blind_click_on_changed_or_cancelled_control(self):
        for key in ('early_stop','duplicate','hidden','wrong_target','stop_before_click','popup'):
            self.setUp()
            if key == 'early_stop':
                self.stopped = True
            if key == 'duplicate':
                self.page.duplicate = True
            if key == 'hidden':
                self.page.visible = False
            if key == 'wrong_target':
                self.page.url += '/different'
            if key == 'popup':
                self.page.context.pages.append(Page())
            with self.subTest(key=key),self.assertRaises((PlatformHeld,RuntimeError)):
                self.step(interrupt=(lambda:setattr(self,'stopped',True)) if key == 'stop_before_click' else None)
            self.assertFalse(self.page.attempts)

    def test_wrong_command_or_stale_commitment_rejected(self):
        for case in [dict(binding=digest('other')),dict(action='CLICK'),dict(state=digest('old')),
                     dict(claim='0'*64),dict(url=self.data['url']),dict(selector=e2.SELECTOR)]:
            self.setUp()
            with self.subTest(key=next(iter(case))),self.assertRaises(PlatformHeld):
                self.step(**case)
            self.assertFalse(self.page.attempts)

    def test_ambiguous_result_gets_no_retry(self):
        self.page.unknown = True
        with self.assertRaises(PlatformHeld):
            self.step()
        self.assertEqual(self.page.attempts,[e2.SELECTOR])
        self.assertEqual(len(self.outputs),1)

    def test_substituted_result_and_forged_grants_do_not_count(self):
        self.step()
        before,after = self.outputs[0]['before'],self.outputs[1]['after']
        for field in ('target','element','document','active','opened','visible'):
            with self.subTest(field=field),self.assertRaises(PlatformHeld):
                e2.transition(before,dict(after,**{field:digest('other')}))
        with self.assertRaises(PlatformHeld):
            e2._warrant(SimpleNamespace(operation_class=e2.SCOPE),{})
        with self.assertRaises(PlatformHeld):
            e2._verify_claim(SimpleNamespace(),None,None,None,None)
        with self.assertRaises(ExactCallError):
            modular_connect.ConnectRegistry.controlled_disclosure(None,None,object(),0,None,None)
        with self.assertRaises(PlatformHeld):
            e2._run(None,None,None,None,None,None)
