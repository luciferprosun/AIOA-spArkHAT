"""Exercise both sides of the retained protocol with deterministic page handles, without a browser."""
from dataclasses import asdict, replace
from threading import Event
from time import monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from runtime.browser_agent.sparkhat_browser import c5_session as session, c5_tabs as tabs
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import canonical_bytes, digest


class Handles:
    def __init__(self):
        self.binding = {k:digest('isolated '+k) for k in tabs.BIND}
        self.documents = [dict(url='https://www.iana.org/'+end) for end in ('','domains')]
        self.visible = [[digest('link')], []]
        self.fence = tabs.TabFence(self.binding, tuple(digest(row['url']) for row in self.documents),
                                   Event(), monotonic_ns()+20_000_000_000)
        self.watch = tabs.TargetWatch(self.binding, 'unit-context')
        self.watch.arm([])
        self.browser = SimpleNamespace(_page=None)
        self.proofs = []
        self.handles = []
        self.focuses = []
        self.creations = 0

    def open(self, watch, row, doc):
        index = self.creations
        pin = tabs.PagePin(watch.context, digest(str(index)), digest(['loader', index]),
                           digest(row['url']), digest(['renderer',index]))
        with self.fence.before_create(self.fence.binding, self.pins(), pin.url):
            self.creations += 1
            self.browser._page = SimpleNamespace(evaluate=lambda _: 'visible')
            self.handles.append((self.browser._page,pin))
            self.proofs.append(dict(visible_sha256=self.visible[index]))
            info = dict(type='page', targetId=str(index), browserContextId='unit-context')
            watch.event(watch.sequence+1, 'targetCreated', dict(targetInfo=info))
            self.fence.confirm(self.fence.binding, self.pins())
            return watch.sample(self.pins(),pin.target)

    def heading_digest(self):
        return digest('Public heading')

    def pins(self):
        return tuple(v for _, v in self.handles)

    def focus(self, slot, watch):
        bound = self.fence.select(self.fence.binding,self.pins(),slot)
        self.focuses.append(slot)
        self.browser._page = self.handles[slot][0]
        return watch.sample(self.pins(), bound.target)


class RetainedTests(unittest.TestCase):
    def setUp(self):
        self.pages = pages = Handles()
        self.dialogue = session.Dialogue(pages.binding, pages.documents, pages.visible)
        self.disturb = None
        self.change = None

    def request(self):
        dlg = self.dialogue
        proof = None
        if len(dlg.notes) == 2:
            proof = dict(step='SHOW_SECOND',owner=digest('test-link'),target=dlg.wanted[1])
        if len(dlg.notes) == 6:
            proof = dict(step='OWNER_STOP',owner=digest('test-stop'),target=dlg.pins[0].target)
        if len(dlg.notes) == 5:
            proof = dict(decision=digest('test-only'),subject=digest('subject'),
                         from_target=dlg.pins[1].target, to_target=dlg.pins[0].target)
        command = session._parse(dlg.request(proof)[:-1], 1024)
        if self.disturb:
            self.disturb(len(dlg.notes),command)
        return command

    def respond(self, packet):
        if self.change:
            self.change(len(self.dialogue.notes),packet)
        self.dialogue.accept(canonical_bytes(packet))

    def exercise(self):
        pages = self.pages
        with patch.object(session,'_receive',side_effect=self.request), \
             patch.object(session,'_respond',side_effect=self.respond):
            return session.hold_pages(pages, pages.watch, (None,None), dict(documents=pages.documents))

    def test_same_context_through_return_and_latched_stop(self):
        samples,tip = self.exercise()
        pages,watch = self.pages,self.pages.watch
        self.assertEqual(pages.creations,2)
        self.assertEqual(pages.focuses,[0])
        self.assertTrue(pages.fence.stop.is_set() and pages.fence.stopped and watch.stopping)
        self.assertEqual(tip, self.dialogue.tip)
        self.assertEqual([x['active'] for x in samples], [None]+[digest(k) for k in '011100'])
        self.assertEqual([a['detail'] for a in self.dialogue.notes[3:5]], ['C5_TAB_LIMIT','C5_POPUP_DENIED'])
        with self.assertRaises(RuntimeError):
            pages.fence.select(pages.fence.binding,pages.pins(),1)
        for t in ('1','0'):
            watch.event(watch.sequence+1, 'targetDestroyed', dict(targetId=t))
        result = dict(samples=samples, tip=tip, pages=[asdict(p) for p in pages.pins()], **watch.drained())
        self.dialogue.verify_shutdown(result)
        with self.assertRaises(PlatformHeld):
            self.dialogue.verify_shutdown({**result, 'tip':digest('other')})
        with self.assertRaises(PlatformHeld):
            self.dialogue.request()

    def test_stop_at_any_command_excludes_later_effects(self):
        for where in range(7):
            self.setUp()
            def stop(n, command):
                if n == where:
                    self.pages.fence.stop.set()
            self.disturb = stop
            with self.subTest(where=where), self.assertRaises(RuntimeError):
                self.exercise()
            self.assertEqual(self.pages.creations,max(0,min(where-1,2)))
            self.assertEqual(self.pages.focuses,[0] if where==6 else [])

    def test_spliced_frames_and_stale_handle(self):
        for field in ('previous','event','sequence','proof','context','loader'):
            self.setUp()
            def change(n, command):
                if n == 5:
                    if field == 'proof':
                        command['proof']['to_target'] = digest('other')
                    elif field in ('context','loader'):
                        page,pin = self.pages.handles[0]
                        self.pages.handles[0] = (page,replace(pin,**{field:digest('other')}))
                    else:
                        command[field]=0
            self.disturb = change
            with self.subTest(field=field), self.assertRaises((PlatformHeld,RuntimeError)):
                self.exercise()
            self.assertFalse(self.pages.focuses)

    def test_corrupt_response_is_terminal(self):
        for field, where in [('visible',2),('detail',3),('context',4),('detail',5),
                             ('active',5),('peak',2),('sequence',3),('target',5),('request',6)]:
            self.setUp()
            def change(n, row):
                if n != where:
                    return
                if field in ('active','peak','sequence'):
                    row['sample'][field]=3
                elif field == 'target':
                    row['pages'][0][field]=digest('swapped')
                else:
                    row[field]=digest('wrong')
            self.change = change
            with self.subTest(field=field,where=where), self.assertRaises(PlatformHeld):
                self.exercise()
            self.assertTrue(self.dialogue.failed)
            with self.assertRaises(PlatformHeld):
                self.dialogue.request()

    def test_no_default_second_tab_or_stop(self):
        for where in (2,6):
            for change in (None, 'step', 'target', 'owner'):
                self.setUp()
                def corrupt(n, command):
                    if where != n:
                        return
                    if change is None:
                        command['proof'] = None
                    else:
                        command['proof'][change] = digest('other') if change == 'target' else 'invalid'
                self.disturb = corrupt
                with self.subTest(where=where, field=change), self.assertRaises((PlatformHeld,RuntimeError,ValueError)):
                    self.exercise()
                self.assertEqual(self.pages.creations, 1 if where == 2 else 2)
                self.assertFalse(self.pages.watch.stopping)

    def test_malformed_wire_rejected(self):
        for value in (b'{} ', b'{"a":1,"a":2}', b'{"a":0.0}',b'false',b'{}'*512):
            with self.subTest(raw=value[:8]), self.assertRaises(ValueError):
                session._parse(value,1024)
