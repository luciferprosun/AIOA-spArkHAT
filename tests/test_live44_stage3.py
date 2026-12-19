"""Offline release and multi-page invariants. No drive, authentication, browser or transport."""
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch

from runtime.browser_agent.sparkhat_browser import (
    _h2_launch, c5_tabs, core, document_pair as pair, manual_return, p2_route,
)
from runtime.host_authority_platform import PlatformHeld
from runtime.host_authority_platform.wire import digest
from runtime.meta_hackathon.runtime_adapter import SOURCE_FILES

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / 'deploy/host_authority/live44'
with patch.object(sys, 'path', [str(HOST), str(ROOT), str(ROOT/'runtime'), *sys.path]):
    import cross_uid
    import role_manager
    import role_transfer
    import release_target


class BindingTests(unittest.TestCase):
    def test_manager_is_protected_before_any_resource_is_created(self):
        with patch.object(os, 'mkdir', side_effect=AssertionError('unexpected host change')):
            with self.assertRaisesRegex(PlatformHeld, 'MANAGER_IMAGE'):
                with role_manager.attempt_resources(None, threading.Event()):
                    self.fail('unprotected service')
        with self.assertRaisesRegex(PlatformHeld, 'PROTECTED_IMAGE'):
            release_target._read_bound_release({})

    def test_image_and_component_coverage(self):
        self.assertEqual({p.stem for p in HOST.glob('*.py')}, set(release_target.FILES))
        self.assertEqual(len(release_target.FILES), len(set(release_target.FILES)))
        self.assertEqual(len(SOURCE_FILES), len(set(SOURCE_FILES)))
        for module in ('document_pair', 'c5_tabs', 'document_tabs', 'p2_route', 'native_quarantine',
                       'manual_return', 'core', 'browser'):
            name = 'sparkhat_browser/' + module + '.py'
            self.assertIn(name, _h2_launch._COMPONENTS)
            self.assertIn('runtime/browser_agent/' + name, SOURCE_FILES)
        self.assertIn('mission/modular_connect.py', _h2_launch._CORE_COMPONENTS)
        self.assertEqual(len(_h2_launch._component_seal(ROOT)), 64)

    def test_attempt_cannot_select_another_resource(self):
        self.assertEqual(role_manager._attempt_name('1'*32), 'aioa-h2-'+'1'*32)
        for value in (None, '', '0'*32, 'f'*31, '../tracefs', 'f'*32+'-boot'):
            with self.assertRaises(PlatformHeld):
                role_manager._attempt_name(value)

    def test_only_exact_crypto_extension_has_its_measured_size(self):
        from tempfile import TemporaryDirectory
        from runtime.host_authority_platform import image_manifest as manifest

        with TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / manifest._CRYPTO_PATH
            path.parent.mkdir(parents=True)
            with path.open('xb') as f:
                f.truncate(8_388_608)
            with self.assertRaisesRegex(PlatformHeld, 'HOST_IMAGE_ENTRY_DENIED'):
                manifest.image_files(root)
            with path.open('r+b') as f:
                f.truncate(14_434_376)
            with self.assertRaisesRegex(PlatformHeld, 'HOST_CRYPTO_IMAGE_CHANGED'):
                manifest.image_files(root)
            path.rename(path.with_name('other.so'))
            with self.assertRaisesRegex(PlatformHeld, 'HOST_IMAGE_ENTRY_DENIED'):
                manifest.image_files(root)

    def test_cpu_coverage_has_no_truncated_group(self):
        self.assertEqual(role_manager._mask({0, 31, 32, 63, 64}), '00000001,80000001,80000001')
        for bad in (set(), {-1}, {True}, {4096}):
            with self.assertRaises(PlatformHeld):
                role_manager._mask(bad)

    def test_child_channels_do_not_alias(self):
        mapped = {role: role_manager._port_names(role) for role in role_transfer._CHILDREN}
        self.assertEqual(len({edge for ports in mapped.values() for edge in ports}), 10)
        for role in ('core', 'observer'):
            self.assertEqual(mapped[role][('transport', 'core')], 'transport')
            self.assertNotEqual(mapped[role][('observer', 'core')], 'transport')
        with self.assertRaisesRegex(PlatformHeld, 'CHILD_REQUIRED'):
            with role_manager.assigned_child(role='operator', startup=None, generation=1, retained=frozenset(),
                                             stop=threading.Event(), deadline=time.monotonic_ns()+10**9):
                self.fail('unexpected service')
        for role in role_transfer._CHILDREN:
            table = role_transfer._layout(role)
            self.assertEqual(len(table), len(set(table.values())))
            self.assertTrue(table and all(16 <= fd < 64 for fd in table.values()))
        with self.assertRaisesRegex(PlatformHeld, 'PROBE_PINS_REQUIRED'):
            cross_uid._role(os.getuid(), os.getgid(), {}, None, None)


class PairTests(unittest.TestCase):
    def setUp(self):
        self.stop = threading.Event()
        self.bodies = (b'first', b'second')
        self.meta = dict(expires_ns=time.monotonic_ns()+5_000_000_000,
                         binding={name: digest(name) for name in c5_tabs.BIND},
                         documents=[dict(url='https://www.iana.org/'+str(i), mime='text/html',
                                         digest=sha256(body).hexdigest(), binding=digest(i))
                                    for i, body in enumerate(self.bodies)])

    def test_response_identity_body_and_order(self):
        fence, docs = pair._inputs(self.meta, self.bodies, self.stop)
        self.assertEqual(tuple(digest(doc.url) for doc in docs), fence.urls)
        for invalid in (self.bodies[::-1], self.bodies[:1], self.bodies+(b'third',)):
            with self.assertRaises(PlatformHeld):
                pair._inputs(self.meta, invalid, self.stop)
        for key, value in (('url', 'https://example.org/'), ('url', docs[0].url),
                           ('binding', digest(0)), ('digest', '0'*64)):
            meta = deepcopy(self.meta)
            meta['documents'][1][key] = value
            with self.assertRaises(PlatformHeld):
                pair._inputs(meta, self.bodies, self.stop)

    def test_no_late_observer_no_popup_or_third_target(self):
        binding = self.meta['binding']
        watch = c5_tabs.TargetWatch(binding, 'ctx')
        with self.assertRaisesRegex(RuntimeError, 'LATE_OBSERVER'):
            watch.arm([{'targetId': 'already-open'}])
        for popup in (True, False):
            watch = c5_tabs.TargetWatch(binding, 'ctx')
            watch.arm([])
            info = dict(type='page', browserContextId='ctx')
            if popup:
                info['openerId'] = 'another'
            else:
                for n in (1, 2):
                    watch.event(n, 'targetCreated', {'targetInfo': dict(info, targetId=str(n))})
            with self.assertRaises(RuntimeError):
                watch.event(watch.sequence+1, 'targetCreated', {'targetInfo': dict(info, targetId='extra')})
            self.assertTrue(watch.failed)

    def test_expired_stop_or_missing_native_route_denies_before_launch(self):
        fence, docs = pair._inputs(self.meta, self.bodies, self.stop)
        self.stop.set()
        with self.assertRaisesRegex(RuntimeError, 'STOP_OR_BINDING'):
            with fence.before_create(fence.binding, (), digest(docs[0].url)):
                self.fail('STOP')
        self.meta['expires_ns'] = time.monotonic_ns()-1
        with self.assertRaises(PlatformHeld):
            pair._inputs(self.meta, self.bodies, self.stop)
        with self.assertRaisesRegex(PlatformHeld, 'ROUTE_REQUIRED'):
            pair.render_pair(None, None, None, None, {}, None, None)

    def test_manual_handoff_never_resumes_on_done_or_stop(self):
        result = manual_return.PauseResult()
        self.assertFalse(result.can_dispatch or result.can_resume or result.authentication_verified)
        self.stop.set()
        with self.assertRaisesRegex(PlatformHeld, 'HANDOVER_CANCELLED'):
            core.OwnerBrowserSession.manual_handover(None, None, until=self.meta['expires_ns'], stop=self.stop,
                                                     cancel=threading.Event(), revoked=threading.Event())

    def test_signed_render_scope_cannot_authorize_get(self):
        from test_live44_p2_route import request, BINDING
        req = request('/pair')
        args = dict(enrollment=dict(owner_sha256=digest('o'), policy_sha256=digest('p'),
                    host_sha256=digest('h')), record=dict(issued_ns=1, expires_ns=2))
        value = p2_route.subject(req, BINDING, p2_route.PAIR, digest('snapshot'), digest('effect'), **args)
        self.assertEqual((value['method'], value['network_requests'], value['chromium'], value['tabs'],
                          value['uses'], value['retries'], value['popups']), ('RENDER_ONLY', 0, 1, 2, 1, 0, 0))
        with self.assertRaises(PlatformHeld):
            p2_route.subject(req, BINDING, p2_route.PAIR, None, req.digest, **args)

    def test_google_is_manual_only_before_transport(self):
        from providers.exact import ExactCallError
        from runtime.tools.public_web import page_url
        from runtime.browser_agent.sparkhat_browser.egress import manual_only

        for host in ('google.com', 'accounts.google.com', 'www.google.pl', 'google.co.uk', 'mail.google.com'):
            url = 'https://' + host + '/'
            self.assertTrue(manual_only(url))
            with self.assertRaises(ExactCallError):
                page_url(url)
        self.assertFalse(manual_only('https://notgoogle.com/'))
        self.assertFalse(manual_only('https://google.com.example.org/'))
