"""C5 isolated two-target renderer. The parent owns transport, authority and cleanup.

This worker only accepts two immutable broker responses. Its private CDP count
is corroboration for the external recorder. It cannot certify C5 or authorize I/O.
"""
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
from threading import Event
from time import monotonic_ns
from urllib.parse import urlsplit

from runtime.host_authority_platform.wire import digest, fields, require, uint
from .allowlist import Allowlist
from .c5_tabs import TabFence, TargetWatch, attach_before_launch, page_pin, _seal
from .document import PROFILE, BrokerDocument, _dom_evidence


def _inputs(meta, bodies, stop):
    fields(meta, ('binding', 'expires_ns', 'documents'))
    docs = meta['documents']
    require(type(docs) is list and len(docs) == len(bodies) == 2, 'C5_PAIR_REQUIRED')
    documents = []
    for row, body in zip(docs, bodies, strict=True):
        fields(row, ('url', 'mime', 'digest', 'binding'))
        require(type(body) is bytes and row['digest'] == sha256(body).hexdigest()
                and _seal(row['binding']) and type(row['url']) is str, 'C5_RESPONSE_CHANGED')
        documents.append(BrokerDocument(row['url'], row['mime'], body))
    urls = [urlsplit(d.url) for d in documents]
    require(all(u.scheme == 'https' and u.netloc == urls[0].netloc and not u.fragment for u in urls)
            and docs[0]['binding'] != docs[1]['binding'], 'C5_ORIGIN_DRIFT')
    fence = TabFence(meta['binding'], tuple(digest(d.url) for d in documents), stop, meta['expires_ns'])
    return fence, documents


class _Pages:
    """Hold page handles, responses and stable observations until the owner of the context closes it."""

    def __init__(self, browser, fence):
        self.browser, self.fence = browser, fence
        self.opening = None
        self.handles = []
        self.proofs = []

    def route(self, route, request):
        active = self.opening
        if (active is None or self.fence.stop.is_set() or monotonic_ns() >= self.fence.expires
                or request.frame is not active[0].main_frame or self.browser.profile.stop_requested()):
            return route.abort()
        active[1].route(route, request)

    def pins(self):
        browser = self.browser
        require(browser.context.pages == [h[0] for h in self.handles], 'C5_PAGE_DRIFT')
        pinned = []
        selected = browser._page
        try:
            for page, response, data in self.handles:
                browser._page = page
                browser.profile.require_running()
                observation, dom = _dom_evidence(browser, response, data)
                snapshot = digest([data, observation, dom])
                pinned.append(page_pin(browser.context, page, response, snapshot))
        finally:
            browser._page = selected
        return tuple(pinned)

    def open(self, watch, data, doc):
        fence, browser = self.fence, self.browser
        prior = self.pins()
        watch.sample(prior, prior[-1].target if prior else None)
        with fence.before_create(fence.binding, prior, digest(doc.url)):
            browser.profile.require_running()
            if prior:
                require(sha256(doc.url.encode()).hexdigest() in self.proofs[0]['visible_sha256'],
                        'C5_LINK_NOT_VISIBLE')
            browser._page = page = browser.context.new_page()
            require(page.url == 'about:blank' and page.opener() is None, 'C5_POPUP_DENIED')
            page.on('download', lambda download: self._reject_download(download))
            fence._live(fence.binding)
            self.opening = (page, doc)
            try:
                response = browser.goto(doc.url, timeout=8000, wait_until='domcontentloaded')
                require(doc.served and response is not None and response.status == 200, 'C5_SERVE_FAILED')
            finally:
                self.opening = None
            self.handles.append((page, response, data))
            observation, dom = _dom_evidence(browser, response, data)
            self.proofs.append(dom)
            pins = self.pins()
            require(pins[-1].snapshot == digest([data, observation, dom]), 'C5_DOM_CHANGED')
            fence.confirm(fence.binding, pins)
            return watch.sample(pins, pins[-1].target)

    def _reject_download(self, download):
        self.fence.stop.set()
        download.cancel()

    def focus(self, slot, watch):
        bound = self.fence.select(self.fence.binding, self.pins(), slot)
        self.browser._page = page = self.handles[slot][0]
        page.bring_to_front()
        pins = self.pins()
        self.fence.check(self.fence.binding, pins)
        require(page.evaluate('document.visibilityState') == 'visible', 'C5_HIDDEN_TARGET')
        return watch.sample(pins, bound.target)


def _render(browser, engine, fence, meta, documents):
    context = browser._context = engine.new_context(
        accept_downloads=False, permissions=[], service_workers='block', java_script_enabled=True)
    require(not context.pages and engine.contexts == [context], 'C5_INITIAL_PAGE')
    cdp = engine.new_browser_cdp_session()
    ids = cdp.send('Target.getBrowserContexts')['browserContextIds']
    require(len(ids) == 1, 'C5_CONTEXT')
    watch = TargetWatch(meta['binding'], ids[0])
    attach_before_launch(cdp, watch, fence.stop)
    pages = _Pages(browser, fence)
    context.route('**/*', pages.route)
    context.route_web_socket('**/*', lambda ws: ws.close(code=1008))
    context.on('serviceworker', lambda *_: fence.stop.set())
    samples = [pages.open(watch, row, doc) for row, doc in zip(meta['documents'], documents, strict=True)]
    samples.extend(pages.focus(i, watch) for i in (0, 1))
    fence.check(fence.binding, pages.pins())
    watch.stop()
    context.close()
    browser._context = browser._page = None
    remaining = cdp.send('Target.getTargets')['targetInfos']
    require(not any(t['type'] == 'page' for t in remaining), 'C5_TARGETS_REMAIN')
    fence._live(fence.binding)
    return dict(binding=fence.binding, pages=[asdict(p) for p in fence.pages], dom=pages.proofs,
                samples=samples, **watch.drained())


def worker():
    from .browser import CHROMIUM_ARGS, CHROMIUM_SANDBOX, SparkhatBrowser, sync_playwright

    os.umask(0o077)
    meta = json.loads(Path('/document.json').read_bytes())
    fence, documents = _inputs(meta, tuple(Path('/response%d.bin' % i).read_bytes() for i in range(2)), Event())
    allowed = Allowlist.from_strings([urlsplit(documents[0].url).hostname])
    with SparkhatBrowser(PROFILE, allowed, executable_path='/opt/google/chrome/chrome') as browser:
        for doc in documents:
            doc.check(browser.profile.profile_dir)
        browser.profile.acquire_lock()
        browser.profile.require_running()
        fence._live(fence.binding)
        # One ephemeral Playwright profile inside the worker's private tmpfs.
        # launch_persistent_context creates an unobserved initial tab.
        os.environ['TMPDIR'] = str(PROFILE)
        browser._playwright = sync_playwright().start()
        engine = browser._playwright.chromium.launch(
            headless=True, chromium_sandbox=CHROMIUM_SANDBOX, executable_path=browser.executable_path,
            args=[*CHROMIUM_ARGS, '--disable-background-networking', '--disable-component-update'],
            ignore_default_args=['--disable-popup-blocking'])
        try:
            evidence = _render(browser, engine, fence, meta, documents)
        finally:
            fence.close()
            engine.close()
    print(json.dumps(evidence, separators=(',', ':')))


def _plan(page, broker, session, protected, request, binding):
    """Match both private responses and the published DOM commitments before consuming the claim."""
    from runtime.browser_agent.public_navigation import NavigationRequest, PublicNavigationBroker, _chromium_receipt
    from runtime.memory_patch.contracts.serialization import canonical_sha256
    from .c5_tabs import BIND

    fields(binding, BIND)
    require(type(broker) is PublicNavigationBroker and broker is page.broker and broker.spark_enabled
            and type(request) is NavigationRequest and request.owner_session_sha256 == session
            and len(page.responses) == 2 and page.spark_references is not None, 'C5_PAIR_REQUIRED')
    egress = broker.qualified_egress(session)
    rows, bodies, receipts = [], [], []
    for index, (scope, readback, refs, body) in enumerate(page.responses):
        require(type(scope) is NavigationRequest and scope.owner_session_sha256 == session
                and scope.origin == page.origin and type(body) is bytes
                and 0 < len(body) <= 524288, 'C5_SCOPE')
        # Core verified each receipt during its short HTTPS window. Recompute
        # commitments explicitly here. An expired GET can never be reused.
        require(readback.receipt == _chromium_receipt(
                    scope, readback.document, readback.content_type, egress.source, 'SPARK_BROKERED_DOM',
                    transport_scope=readback.transport_scope, dom=readback.dom)
                and scope.url == readback.document.final_url
                and NavigationRequest.from_owner(session, scope.request_id,
                    {'origin': page.origin, 'url': scope.url}, protected) == scope, 'C5_RECEIPT_DRIFT')
        require(refs.generation == index + 1 and refs.mission == page.spark_references.mission
                and refs.session == session and refs.dom_sha256 == canonical_sha256(readback.dom)
                and refs.egress_sha256 == page.egress_sha256 == canonical_sha256(egress)
                and sha256(body).hexdigest() == readback.document.document_sha256 == refs.document_sha256,
                'C5_RESPONSE_CHANGED')
        bodies.append(body)
        rows.append(dict(url=scope.url, mime=readback.content_type, digest=refs.document_sha256,
                         binding=readback.receipt['binding_sha256']))
        receipts.append([readback.receipt['receipt_sha256'], refs.snapshot_sha256])
    first, second = page.responses
    require(first[1].dom.includes(request.url) and request.url in dict(first[2].links).values()
            and request.url == second[0].url and request.origin == page.origin
            and second[2] == page.spark_references and second[2].dom_sha256 == page.dom_sha256
            and len({request.request_id, first[0].request_id, second[0].request_id}) == 3,
            'C5_LINK_CHANGED')
    require(binding['release'] == digest(egress.source) and binding['core'] == canonical_sha256(egress)
            and binding['task'] == digest([session, first[2].mission])
            and binding['plan'] == digest(receipts), 'C5_PLAN_DRIFT')
    return rows, tuple(bodies), digest([request.digest, binding, rows, receipts])


def _readback(raw, meta, lifecycle, responses):
    from .c5_tabs import PagePin
    from .document import _checked_dom

    result = json.loads(raw)
    fields(result, ('binding', 'pages', 'dom', 'samples', 'state', 'event_hash', 'live_verified'))
    require(result['state'] == 'HELD' and result['live_verified'] is False
            and result['binding'] == digest(meta['binding']) and _seal(result['event_hash'])
            and len(result['dom']) == len(result['pages']) == 2 and len(result['samples']) == 4,
            'C5_READBACK_UNKNOWN')
    pages = tuple(PagePin(**row) for row in result['pages'])
    a, b = pages
    require(a.context == b.context and a.target != b.target and a.loader != b.loader
            and a.snapshot != b.snapshot, 'C5_TARGET_CHANGED')
    for pin, value, doc, response in zip(pages, result['dom'], meta['documents'], responses, strict=True):
        dom = _checked_dom(value, lifecycle)
        require(pin.url == digest(doc['url']) and tuple(dom['visible_sha256']) == response[1].dom.visible_sha256,
                'C5_LINK_CHANGED')
    previous = 0
    for sample, slot, count in zip(result['samples'], (0, 1, 0, 1), (1, 2, 2, 2), strict=True):
        fields(sample, ('targets', 'active', 'created_total', 'peak', 'sequence', 'mutations', 'event_hash'))
        require(sample['targets'] == [p.target for p in pages[:count]] and sample['active'] == pages[slot].target
                and uint(sample['created_total'], count, count) and uint(sample['peak'], count, count)
                and uint(sample['sequence'], max(previous, count)) and _seal(sample['event_hash'])
                and sample['sequence'] == sample['mutations'], 'C5_COUNT_UNKNOWN')
        previous = sample['sequence']
    # Preserve the measured handles and creation ledger. Discard DOM commitments after comparison.
    return dict(state='HELD', live_verified=False, binding=result['binding'], pages=result['pages'],
                samples=result['samples'], event_hash=result['event_hash'], process_sha256=dom['process_sha256'],
                worker_cleanup=lifecycle.cleanup)


def render_pair(route, page, session, protected, binding, cancel, deadline):
    from contextlib import ExitStack
    from runtime.browser_agent import chrome_process_read as chrome
    from runtime.mission.modular_commander import _browser_slot
    from .p1_launch import PRIVATE_SITE_MOUNT, reviewed_private_site
    from .p2_route import NativeRoute, PAIR

    require(type(route) is NativeRoute and route.operation == PAIR and not route.closed, 'C5_ROUTE_REQUIRED')
    route.check()
    cancel.check(deadline)
    rows, bodies, effect = _plan(page, route.broker, session, protected, route.request, binding)
    require(effect == route.effect and route.parent == page.spark_references.snapshot_sha256, 'C5_PLAN_DRIFT')
    meta = dict(documents=rows, binding=binding,
                expires_ns=min(int(deadline * 1_000_000_000), route.expected['expires_ns']))
    _inputs(meta, bodies, Event())
    site = reviewed_private_site(route.binding.private_site_sha256)
    lifecycle = chrome.ChromiumLifecycle(cancel)
    interpreter = '/usr/bin/python3.12'
    with ExitStack() as stack:
        require(not chrome.agent_preview_blocker() and _browser_slot.acquire(blocking=False), 'C5_BROWSER_BUSY')
        stack.callback(_browser_slot.release)
        header = chrome._sealed_input(stack, 'spark-meta', json.dumps(meta).encode())
        fds = tuple(chrome._sealed_input(stack, 'spark-body', body) for body in bodies)
        argv = [*chrome._networkless_browser_argv(),
                '--setenv', 'AIOA_HOST_NETNS', os.readlink('/proc/self/ns/net'),
                '--setenv', 'PYTHONPATH', '/app:/app/runtime:' + PRIVATE_SITE_MOUNT,
                '--setenv', 'PYTHONNOUSERSITE', '1',
                '--ro-bind', str(chrome.ROOT / 'runtime'), '/app/runtime',
                '--ro-bind', str(chrome.ROOT / 'lab'), '/app/lab',
                '--ro-bind', str(site), PRIVATE_SITE_MOUNT,
                '--ro-bind-data', str(header), '/document.json',
                '--ro-bind-data', str(fds[0]), '/response0.bin',
                '--ro-bind-data', str(fds[1]), '/response1.bin', *chrome._PRIVATE_PROFILE,
                '--', interpreter, '-B', '-c', chrome._CHROME_ENTRY, interpreter, '-B', '-c',
                'from runtime.browser_agent.sparkhat_browser.document_pair import worker; worker()']
        try:
            cancel.check(deadline)
            status, raw, _ = chrome.run_bounded(argv, lifecycle, 20, max_bytes=32768,
                                                pass_fds=(header, *fds), hard_deadline=deadline)
        finally:
            if lifecycle.proof.get('command_released') and lifecycle.cleanup != 'VERIFIED':
                chrome._PREVIEW_CLEANUP_HELD.set()
        cancel.check(deadline)
        require(status == 0 and lifecycle.cleanup == 'VERIFIED', 'C5_CLEANUP_UNKNOWN')
        return _readback(raw, meta, lifecycle, page.responses)
