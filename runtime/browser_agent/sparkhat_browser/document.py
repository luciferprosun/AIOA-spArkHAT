"""One broker-supplied public document rendered by Spark in a fresh network namespace."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import socket
import stat
from urllib.parse import urlsplit

from .allowlist import BlockedUrl


PROFILE = Path('/tmp/spark-document')
POLICY = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
          "img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; "
          "frame-src 'none'; worker-src 'none'; object-src 'none'; sandbox allow-scripts")


class BrokerDocument:
    """An isolated document is never a general browser or an owner session."""

    def __init__(self, url, mime, body):
        from runtime.tools.public_web import page_url

        page_url(url)
        if mime not in ('text/html', 'text/plain') or not 0 < len(body) <= 524288:
            raise BlockedUrl('SPARK_DOCUMENT_DENIED')
        self.url, self.mime, self.body = url, mime, body
        self.served = False

    def check(self, profile):
        host = os.environ.get('AIOA_HOST_NETNS', '')
        if (profile != PROFILE or not profile.is_dir() or any(profile.iterdir())
                or stat.S_IMODE(profile.stat().st_mode) != 0o700 or os.geteuid() == 0
                or not re.fullmatch(r'net:\[\d+\]', host)
                or os.readlink('/proc/self/ns/net') == host or set(socket.if_nameindex()) != {(1, 'lo')}
                or not re.search(r'^CapEff:\s+0+$', Path('/proc/self/status').read_text(), re.M)
                or len(Path('/proc/net/route').read_text().splitlines()) != 1
                or any(row.split()[-1] != 'lo' for row in Path('/proc/net/ipv6_route').read_text().splitlines())
                or Path('/run/aioa-p1-relay').exists()):
            raise BlockedUrl('SPARK_DOCUMENT_ISOLATION_DENIED')

    def route(self, route, request):
        if (self.served or request.url != self.url or request.method != 'GET'
                or not request.is_navigation_request() or request.resource_type != 'document'
                or request.redirected_from is not None or request.frame.parent_frame is not None):
            return route.abort()
        self.served = True
        route.fulfill(status=200, body=self.body, content_type=self.mime,
                      headers={'Content-Security-Policy': POLICY, 'Cache-Control': 'no-store',
                               'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff'})


def _dom_pin(session, url):
    info = session.send('Target.getTargetInfo')['targetInfo']
    tree = session.send('Page.getFrameTree')['frameTree']
    frame = tree['frame']
    ids = (info['browserContextId'], info['targetId'], frame['id'], frame['loaderId'])
    if (info['type'] != 'page' or info.get('openerId') or info.get('subtype')
            or tree.get('childFrames') or frame.get('parentId')
            or info['url'] != url or frame['url'] != url
            or any(type(value) is not str or not re.fullmatch('[a-zA-Z0-9_-]{1,128}', value) for value in ids)):
        raise BlockedUrl('SPARK_DOCUMENT_CHANGED')
    return ids


_VISIBLE_LINKS = """(() => {
    const links = [];
    const anchors = document.links;
    for (let i = 0; i < anchors.length && i < 128 && links.length < 24; ++i) {
        const a = anchors[i];
        if (a.localName !== 'a' || a.hasAttribute('download') ||
                a.closest('[hidden], [inert], [aria-hidden=true]') ||
                !['', '_self'].includes(a.target.toLowerCase()) ||
                !a.checkVisibility({opacityProperty: true, visibilityProperty: true}) ||
                !a.getClientRects().length || a.href.length > 1024) continue;
        links.push(a.href);
    }
    return links;
})()"""


def _dom_evidence(browser, response, data):
    """Keep the live target and loader fixed while observing. No page script grants a URL."""
    page = browser.page
    if (page.is_closed() or response.frame is not page.main_frame or response.request.method != 'GET'
            or response.request.redirected_from is not None or not response.request.is_navigation_request()
            or response.from_service_worker or response.url != data['url']
            or response.headers.get('content-security-policy') != POLICY):
        raise BlockedUrl('SPARK_DOCUMENT_CHANGED')
    session = browser.context.new_cdp_session(page)
    try:
        before = _dom_pin(session, data['url'])
        context = session.send('Page.createIsolatedWorld', {'frameId': before[2]})['executionContextId']
        def capture():
            answer = session.send('Runtime.evaluate', {'contextId': context, 'expression': _VISIBLE_LINKS,
                                                       'returnByValue': True})
            values = answer.get('result', {}).get('value')
            if ('exceptionDetails' in answer or type(values) is not list or len(values) > 24
                    or any(type(v) is not str or not 1 <= len(v) <= 1024 for v in values)):
                raise BlockedUrl('SPARK_DOCUMENT_CHANGED')
            return sorted({sha256(v.encode('utf-8')).hexdigest() for v in values})

        anchors = capture()
        observation = browser._raw_observation()
        if (capture() != anchors or before != _dom_pin(session, data['url']) or page.is_closed()
                or page is not browser.page or page.url != data['url']):
            raise BlockedUrl('SPARK_DOCUMENT_CHANGED')
        # Return commitments only. A link also needs the independent HTTPS response and admission.
        identity = sha256(json.dumps([before, data['binding'], data['digest']]).encode('ascii')).hexdigest()
        return observation, dict(target_sha256=identity, visible_sha256=anchors)
    finally:
        session.detach()


def worker():
    from .browser import SparkhatBrowser
    from .allowlist import Allowlist

    os.umask(0o077)
    data = json.loads(Path('/document.json').read_bytes())
    body = Path('/response.bin').read_bytes()
    if sha256(body).hexdigest() != data['digest']:
        raise BlockedUrl('SPARK_DOCUMENT_DIGEST')
    doc = BrokerDocument(data['url'], data['mime'], body)
    allowed = Allowlist.from_strings([urlsplit(doc.url).hostname])
    with SparkhatBrowser(PROFILE, allowed, executable_path='/opt/google/chrome/chrome') as browser:
        browser.launch(qualification=doc)
        response = browser.goto(doc.url, timeout=8000, wait_until='domcontentloaded')
        if not doc.served or not response or response.status != 200 or browser.current_url() != doc.url:
            raise BlockedUrl('SPARK_DOCUMENT_NAVIGATION')
        (url, title, text), dom = _dom_evidence(browser, response, data)
        if (url != doc.url or browser.current_url() != url or len(browser.context.pages) != 1
                or len(browser.page.frames) != 1 or len(browser.profile.find_chromium_pids()) != 1):
            raise BlockedUrl('SPARK_DOCUMENT_CHANGED')
    print(json.dumps({**data, 'dom': dom, 'title': title[:180], 'text': text[:4500], 'full_text': text,
                      'truncated': len(text) > 4500 or len(title) > 180, 'closed': True}, ensure_ascii=False))


def _checked_dom(value, lifecycle):
    from runtime.memory_patch.contracts.serialization import canonical_sha256

    def digest(raw):
        return type(raw) is str and re.fullmatch('[0-9a-f]{64}', raw) and raw != '0' * 64

    if (type(value) is not dict or set(value) != {'target_sha256', 'visible_sha256'}
            or not digest(value['target_sha256']) or type(value['visible_sha256']) is not list
            or len(value['visible_sha256']) > 24 or not all(digest(v) for v in value['visible_sha256'])
            or value['visible_sha256'] != sorted(set(value['visible_sha256']))):
        raise ValueError('SPARK_DOM_PROOF_INVALID')
    proof = lifecycle.proof
    pins = {k: proof[k] for k in ('launcher_pid', 'init_pid', 'net_namespace', 'pid_namespace')}
    if (proof.get('command_released') is not True or lifecycle.cleanup != 'VERIFIED'
            or any(type(n) is not int or n <= 1 for n in pins.values()) or pins['init_pid'] == pins['launcher_pid']):
        raise ValueError('SPARK_DOM_PROCESS_INVALID')
    return {**value, 'process_sha256': canonical_sha256(pins)}


def render(body, mime, url, binding, source, site_digest, *, cancel, deadline):
    from runtime.browser_agent import chrome_process_read as chrome
    from runtime.meta_hackathon.runtime_adapter import current_source
    from .p1_launch import PRIVATE_SITE_MOUNT, reviewed_private_site

    cancel.check(deadline)
    blocker = chrome.agent_preview_blocker()
    if blocker:
        raise chrome.BrowserReadError(blocker)
    try:
        site = reviewed_private_site(site_digest)
        chrome.require(current_source() == source, 'CHROME_SOURCE_SEAL_DENIED')
    except (OSError, ValueError, BlockedUrl):
        raise chrome.BrowserReadError('CHROME_SOURCE_SEAL_DENIED') from None
    data = dict(mime=mime, url=url, binding=binding, digest=sha256(body).hexdigest())
    lifecycle = chrome.ChromiumLifecycle(cancel)
    interpreter = '/usr/bin/python3.12'
    with ExitStack() as stack:
        try:
            meta = chrome._sealed_input(stack, 'spark-meta', json.dumps(data).encode())
            payload = chrome._sealed_input(stack, 'spark-body', body)
            argv = [*chrome._networkless_browser_argv(),
                    '--setenv', 'AIOA_HOST_NETNS', os.readlink('/proc/self/ns/net'),
                    '--setenv', 'PYTHONPATH', '/app:/app/runtime:' + PRIVATE_SITE_MOUNT,
                    '--setenv', 'PYTHONNOUSERSITE', '1',
                    '--ro-bind', str(chrome.ROOT / 'runtime'), '/app/runtime',
                    '--ro-bind', str(chrome.ROOT / 'lab'), '/app/lab',
                    '--ro-bind', str(site), PRIVATE_SITE_MOUNT,
                    '--ro-bind-data', str(meta), '/document.json',
                    '--ro-bind-data', str(payload), '/response.bin', *chrome._PRIVATE_PROFILE,
                    '--', interpreter, '-B', '-c', chrome._CHROME_ENTRY, interpreter, '-B',
                    '-c', 'from runtime.browser_agent.sparkhat_browser.document import worker; worker()']
            status, raw, _ = chrome.run_bounded(argv, lifecycle, 12, max_bytes=65536,
                                                pass_fds=(meta, payload), hard_deadline=deadline)
        except (OSError, chrome.subprocess.SubprocessError):
            raise chrome.BrowserReadError('CHROME_LOCAL_LAUNCH_UNKNOWN') from None
        finally:
            if lifecycle.proof.get('command_released') and lifecycle.cleanup != 'VERIFIED':
                chrome._PREVIEW_CLEANUP_HELD.set()
    cancel.check(deadline)
    chrome.require(lifecycle.cleanup == 'VERIFIED' and lifecycle.proof.get('command_released') is True,
                   'CHROME_CLEANUP_UNKNOWN')
    try:
        ack = json.loads(raw)
        if (status or type(ack) is not dict or set(ack) != set(data) | {'title','text','full_text','truncated','closed','dom'}
                or any(ack[k] != v for k, v in data.items()) or ack['closed'] is not True
                or type(ack['truncated']) is not bool or type(ack['title']) is not str or len(ack['title']) > 180
                or type(ack['full_text']) is not str or len(ack['full_text']) > 16000
                or ack['text'] != ack['full_text'][:4500]):
            raise ValueError
        ack['dom'] = _checked_dom(ack['dom'], lifecycle)
        return ack
    except (ValueError, KeyError, RecursionError, TypeError):
        raise chrome.BrowserReadError('CHROME_DOCUMENT_READBACK_UNKNOWN') from None
