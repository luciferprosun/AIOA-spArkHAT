"""Networkless Chromium worker for the Browser Lab and passive document render."""
import hashlib
from html import escape
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import socket
import signal
import stat
import subprocess
import sys
import time


START = 'file:///tmp/preview/start.html'
DETAILS = 'file:///tmp/preview/details.html'
HTML = """<!doctype html><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; script-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">
"""

DOCUMENT_FILE = Path('/tmp/home/document.html')
DOCUMENT_URL = DOCUMENT_FILE.as_uri()
DOCUMENT_PROFILE = Path('/tmp/ph09-profile')
DOCUMENT_LIMIT = 512 * 1024
TITLE_LIMIT = 180
TEXT_LIMIT = 4500

_CHROME_PIPE = (
    '/bin/sh', '-c', 'exec 3<&0 4>&1; exec >/dev/null; exec "$@"', 'chrome',
    '/opt/google/chrome/chrome', '--headless', '--disable-gpu', '--disable-dev-shm-usage',
    '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
    '--disable-sync', '--disable-extensions', '--disable-component-update',
    '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND',
    '--user-data-dir=/tmp/ph09-profile', '--window-size=760,500', '--remote-debugging-pipe',
    'about:blank',
)


class _PassiveDocument(HTMLParser):
    """Keep a small HTML layout vocabulary and text, with no executable attributes."""

    _LAYOUT = frozenset('article aside blockquote br code dd div dl dt em footer h1 h2 h3 h4 h5 h6 '
                        'header hr li main nav ol p pre section span strong table tbody td th '
                        'thead tr ul'.split())
    _DROP = frozenset('applet audio button canvas datalist embed form frame frameset iframe '
                      'input math noscript object script select style svg template textarea '
                      'video'.split())
    _VOID = frozenset('area base br col embed frame hr img input link meta param source track wbr'.split())
    _LAYOUT_VOID = frozenset({'br', 'hr'})
    _LANDMARKS = frozenset({'main', 'article', 'nav', 'aside', 'footer'})

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.markup = []
        self.title = []
        self.landmarks = []
        self.malformed_landmarks = False
        self.suppressed = []
        self.in_head = False
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        hidden = any(name == 'hidden' or name == 'style' and re.search(
            r'(?:display\s*:\s*none|visibility\s*:\s*hidden)\b', value or '', re.I)
                     for name, value in attrs)
        if self.suppressed or tag in self._DROP or hidden:
            if tag not in self._VOID:
                self.suppressed.append(tag)
        elif tag == 'head':
            self.in_head = True
        elif tag == 'title':
            self.in_title = True
        elif tag in self._LAYOUT and not (self.in_head or self.in_title):
            self.markup.append(f'<{tag}>')
            if tag in self._LANDMARKS:
                self.landmarks.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self._VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if self.suppressed:
            if self.suppressed[-1] == tag:
                self.suppressed.pop()
        elif tag == 'head':
            self.in_head = self.in_title = False
        elif tag == 'title':
            self.in_title = False
        elif tag in self._LAYOUT - self._LAYOUT_VOID and not (self.in_head or self.in_title):
            self.markup.append(f'</{tag}>')
            if tag in self._LANDMARKS:
                if not self.landmarks or self.landmarks[-1] != tag:
                    self.malformed_landmarks = True
                else:
                    self.landmarks.pop()

    def handle_data(self, data):
        if not self.suppressed:
            if self.in_title:
                self.title.append(data)
            elif not self.in_head:
                self.markup.append(escape(data, quote=False))


def passive_document(body, content_type, binding):
    if (type(body) is not bytes or len(body) > DOCUMENT_LIMIT
            or content_type not in ('text/html', 'text/plain')
            or not re.fullmatch('[a-f0-9]{64}', binding)):
        raise ValueError('DOCUMENT_INPUT_DENIED')
    text = body.decode('utf-8', 'replace')
    if content_type == 'text/html':
        parser = _PassiveDocument()
        parser.feed(text)
        parser.close()
        title, markup = escape(''.join(parser.title), quote=False), ''.join(parser.markup)
        mode = 'body' if parser.malformed_landmarks or parser.landmarks else 'semantic'
    else:
        title, markup, mode = '', f'<pre>{escape(text, quote=False)}</pre>', 'body'
    return (
        '<!doctype html><html><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        'content="default-src \'none\'; form-action \'none\'; base-uri \'none\'">'
        f'<meta name="aioa-document-binding" content="{binding}">'
        f'<meta name="aioa-excerpt-mode" content="{mode}"><title>{title}</title>'
        f'</head><body>{markup}</body></html>'
    )


class DevTools:
    def __init__(self, process):
        self.process = process
        self.sequence = 0
        self.pending = bytearray()
        self.session = None

    def call(self, method, **params):
        self.sequence += 1
        request = {'id': self.sequence, 'method': method, 'params': params}
        if self.session and not method.startswith(('Browser.', 'Target.')):
            request['sessionId'] = self.session
        self.process.stdin.write(json.dumps(request).encode() + b'\0')
        self.process.stdin.flush()
        while True:
            while b'\0' not in self.pending:
                block = os.read(self.process.stdout.fileno(), 16384)
                if not block or len(self.pending) + len(block) > 400000:
                    raise ValueError('DEVTOOLS_FRAME')
                self.pending.extend(block)
            frame, _, self.pending = self.pending.partition(b'\0')
            message = json.loads(frame)
            if message.get('id') == self.sequence:
                return message['result']

    def evaluate(self, expression):
        # All expressions are fixed in this file. Model input is passed only
        # to Input.insertText and is never interpolated into an expression.
        return self.call('Runtime.evaluate', expression=expression,
                         returnByValue=True)['result']['value']

    def read(self, expected):
        for _ in range(60):
            page = self.evaluate(
                '({url:location.href, title:document.title, text:document.body?.innerText || "", '
                'links:Array.from(document.links, a=>({id:a.id,label:a.innerText,url:a.href}))})'
            )
            if page['url'] == expected and page['title']:
                return page
            time.sleep(.025)
        raise ValueError('PREVIEW_URL_UNKNOWN')

    def click(self, expression):
        self.click_at(*self.evaluate(expression))

    def click_at(self, x, y):
        for action in ('mousePressed', 'mouseReleased'):
            self.call('Input.dispatchMouseEvent', type=action, x=x, y=y, button='left', clickCount=1)


def _attach(cdp):
    pages = [item for item in cdp.call('Target.getTargets')['targetInfos'] if item['type'] == 'page']
    if len(pages) != 1:
        raise ValueError('PREVIEW_PAGE_COUNT')
    cdp.session = cdp.call('Target.attachToTarget', targetId=pages[0]['targetId'],
                           flatten=True)['sessionId']


def _require_containment():
    namespace = os.readlink('/proc/self/ns/net')
    status = Path('/proc/self/status').read_text()
    if (not os.environ.get('AIOA_HOST_NETNS') or namespace == os.environ['AIOA_HOST_NETNS']
            or {name for _, name in socket.if_nameindex()} != {'lo'}
            or len(Path('/proc/net/route').read_text().splitlines()) != 1
            or not re.search(r'^CapEff:\s+0+$', status, re.M)
            or stat.S_IMODE(DOCUMENT_PROFILE.stat().st_mode) != 0o700
            or any(DOCUMENT_PROFILE.iterdir())):
        raise ValueError('DOCUMENT_CONTAINMENT_DENIED')


# Fixed, trusted CDP expression. The untrusted document supplies only DOM text.
# Retain the former full-body excerpt for the parent-side protected-value check.
_DOCUMENT_READBACK = r"""(()=>{
    if(document.readyState!=="complete")return null;
    const body=document.body, full=body?.innerText||"";
    let selected=full;
    const mode=document.querySelector('meta[name="aioa-excerpt-mode"]')?.content;
    const excluded="nav,aside,footer";
    if(body&&mode==="semantic"){
        for(const kind of ["main","article"]){
            const roots=Array.from(body.querySelectorAll(kind)).filter(node=>
                !node.closest(excluded)&&!node.parentElement?.closest(kind));
            const parts=[];
            for(const root of roots){
                const omitted=Array.from(root.querySelectorAll(excluded));
                const previous=omitted.map(node=>node.hidden);
                try{
                    omitted.forEach(node=>{node.hidden=true});
                    const value=root.innerText||"";
                    if(value.trim())parts.push(value);
                }finally{
                    omitted.forEach((node,index)=>{node.hidden=previous[index]});
                }
            }
            if(parts.length){selected=parts.join("\n");break}
        }
    }
    const title=Array.from(document.title),text=Array.from(selected),guard=Array.from(full);
    return {url:location.href,binding:document.querySelector('meta[name="aioa-document-binding"]')?.content||"",
        title:title.slice(0,%d).join(""),text:text.slice(0,%d).join(""),
        lengths:{title:title.length,text:text.length,full_text:guard.length},
        full_text:guard.slice(0,%d).join(""),truncated:title.length>%d||text.length>%d};
})()""" % (TITLE_LIMIT,TEXT_LIMIT,TEXT_LIMIT,TITLE_LIMIT,TEXT_LIMIT)


def _owner_limits():
    """Lower inherited limits inside the disposable namespace only."""
    import resource

    for kind, ceiling in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 7),
                          (resource.RLIMIT_FSIZE, 32 << 20), (resource.RLIMIT_NOFILE, 512)):
        soft, hard = resource.getrlimit(kind)
        resource.setrlimit(kind, tuple(ceiling if v == resource.RLIM_INFINITY else min(v, ceiling)
                                       for v in (soft, hard)))


def render_document(content_type, binding, body_sha256):
    _require_containment()
    owner_read = os.environ.get('AIOA_DOCUMENT_PROFILE') == 'OWNER_PUBLIC_READ_V1'
    if owner_read:
        _owner_limits()
    with Path('/document-response').open('rb') as response:
        body = response.read(DOCUMENT_LIMIT + 1)
    if hashlib.sha256(body).hexdigest() != body_sha256:
        raise ValueError('DOCUMENT_BODY_MISMATCH')
    DOCUMENT_FILE.write_text(passive_document(body, content_type, binding), encoding='utf-8')
    command = _CHROME_PIPE
    if owner_read:
        command = (*command[:-1], '--renderer-process-limit=1', '--js-flags=--max-old-space-size=96', command[-1])
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            cdp = DevTools(process)
            _attach(cdp)
            navigation = cdp.call('Page.navigate', url=DOCUMENT_URL)
            if navigation.get('errorText') or navigation.get('isDownload'):
                raise ValueError('DOCUMENT_NAVIGATION_DENIED')
            for _ in range(60):
                # This expression is fixed. The page contributes only passive DOM values.
                page = cdp.evaluate(_DOCUMENT_READBACK)
                if page and page['url'] == DOCUMENT_URL and page['binding'] == binding:
                    break
                time.sleep(.025)
            else:
                raise ValueError('DOCUMENT_READBACK_UNKNOWN')
            cdp.call('Browser.close')
            if process.wait(timeout=3):
                raise ValueError('DOCUMENT_CLOSE_UNKNOWN')
        finally:
            if process.poll() is None:
                process.kill()
    if not owner_read:
        del page['lengths']
    return {**page, 'body_sha256': body_sha256, 'closed': True}


def _write_lab():
    preview = Path('/tmp/preview')
    preview.mkdir(mode=0o700)
    (preview / 'start.html').write_text(HTML + """
<title>AIOA Browser Lab</title><h1>AIOA Browser Lab</h1>
<p>The synthetic greenhouse sensor reads 27 degrees.</p>
<label>Sample label <input id="sample" maxlength="64" autocomplete="off"></label>
<button id="review" type="button">Preview sample</button>
<p id="result" aria-live="polite"></p>
<p><a id="details" href="details.html">Sensor details</a></p>
<script>
document.getElementById('review').addEventListener('click', () => {
  const result = document.getElementById('result');
  result.dataset.clicks = Number(result.dataset.clicks || 0) + 1;
  result.textContent = 'Sample preview: ' + document.getElementById('sample').value;
});
</script>
""", encoding='utf-8')
    (preview / 'details.html').write_text(HTML + """
<title>Sensor details</title><h1>Sensor details</h1>
<p>The greenhouse sensor samples every 60 seconds.</p>
<a id="start" href="start.html">Browser Lab</a>
""", encoding='utf-8')


# Only these controls exist in the interaction contract. The identifiers and
# expressions below are worker-owned constants, never supplied by a caller.
LAB_ORIGIN = 'browser-lab:greenhouse'
LAB_LIMIT = 4
LAB_CONTROLS = {
    START: {'sample': ('type', 'Sample label'), 'review': ('click', 'Preview sample'),
            'details': ('click', 'Sensor details')},
    DETAILS: {'start': ('click', 'Browser Lab')},
}
LAB_DESTINATIONS = {'details': DETAILS, 'start': START}
LAB_TEXT = r'[ A-Za-z0-9.,!?_-]{1,64}'
_LAB_DOM = """
(() => {
  const links = {details: 'file:///tmp/preview/details.html',
                 start: 'file:///tmp/preview/start.html'};
  const controls = [];
  for (const id of ['sample', 'review', 'details', 'start']) {
    const matches = document.querySelectorAll('#' + id);
    if (matches.length !== 1) continue;
    const element = matches[0];
    const rect = element.getBoundingClientRect();
    const x = rect.x + rect.width / 2, y = rect.y + rect.height / 2;
    if (!rect.width || !rect.height || !element.checkVisibility({
        opacityProperty: true, visibilityProperty: true}) ||
        !element.contains(document.elementFromPoint(x, y)) ||
        element.closest('form, [hidden], [inert], [aria-hidden=true]') ||
        element.matches(':disabled') || element.form ||
        element.getAttributeNames().some(name => name.startsWith('on'))) continue;
    if (id === 'sample' && !(element instanceof HTMLInputElement &&
        element.type === 'text' && element.maxLength === 64 && !element.readOnly &&
        !element.name && element.autocomplete === 'off')) continue;
    if (id === 'review' && !(element instanceof HTMLButtonElement &&
        element.type === 'button')) continue;
    if (id in links && !(element instanceof HTMLAnchorElement &&
        element.href === links[id] && !element.hasAttribute('download') &&
        !element.hasAttribute('target') && !element.hasAttribute('ping'))) continue;
    const label = id === 'sample' ? element.labels?.[0]?.innerText : element.innerText;
    controls.push({id, label: label?.trim(), x, y});
  }
  const output = document.getElementById('result');
  return {url: location.href, controls,
          sample: controls.some(control => control.id === 'sample')
            ? document.getElementById('sample').value : null,
          result: output?.textContent || '', clicks: Number(output?.dataset.clicks || 0)};
})()
"""


def _lab_snapshot(cdp, expected):
    dom = cdp.evaluate(_LAB_DOM)
    if dom['url'] != expected:
        raise ValueError('LAB_NAVIGATION_DENIED')
    controls = {item['id']: item for item in dom['controls']
                if item['id'] in LAB_CONTROLS[expected]
                and item.get('label') == LAB_CONTROLS[expected][item['id']][1]}
    return dom, controls


def _lab_ack(binding, command, **readback):
    digest = hashlib.sha256(json.dumps(command, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    print(json.dumps({'binding': binding, 'command_sha256': digest, **readback}), flush=True)


def _lab_actions(cdp, binding, process):
    navigation = cdp.call('Page.navigate', url=START)
    if navigation.get('errorText') or navigation.get('isDownload'):
        raise ValueError('LAB_NAVIGATION_DENIED')
    expected = START
    cdp.read(expected)
    for step in range(LAB_LIMIT + 2):
        frame = sys.stdin.buffer.readline(1025)
        if not frame or len(frame) > 1024 or not frame.endswith(b'\n'):
            raise ValueError('LAB_COMMAND_UNKNOWN')
        command = json.loads(frame)
        if (type(command) is not dict or type(command.get('sequence')) is not int
                or command['sequence'] != step
                or not re.fullmatch('[a-f0-9]{64}', command.get('challenge', ''))):
            raise ValueError('LAB_COMMAND_DENIED')
        operation = command.get('operation')
        fields = {'operation', 'sequence', 'challenge'}
        if operation in ('click', 'type'):
            fields.add('target')
        if operation == 'type':
            fields.add('text')
        if (set(command) != fields or (step == 0 and operation != 'inspect')
                or (step != 0 and operation not in ('click', 'type', 'close'))
                or (step > LAB_LIMIT and operation != 'close')):
            raise ValueError('LAB_COMMAND_DENIED')
        if operation == 'close':
            cdp.call('Browser.close')
            if process.wait(timeout=3):
                raise ValueError('PREVIEW_CLOSE_UNKNOWN')
            _lab_ack(binding, command, closed=True)
            return
        dom, controls = _lab_snapshot(cdp, expected)
        if operation in ('click', 'type'):
            target = command['target']
            if (type(target) is not str or target not in controls
                    or operation != LAB_CONTROLS[expected][target][0]):
                raise ValueError('LAB_TARGET_DENIED')
            if operation == 'type':
                value = command['text']
                if type(value) is not str or not re.fullmatch(LAB_TEXT, value):
                    raise ValueError('LAB_TEXT_DENIED')
                cdp.click_at(controls[target]['x'], controls[target]['y'])
                if cdp.evaluate('(()=>{const e=document.getElementById("sample");'
                                'if(document.activeElement!==e)return false;e.select();return true})()') is not True:
                    raise ValueError('LAB_TARGET_DENIED')
                cdp.call('Input.insertText', text=value)
            else:
                cdp.click_at(controls[target]['x'], controls[target]['y'])
                if target in LAB_DESTINATIONS:
                    expected = LAB_DESTINATIONS[target]
                    cdp.read(expected)
            after, controls = _lab_snapshot(cdp, expected)
            if operation == 'type' and (not isinstance(dom['sample'], str)
                    or after['sample'] != value):
                raise ValueError('LAB_TYPE_READBACK_UNKNOWN')
            if target == 'review' and (after['clicks'] != dom['clicks'] + 1
                    or after['result'] != 'Sample preview: ' + (dom['sample'] or '')):
                raise ValueError('LAB_CLICK_READBACK_UNKNOWN')
            dom = after
        _lab_ack(binding, command, url=expected, targets=list(controls), result=dom['result'])


def interact_lab(binding):
    if not re.fullmatch('[a-f0-9]{64}', binding):
        raise ValueError('LAB_BINDING_DENIED')
    _require_containment()
    _write_lab()

    def expire(signum, frame):
        raise TimeoutError('LAB_DEADLINE_UNKNOWN')

    signal.signal(signal.SIGALRM, expire)
    signal.alarm(12)
    with subprocess.Popen(_CHROME_PIPE, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            cdp = DevTools(process)
            _attach(cdp)
            cdp.call('Browser.setDownloadBehavior', behavior='deny')
            _lab_actions(cdp, binding, process)
        finally:
            if process.poll() is None:
                process.kill()
            signal.alarm(0)


def main(request):
    _write_lab()
    # Chrome's NUL-delimited pipe is private to this process. No debugging
    # listener or existing browser session is used.
    with subprocess.Popen(_CHROME_PIPE, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            cdp = DevTools(process)
            _attach(cdp)
            cdp.call('Page.navigate', url=START)
            initial = cdp.read(START)
            actions = ['navigate', 'observe']
            if request['sample_text']:
                cdp.evaluate('document.getElementById("sample").focus(); true')
                cdp.call('Input.insertText', text=request['sample_text'])
                cdp.click('(()=>{const r=document.getElementById("review").getBoundingClientRect();'
                          'return [r.x+r.width/2,r.y+r.height/2]})()')
                actions.extend(('type', 'click'))
                initial = cdp.read(START)
                if 'Sample preview: ' + request['sample_text'] not in initial['text']:
                    raise ValueError('PREVIEW_TYPE_READBACK')
            final = initial
            if request['follow_details']:
                if {'id': 'details', 'label': 'Sensor details', 'url': DETAILS} not in initial['links']:
                    raise ValueError('PREVIEW_LINK_READBACK')
                cdp.click('(()=>{const r=document.getElementById("details").getBoundingClientRect();'
                          'return [r.x+r.width/2,r.y+r.height/2]})()')
                final = cdp.read(DETAILS)
                actions.extend(('follow_link', 'observe'))
            screenshot = cdp.call('Page.captureScreenshot', format='png')['data'] if request['screenshot'] else None
            cdp.call('Browser.close')
            if process.wait(timeout=3):
                raise ValueError('PREVIEW_CLOSE_UNKNOWN')
        finally:
            if process.poll() is None:
                process.kill()
    return {'actions': [*actions, 'close'], 'initial_page': initial, 'page': final, 'screenshot': screenshot}


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == '--document':
        result = render_document(*sys.argv[2:])
        # Bounded Unicode output avoids doubling astral characters into JSON
        # surrogate escapes when both excerpts are present.
        print(json.dumps(result, ensure_ascii=False))
        sys.exit(0)
    elif len(sys.argv) == 3 and sys.argv[1] == '--interact-lab':
        interact_lab(sys.argv[2])
        sys.exit(0)
    else:
        result = main(json.loads(sys.argv[1]))
    print(json.dumps(result, ensure_ascii=True))
