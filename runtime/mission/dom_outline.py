"""DOM_OUTLINE_V1, a display-only outline of a verified Chromium TEST receipt.

V1 labels use aria-label, eligible descendant text, then the title attribute,
taking the first nonblank value. Whitespace is collapsed and labels and the
document title are clipped at a UTF-8 character boundary. There is no CSS
visibility, ID reference resolution, or browser accessibility computation.
Native h1-h6 supply heading levels. Supported explicit non-heading roles
override native non-heading roles. Other role values fall back to native roles.
The parser requires balanced serialization, with standard HTML void elements.
Byte, entry and depth overflow reject the projection, except for text clipping.
"""
import hmac
from html.parser import HTMLParser
import json

from critical_loop.review import canonical_json, canonical_sha256
from providers.exact import ExactCallError
from runtime.browser_agent.chrome_process_read import (
    MISSION_FIXTURE_URL, _verify_mission_dom, mission_fixture_sha256,
)
from runtime.mission.adapter_execution_declarations import CHROMIUM_READ_ADAPTER, CHROMIUM_READ_OPERATION
from runtime.mission.read_agent import CoreReadAgent

VERSION = 'DOM_OUTLINE_V1'
MAX_SOURCE_BYTES = 65536
MAX_OBSERVATION_BYTES = 2800  # Existing governed observation limit.
MAX_ENTRIES = 32
MAX_DEPTH = 32
MAX_LABEL_BYTES = 120
MAX_OUTPUT_BYTES = 8192

_NATIVE_ROLES = {
    'header': 'banner', 'nav': 'navigation', 'main': 'main', 'aside': 'complementary',
    'footer': 'contentinfo', 'button': 'button', 'ul': 'list', 'ol': 'list', 'li': 'listitem',
}
_EXPLICIT_ROLES = frozenset(_NATIVE_ROLES.values()) | {'region', 'search', 'form', 'link'}
_HEADINGS = {f'h{level}': level for level in range(1, 7)}
_VOID = frozenset('area base br col embed hr img input link meta param source track wbr'.split())
_IGNORED = frozenset('script style template noscript iframe object svg math'.split())
_SECTIONING = frozenset('article aside main nav section'.split())


def _require(condition, code='DOM_OUTLINE_SOURCE_UNVERIFIED'):
    if not condition:
        raise ExactCallError(code)


def _short(text):
    return ' '.join(text.split()).encode('utf-8')[:MAX_LABEL_BYTES].decode('utf-8', 'ignore')


class _OutlineParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.entries = []
        self.title = []

    def handle_starttag(self, tag, attributes):
        _require(len(self.stack) < MAX_DEPTH, 'DOM_OUTLINE_DEPTH_LIMIT')
        attrs = dict(attributes)
        _require(len(attrs) == len(attributes), 'DOM_OUTLINE_MARKUP_INVALID')
        ignored = (bool(self.stack and self.stack[-1][1]) or tag in _IGNORED
                   or 'hidden' in attrs or (attrs.get('aria-hidden') or '').strip().lower() == 'true')
        parts = None
        if not ignored:
            if tag == 'title' and [frame[0] for frame in self.stack] == ['html', 'head']:
                parts = self.title
            elif any(frame[0] == 'body' for frame in self.stack):
                level = _HEADINGS.get(tag)
                explicit = (attrs.get('role') or '').strip().lower()
                role = _NATIVE_ROLES.get(tag)
                if tag in {'header', 'footer'} and any(frame[0] in _SECTIONING for frame in self.stack):
                    role = None
                if tag == 'a' and 'href' in attrs:
                    role = 'link'
                if explicit in _EXPLICIT_ROLES:
                    role = explicit
                if level or role:
                    _require(len(self.entries) < MAX_ENTRIES, 'DOM_OUTLINE_ENTRY_LIMIT')
                    entry = {'role': 'heading' if level else role}
                    if level:
                        entry['level'] = level
                    parts = []
                    self.entries.append((entry, attrs.get('aria-label'), parts, attrs.get('title')))
                if tag == 'br':
                    self.handle_data(' ')
        if tag not in _VOID:
            self.stack.append((tag, ignored, parts))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        _require(self.stack and self.stack[-1][0] == tag, 'DOM_OUTLINE_MARKUP_INVALID')
        self.stack.pop()

    def handle_data(self, data):
        if self.stack and not self.stack[-1][1]:
            for _, _, parts in self.stack:
                if parts is not None:
                    parts.append(data)


def _project(raw, receipt_sha256):
    """Pure parser for bytes already checked by the serving boundary."""
    _require(type(raw) is bytes and len(raw) <= MAX_SOURCE_BYTES, 'DOM_OUTLINE_SOURCE_LIMIT')
    parser = _OutlineParser()
    parser.feed(raw.decode('utf-8'))
    parser.close()
    _require(not parser.stack, 'DOM_OUTLINE_MARKUP_INVALID')
    entries = []
    for entry, explicit, parts, fallback in parser.entries:
        label = _short(explicit or '') or _short(''.join(parts)) or _short(fallback or '')
        entries.append({**entry, 'label': label})
    projection = {
        'version': VERSION, 'content_use': 'UNTRUSTED_DISPLAY_ONLY',
        'receipt_sha256': receipt_sha256, 'title': _short(''.join(parser.title)), 'entries': entries,
    }
    projection['projection_sha256'] = canonical_sha256(projection)
    encoded = canonical_json(projection).encode('utf-8')
    _require(len(encoded) <= MAX_OUTPUT_BYTES, 'DOM_OUTLINE_OUTPUT_LIMIT')
    return encoded


def _verified_source(agent, session, principal, run_id):
    # The artifact path authenticates the reader and reopens the durable
    # snapshot against the Core's retained manifest. A caller supplies no
    # receipt, source bytes, expected hash, or manifest.
    _require(type(agent) is CoreReadAgent, 'DOM_OUTLINE_READBACK_REQUIRED')
    artifact = agent.read(session, principal, run_id, 'artifact')
    _require(artifact['type'] == 'READ_EVIDENCE' and artifact['integrity']['ok']
             and artifact['integrity']['external_reference_checked'])
    view = artifact['result']
    try:
        plan = view['plan']
        review = view['review_digest']
        receipt, = view['receipts']
        first_turn = view['turns'][0]
        _require(view['run_id'] == plan['run_id'] == run_id and review == canonical_sha256(plan)
                 and plan['mode'] == first_turn['mode'] == 'TEST'
                 and plan['profile'] == 'LOCAL_CHROMIUM_TEST'
                 and plan['adapter']['adapter_id'] == CHROMIUM_READ_ADAPTER
                 and plan['tools'] == [CHROMIUM_READ_OPERATION]
                 and plan['fixture_url'] == MISSION_FIXTURE_URL
                 and plan['fixture_sha256'] == mission_fixture_sha256()
                 and view['browser_cleanup'] == 'VERIFIED')
        invocation = canonical_sha256({
            'operation': CHROMIUM_READ_OPERATION, 'mission': run_id, 'review': review,
            'cpl_turn': first_turn['run_id'], 'cpl_receipt': first_turn['receipt'],
        })
        data = receipt['data']
        _require(type(data) is str and len(data) <= MAX_OBSERVATION_BYTES
                 and len(data.encode('utf-8')) <= MAX_OBSERVATION_BYTES)
        source = json.loads(data)
        raw = source['raw_dom'].encode('ascii')
        verified_data = canonical_json(_verify_mission_dom(raw, invocation))
        verified_receipt = {
            'operation': CHROMIUM_READ_OPERATION, 'operation_sha256': invocation,
            'data': verified_data, 'outcome': 'READBACK_VERIFIED',
            'workspace_sha256': plan['workspace_sha256'], 'run_id': run_id,
        }
        receipt_sha256 = canonical_sha256(verified_receipt)
        _require(receipt == {**verified_receipt, 'receipt': receipt_sha256}
                 and view['operation_sha256'] == invocation
                 and receipt_sha256 in view['cited_receipts'])
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        raise ExactCallError('DOM_OUTLINE_SOURCE_UNVERIFIED') from None
    return raw, receipt_sha256


def read_dom_outline(agent, session, principal, run_id):
    """Return canonical UTF-8 JSON bytes for a completed, authorized TEST run."""
    return _project(*_verified_source(agent, session, principal, run_id))


def verify_dom_outline(agent, session, principal, run_id, candidate):
    """Reopen and recompute, then compare the entire canonical projection."""
    _require(type(candidate) is bytes and len(candidate) <= MAX_OUTPUT_BYTES,
             'DOM_OUTLINE_PROJECTION_INVALID')
    expected = _project(*_verified_source(agent, session, principal, run_id))
    _require(hmac.compare_digest(expected, candidate), 'DOM_OUTLINE_PROJECTION_MISMATCH')
