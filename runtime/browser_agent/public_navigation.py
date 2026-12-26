"""One owner-bound document read across the anonymous HTTPS worker boundary."""
from dataclasses import asdict, dataclass
import hashlib
from html.parser import HTMLParser
import os
import re
import subprocess
import time
from urllib.parse import unquote

from providers.exact import ExactCallError
from runtime.browser_agent.chrome_read_adapter import BrowserReadError
from runtime.browser_agent.chrome_process_read import render_broker_document
from runtime.browser_agent.sparkhat_browser.allowlist import BlockedUrl
from runtime.browser_agent.sparkhat_browser.egress import PublicHttpsScope
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.secret_redaction import redact_sensitive_text
from runtime.tools import public_web

OPERATION = 'browser_mediated_read'
TRANSPORT = 'MEDIATED_HTTPS_DOCUMENT'
CHROMIUM_OPERATION = 'browser_chromium_document_read'
CHROMIUM_TRANSPORT = 'BROKER_FED_CHROMIUM_DOCUMENT'
LIVE_BLOCKER = 'CHROME_LIVE_BLOCKED_CONTAINMENT'
LINK_QUALIFICATION_REQUIRED = 'SPARK_LINK_QUALIFICATION_REQUIRED'
_MAX_TITLE = 180
_MAX_TEXT = 4500


@dataclass(frozen=True)
class NavigationRequest:
    owner_session_sha256: str
    request_id: str
    origin: str
    url: str

    @classmethod
    def from_owner(cls, session, request_id, arguments, protected, *, exact_query=False):
        if (type(session) is not str or not re.fullmatch('[a-f0-9]{64}', session)
                or type(request_id) is not str or not re.fullmatch('[a-f0-9]{32}', request_id)
                or type(arguments) is not dict or set(arguments) != {'origin', 'url'}
                or type(arguments['origin']) is not str):
            raise ExactCallError('BROWSER_SCOPE_DENIED')
        scope = cls(session, request_id, arguments['origin'], arguments['url'])
        public_web.origin_page_url(scope.url, scope.origin, exact_query=exact_query)
        if protected(unquote(scope.url)):
            raise ExactCallError('WEB_PROTECTED_VALUE')
        return scope

    @property
    def digest(self):
        return canonical_sha256(asdict(self))


class _DocumentText(HTMLParser):
    _LANDMARKS = frozenset({'main', 'article', 'nav', 'aside', 'footer'})
    _CHROME = frozenset({'nav', 'aside', 'footer'})
    _INERT = {'script', 'style', 'template', 'noscript', 'svg', 'iframe', 'object',
              'audio', 'video', 'canvas', 'select', 'textarea'}
    _VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link',
             'meta', 'param', 'source', 'track', 'wbr'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = []
        self.body = []
        self._preferred = {'main': [], 'article': []}
        self._landmarks = []
        self._depth = dict.fromkeys(self._LANDMARKS, 0)
        self._malformed_landmarks = False
        self.suppressed = []
        self.in_head = False
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in self._VOID:
            return
        if self.suppressed or tag in self._INERT or any(
                name == 'hidden' or name == 'style' and re.search(
                    r'(?:display\s*:\s*none|visibility\s*:\s*hidden)\b', value or '', re.I)
                for name, value in attrs):
            self.suppressed.append(tag)
        elif tag == 'head':
            self.in_head = True
        elif tag == 'title':
            self.in_title = True
        elif not self.in_head and tag in self._LANDMARKS:
            self._landmarks.append(tag)
            self._depth[tag] += 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if self.suppressed:
            if self.suppressed[-1] == tag:
                self.suppressed.pop()
        elif tag == 'head':
            self.in_head = False
            self.in_title = False
        elif tag == 'title':
            self.in_title = False
        elif not self.in_head and tag in self._LANDMARKS:
            if not self._landmarks or self._landmarks[-1] != tag:
                self._malformed_landmarks = True
            else:
                self._landmarks.pop()
                self._depth[tag] -= 1

    def handle_data(self, data):
        if not self.suppressed:
            if self.in_title:
                self.title.append(data)
            elif not self.in_head:
                self.body.append(data)
                if not any(self._depth[tag] for tag in self._CHROME):
                    for tag, parts in self._preferred.items():
                        if self._depth[tag]:
                            parts.append(data)

    def preferred_body(self):
        # Prefer explicit, balanced semantic landmarks. Keep the original
        # full-body fallback when the landmarks are absent or malformed.
        if self._malformed_landmarks or self._landmarks:
            return None
        for parts in self._preferred.values():
            if any(part.strip() for part in parts):
                return ' '.join(parts)
        return None


def _clean(value, protected):
    value = ' '.join(''.join(char if char.isprintable() else ' ' for char in value).split())
    if protected(value):
        raise ExactCallError('WEB_PROTECTED_VALUE')
    return redact_sensitive_text(value)


@dataclass(frozen=True)
class DocumentObservation:
    final_url: str
    title: str
    text: str
    truncated: bool
    document_sha256: str


@dataclass(frozen=True)
class NavigationReadback:
    document: DocumentObservation
    receipt: dict

    def observation(self):
        return {'schema': 'aioa.browser.mediated-document.v1', 'authority': 'ADVISORY_ONLY',
                'can_authorize_effects': False, 'content_is_untrusted': True, **asdict(self.document)}


@dataclass(frozen=True)
class RenderedDOM:
    """Commitments to the isolated viewer and the HTTPS grant. No navigation authority."""
    target_sha256: str
    process_sha256: str
    visible_sha256: tuple
    egress_sha256: str
    scope_sha256: str
    document_sha256: str

    def __post_init__(self):
        if (type(self.visible_sha256) is not tuple or len(self.visible_sha256) > 24
                or not all(type(v) is str and re.fullmatch('[a-f0-9]{64}', v) and v != '0' * 64
                           for v in (self.target_sha256, self.process_sha256, self.egress_sha256,
                                     self.scope_sha256, self.document_sha256, *self.visible_sha256))
                or self.visible_sha256 != tuple(sorted(set(self.visible_sha256)))):
            raise ExactCallError('SPARK_DOM_PROOF_INVALID')

    def includes(self, target):
        return hashlib.sha256(target.encode('utf-8')).hexdigest() in self.visible_sha256


@dataclass(frozen=True)
class ChromiumReadback:
    document: DocumentObservation
    content_type: str
    receipt: dict
    transport_scope: PublicHttpsScope | None = None
    dom: RenderedDOM | None = None

    def observation(self):
        return {'schema': 'aioa.browser.broker-fed-document.v1', 'authority': 'ADVISORY_ONLY',
                'can_authorize_effects': False, 'content_is_untrusted': True,
                'render_mode': self.receipt['render_mode'], **asdict(self.document)}


@dataclass(frozen=True)
class OfflineChromiumFixture:
    """Trusted test composition. A fixture supplies both simulated wire and process ports."""

    wire: object
    run: object

    def __post_init__(self):
        if (not callable(self.run) or not all(callable(getattr(self.wire, name, None))
                for name in ('resolve', 'socket', 'wrap_socket'))):
            raise ValueError('BROWSER_OFFLINE_FIXTURE_DENIED')


def _source():
    from runtime.meta_hackathon.runtime_adapter import current_source

    try:
        source_sha, capsule = current_source()
        if not re.fullmatch('[a-f0-9]{40}', source_sha) or not re.fullmatch('[a-f0-9]{64}', capsule):
            raise ValueError
        return source_sha, capsule
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        raise ExactCallError('BROWSER_SOURCE_SEAL_DENIED') from None


def _receipt(request, document, source, *, offline=False):
    receipt = {'operation': OPERATION, 'request_id': request.request_id,
               'request_sha256': request.digest, 'origin': request.origin, 'transport': TRANSPORT,
               'state': 'OBSERVED', 'transport_closed': True, 'chromium': LIVE_BLOCKER,
               'source_sha': source[0], 'capsule_digest': source[1],
               'data_sha256': canonical_sha256(asdict(document)), 'automatic_retry': False}
    if offline:
        receipt['transport_mode'] = 'OFFLINE_FIXTURE'
    return {**receipt, 'receipt_sha256': canonical_sha256(receipt)}


def _render_binding(request, final_url, content_type, body_sha256, source, mode, *, transport_scope=None):
    binding = {'operation': CHROMIUM_OPERATION, 'request_sha256': request.digest,
               'final_url': final_url, 'content_type': content_type,
               'document_sha256': body_sha256, 'source_sha': source[0],
               'capsule_digest': source[1], 'render_mode': mode}
    if transport_scope is not None:
        binding['transport_scope_sha256'] = transport_scope.digest
    return canonical_sha256(binding)


def _chromium_receipt(request, doc, content_type, source, mode, *, transport_scope=None, dom=None):
    receipt = {'operation': CHROMIUM_OPERATION, 'request_id': request.request_id,
               'request_sha256': request.digest, 'origin': request.origin,
               'transport': CHROMIUM_TRANSPORT, 'state': 'OBSERVED', 'transport_closed': True,
               'chromium': 'ISOLATED_DOM_VERIFIED' if mode == 'SPARK_BROKERED_DOM' else LIVE_BLOCKER,
               'render_mode': mode, 'source_sha': source[0],
               'capsule_digest': source[1], 'document_sha256': doc.document_sha256,
               'binding_sha256': _render_binding(request, doc.final_url, content_type,
                                                 doc.document_sha256, source, mode, transport_scope=transport_scope),
               'data_sha256': canonical_sha256(asdict(doc)), 'worker_closed': True,
               'chromium_launched': mode in ('NETWORKLESS_CHROMIUM', 'SPARK_BROKERED_DOM'),
               'profile_cleanup': 'SIMULATED' if mode == 'OFFLINE_FIXTURE' else 'VERIFIED',
               'automatic_retry': False}
    if transport_scope is not None:
        receipt['transport_scope_sha256'] = transport_scope.digest
    if dom is not None:
        if (mode != 'SPARK_BROKERED_DOM' or type(dom) is not RenderedDOM
                or dom.document_sha256 != doc.document_sha256 or type(transport_scope) is not PublicHttpsScope
                or dom.scope_sha256 != transport_scope.digest):
            raise ExactCallError('SPARK_DOM_PROOF_INVALID')
        receipt['dom_sha256'] = canonical_sha256(dom)
        receipt['egress_sha256'] = dom.egress_sha256
    return {**receipt, 'receipt_sha256': canonical_sha256(receipt)}


class PublicNavigationBroker:
    """Host-composed worker port. Core and the existing turn own authorization and STOP."""

    def __init__(self, *, chromium=False, offline_fixture=None, offline_wire=None):
        if type(chromium) is not bool or (offline_fixture is not None
                and (not chromium or type(offline_fixture) is not OfflineChromiumFixture)):
            raise ValueError('BROWSER_CHROMIUM_COMPOSITION_DENIED')
        if offline_wire is not None and (chromium or not all(callable(getattr(offline_wire, name, None))
                for name in ('resolve', 'socket', 'wrap_socket'))):
            raise ValueError('BROWSER_OFFLINE_FIXTURE_DENIED')
        self._source = _source()
        self._chromium = chromium
        self._spark = None
        self._egress = None
        self._offline_fixture = offline_fixture
        self._wire = offline_fixture.wire if offline_fixture else offline_wire

    def activate_spark(self, qualification):
        from runtime.mission.spark_p1_qualification import SparkP1Qualification

        if (type(qualification) is not SparkP1Qualification or self._wire is not None
                or qualification.process_id != os.getpid() or qualification.chat.closed
                or getattr(qualification.chat, 'spark_p1', None) is not qualification
                or qualification.browser_broker is not self
                or qualification.chat.connect.browser_broker is not self
                or not qualification.has_current_binding()
                or qualification.verified_source != self._source or not qualification.private_site_sha256):
            raise ExactCallError('P1_RECEIPT_UNVERIFIED')
        self._check_source()
        self._spark = qualification
        self._egress = qualification.egress_binding

    @property
    def spark_enabled(self):
        from runtime.browser_agent.chrome_process_read import agent_preview_blocker
        return bool(self._spark and self._egress is not None and not self._spark.chat.closed
                    and self._spark.has_current_binding()
                    and self._spark.egress_binding is self._egress
                    and self._egress.source == self._source
                    and self._egress.private_site_sha256 == self._spark.private_site_sha256
                    and self._spark.chat.connect.browser_broker is self
                    and self._spark.verified_source == self._source and not agent_preview_blocker())

    def qualified_egress(self, owner):
        """P1 identity for a separate, owner-bound P2 admission. Never starts a browser."""
        self._check_source()
        if not self.spark_enabled or not self._egress.matches(owner, self._source, self._spark.private_site_sha256):
            raise ExactCallError('P1_RECEIPT_UNVERIFIED')
        return self._egress

    @property
    def chromium_enabled(self):
        return self._chromium or self.spark_enabled

    @property
    def offline_chromium(self):
        return (self._offline_fixture is not None and self._wire is self._offline_fixture.wire
                and self._render_mode == 'OFFLINE_FIXTURE')

    @property
    def _render_mode(self):
        if self.spark_enabled:
            return 'SPARK_BROKERED_DOM'
        return 'OFFLINE_FIXTURE' if self._offline_fixture else 'NETWORKLESS_CHROMIUM'

    def _check_source(self):
        if _source() != self._source:
            raise ExactCallError('BROWSER_SOURCE_SEAL_DENIED')

    def _fetch(self, request, cancel, deadline, protected, *, exact_query=False, request_admission=None):
        cancel.check(deadline)
        self._check_source()
        return public_web.fetch_origin_document(
            request.url, request.origin, cancel, deadline, protected=protected,
            offline_wire=self._wire, **({'exact_query': True} if exact_query else {}),
            **({'request_admission': request_admission} if request_admission else {}))

    def read(self, request, cancel, deadline, *, protected, exact_query=False):
        final_url, content_type, body = self._fetch(request, cancel, deadline, protected, exact_query=exact_query)
        preferred = None
        if content_type == 'text/html':
            parser = _DocumentText()
            parser.feed(body.decode('utf-8', 'replace'))
            parser.close()
            title, text = ''.join(parser.title), ' '.join(parser.body)
            preferred = parser.preferred_body()
        else:
            title, text = '', body.decode('utf-8', 'replace')
        # Keep the protected-value check on the entire original visible
        # body before narrowing the excerpt supplied to the model.
        title, text = _clean(title, protected), _clean(text, protected)
        if preferred is not None:
            text = _clean(preferred, protected) or text
        if not text:
            raise ExactCallError('WEB_NO_TEXT')
        document = DocumentObservation(final_url, title[:_MAX_TITLE], text[:_MAX_TEXT],
                                       len(title) > _MAX_TITLE or len(text) > _MAX_TEXT,
                                       hashlib.sha256(body).hexdigest())
        cancel.check(deadline)
        return NavigationReadback(document, _receipt(request, document, self._source,
                                                     offline=self._wire is not None))

    def verify(self, request, readback, *, protected, exact_query=False):
        self._check_source()
        if type(readback) is not NavigationReadback or type(readback.document) is not DocumentObservation:
            raise ExactCallError('BROWSER_READBACK_DENIED')
        doc = readback.document
        public_web.origin_page_url(doc.final_url, request.origin, exact_query=exact_query and doc.final_url == request.url)
        if (not _valid_document(doc) or type(readback.receipt) is not dict
                or readback.receipt != _receipt(request, doc, self._source,
                                                 offline=self._wire is not None)):
            raise ExactCallError('BROWSER_READBACK_DENIED')
        received = {key: value for key, value in readback.receipt.items() if key != 'receipt_sha256'}
        if (canonical_sha256(received) != readback.receipt['receipt_sha256']
                or any(protected(value) for value in (unquote(doc.final_url), doc.title, doc.text))):
            raise ExactCallError('BROWSER_READBACK_DENIED')
        return readback

    def _owner_mode(self, grant):
        from runtime.mission.owner_public_read import OwnerGrant

        if (type(grant) is not OwnerGrant or grant.profile.broker is not self
                or self._spark is not None or self._egress is not None
                or self._chromium and not self.offline_chromium):
            raise ExactCallError('OWNER_READ_PROFILE_DENIED')
        if self.offline_chromium:
            return 'OFFLINE_FIXTURE'
        return 'OFFLINE_NETWORKLESS_CHROMIUM' if self._wire is not None else 'NETWORKLESS_CHROMIUM'

    def _owner_receipt(self, grant, doc, content_type, lengths):
        request = grant.request
        mode = self._owner_mode(grant)
        binding = grant.binding(content_type, doc.document_sha256, self._source, mode)
        receipt = {
            'profile': grant.profile.name, 'operation': grant.tool,
            'state': 'OBSERVED', 'request_id': request.request_id, 'request_sha256': request.digest,
            'review_sha256': grant.review.warrant.approval_digest, 'binding_sha256': binding,
            'source_sha': self._source[0], 'capsule_digest': self._source[1],
            'transport': 'BROKER_HTTP_PLAINTEXT' if request.url.startswith('http://') else TRANSPORT,
            'transport_mode': 'OFFLINE_FIXTURE' if self._wire is not None else 'PUBLIC_GET',
            'transport_closed': True, 'method': 'GET', 'redirects': 0, 'automatic_retry': False,
            'render_mode': mode, 'chromium_launched': mode != 'OFFLINE_FIXTURE', 'worker_closed': True,
            'profile_cleanup': 'SIMULATED' if mode == 'OFFLINE_FIXTURE' else 'VERIFIED',
            'formal_live44': 'HELD', 'content_type': content_type, 'document_sha256': doc.document_sha256,
            'data_sha256': canonical_sha256(asdict(doc)), 'dom_codepoints': dict(lengths),
            'truncated': doc.truncated, 'guard_truncated': lengths['full_text'] > _MAX_TEXT,
        }
        return {**receipt, 'receipt_sha256': canonical_sha256(receipt)}

    def render_owner(self, grant, *, protected):
        """One reviewed origin document. Never enables the generic renderer or Spark."""
        mode = self._owner_mode(grant)
        self._check_source()
        request = grant.request
        grant.begin()
        url, kind, body = public_web.fetch_origin_document(
            request.url, request.origin, grant.cancel, grant.deadline, protected=protected,
            offline_wire=grant.profile.wire, owner_grant=grant)
        grant.admit('GET', url)
        digest = hashlib.sha256(body).hexdigest()
        binding = grant.binding(kind, digest, self._source, mode)
        try:
            ack = render_broker_document(
                body, kind, binding, self._source, cancel=grant.cancel, deadline=grant.deadline,
                fixture_runner=grant.profile.fixture.run if grant.profile.fixture else None, owner_grant=grant)
        except BrowserReadError as error:
            grant.cancel.check(grant.deadline)
            raise ExactCallError(error.code) from None
        _clean(ack['full_text'], protected)
        title, text = _clean(ack['title'], protected), _clean(ack['text'], protected)
        if not text:
            raise ExactCallError('WEB_NO_TEXT')
        doc = DocumentObservation(url, title, text, ack['truncated'], digest)
        receipt = self._owner_receipt(grant, doc, kind, ack['lengths'])
        grant.check()
        search = grant.turn.owner_search
        if search is not None and search.live is not None:
            search.live.capture_dom(receipt, ack['text'], ack['full_text'])
        return ChromiumReadback(doc, kind, receipt)

    def verify_owner(self, grant, result, *, protected):
        self._check_source()
        self._owner_mode(grant)
        grant.check()
        if (type(result) is not ChromiumReadback or result.dom is not None or result.transport_scope is not None
                or type(result.document) is not DocumentObservation or type(result.receipt) is not dict
                or result.content_type not in ('text/html', 'text/plain')):
            raise ExactCallError('BROWSER_READBACK_DENIED')
        doc = result.document
        counts = result.receipt.get('dom_codepoints')
        if (not _valid_document(doc) or doc.final_url != grant.request.url
                or any(protected(v) for v in (doc.final_url, doc.title, doc.text))
                or type(counts) is not dict or set(counts) != {'title', 'text', 'full_text'}
                or any(type(n) is not int or n < 0 for n in counts.values())
                or doc.truncated != (counts['title'] > _MAX_TITLE or counts['text'] > _MAX_TEXT)
                or canonical_sha256(result.receipt) != canonical_sha256(
                    self._owner_receipt(grant, doc, result.content_type, counts))):
            raise ExactCallError('BROWSER_READBACK_DENIED')
        return result

    def render(self, request, cancel, deadline, *, protected, require_spark=False, exact_fixture=False):
        qualification = self._spark
        fixture = self._offline_fixture
        mode = self._render_mode
        spark_mode = mode == 'SPARK_BROKERED_DOM'
        egress = self.qualified_egress(request.owner_session_sha256) if spark_mode and self._egress is not None else None
        if exact_fixture and (require_spark or not self.offline_chromium):
            raise ExactCallError(LINK_QUALIFICATION_REQUIRED)
        if (require_spark and not spark_mode) or (not spark_mode and not self._chromium):
            raise ExactCallError(LIVE_BLOCKER)
        transport_scope = None
        if spark_mode or exact_fixture:
            cancel.check(deadline)
            try:
                transport_scope = PublicHttpsScope(request.owner_session_sha256, request.request_id,
                                                   min(deadline, time.monotonic() + 10), (request.url,))
            except BlockedUrl:
                raise ExactCallError('SPARK_REQUEST_SCOPE_DENIED') from None

            def available():
                if exact_fixture:
                    return fixture is self._offline_fixture and self.offline_chromium
                return (qualification is self._spark and self.spark_enabled and egress is self._egress
                        and (egress is None or egress.owner_session == request.owner_session_sha256))

            def admit(method, url):
                cancel.check(deadline)
                try:
                    transport_scope.admit_request(method, url, allowed=available)
                except BlockedUrl:
                    raise ExactCallError('SPARK_REQUEST_SCOPE_DENIED') from None

            final_url, content_type, body = self._fetch(request, cancel, deadline, protected, request_admission=admit)
            admit('GET', final_url)
        else:
            final_url, content_type, body = self._fetch(request, cancel, deadline, protected)
        body_sha256 = hashlib.sha256(body).hexdigest()
        binding = _render_binding(request, final_url, content_type, body_sha256, self._source, mode,
                                  transport_scope=transport_scope)
        try:
            if mode == 'SPARK_BROKERED_DOM':
                from runtime.browser_agent.sparkhat_browser.document import render
                from runtime.mission.modular_commander import _browser_slot

                if not _browser_slot.acquire(blocking=False):
                    raise ExactCallError('MOD_BROWSER_BUSY')
                try:
                    ack = render(body, content_type, final_url, binding, self._source,
                                 qualification.private_site_sha256, cancel=cancel, deadline=deadline)
                finally:
                    _browser_slot.release()
            elif self._chromium:
                ack = render_broker_document(body, content_type, binding, self._source, cancel=cancel,
                                             deadline=deadline, fixture_runner=fixture.run if fixture else None)
            else:
                raise ExactCallError(LIVE_BLOCKER)
        except BrowserReadError as error:
            cancel.check(deadline)
            code = error.code
            if code == 'CHROME_LOCAL_NET_NAMESPACE_DENIED':
                raise ExactCallError(LIVE_BLOCKER) from None
            raise ExactCallError(code) from None
        # Do not let semantic extraction discard the original protected-value
        # check. This internal guard text is never published in an observation.
        _clean(ack['full_text'], protected)
        title, text = _clean(ack['title'], protected), _clean(ack['text'], protected)
        if not text:
            raise ExactCallError('WEB_NO_TEXT')
        doc = DocumentObservation(final_url, title, text, ack['truncated'], body_sha256)
        if transport_scope is not None:
            admit('GET', final_url)
        dom = None
        if egress is not None:
            if self.qualified_egress(request.owner_session_sha256) is not egress:
                raise ExactCallError('P1_RECEIPT_UNVERIFIED')
            raw = ack.get('dom')
            if (type(raw) is not dict or set(raw) != {'target_sha256', 'process_sha256', 'visible_sha256'}
                    or type(raw['visible_sha256']) is not list):
                raise ExactCallError('SPARK_DOM_PROOF_INVALID')
            dom = RenderedDOM(raw['target_sha256'], raw['process_sha256'], tuple(raw['visible_sha256']),
                              canonical_sha256(egress), transport_scope.digest, body_sha256)
        receipt = _chromium_receipt(request, doc, content_type, self._source, mode,
                                    transport_scope=transport_scope, dom=dom)
        cancel.check(deadline)
        return ChromiumReadback(doc, content_type, receipt, transport_scope, dom)

    def verify_render(self, request, readback, *, protected, require_spark=False, exact_fixture=False):
        self._check_source()
        if exact_fixture and (require_spark or not self.offline_chromium):
            raise ExactCallError(LINK_QUALIFICATION_REQUIRED)
        if type(readback) is not ChromiumReadback or type(readback.document) is not DocumentObservation:
            raise ExactCallError('BROWSER_READBACK_DENIED')
        doc = readback.document
        public_web.origin_page_url(doc.final_url, request.origin)
        scope = readback.transport_scope
        mode = self._render_mode
        if require_spark or exact_fixture or scope is not None or mode == 'SPARK_BROKERED_DOM':
            expected_mode = 'OFFLINE_FIXTURE' if exact_fixture else 'SPARK_BROKERED_DOM'
            if (mode != expected_mode or type(scope) is not PublicHttpsScope or time.monotonic() >= scope.expires
                    or (scope.owner_session, scope.grant, scope.urls) != (
                        request.owner_session_sha256, request.request_id, (request.url,))
                    or doc.final_url != request.url):
                raise ExactCallError('BROWSER_READBACK_DENIED')
        if mode == 'SPARK_BROKERED_DOM' and self._egress is not None:
            if (type(readback.dom) is not RenderedDOM or readback.dom.egress_sha256 !=
                    canonical_sha256(self.qualified_egress(request.owner_session_sha256))):
                raise ExactCallError('SPARK_DOM_PROOF_INVALID')
        elif readback.dom is not None:
            raise ExactCallError('SPARK_DOM_PROOF_INVALID')
        if (not _valid_document(doc) or readback.content_type not in ('text/html', 'text/plain')
                or type(readback.receipt) is not dict
                or readback.receipt != _chromium_receipt(request, doc, readback.content_type,
                                                         self._source, mode, transport_scope=scope, dom=readback.dom)
                or any(protected(value) for value in (unquote(doc.final_url), doc.title, doc.text))):
            raise ExactCallError('BROWSER_READBACK_DENIED')
        return readback


def _valid_document(doc):
    return (type(doc.title) is str and len(doc.title) <= _MAX_TITLE
            and type(doc.text) is str and 0 < len(doc.text) <= _MAX_TEXT
            and type(doc.truncated) is bool
            and type(doc.document_sha256) is str and re.fullmatch('[a-f0-9]{64}', doc.document_sha256))
