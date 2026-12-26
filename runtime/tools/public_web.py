"""Anonymous HTTPS document and public index reads for the private agent."""
import http.client
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import date
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
import os
from queue import Empty, Queue
import re
import socket
import ssl
import threading
import time
from urllib.parse import quote, unquote, urlencode, urljoin, urlsplit

from runtime.browser_agent.sparkhat_browser.download_sink import DEFAULT_MAX_BYTES, DownloadRejected
from runtime.meta_hackathon.network_admission import _public_ips
from providers.exact import CancellationToken, ExactCallError, _SettlementHTTPResponse
from runtime.secret_redaction import contains_sensitive_material, redact_sensitive_text

_SEARCH_HOST = 'api.search.brave.com'
_WIBY_HOST = 'wiby.me'
_ZENODO_HOST = 'zenodo.org'
_SEARCH_ENDPOINTS = {
    _SEARCH_HOST: '/res/v1/web/search',
    _WIBY_HOST: '/json/',
    _ZENODO_HOST: '/api/records',
}
_MAX_BYTES = 512 * 1024
EXACT_PAGE_EXCERPT_BYTES = 3000
_RESOLVERS = threading.BoundedSemaphore(2)
_DOCUMENT_STEP = ContextVar('owner_document_step', default=None)
_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_ZENODO_ID = r'[1-9][0-9]{0,18}'
_DOI = re.compile(r'10\.[0-9]{4,9}/[-._;()/+:A-Z0-9]{1,160}', re.ASCII | re.IGNORECASE)


def page_url(url, *, search=False, exact_query=False):
    """Validate the authority and request target before DNS or user display."""
    from runtime.browser_agent.sparkhat_browser.egress import manual_only

    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ''
        decoded = unquote(url)
        if (len(url) > 1024 or not url.isascii() or not all(32 < ord(c) < 127 for c in url)
                or '\\' in decoded or any(ord(c) < 32 or ord(c) == 127 for c in decoded)
                or parsed.scheme != 'https' or parsed.netloc != host or '#' in url or manual_only(url)
                or unquote(parsed.path).startswith('//')
                or not re.fullmatch(rf'(?:{_LABEL}\.)+{_LABEL}', host)
                or host.rsplit('.', 1)[-1].isdigit()
                or host.endswith(('.localhost', '.local', '.internal', '.onion', '.test', '.invalid'))
                or any(label.startswith('xn--') for label in host.split('.'))
                or ('?' in url and not (search or exact_query)) or contains_sensitive_material(decoded)):
            raise ValueError
        record = (host == _ZENODO_HOST and not parsed.query
                  and re.fullmatch(rf'/api/records/{_ZENODO_ID}', parsed.path))
        if search and _SEARCH_ENDPOINTS.get(host) != parsed.path and not record:
            raise ValueError
        return parsed
    except (ValueError, TypeError, AttributeError):
        raise ExactCallError('WEB_URL_DENIED') from None


OWNER_PROFILE = 'OWNER_PUBLIC_READ_V1'
OWNER_READ = 'owner_public_read'
_OWNER_ACTION = re.compile(
    r'(?:^|[./_-])(?:login|log-in|signin|sign-in|logout|signout|oauth2?|auth|authorize|callback|'
    r'account|session|reset|confirm|activate|unsubscribe|delete|remove|checkout|submit|post|edit|'
    r'upload|download|password|token|secret|api[-_]?key|admin)(?:$|[./_-])', re.I)


def owner_page_url(url):
    """Exact owner input only. Apply the HTTPS broker's authority checks to either scheme."""
    if type(url) is not str or len(url) > 1024 or not url.startswith(('https://', 'http://')):
        raise ExactCallError('WEB_URL_DENIED')
    # Validation only. Never change the wire scheme or synthesize a retry.
    parsed = page_url('https://' + url.split('://', 1)[1])
    path = parsed.path
    if (len(parsed.hostname) > 253 or not parsed.hostname.rsplit('.', 1)[-1].isalpha()
            or not re.fullmatch(r'[A-Za-z0-9._~/-]*', path)
            or '//' in path or any(part in ('.', '..') for part in path.split('/'))
            or _OWNER_ACTION.search(parsed.hostname + path)
            or re.search(r'[a-fA-F0-9]{32,}|[A-Za-z0-9_-]{48,}', parsed.hostname + path)):
        raise ExactCallError('WEB_URL_DENIED')
    return parsed._replace(scheme=url.split(':', 1)[0])


def _resolve(host, check, *, pinned=None, lookup_host=None, port=443, in_turn=False):
    # A live search cannot leave even a resolver behind. Run its one blocking
    # system lookup on the issuing thread, with fresh checks on both sides.
    # No chat lock is held. STOP can invalidate the result but cannot interrupt
    # libc, so the turn keeps its slot until that lookup has drained.
    if in_turn and (lookup_host is not None or port != 443 or pinned is None):
        raise ExactCallError('WEB_DNS_DENIED')
    check()
    if not _RESOLVERS.acquire(blocking=False):
        raise ExactCallError('WEB_DNS_BUSY')
    answers = Queue(maxsize=1)

    def lookup():
        try:
            lookup_address = socket.getaddrinfo if lookup_host is None else lookup_host
            answers.put(lookup_address(host + '.', port, type=socket.SOCK_STREAM))
        except OSError:
            answers.put(())
        finally:
            _RESOLVERS.release()

    if in_turn:
        try:
            check()
        except BaseException:
            _RESOLVERS.release()
            raise
        lookup()
    else:
        worker = threading.Thread(target=lookup, daemon=True)
        try:
            worker.start()
        except RuntimeError:
            _RESOLVERS.release()
            raise ExactCallError('WEB_DNS_UNAVAILABLE') from None
    while True:
        check()
        try:
            rows = answers.get(timeout=.05)
            break
        except Empty:
            continue
    if not rows:
        raise ExactCallError('WEB_DNS_UNAVAILABLE')
    addresses = tuple(dict.fromkeys(row[4][0] for row in rows))
    if not _public_ips(addresses):
        raise ExactCallError('WEB_DNS_DENIED')
    if pinned is not None:
        # Reject changes even when both sets are public. The socket below uses
        # the numeric address from this lookup, with no second resolution.
        current = frozenset(ipaddress.ip_address(value) for value in addresses)
        if any(ip.is_reserved or getattr(ip, 'scope_id', None) for ip in current):
            raise ExactCallError('WEB_DNS_DENIED')
        if pinned and current != pinned:
            raise ExactCallError('WEB_DNS_CHANGED')
        pinned.update(current)
    # IPv4-only connections avoid platform-dependent IPv6 translation and tunnels.
    for family, kind, protocol, _, address in rows:
        if family == socket.AF_INET and kind == socket.SOCK_STREAM and _public_ipv4_endpoint(address, port):
            return family, kind, protocol, address
    raise ExactCallError('WEB_IPV4_UNAVAILABLE')


def _public_ipv4_endpoint(address, port=443):
    if port not in (80, 443) or len(address) != 2 or address[1] != port:
        return False
    try:
        ip = ipaddress.IPv4Address(address[0])
        return ip.is_global and not ip.is_reserved
    except ValueError:
        return False


def origin_page_url(url, origin, *, exact_query=False):
    """Validate a document request against one exact HTTPS origin."""
    parsed = page_url(url, exact_query=exact_query)
    if origin != f'https://{parsed.hostname}' or not (
            url == origin or url.startswith(origin + '/') or exact_query and url.startswith(origin + '?')):
        raise ExactCallError('WEB_ORIGIN_DENIED')
    return parsed


def _origin_redirect(location, origin):
    # A narrow redirect grammar avoids normalization hiding a different
    # authority, protocol, or request target before validation.
    if location.startswith('/') and not location.startswith('//'):
        return origin + location
    if location.startswith('https://'):
        return location
    raise ExactCallError('WEB_REDIRECT_DENIED')


class _DownloadHeaders:
    """Unbuffered TLS reads so parsing response headers does not prefetch body bytes."""

    def __init__(self, transport):
        self.stream = transport.makefile('rb', buffering=0)
        self.remaining = 32 * 1024

    def readline(self, limit):
        line = self.stream.readline(min(limit, self.remaining + 1))
        self.remaining -= len(line)
        if self.remaining < 0 or not line.endswith(b'\r\n'):
            raise ExactCallError('DOWNLOAD_RESPONSE')
        return line

    def read(self, size):
        return self.stream.read(size)

    def close(self):
        self.stream.close()

    def flush(self):
        self.stream.flush()


class _DownloadHTTPResponse(_SettlementHTTPResponse):
    def __init__(self, sock, *args, **kwargs):
        super().__init__(sock, *args, **kwargs)
        try:
            unbuffered = _DownloadHeaders(sock)
        except BaseException:
            self.close()
            raise
        self.fp.close()  # The default stream has not been read.
        self.fp = unbuffered


def _get(url, cancel: CancellationToken, deadline, *, search=False, protected, origin=None,
         offline_wire=None, origin_pins=None, file_response=None, allowed_urls=None, exact_query=False,
         request_admission=None, send_fence=None, owner_grant=None):
    if owner_grant is not None:
        from runtime.mission.owner_public_read import OwnerGrant

        if (type(owner_grant) is not OwnerGrant or search or exact_query or file_response is not None
                or request_admission is not None or send_fence is not None or origin_pins is not None
                or cancel is not owner_grant.cancel or deadline != owner_grant.deadline
                or offline_wire is not owner_grant.profile.wire
                or (origin, url) != (owner_grant.request.origin, owner_grant.request.url)):
            raise ExactCallError('OWNER_READ_SCOPE_DENIED')
        owner_grant.claim_transport()
        request_admission = owner_grant.admit
        send_fence = owner_grant.fence

    def check():
        cancel.check(deadline)

    # A reviewed index must keep the same checks with or without a test wire.
    strict_index = search and (offline_wire is not None or request_admission is not None or send_fence is not None)
    if strict_index and (not callable(request_admission) or send_fence is None):
        raise ExactCallError('OWNER_READ_SCOPE_DENIED')
    pinned = origin_pins
    if origin is not None and pinned is None:
        pinned = set()
    strict_response = pinned is not None or strict_index
    live_search = offline_wire is None and (strict_index or (
        owner_grant is not None and owner_grant.turn.owner_search is not None))
    dns_pins = set() if strict_index and pinned is None else pinned
    query_url = url if exact_query and pinned is not None else None
    for _ in range(3):
        check()
        if allowed_urls is not None and not allowed_urls(url):
            raise ExactCallError('WEB_REDIRECT_DENIED')
        if request_admission is not None:
            request_admission('GET', url)
        if owner_grant is not None:
            parsed = owner_page_url(url)
        else:
            parsed = (origin_page_url(url, origin, exact_query=url == query_url)
                      if pinned is not None else page_url(url, search=search))
        if strict_index and parsed.hostname != _WIBY_HOST:
            from runtime.mission.owner_public_search import SearchMission
            from runtime.mission import owner_session_tools
            mission = getattr(request_admission, '__self__', None)
            if (type(mission) is not SearchMission or not mission.profile.session_search
                    or request_admission != mission.admit_index or offline_wire is not None
                    or send_fence is not mission.profile.chat.lock or mission.cancel is not cancel
                    or parsed.hostname not in (_SEARCH_HOST, _ZENODO_HOST)
                    or url != owner_session_tools.endpoint(mission)):
                raise ExactCallError('OWNER_READ_SCOPE_DENIED')
        if protected(unquote(url)):
            raise ExactCallError('WEB_PROTECTED_VALUE')
        lookup = {} if offline_wire is None else {'lookup_host': offline_wire.resolve}
        plaintext = owner_grant is not None and parsed.scheme == 'http'
        if plaintext:
            lookup['port'] = 80
        if live_search:
            lookup['in_turn'] = True
        endpoint = (_resolve(parsed.hostname, check, pinned=dns_pins, **lookup) if dns_pins is not None
                    else _resolve(parsed.hostname, check, **lookup))
        family, kind, protocol, address = endpoint
        open_socket = socket.socket if offline_wire is None else offline_wire.socket
        if plaintext:
            connection = http.client.HTTPConnection(parsed.hostname)
        else:
            if offline_wire is None:
                if owner_grant is None and not strict_index:
                    context = ssl.create_default_context()
                else:
                    # No proxy, client certificate or SSLKEYLOGFILE from the owner's environment.
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.load_default_certs()
                context.minimum_version = ssl.TLSVersion.TLSv1_2
            else:
                context = offline_wire
            connection = http.client.HTTPSConnection(parsed.hostname, context=context)
        connection.response_class = _SettlementHTTPResponse if file_response is None else _DownloadHTTPResponse
        connection.auto_open = 0
        watchdog = threading.Timer(max(.001, deadline - time.monotonic()), cancel.interrupt_transport)
        watchdog.daemon = True
        watchdog_started = False
        try:
            cancel.attach(connection)
            watchdog.start()
            watchdog_started = True
            with open_socket(family, kind, protocol) as raw_socket:
                cancel.track_socket(raw_socket)
                check()
                raw_socket.settimeout(max(.001, deadline - time.monotonic()))
                if live_search:
                    request_admission('GET', url)
                    check()
                raw_socket.connect(address)
                if strict_response and raw_socket.getpeername() != address:
                    raise ExactCallError('WEB_PEER_DENIED')
                transport = raw_socket
                if not plaintext:
                    # Preserve the validated hostname for certificate verification/SNI.
                    transport = context.wrap_socket(raw_socket, server_hostname=parsed.hostname,
                                                    do_handshake_on_connect=False)
                connection.sock = transport
                cancel.track_socket(transport)
                check()
                if not plaintext:
                    if live_search:
                        request_admission('GET', url)
                        check()
                    transport.do_handshake()
                target = parsed.path or '/'
                if parsed.query or url == query_url and '?' in url:
                    target += '?' + parsed.query
                check()
                headers = {
                    'User-Agent': 'AIOA-spArkHAT/0.2 (https://github.com/luciferprosun/AIOA-spArkHAT)',
                    'Accept-Encoding': 'identity',
                    'Accept': ('*/*' if file_response is not None else
                               'application/json' if search else 'text/html, text/plain'),
                }
                if strict_index or owner_grant is not None:
                    headers['User-Agent'] = 'AIOA-spArkHAT/0.2'
                # The subscription token belongs only to the fixed, non-redirecting index.
                if search and parsed.hostname == _SEARCH_HOST:
                    if parsed.path != _SEARCH_ENDPOINTS[_SEARCH_HOST] or offline_wire is not None:
                        raise ExactCallError('WEB_URL_DENIED')
                    headers['X-Subscription-Token'] = _brave_key()
                with send_fence if send_fence is not None else nullcontext():
                    check()
                    if request_admission is not None:
                        request_admission('GET', url)
                    if strict_index and parsed.hostname == _SEARCH_HOST:
                        mission.profile.intake.require_index_key(headers['X-Subscription-Token'])
                    connection.request('GET', target, headers=headers)
                with connection.getresponse() as response:
                    check()
                    if response.status in (301, 302, 303, 307, 308):
                        locations = response.headers.get_all('Location', [])
                        if search or request_admission is not None or len(locations) != 1 or not locations[0]:
                            raise ExactCallError('WEB_REDIRECT_DENIED')
                        url = (_origin_redirect(locations[0], origin) if pinned is not None
                               else urljoin(url, locations[0]))
                        continue
                    if response.status != 200:
                        raise ExactCallError(f'WEB_HTTP_{response.status}')
                    if file_response is not None:
                        return file_response(url, response, transport)
                    if owner_grant is not None and (
                            response.headers.get_all('Content-Disposition') or response.headers.get_all('Content-Range')
                            or response.headers.get('Content-Type', '').split(';', 1)[0].strip().lower()
                            not in ('text/html', 'text/plain')):
                        raise ExactCallError('WEB_CONTENT_UNSUPPORTED')
                    if strict_index and (response.headers.get_all('Content-Disposition')
                                         or response.headers.get_all('Content-Range')):
                        raise ExactCallError('WEB_CONTENT_UNSUPPORTED')
                    if strict_response:
                        if (len(response.headers.get_all('Content-Type', [])) != 1
                                or any(len(response.headers.get_all(header, [])) > 1 for header in
                                       ('Content-Encoding', 'Content-Disposition'))):
                            raise ExactCallError('WEB_CONTENT_UNSUPPORTED')
                        lengths = response.headers.get_all('Content-Length', [])
                        encodings = response.headers.get_all('Transfer-Encoding', [])
                        if (len(lengths) + len(encodings) > 1
                                or live_search and not (lengths or encodings)
                                or lengths and not re.fullmatch('[0-9]{1,10}', lengths[0])
                                or encodings and not response.chunked):
                            raise ExactCallError('WEB_RESPONSE_FRAMING_DENIED')
                    content_type = response.headers.get_content_type()
                    allowed = ('application/json',) if search else ('text/html', 'text/plain')
                    if (content_type not in allowed or response.headers.get('Content-Encoding', 'identity').lower()
                            != 'identity' or response.headers.get('Content-Disposition', '').lower().startswith('attachment')):
                        raise ExactCallError('WEB_CONTENT_UNSUPPORTED')
                    body = bytearray()
                    # read1 closes a Connection: close stream on the final declared byte.
                    while len(body) <= _MAX_BYTES and response.length != 0:
                        check()
                        transport.settimeout(max(.001, deadline - time.monotonic()))
                        chunk = response.read1(min(8192, _MAX_BYTES + 1 - len(body)))
                        if not chunk:
                            if response.length:
                                raise ExactCallError('WEB_INCOMPLETE_RESPONSE')
                            break
                        body.extend(chunk)
                    check()
                    truncated = len(body) > _MAX_BYTES
                    if strict_response and truncated:
                        raise ExactCallError('WEB_DOCUMENT_TOO_LARGE')
                    return url, content_type, bytes(body[:_MAX_BYTES]), truncated
        except DownloadRejected as error:
            raise ExactCallError(str(error)) from None
        except (OSError, http.client.HTTPException, ValueError):
            check()
            raise ExactCallError('WEB_TRANSPORT_UNAVAILABLE') from None
        finally:
            watchdog.cancel()
            if strict_response and watchdog_started:
                watchdog.join()
            cancel.detach()
            connection.close()
    raise ExactCallError('WEB_REDIRECT_LIMIT')


def download_public(url, name, operation_id, sink, budget, cancel, deadline, *,
                    allowed_urls, protected, offline_wire=None, expected_zenodo_size=None, exact=False):
    """Retain one operation-scoped public file using the document HTTPS broker."""
    if (type(operation_id) is not str or not re.fullmatch('[a-f0-9]{32}', operation_id)
            or url not in allowed_urls):
        raise ExactCallError('DOWNLOAD_SCOPE')
    parsed = page_url(url)
    if protected(name):
        raise ExactCallError('DOWNLOAD_PROTECTED_VALUE')
    if expected_zenodo_size is not None and (
            type(expected_zenodo_size) is not int or not 1 <= expected_zenodo_size <= DEFAULT_MAX_BYTES
            or parsed.hostname != _ZENODO_HOST or not re.fullmatch(
                rf'/api/records/{_ZENODO_ID}/files/[^/]+/content', parsed.path)
            or not name.endswith('.pdf')):
        raise ExactCallError('ZENODO_FILE_SCOPE')
    from runtime.browser_agent.sparkhat_browser.e4_capture import _BoundBudget
    measured = type(budget) is _BoundBudget
    if measured and (not exact or expected_zenodo_size is not None
                     or sink is not budget.sink or name != budget.owner.plan.name):
        raise ExactCallError('DOWNLOAD_SCOPE')
    deadline = min(deadline, budget.deadline)

    def check():
        cancel.check(deadline)
        return True

    visited = []

    def allow_url(value):
        if value not in allowed_urls:
            return False
        visited.append(value)
        return True

    def admit_exact(method, target):
        check()
        if measured:
            budget.admit(operation_id,method,target)
        if method != 'GET' or target != url:
            raise ExactCallError('DOWNLOAD_SCOPE')

    def capture(final_url, response, transport):
        types = response.headers.get_all('Content-Type', [])
        if response.version != 11 or response.headers.defects:
            raise ExactCallError('DOWNLOAD_RESPONSE')
        headers = tuple(response.getheaders())
        # Zenodo's file endpoint currently repeats the same media type. Accept
        # only this proven equivalent on an exact metadata-bound PDF request.
        if (expected_zenodo_size is not None and len(types) == 2 and types[0] == types[1]
                and types[0] in ('application/octet-stream', 'application/pdf')):
            types = types[:1]
            headers = tuple((key, value) for key, value in headers if key.lower() != 'content-type')
            headers += (('Content-Type', types[0]),)
        if (len(types) != 1
                or not re.fullmatch(r'[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+', types[0].partition(';')[0].strip())):
            raise ExactCallError('DOWNLOAD_TYPE_HEADER_INVALID')

        def read(size, remaining):
            check()
            transport.settimeout(max(.001, min(remaining, deadline - time.monotonic())))
            return response.fp.read(size)

        receipt = capture_reserved(
            sink, name, status=response.status, headers=headers, read=read,
            broker_receipt={
                'operation_id': operation_id, 'requested_url': url, 'source_url': final_url,
                'redirects': tuple(visited[1:]), 'content_type': response.headers.get_content_type(),
                'protected': protected,
            })
        try:
            if expected_zenodo_size is not None and (
                    receipt.size != expected_zenodo_size or receipt.mime != 'application/pdf'):
                raise ExactCallError('ZENODO_PDF_METADATA_MISMATCH')
            sink.read_broker(receipt)
            check()
        except Exception:
            try:
                sink.quarantine_broker(receipt)
            except DownloadRejected:
                pass  # The failed transport never gives the receipt to the session.
            raise
        return receipt

    try:
        check()
        sink.preflight(name)
        with budget.reserve(check) as capture_reserved:
            return _get(url, cancel, deadline, origin=f'https://{parsed.hostname}', protected=protected,
                        allowed_urls=allow_url, file_response=capture, offline_wire=offline_wire,
                        **({'send_fence':budget.owner.fence} if measured else {}),
                        **({'request_admission': admit_exact} if exact else {}))
    except DownloadRejected as error:
        raise ExactCallError(str(error)) from None


class _PageLinks(HTMLParser):
    """Offer bounded same-origin document anchors. No embedded resource is loaded."""
    _INERT = {'head', 'script', 'style', 'template', 'noscript', 'form', 'iframe', 'object',
              'svg', 'math', 'canvas', 'audio', 'video', 'textarea', 'select', 'button'}
    _VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta',
             'param', 'source', 'track', 'wbr'}

    def __init__(self, base, origin, protected, *, semantic=False):
        super().__init__(convert_charrefs=True)
        self.base, self.origin, self.protected = base, origin, protected
        self.links = []
        self.has_base = False
        self.suppressed = []
        self.semantic = semantic
        self.anchors = {}
        self.anchor_text = None
        self.truncated = False

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.anchor_text = None
        if tag == 'base' and any(name == 'href' for name, _ in attrs):
            self.has_base = True
        if tag in self._VOID:
            if tag == 'br':
                self.handle_data(' ')
            return
        if self.suppressed or tag in self._INERT or any(
                name in ('style', 'hidden', 'inert') or name == 'aria-hidden' and value == 'true'
                for name, value in attrs):
            self.suppressed.append(tag)
            return
        if tag != 'a' or self.has_base:
            return
        if len(self.links) >= 16:
            self.truncated = True
            return
        if any(name in ('download', 'ping', 'target') or name.startswith('on')
               for name, _ in attrs):
            return
        hrefs = [value for name, value in attrs if name == 'href']
        if len(hrefs) != 1 or not hrefs[0]:
            return
        href = hrefs[0]
        if (len(href) > 1024 or not href.isascii() or any(not 32 < ord(c) < 127 for c in href)
                or href.startswith('//') or '\\' in unquote(href) or '#' in href or '?' in href):
            return
        try:
            if urlsplit(href).scheme and not href.startswith('https://'):
                return
            destination = urljoin(self.base, href)
            origin_page_url(destination, self.origin)
        except (ExactCallError, ValueError):
            return
        if destination != self.base and destination not in self.links and not self.protected(unquote(destination)):
            self.links.append(destination)
            if self.semantic:
                self._retain_anchor(destination, attrs)

    def _retain_anchor(self, destination, attrs):
        from runtime.browser_agent.sparkhat_browser.session_urls import _parse_url

        attributes = dict(attrs)
        if len(attributes) != len(attrs) or (attributes.get('aria-hidden') or '').strip().lower() == 'true':
            return
        try:
            target, _, _ = _parse_url(destination)
        except ValueError:
            return
        if target != self.base and target not in self.anchors:
            self.anchor_text = []
            self.anchors[target] = (attributes.get('aria-label'), self.anchor_text, attributes.get('title'))

    def handle_endtag(self, tag):
        if tag == 'a':
            self.anchor_text = None
        if self.suppressed and self.suppressed[-1] == tag:
            self.suppressed.pop()

    def handle_data(self, data):
        if self.anchor_text is not None and not self.suppressed:
            self.anchor_text.append(data)


class DocumentLinkStep:
    """Capture one existing broker GET and carry its DNS pins to the next owner click."""
    def __init__(self, url, origin, pins=(), *, semantic=False, send_fence=None):
        self.url, self.origin = url, origin
        self.pins = set(pins)
        self.semantic = semantic
        self.send_fence = send_fence
        self.used = False
        self.final_url = self.body_sha256 = None
        self._keep_for_pair = False
        self._pair_body = None
        self.links = ()
        self.anchors = ()
        self.anchors_truncated = False

    @contextmanager
    def capture(self):
        if self.used or _DOCUMENT_STEP.get() is not None:
            raise ExactCallError('BROWSER_NAVIGATION_SCOPE_DENIED')
        token = _DOCUMENT_STEP.set(self)
        try:
            yield
        finally:
            _DOCUMENT_STEP.reset(token)

    def observe(self, final_url, content_type, body, protected):
        if content_type == 'text/html':
            labeled = False
            if self.semantic:
                from runtime.mission.spark_tool_contract import MAX_SOURCE_BYTES

                labeled = len(body) <= MAX_SOURCE_BYTES
            parser = _PageLinks(final_url, self.origin, protected, semantic=labeled)
            try:
                parser.feed(body.decode('utf-8', 'replace'))
                parser.close()
            except AssertionError:
                if not self.semantic:
                    raise
                self.anchors_truncated = True
            else:
                if not parser.has_base:
                    self.links = tuple(parser.links)
                    self.anchors = tuple((target, explicit, ''.join(parts), title)
                                         for target, (explicit, parts, title) in parser.anchors.items())
                    self.anchors_truncated = self.semantic and (not labeled or parser.truncated)
        self.final_url = final_url
        self.body_sha256 = hashlib.sha256(body).hexdigest()
        if self._keep_for_pair and self.semantic and 0 < len(body) <= 524288:
            self._pair_body = bytes(body)


def fetch_origin_document(url, origin, cancel, deadline, *, protected, offline_wire=None, exact_query=False,
                          request_admission=None, owner_grant=None):
    """Read one bounded, anonymous document. This port cannot fetch subresources."""
    step = _DOCUMENT_STEP.get()
    if owner_grant is None:
        origin_page_url(url, origin, exact_query=exact_query)
    else:
        parsed = owner_page_url(url)
        if origin != f'{parsed.scheme}://{parsed.hostname}' or step is not None:
            raise ExactCallError('OWNER_READ_SCOPE_DENIED')
    if step is not None:
        if step.used or (url, origin) != (step.url, step.origin):
            raise ExactCallError('BROWSER_NAVIGATION_SCOPE_DENIED')
        step.used = True
    final_url, content_type, body, _ = _get(url, cancel, deadline, protected=protected,
                                           origin=origin, offline_wire=offline_wire,
                                           **({'owner_grant': owner_grant} if owner_grant is not None else {}),
                                           origin_pins=step.pins if step is not None else None,
                                           **({'exact_query': True} if exact_query else {}),
                                           **({'send_fence': step.send_fence} if step and step.send_fence else {}),
                                           **({'request_admission': request_admission} if request_admission else {}))
    if step is not None:
        step.observe(final_url, content_type, body, protected)
    return final_url, content_type, body


class _Text(HTMLParser):
    _SKIP = {'script', 'style', 'template', 'noscript', 'svg', 'iframe', 'nav', 'footer'}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden = []

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self.hidden.append(tag)

    def handle_endtag(self, tag):
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()

    def handle_data(self, data):
        if not self.hidden and data.strip():
            self.parts.append(data)


def _visible(text):
    parser = _Text()
    parser.feed(text)
    parser.close()
    return ' '.join(' '.join(parser.parts).split())


def fetch_page(url, cancel, deadline, *, protected, exact=False):
    scope = {}
    if exact:
        scope = {'origin': f'https://{page_url(url).hostname}', 'allowed_urls': lambda target: target == url}
    final_url, content_type, body, truncated = _get(url, cancel, deadline, protected=protected, **scope)
    decoded = body.decode('utf-8', 'replace')
    text = _visible(decoded) if content_type == 'text/html' else ' '.join(decoded.split())
    if not text:
        raise ExactCallError('WEB_NO_TEXT')
    if protected(text, detect_common=False):
        raise ExactCallError('WEB_PROTECTED_VALUE')
    text = redact_sensitive_text(text)
    if exact:
        if final_url != url:
            raise ExactCallError('WEB_REDIRECT_DENIED')
        text = ''.join(char if char.isprintable() else ' ' for char in text)
        excerpt = text.encode()[:EXACT_PAGE_EXCERPT_BYTES].decode('utf-8', 'ignore')
        return {'url': final_url, 'text': excerpt, 'truncated': truncated or len(excerpt) < len(text),
                'content_type': content_type, 'document_sha256': hashlib.sha256(body).hexdigest()}
    return {'url': final_url, 'text': text[:4500], 'truncated': truncated or len(text) > 4500}


def _brave_key():
    from providers.config import read_brave_search_api_key

    return read_brave_search_api_key()


@dataclass(frozen=True)
class SearchProvider:
    name: str
    host: str
    attribution: str | None = None

    def endpoint(self, query):
        return f'https://{self.host}{_SEARCH_ENDPOINTS[self.host]}?' + urlencode(query)


BRAVE = SearchProvider('Brave Search', _SEARCH_HOST)
WIBY = SearchProvider('Wiby', _WIBY_HOST, 'https://wiby.me/')
ZENODO = SearchProvider('Zenodo', _ZENODO_HOST)


def search_provider():
    """Only host configuration selects an endpoint. Never retry a failed query elsewhere."""
    selection = os.environ.get('AIOA_SEARCH_PROVIDER', 'auto').strip().casefold()
    if selection in ('auto', 'brave'):
        try:
            _brave_key()
            return BRAVE
        except ExactCallError:
            if selection == 'brave':
                return None
    return WIBY if selection in ('auto', 'wiby') else None


def search_configured():
    return search_provider() is not None


def search_backends():
    provider = search_provider()
    return {'Zenodo': 'AVAILABLE',
            'WWW': provider.name if provider else 'SEARCH_PROVIDER_UNAVAILABLE',
            'Brave Search': 'CONFIGURED' if provider is BRAVE else 'OPTIONAL',
            'Google': 'MANUAL_ONLY'}


def _candidates(provider, rows, returned):
    result = {'index': provider.name, 'results': rows, 'returned': returned,
              'status': 'SEARCH_OBSERVED' if rows else 'NO_RELEVANT_RESULTS' if returned else 'NO_RESULTS'}
    if provider.attribution:
        result['attribution'] = provider.attribution
    return result


def relevant_results(query, rows, *, rank_only=False):
    """Rank candidate text. Native AUTO keeps even zero-overlap multilingual hits."""
    def words(value):
        return set(re.findall(r'[^\W_]+', value.casefold()))
    terms = words(query) - {'the', 'a', 'an', 'of', 'and', 'on', 'in', 'for', 'project',
                            'projekt', 'webpage', 'website', 'strona', 'www', 'na', 'o', 'w', 'i'}
    terms = terms or words(query)
    ranked = []
    for row in rows:
        title = words(row['title'])
        found = terms & (title | words(row['snippet']) | words(unquote(row['url'])))
        if rank_only or found and len(found) * 3 >= len(terms) * 2:
            ranked.append((len(found), len(title & terms), row))
    return [row for _, _, row in sorted(ranked, key=lambda match: match[:2], reverse=True)]


def search_pages(query, cancel, deadline, *, protected, rank_only=False, expected_provider=None, evidence=None,
                 owner_search=None):
    transport = {}
    if owner_search is not None:
        from runtime.mission.owner_public_search import SearchMission
        if (type(owner_search) is not SearchMission or not rank_only
                or expected_provider is not owner_search.native.backend
                or owner_search.profile.session_search and owner_search.tool != 'web_search'
                or expected_provider is not WIBY and
                (expected_provider is not BRAVE or not owner_search.profile.session_search)):
            raise ExactCallError('OWNER_SEARCH_PROFILE_DENIED')
        transport = owner_search.index_transport(query, cancel, deadline)
    provider = search_provider()
    if expected_provider is not None and provider != expected_provider:
        raise ExactCallError('SEARCH_PROVIDER_CHANGED')
    if provider is None:
        raise ExactCallError('SEARCH_PROVIDER_UNAVAILABLE')
    # Even a keyless index must not receive an ambient provider credential.
    # Do not open the Brave credential store on a Wiby request.
    key = _brave_key() if provider is BRAVE else os.environ.get('BRAVE_SEARCH_API_KEY', '')
    private = protected
    if key:
        def private(value):
            return key in value or key in unquote(value) or protected(value)
    if (type(query) is not str or not query.strip() or not query.isprintable()
            or len(query.encode()) > 200 or len(query.split()) > 75
            or private(query) or protected(unquote(query))):
        raise ExactCallError('WEB_PROTECTED_VALUE')
    params = {'q': query}
    if provider is BRAVE:
        params.update(count=5, result_filter='web', text_decorations='false')
    observed_url, _, body, truncated = _get(provider.endpoint(params), cancel, deadline,
                                           search=True, protected=private, **transport)
    try:
        if owner_search is not None and owner_search.live:
            from providers.tool_calling import strict_json
            payload = strict_json(body.decode('utf-8'))
        else:
            payload = json.loads(body)
        if truncated:
            raise ValueError
        if provider is WIBY:
            if type(payload) is not list or len(payload) > 20:
                raise ValueError
            pages = [{'url': hit['URL'], 'title': hit['Title'],
                      'description': hit.get('Snippet') or hit.get('Description')} for hit in payload]
        else:
            if type(payload) is not dict or 'web' not in payload or 'error' in payload:
                raise ValueError
            pages = [] if payload['web'] is None else payload['web']['results']
            if type(pages) is not list or len(pages) > 5:
                raise ValueError
        rows = []
        seen = set()
        for page in pages:
            url, title, description = page['url'], page['title'], page.get('description')
            if type(title) is not str or type(url) is not str or type(description) not in (str, type(None)):
                raise ValueError
            try:
                page_url(url)
            except ExactCallError:
                continue
            title, snippet = _visible(title), _visible(description or '')
            if (not title or url in seen or any((key and (key in value or key in unquote(value)))
                                               or protected(value, detect_common=False)
                                               for value in (unquote(url), title, snippet))):
                continue
            seen.add(url)
            rows.append({'url': url, 'title': redact_sensitive_text(title)[:180],
                         'snippet': redact_sensitive_text(snippet)[:350]})
        ranked = relevant_results(query, rows, rank_only=rank_only)
        results = ranked[:3] if owner_search is None else owner_search.filter_candidates(ranked)
        if evidence is not None:
            if observed_url != provider.endpoint(params):
                raise ExactCallError('READ_OBSERVATION_MISMATCH')
            evidence.update(response=hashlib.sha256(body).hexdigest(),
                            endpoint=hashlib.sha256(observed_url.encode()).hexdigest())
        return _candidates(provider, results, len(pages))
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
        raise ExactCallError('WEB_SEARCH_RESPONSE_INVALID') from None


def search_zenodo(query, cancel, deadline, *, protected, rank_only=False, evidence=None, owner_search=None):
    """Read published Zenodo metadata, without sending cookies or credentials."""
    if (type(query) is not str or not query.strip() or not query.isprintable()
            or len(query.encode('utf-8')) > 200 or protected(query) or protected(unquote(query))):
        raise ExactCallError('WEB_PROTECTED_VALUE')
    transport = {}
    if owner_search is not None:
        from runtime.mission.owner_public_search import SearchMission
        if (type(owner_search) is not SearchMission or not owner_search.profile.session_search
                or owner_search.tool != 'zenodo_search' or not rank_only or evidence is None):
            raise ExactCallError('OWNER_SEARCH_PROFILE_DENIED')
        transport = owner_search.index_transport(query, cancel, deadline)
    size = 6 if rank_only else 3
    observed_url, _, body, truncated = _get(ZENODO.endpoint({'q': query, 'size': size}), cancel, deadline,
                                           search=True, protected=protected, **transport)
    try:
        from providers.tool_calling import strict_json
        payload = strict_json(body.decode('utf-8')) if owner_search is not None else json.loads(body)
        records = payload['hits']['hits']
        if truncated or type(records) is not list or len(records) > size:
            raise ValueError
        results = []
        for record in records:
            observed = _zenodo_metadata(record, protected)
            if observed is not None:
                results.append(observed)
        if rank_only:
            ranked = relevant_results(query, results, rank_only=True)
            results = ranked[:3] if owner_search is None else owner_search.filter_candidates(ranked)
        if evidence is not None:
            if observed_url != ZENODO.endpoint({'q': query, 'size': size}):
                raise ExactCallError('READ_OBSERVATION_MISMATCH')
            evidence.update(response=hashlib.sha256(body).hexdigest(),
                            endpoint=hashlib.sha256(observed_url.encode()).hexdigest())
        return _candidates(ZENODO, results, len(records))
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ExactCallError('WEB_SEARCH_RESPONSE_INVALID') from None


def zenodo_record_id(url):
    match = re.fullmatch(rf'https://zenodo\.org/records/({_ZENODO_ID})', url)
    return int(match[1]) if match else None


def _zenodo_metadata(record, protected, *, excerpt_limit=350):
    identity = record['id']
    if type(identity) is not int or not 1 <= identity < 2**63:
        raise ValueError
    metadata = record['metadata']
    title, excerpt = metadata['title'], metadata.get('description', '')
    if type(title) is not str or type(excerpt) is not str:
        raise ValueError
    title, snippet = _visible(title), _visible(excerpt)
    if not title or any(protected(value, detect_common=False) for value in (title, snippet)):
        return None
    url = f'https://{_ZENODO_HOST}/records/{identity}'
    page_url(url)
    observed = {'url': url, 'title': redact_sensitive_text(title)[:180],
                'snippet': redact_sensitive_text(snippet)[:excerpt_limit]}
    doi = record.get('doi') or metadata.get('doi')
    if type(doi) is str and _DOI.fullmatch(doi) and not protected(doi, detect_common=False):
        observed['doi'] = doi
    version = metadata.get('version')
    if (type(version) is str and version == version.strip() and version.isprintable()
            and 1 <= len(version.encode('utf-8')) <= 96 and not protected(version)):
        observed['version'] = version
    published = metadata.get('publication_date')
    if type(published) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', published):
        try:
            observed['publication_date'] = date.fromisoformat(published).isoformat()
        except ValueError:
            pass
    creators = metadata.get('creators')
    if type(creators) is list:
        authors = []
        for creator in creators[:8]:
            name = creator.get('name') if type(creator) is dict else None
            if (type(name) is str and name == name.strip() and name.isprintable()
                    and 1 <= len(name.encode('utf-8')) <= 120 and not protected(name)):
                authors.append(name)
        if authors:
            observed.update(authors=authors, author_list_partial=len(authors) != len(creators))
    return observed


def read_zenodo_record(url, cancel, deadline, *, protected):
    """Observe metadata on the exact public record, independent of search snippets."""
    identity = zenodo_record_id(url)
    if identity is None or protected(url):
        raise ExactCallError('ZENODO_RECORD_SCOPE')
    endpoint = f'https://{_ZENODO_HOST}/api/records/{identity}'
    final, content_type, body, truncated = _get(endpoint, cancel, deadline, search=True, protected=protected)
    try:
        record = json.loads(body)
        if truncated or final != endpoint or type(record['id']) is not int or record['id'] != identity:
            raise ValueError
        data = _zenodo_metadata(record, protected, excerpt_limit=1501)
        if data is None or data['url'] != url:
            raise ValueError
        abstract = data.pop('snippet')
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
        raise ExactCallError('ZENODO_RECORD_RESPONSE_INVALID') from None
    return {**data, 'abstract_excerpt': abstract[:1500], 'observed_url': final,
            'content_type': content_type, 'truncated': len(abstract) > 1500,
            'document_sha256': hashlib.sha256(body).hexdigest()}


def resolve_zenodo_pdf(record_url, filename, cancel, deadline, *, protected):
    """Project one small PDF from the exact selected public record's own metadata."""
    record_id = zenodo_record_id(record_url)
    if record_id is None:
        raise ExactCallError('ZENODO_RECORD_SCOPE')
    endpoint = f'https://{_ZENODO_HOST}/api/records/{record_id}'
    _, _, raw, truncated = _get(endpoint, cancel, deadline, search=True, protected=protected,
                                 allowed_urls=lambda url: url == endpoint)
    try:
        data = json.loads(raw)
        files = data['files']
        if truncated or type(data['id']) is not int or data['id'] != record_id or type(files) is not list or len(files) > 100:
            raise ValueError
        if data['metadata'].get('access_right') != 'open':
            raise ExactCallError('ZENODO_RECORD_NOT_OPEN')
        candidates = []
        for item in files:
            name, size = item['key'], item['size']
            if not isinstance(name, str) or not name.lower().endswith('.pdf') or (
                    filename is not None and filename != name):
                continue
            if (not name.isprintable() or '/' in name or '\\' in name or len(name.encode()) > 180
                    or protected(name) or type(size) is not int or size < 1):
                raise ValueError
            url = item.get('links', {}).get('content') or item.get('links', {}).get('self')
            parsed = page_url(url)
            if parsed.hostname != _ZENODO_HOST or unquote(parsed.path) != (
                    f'/api/records/{record_id}/files/{name}/content'):
                raise ExactCallError('ZENODO_FILE_SCOPE')
            candidates.append((url, size))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ExactCallError('ZENODO_RECORD_RESPONSE_INVALID') from None
    if not candidates:
        raise ExactCallError('ZENODO_PDF_UNAVAILABLE')
    if len(candidates) != 1:
        raise ExactCallError('ZENODO_PDF_AMBIGUOUS')
    url, size = candidates[0]
    if size > DEFAULT_MAX_BYTES:
        raise ExactCallError('ZENODO_PDF_TOO_LARGE')
    return url, size
