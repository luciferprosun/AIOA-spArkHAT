"""Bounded, one-attempt exact provider transport; independent of agent actions.

The ordinary provider path retains its existing policy. This module never
retries, follows redirects, uses proxies, chooses a model, or supplies a
missing response identity. Cancellation cannot revoke provider-side billing.
"""
from __future__ import annotations

import http.client
import json
import math
import re
import socket
import ssl
import threading
import time
from contextlib import nullcontext
from dataclasses import asdict, dataclass, field, replace
from decimal import Decimal
import hashlib
import hmac
from urllib.parse import urlsplit

from .messages import ChatMessage
from runtime.mission.model_entrypoint import AgentInvocationContext, ModelEntrypoint


NOSANA_MODEL_ID = 'qwen/qwen3.8-27b'
PAID_QUESTION_MODEL = 'qwen/qwen4-35b-a3b'


def sanitize_diagnostics(value) -> dict:
    """Independently admit typed metadata, never provider text or raw payloads.

    Unknown string formats are omitted, rather than truncated into a receipt.
    Usage is copied field by field; booleans, nested values and extensions fail
    admission. This is intentionally independent of successful decoding.
    """
    if type(value) is not dict:
        return {}
    result = {}
    def safe_string(item):
        return (type(item) is str and len(item) <= 180
                and not re.search(r'(?i)(bearer|sk-|akia|asia|neb_|nebius_|nos_|v1\.[A-Za-z0-9_-]{16,}\.|secret|password|authorization)', item))
    if value.get('provider') in ('nebius', 'nosana', 'openrouter'):
        result['provider'] = value['provider']
    for key in ('requested_model', 'reported_model'):
        item = value.get(key)
        if (safe_string(item) and re.fullmatch(
                r'[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._:-]*', item)):
            result[key] = item
    if value.get('finish_reason') in ('stop', 'length', 'content_filter', 'tool_calls', 'function_call'):
        result['finish_reason'] = value['finish_reason']
    item = value.get('request_id')
    if (safe_string(item) and len(item) <= 128 and (
            re.fullmatch(r'(?:chatcmpl|cmpl|req|request|gen)[-_][A-Za-z0-9._:-]{1,112}', item)
            or re.fullmatch(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}', item))):
        result['request_id'] = item
    for key, maximum, minimum in (('latency_ms', 86_400_000, 0), ('http_status', 599, 100)):
        item = value.get(key)
        if type(item) is int and minimum <= item <= maximum:
            result[key] = item
    item = value.get('provider_error_code')
    if type(item) is str and re.fullmatch(r'PROVIDER_(?:HTTP_[1-5][0-9]{2}|CODE_[4-5][0-9]{2})', item):
        result['provider_error_code'] = item
    item = value.get('error_param')
    # Finite vocabulary, not arbitrary dotted identifiers supplied by upstream.
    fields = ('decision', 'message', 'start', 'end', 'read_sources', 'metadata',
              'steps', 'constraints', 'requirements', 'language', 'intent')
    known = {'response_format', 'response_format.type', 'response_format.json_schema',
             'response_format.json_schema.name', 'response_format.json_schema.strict',
             'response_format.json_schema.schema', 'model', 'messages', 'max_tokens',
             'max_completion_tokens', 'temperature', 'tools', 'tool_choice', 'provider',
             'provider.require_parameters', 'provider.allow_fallbacks', 'stream', 'n'}
    base = 'response_format.json_schema.schema'
    known.update(base + '.' + key for key in ('type', 'properties', 'required', 'additionalProperties'))
    known.update(base + '.properties.' + field for field in fields)
    if type(item) is str and item in known:
        result['error_param'] = item
    usage = value.get('usage')
    if type(usage) is dict:
        clean = {key: usage[key] for key in ('prompt_tokens', 'completion_tokens', 'total_tokens')
                 if type(usage.get(key)) is int and 0 <= usage[key] <= 2**31 - 1}
        if clean:
            result['usage'] = clean
    return result


class ExactCallError(RuntimeError):
    """Public-safe error code; never includes provider body or credentials."""

    def __init__(self, code: str, *, safe_metadata=None):
        self.code = code
        self.safe_metadata = sanitize_diagnostics(safe_metadata)
        super().__init__(code)


class CancellationToken:
    def __init__(self):
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._connection: http.client.HTTPConnection | None = None
        self._socket = None

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def check(self, deadline: float) -> None:
        if self.cancelled:
            raise ExactCallError('CANCELLED')
        if time.monotonic() >= deadline:
            raise ExactCallError('DEADLINE_EXCEEDED')

    def attach(self, connection):
        with self._lock:
            if self.cancelled:
                raise ExactCallError('CANCELLED')
            self._connection = connection

    def detach(self):
        with self._lock:
            self._connection = None
            self._socket = None

    def track_socket(self, sock):
        with self._lock:
            self._socket = sock
        if self.cancelled:
            self.cancel()

    def cancel(self):
        self._signal()
        self.interrupt_transport()

    def _signal(self):
        self._event.set()

    def interrupt_transport(self):
        with self._lock:
            connection = self._connection
            sock = self._socket
        # No worker/service lock is held while a socket is interrupted.
        if connection is not None:
            try:
                active_socket = sock if sock is not None else connection.sock
                if active_socket is not None:
                    active_socket.shutdown(socket.SHUT_RDWR)
                connection.close()
            except OSError:
                pass


@dataclass(frozen=True)
class ExactRequest:
    provider_connection_id: str
    requested_model: str
    messages: tuple[ChatMessage, ...]
    max_output_tokens: int
    max_input_tokens: int = 32768
    max_response_bytes: int = 65536
    timeout_seconds: float = 20.0
    response_schema_json: str | None = None
    transport_scope: str = 'LIVE'
    bound_reasoning_tokens: bool = False
    free_openrouter_route: str | None = None
    require_framed_response: bool = False
    direct_chat: bool = False
    invocation: AgentInvocationContext | None = field(default=None, repr=False, compare=False)

    def validate(self):
        if any(type(value) is not bool for value in (self.bound_reasoning_tokens, self.require_framed_response,
                                                     self.direct_chat)):
            raise ExactCallError('INVALID_REQUEST_LIMIT')
        if self.provider_connection_id not in {'openrouter', 'nebius', 'nosana', 'openai-compat'}:
            from .tool_calling import NATIVE_FIXTURE_FAMILIES
            if (self.transport_scope != 'TEST' or self.provider_connection_id not in
                    {'fixture-' + family for family in NATIVE_FIXTURE_FAMILIES}
                    or self.response_schema_json is not None or self.bound_reasoning_tokens):
                raise ExactCallError('UNSUPPORTED_STRICT_CPL')
        if (not isinstance(self.requested_model, str)
                or len(self.requested_model) > 180
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._:-]*', self.requested_model)
                or (self.provider_connection_id == 'openrouter'
                    and self.requested_model.lower() in {'openrouter/auto', 'openrouter/free', 'openrouter/router', 'free/router'})):
            raise ExactCallError('EXACT_MODEL_REQUIRED')
        if self.provider_connection_id == 'openai-compat':
            from .openai_compatible import LLAMA_MODEL

            if (self.requested_model != LLAMA_MODEL or self.response_schema_json is not None
                    or self.bound_reasoning_tokens):
                raise ExactCallError('MOD_COMPAT_DIRECT_CHAT_REQUIRED')
        if self.provider_connection_id == 'nosana':
            if self.requested_model != NOSANA_MODEL_ID:
                raise ExactCallError('NOSANA_MODEL_NOT_PINNED')
            if self.transport_scope != 'TEST':
                raise ExactCallError('NOSANA_LIVE_QUALIFICATION_REQUIRED')
        for value, maximum in [(self.max_output_tokens, 4096),
                               (self.max_input_tokens, 65536), (self.max_response_bytes, 262144)]:
            if type(value) is not int or not 1 <= value <= maximum:
                raise ExactCallError('INVALID_REQUEST_LIMIT')
        if (isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (float, int))
                or not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= 30):
            raise ExactCallError('INVALID_TIMEOUT')
        if self.transport_scope not in {'TEST', 'LIVE'}:
            raise ExactCallError('INVALID_TRANSPORT_SCOPE')
        if self.require_framed_response and (self.provider_connection_id != 'openrouter'
                                             or self.transport_scope != 'LIVE'
                                             or not self.requested_model.endswith(':free')):
            raise ExactCallError('FREE_OPENROUTER_BINDING_DENIED')
        if self.free_openrouter_route is not None and (
                self.provider_connection_id != 'openrouter' or self.transport_scope != 'LIVE'
                or not self.requested_model.endswith(':free')
                or type(self.free_openrouter_route) is not str
                or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', self.free_openrouter_route)):
            raise ExactCallError('FREE_OPENROUTER_BINDING_DENIED')
        if not isinstance(self.messages, tuple) or not 1 <= len(self.messages) <= 8:
            raise ExactCallError('INVALID_MESSAGES')
        for message in self.messages:
            if (not isinstance(message, ChatMessage) or message.role not in {'system', 'user', 'assistant'}
                    or not isinstance(message.content, str) or not message.content.strip()):
                raise ExactCallError('INVALID_MESSAGES')
        if self.direct_chat and (
                self.provider_connection_id != 'openrouter' or self.response_schema_json is not None
                or self.free_openrouter_route is not None or self.bound_reasoning_tokens
                or self.require_framed_response or len(self.messages) % 2
                or tuple(message.role for message in self.messages)
                != ('system', 'user') + ('assistant', 'user') * (len(self.messages) // 2 - 1)):
            raise ExactCallError('DIRECT_CHAT_REQUEST_INVALID')
        # Conservative admission units, including framing, never a claim of
        # measured usage. Live policy must explicitly acknowledge this bound.
        if self.input_bound() > self.max_input_tokens:
            raise ExactCallError('INPUT_LIMIT_EXCEEDED')

    def input_bound(self) -> int:
        schema_bound = len(self.response_schema_json.encode('utf-8')) + 128 if self.response_schema_json else 0
        return 32 + schema_bound + sum(len(m.content.encode('utf-8')) + 64 for m in self.messages)


@dataclass(frozen=True)
class ProviderResult:
    content: str
    provider_connection_id: str
    requested_model: str
    reported_model: str
    identity_status: str
    request_id: str | None
    usage: dict[str, int] | None
    finish_reason: str
    transport_scope: str
    latency_ms: int | None = None
    cost_usd: str | None = None

    def metadata(self):
        payload = asdict(self)
        payload.pop('content')
        if self.cost_usd is None:
            payload.pop('cost_usd')
        return payload


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def decode_response(raw: bytes, request: ExactRequest) -> ProviderResult:
    metadata = {}
    try:
        payload = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                             parse_constant=lambda _x: (_ for _ in ()).throw(ValueError('non-finite JSON')))
        if not isinstance(payload, dict):
            raise ValueError('object required')
        choices = payload.get('choices')
        choice = choices[0] if type(choices) is list and len(choices) == 1 and type(choices[0]) is dict else {}
        metadata = sanitize_diagnostics({
            'provider': request.provider_connection_id, 'requested_model': request.requested_model,
            'reported_model': payload.get('model'), 'request_id': payload.get('id'),
            'finish_reason': choice.get('finish_reason'), 'usage': payload.get('usage')})
        reported = payload.get('model')
        if not isinstance(reported, str) or not reported.strip():
            raise ExactCallError('MISSING_REPORTED_MODEL')
        if reported != request.requested_model:
            raise ExactCallError('MODEL_IDENTITY_MISMATCH')
        choices = payload.get('choices')
        if not isinstance(choices, list) or len(choices) != 1:
            raise ValueError('one choice required')
        choice = choices[0]
        if type(choice) is not dict:
            raise ValueError('choice object required')
        if choice.get('finish_reason') != 'stop':
            raise ExactCallError('INCOMPLETE_COMPLETION')
        content = choice['message']['content']
        if not isinstance(content, str) or not content.strip():
            raise ValueError('content required')
        if len(content.encode('utf-8')) > request.max_output_tokens * 16:
            raise ExactCallError('OUTPUT_SIZE_EXCEEDED')
        usage = payload.get('usage')
        cost = None
        if request.free_openrouter_route is not None:
            # A zero-price request still needs independent usage and billing readback.
            reported_provider = payload.get('provider')
            billed = usage.get('cost') if type(usage) is dict else None
            if (not isinstance(reported_provider, str)
                    or reported_provider.lower() != request.free_openrouter_route
                    or type(billed) not in (int, float, str)
                    or len(str(billed)) > 32):
                raise ExactCallError('FREE_OPENROUTER_RECEIPT_REQUIRED')
            try:
                zero = Decimal(str(billed)) == 0
            except ArithmeticError:
                zero = False
            if not zero:
                raise ExactCallError('FREE_OPENROUTER_COST_NOT_ZERO')
            if not {'prompt_tokens', 'completion_tokens', 'total_tokens', 'cost'} <= set(usage):
                raise ExactCallError('FREE_OPENROUTER_RECEIPT_REQUIRED')
            cost = '0'
        if usage is not None:
            if not isinstance(usage, dict):
                raise ValueError('usage must be an object')
            # Missing usage stays missing, including missing individual fields.
            usage = {key: usage[key] for key in ('prompt_tokens', 'completion_tokens', 'total_tokens') if key in usage}
            if any(type(value) is not int or value < 0 for value in usage.values()):
                raise ValueError('invalid usage')
            if (usage.get('completion_tokens', 0) > request.max_output_tokens
                    or usage.get('prompt_tokens', 0) > request.max_input_tokens):
                raise ExactCallError('USAGE_LIMIT_EXCEEDED')
        request_id = payload.get('id')
        if request_id is not None and (not isinstance(request_id, str) or len(request_id) > 256):
            raise ValueError('invalid request id')
        if request.provider_connection_id == 'nosana' and (
                not request_id or request_id != request_id.strip() or usage is None
                or set(usage) != {'prompt_tokens', 'completion_tokens', 'total_tokens'}
                or usage['total_tokens'] != usage['prompt_tokens'] + usage['completion_tokens']):
            raise ExactCallError('NOSANA_FIXTURE_RECEIPT_REQUIRED')
        if cost is not None and not request_id:
            raise ExactCallError('FREE_OPENROUTER_RECEIPT_REQUIRED')
        return ProviderResult(content.strip(), request.provider_connection_id, request.requested_model,
                              reported, 'EXACT_MATCH', request_id, usage, 'stop', request.transport_scope,
                              cost_usd=cost)
    except ExactCallError as error:
        raise ExactCallError(error.code, safe_metadata=metadata) from None
    except (UnicodeError, ValueError, KeyError, TypeError, IndexError, RecursionError) as error:
        raise ExactCallError('INVALID_PROVIDER_RESPONSE', safe_metadata=metadata) from None


def exact_request_body(request: ExactRequest) -> bytes:
    """The exact JSON bytes authorized and sent by the host transport."""
    request.validate()
    payload = {'model': request.requested_model,
               'messages': [asdict(m) for m in request.messages],
               'temperature': 0,
               'stream': False, 'n': 1}
    # Nebius documents this field as bounding visible AND reasoning tokens.
    # Opt-in preserves existing non-reasoning transport contracts.
    payload['max_completion_tokens' if request.bound_reasoning_tokens else 'max_tokens'] = request.max_output_tokens
    if request.free_openrouter_route is not None:
        payload['provider'] = {'only': [request.free_openrouter_route], 'allow_fallbacks': False,
                               'require_parameters': True,
                               'max_price': {'prompt': '0', 'completion': '0', 'request': '0'}}
        payload['plugins'] = [{'id': name, 'enabled': False}
                              for name in ('web', 'file-parser', 'response-healing')]
    if request.response_schema_json is not None:
        try:
            schema = json.loads(request.response_schema_json)
            if not isinstance(schema, dict):
                raise ValueError()
        except (ValueError, TypeError):
            raise ExactCallError('INVALID_RESPONSE_SCHEMA') from None
        payload['response_format'] = {'type': 'json_schema', 'json_schema': schema}
    return json.dumps(payload, allow_nan=False).encode('utf-8')


class _SettlementHTTPResponse(http.client.HTTPResponse):
    """Keep the standard chunk parser and require a complete trailer section."""

    trailers_complete = False

    def _close_conn(self):
        # The cancellation path may have closed the same response.
        stream, self.fp = self.fp, None
        if stream is not None:
            stream.close()

    def _read_and_discard_trailer(self):
        remaining = 8192
        while remaining > 0:
            stream = self.fp
            if stream is None:
                break
            line = stream.readline(remaining + 1)
            if line == b'\r\n':
                if len(line) <= remaining:
                    self.trailers_complete = True
                    return
                break
            if not line or len(line) > remaining or not re.fullmatch(
                    rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+:[\t\x20-\x7e\x80-\xff]*\r\n", line):
                break
            remaining -= len(line)
        raise ExactCallError('INCOMPLETE_HTTP_TRAILERS')


def _read_paid_frame(response, limit, check):
    """Accept a single length or completely framed chunked JSON response."""
    lengths = response.headers.get_all('Content-Length', [])
    encodings = response.headers.get_all('Transfer-Encoding', [])
    content_types = response.headers.get_all('Content-Type', [])
    if (response.status != 200 or response.version != 11 or len(content_types) != 1
            or content_types[0].partition(';')[0].strip().lower() != 'application/json'
            or response.headers.get_all('Content-Encoding', [])
            or len(lengths) + len(encodings) != 1):
        raise ExactCallError('PAID_HTTP_RESPONSE_HELD')
    length = None
    if lengths:
        if response.chunked or not re.fullmatch(r'[0-9]{1,6}', lengths[0]):
            raise ExactCallError('UNSUPPORTED_HTTP_FRAMING')
        length = int(lengths[0])
        if not 0 < length <= limit:
            raise ExactCallError('HTTP_BODY_LIMIT_EXCEEDED')
    elif encodings[0].lower() != 'chunked' or not response.chunked:
        raise ExactCallError('UNSUPPORTED_HTTP_FRAMING')
    body = bytearray()
    while not response.isclosed():
        if len(body) == length:
            break
        check()
        chunk = response.read1(min(8192, limit + 1 - len(body)))
        if not chunk:
            break
        body.extend(chunk)
        if len(body) > limit:
            raise ExactCallError('HTTP_BODY_LIMIT_EXCEEDED')
    if not body or (len(body) != length if length is not None else not response.trailers_complete):
        raise ExactCallError('INCOMPLETE_HTTP_BODY')
    return bytes(body)


def _exchange_paid_direct(manager, execution, call, provider, cancel, deadline):
    """Private wire entry. The owning Core claims each exact I/O edge once."""
    from runtime.host_authority_platform.core import require_direct_chat_authority

    from .paid_openrouter import COMPLETIONS_URL, GENERATION_URL, _PaidDirectProvider

    require_direct_chat_authority(execution, manager, 'connect', call)
    parsed = urlsplit(call.url)
    if (type(provider) is not _PaidDirectProvider
            or provider.authorization_sha256 != execution.admission.authorization_sha256):
        raise ExactCallError('DIRECT_CHAT_PROVIDER_BINDING_CHANGED')
    key = provider.credential
    if (type(key) is not str or re.fullmatch(r'sk-or-v1-[0-9a-f]{64}', key) is None
            or not hmac.compare_digest(hashlib.sha256(key.encode('ascii')).hexdigest(), execution.credential_sha256)):
        raise ExactCallError('DIRECT_CHAT_CREDENTIAL_CHANGED')
    if (call.method == 'POST' and call.url == COMPLETIONS_URL and type(call.body) is bytes):
        ModelEntrypoint.wire(execution.call.exact, call.body, direct_execution=execution)
        path = parsed.path
    elif (call.method == 'GET' and call.url == GENERATION_URL + '?' + parsed.query and call.body is None
          and re.fullmatch(r'id=gen-[0-9A-Za-z-]{1,112}', parsed.query)):
        path = parsed.path + '?' + parsed.query
    else:
        raise ExactCallError('PAID_REQUEST_BINDING_CHANGED')
    call_deadline = min(deadline, time.monotonic() + call.timeout_seconds)
    cancel.check(call_deadline)
    connection = http.client.HTTPSConnection('openrouter.ai', timeout=max(.001, call_deadline - time.monotonic()),
                                             context=ssl.create_default_context(cafile='/etc/ssl/certs/ca-certificates.crt'))
    connection.response_class = _SettlementHTTPResponse
    connection.auto_open = 0
    watchdog = threading.Timer(max(.001, call_deadline - time.monotonic()), cancel.interrupt_transport)
    watchdog.daemon = True
    try:
        cancel.attach(connection)
        watchdog.start()
        connection.connect()
        cancel.track_socket(connection.sock)

        def check():
            cancel.check(call_deadline)
            if connection.sock is not None:
                connection.sock.settimeout(max(.001, call_deadline - time.monotonic()))

        check()
        require_direct_chat_authority(execution, manager, 'send', call)
        check()
        headers = {'Authorization': 'Bearer ' + key, 'Accept': 'application/json', 'Accept-Encoding': 'identity'}
        if call.method == 'POST':
            headers['Content-Type'] = 'application/json'
        connection.request(call.method, path, call.body, headers)
        check()
        return _read_paid_frame(connection.getresponse(), call.max_response_bytes, check)
    except (TimeoutError, socket.timeout):
        raise ExactCallError('CANCELLED' if cancel.cancelled else 'TRANSPORT_TIMEOUT') from None
    except (OSError, http.client.HTTPException, ValueError):
        raise ExactCallError('CANCELLED' if cancel.cancelled else 'PAID_TRANSPORT_HELD') from None
    finally:
        watchdog.cancel()
        cancel.detach()
        connection.close()


def generate_http_exact(adapter, request: ExactRequest, cancel: CancellationToken,
                        deadline: float, *, fixture: bool = False, before_send=None,
                        begin_post=None) -> ProviderResult:
    if request.provider_connection_id.startswith('fixture-'):
        raise ExactCallError('TRANSPORT_SCOPE_MISMATCH')
    request.validate()
    if request.direct_chat:
        if not fixture:
            from runtime.host_authority_platform.core import require_direct_chat_authority

            require_direct_chat_authority()
        if before_send is None or begin_post is None:
            raise ExactCallError('DIRECT_CHAT_FIXTURE_FENCE_REQUIRED')
    if (request.provider_connection_id == 'openrouter' and request.requested_model.lower() == PAID_QUESTION_MODEL
            and not fixture):
        raise ExactCallError('PAID_HOST_AUTHORITY_REQUIRED')
    cancel.check(deadline)
    if request.require_framed_response and (fixture or request.free_openrouter_route is None):
        raise ExactCallError('FREE_OPENROUTER_BINDING_DENIED')
    if (adapter.provider != request.provider_connection_id
            or adapter.model != request.requested_model):
        raise ExactCallError('CONNECTION_BINDING_MISMATCH')
    if request.provider_connection_id == 'nosana' and not fixture:
        raise ExactCallError('NOSANA_LIVE_QUALIFICATION_REQUIRED')
    compat = request.provider_connection_id == 'openai-compat'
    if compat and (not adapter.api_key or any(adapter.api_key in message.content for message in request.messages)):
        raise ExactCallError('MOD_PROTECTED_VALUE')
    parsed = urlsplit(adapter.base_url)
    if fixture:
        if (request.transport_scope != 'TEST' or parsed.scheme != 'http'
                or parsed.hostname != '127.0.0.1' or not parsed.port):
            raise ExactCallError('FIXTURE_LOOPBACK_ONLY')
    elif request.transport_scope != 'LIVE' or parsed.scheme != 'https':
        raise ExactCallError('UNSUPPORTED_STRICT_ENDPOINT')
    elif request.provider_connection_id == 'openrouter':
        if parsed.netloc != 'openrouter.ai' or parsed.path.rstrip('/') != '/api/v1':
            raise ExactCallError('UNSUPPORTED_STRICT_ENDPOINT')
    elif request.provider_connection_id == 'nebius':
        host = (parsed.hostname or '').lower()
        official_host = host == 'api.tokenfactory.nebius.com'
        regional_host = host.startswith('api.tokenfactory.') and host.endswith('.nebius.com')
        if (not (official_host or regional_host) or parsed.port is not None
                or parsed.path.rstrip('/') != '/v1'):
            raise ExactCallError('UNSUPPORTED_STRICT_ENDPOINT')
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ExactCallError('INVALID_ENDPOINT')
    started = time.monotonic()
    body = exact_request_body(request)
    if request.invocation is not None or not fixture:
        invocation_receipt = ModelEntrypoint.wire(request, body)
    else:
        invocation_receipt = None
    timeout = min(request.timeout_seconds, deadline - time.monotonic())
    call_deadline = min(deadline, time.monotonic() + timeout)
    connection_class = http.client.HTTPConnection if fixture else http.client.HTTPSConnection
    kwargs = {} if fixture else {'context': ssl.create_default_context()}
    connection = connection_class(parsed.hostname, parsed.port, timeout=max(.001, timeout), **kwargs)
    require_frame = begin_post is not None or request.require_framed_response
    if require_frame:
        connection.response_class = _SettlementHTTPResponse
    connection.auto_open = 0  # A cancelled connection must never silently reconnect.
    cancel.attach(connection)
    expired = threading.Event()

    def expire_transport():
        expired.set()
        cancel.interrupt_transport()

    watchdog = threading.Timer(max(.001, call_deadline - time.monotonic()), expire_transport)
    watchdog.daemon = True
    watchdog.start()

    def check_call(safe_metadata=None):
        try:
            cancel.check(call_deadline)
            if expired.is_set():
                raise ExactCallError('TRANSPORT_TIMEOUT')
        except ExactCallError as error:
            if safe_metadata is None:
                raise
            raise ExactCallError(error.code, safe_metadata=safe_metadata) from None

    http_status = None
    try:
        check_call()
        # Resolve/connect before sending any generation body. If system DNS or
        # TLS finishes after cancellation/deadline, no request may be sent.
        connection.connect()
        transport_socket = connection.sock
        cancel.track_socket(transport_socket)
        check_call()
        if transport_socket is not None:
            transport_socket.settimeout(max(.001, call_deadline - time.monotonic()))
        release_scope = before_send(body) if before_send is not None else None
        with release_scope if release_scope is not None else nullcontext():
            check_call()
            if begin_post is not None:
                begin_post()
            headers = {'Authorization': 'Bearer ' + adapter.api_key,
                       'Content-Type': 'application/json', 'Accept': 'application/json'}
            if request.direct_chat:
                headers['X-AIOA-Fixture-Profile'] = 'direct-chat-v1'
            connection.request('POST', parsed.path.rstrip('/') + '/chat/completions', body, headers)
        check_call()
        response = connection.getresponse()
        http_status = response.status
        length = response.getheader('Content-Length')
        if require_frame:
            encoding = response.getheader('Transfer-Encoding')
            if (encoding is not None and (encoding.lower() != 'chunked' or length is not None)
                    or response.chunked != (encoding is not None)):
                raise ExactCallError('UNSUPPORTED_HTTP_FRAMING')
        if request.require_framed_response and length is None and not response.chunked:
            raise ExactCallError('INCOMPLETE_HTTP_FRAMING')
        if length is not None and ((request.require_framed_response and not length.isascii())
                                   or not length.isdigit() or int(length) > request.max_response_bytes):
            raise ExactCallError('HTTP_BODY_LIMIT_EXCEEDED')
        expected_length = int(length) if length is not None else None
        chunks = []
        received = 0
        while not response.isclosed():
            if request.require_framed_response and (received == expected_length
                    or (response.chunked and getattr(response, 'trailers_complete', False) is True)):
                break
            check_call()
            if transport_socket is not None:
                transport_socket.settimeout(max(.001, call_deadline - time.monotonic()))
            chunk = response.read1(min(8192, request.max_response_bytes + 1 - received))
            if not chunk:
                break
            chunks.append(chunk)
            received += len(chunk)
            if received > request.max_response_bytes:
                raise ExactCallError('HTTP_BODY_LIMIT_EXCEEDED')
        if expected_length is not None and received != expected_length:
            raise ExactCallError('INCOMPLETE_HTTP_BODY')
        # For a paid coding call, a complete HTTP frame is already evidence.
        # Cancellation-induced EOF on a close-delimited response is ambiguous.
        framed = (length is not None and not response.chunked
                  or getattr(response, 'trailers_complete', False) is True)
        if not require_frame or not framed:
            check_call()
        if require_frame and not framed:
            raise ExactCallError('INCOMPLETE_HTTP_FRAMING')
        if response.status != 200:
            if request.require_framed_response:
                check_call()
            # The error body has already been bounded. Do not expose it at all.
            raise ExactCallError(f'PROVIDER_HTTP_{response.status}')
        try:
            result = decode_response(b''.join(chunks), request)
        except ExactCallError as error:
            if request.require_framed_response:
                check_call(error.safe_metadata)
            raise
        if compat and any(adapter.api_key in value for value in (result.content, result.request_id or '')):
            raise ExactCallError('MOD_SENSITIVE_RESPONSE')
        if request.require_framed_response:
            # A complete, independently framed response can identify the
            # original request. A stopped call cannot deliver its result.
            check_call({'request_id': result.request_id})
        if invocation_receipt is not None:
            ModelEntrypoint.observe(request, invocation_receipt, usage=result.usage, cost=result.cost_usd)
        return replace(result, latency_ms=max(0, int((time.monotonic() - started) * 1000)))
    except ExactCallError as error:
        metadata = {} if compat else error.safe_metadata
        raise ExactCallError(error.code, safe_metadata={**metadata,
            'latency_ms': max(0, int((time.monotonic() - started) * 1000)),
            'http_status': http_status}) from None
    except (TimeoutError, socket.timeout):
        raise ExactCallError('CANCELLED' if cancel.cancelled else 'TRANSPORT_TIMEOUT') from None
    except (OSError, http.client.HTTPException, ValueError):
        raise ExactCallError('CANCELLED' if cancel.cancelled else 'TRANSPORT_TIMEOUT' if expired.is_set() else 'TRANSPORT_ERROR') from None
    finally:
        watchdog.cancel()
        cancel.detach()
        connection.close()
