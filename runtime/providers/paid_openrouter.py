"""Wire data for the exact Qwen advisory candidate. This module has no I/O port."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, localcontext
import hashlib
import json
import re
from urllib.parse import urlencode

from runtime.secret_redaction import contains_sensitive_material

from .exact import ExactCallError, ExactRequest, _unique_object, exact_request_body, sanitize_diagnostics
from .openrouter_catalog import HOST, PAID_QUESTION_MODEL, PAID_QUESTION_UPSTREAM, _invalid_constant


BASE_URL = f'https://{HOST}/api/v1'
COMPLETIONS_URL = BASE_URL + '/chat/completions'
GENERATION_URL = BASE_URL + '/generation'
READBACK_TIMEOUT_SECONDS = 8
READBACK_MAX_BYTES = 16_384
_GENERATION_ID = re.compile(r'gen-[0-9A-Za-z-]{1,112}')
_EFFECT_COUNTERS = frozenset({
    'num_fetches', 'num_search_results', 'num_media_prompt', 'num_media_completion',
    'num_input_audio_prompt', 'native_tokens_completion_images',
})
_GENERATION_TEXT = ('upstream_id', 'external_user', 'user_agent', 'http_referer', 'workspace_id')
_GENERATION_TIMINGS = ('latency', 'moderation_latency', 'generation_time')
_GENERATION_OPTIONAL_TEXT = ('request_id', 'session_id')
_GENERATION_UNSUPPORTED_EFFECTS = ('response_cache_source_id', 'billed_duration_ms')
_GENERATION_REQUIRED = _EFFECT_COUNTERS | {
    'id', 'model', 'provider_name', 'api_type', 'is_byok', 'cancelled', 'streamed',
    'finish_reason', 'native_finish_reason', 'preset_id', 'router', 'native_tokens_prompt',
    'native_tokens_completion', 'native_tokens_reasoning', 'tokens_prompt', 'tokens_completion',
    'total_cost', 'usage', 'upstream_inference_cost', 'created_at', 'origin', 'data_region',
    'app_id', 'cache_discount', 'native_tokens_cached', 'service_tier', 'web_search_engine',
    'provider_responses', *_GENERATION_TEXT, *_GENERATION_TIMINGS,
}


@dataclass(frozen=True, slots=True, repr=False)
class PaidHTTPCall:
    method: str
    url: str
    body: bytes | None
    timeout_seconds: int
    max_response_bytes: int


@dataclass(frozen=True, slots=True, repr=False)
class _PaidDirectProvider:
    credential: str
    authorization_sha256: str


def paid_request_body(request: ExactRequest, *, prompt_nano_per_million: int,
                      completion_nano_per_million: int, request_nano: int) -> bytes:
    """Use the reviewed max_tokens wire field and exact provider price units."""
    amounts = (prompt_nano_per_million, completion_nano_per_million, request_nano)
    if (type(request) is not ExactRequest or request.provider_connection_id != 'openrouter'
            or request.requested_model != PAID_QUESTION_MODEL
            or request.transport_scope != ('LIVE' if request.direct_chat else 'TEST')
            or request.bound_reasoning_tokens or request.free_openrouter_route is not None
            or request.require_framed_response
            or any(type(amount) is not int or not 0 <= amount <= 10**14 for amount in amounts)
            or min(amounts[:2]) == 0):
        raise ExactCallError('PAID_REQUEST_BINDING_CHANGED')
    payload = json.loads(exact_request_body(request))
    payload['provider'] = {
        'only': [PAID_QUESTION_UPSTREAM], 'allow_fallbacks': False, 'require_parameters': True,
        'max_price': dict(zip(('prompt', 'completion', 'request'),
                              (_format_usd(Decimal(n).scaleb(-9)) for n in amounts), strict=True)),
    }
    # The reviewed workspace supplies no presets, implicit plugins or BYOK.
    # The body supplies neither tools nor overrides that could enable them.
    return json.dumps(payload, allow_nan=False).encode('utf-8')


def _format_usd(value: Decimal) -> str:
    if value == 0:
        return '0'
    text = format(value, 'f')
    return text.rstrip('0').rstrip('.') if '.' in text else text


def _generation_id(value):
    if (type(value) is not str or not _GENERATION_ID.fullmatch(value)
            or sanitize_diagnostics({'request_id': value}).get('request_id') != value):
        raise ValueError('invalid generation identity')
    return value


def _object(raw, limit):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise ValueError('invalid reply size')
    parsed = json.loads(raw.decode('utf-8'), parse_float=Decimal, parse_constant=_invalid_constant,
                        object_pairs_hook=_unique_object)
    if type(parsed) is not dict:
        raise ValueError('object required')
    return parsed


def _fields(value, required, optional=()):
    if type(value) is not dict or not set(required) <= value.keys() <= set(required).union(optional):
        raise ValueError('invalid fields')


def _units(value, maximum, *, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('invalid token count')
    return value


def _cost(value, reserved_nano_usd, *, positive=False):
    if type(value) not in (int, Decimal):
        raise ValueError('numeric cost required')
    amount = Decimal(value)
    if (not amount.is_finite() or amount < 0 or (positive and amount == 0)
            or amount.as_tuple().exponent < -18 or amount > Decimal(reserved_nano_usd).scaleb(-9)):
        raise ValueError('cost outside reservation')
    return amount


def _validate_cost_details(details, reserved_nano_usd):
    if details is None:
        return
    prompt_field = 'upstream_inference_prompt_cost'
    output_field = 'upstream_inference_completions_cost'
    # A server_tool_cost entry is outside the profile even when its value is zero.
    _fields(details, (prompt_field, output_field), ('upstream_inference_cost',))
    with localcontext(prec=40):
        prompt = _cost(details[prompt_field], reserved_nano_usd)
        output = _cost(details[output_field], reserved_nano_usd)
        combined = _cost(prompt + output, reserved_nano_usd)
    aggregate = details.get('upstream_inference_cost')
    if aggregate is not None and _cost(aggregate, reserved_nano_usd) != combined:
        raise ValueError('contradictory upstream cost breakdown')


@dataclass(frozen=True, slots=True, repr=False)
class PaidCompletion:
    request_digest: str
    generation_id: str
    content: str
    prompt_tokens: int
    completion_tokens: int
    reasoning_tokens: int
    cost_usd: str
    response_sha256: str


def decode_paid_completion(raw, request, reservation):
    generation_id = None
    try:
        payload = _object(raw, request.max_response_bytes)
        generation_id = _generation_id(payload.get('id'))
        _fields(payload, ('id', 'model', 'provider', 'choices', 'usage'),
                ('created', 'object', 'system_fingerprint'))
        if (payload['model'] != PAID_QUESTION_MODEL or type(payload['provider']) is not str
                or payload['provider'].lower() != PAID_QUESTION_UPSTREAM
                or payload.get('object', 'chat.completion') != 'chat.completion'):
            raise ValueError('completion identity mismatch')
        choices = payload['choices']
        if type(choices) is not list or len(choices) != 1:
            raise ValueError('one choice required')
        choice = choices[0]
        _fields(choice, ('finish_reason', 'message'), ('index', 'native_finish_reason', 'logprobs'))
        if (choice['finish_reason'] != 'stop' or choice.get('native_finish_reason', 'stop') not in ('stop', 'STOP')
                or _units(choice.get('index', 0), 0) != 0 or choice.get('logprobs') is not None):
            raise ValueError('incomplete choice')
        message = choice['message']
        _fields(message, ('role', 'content'), ('refusal', 'reasoning', 'reasoning_details'))
        content = message['content']
        if (message['role'] != 'assistant' or type(content) is not str or not content.strip()
                or len(content.encode()) > request.max_output_tokens * 16 or contains_sensitive_material(content)
                or message.get('refusal') is not None or message.get('reasoning') is not None
                or message.get('reasoning_details') not in (None, [])):
            raise ValueError('invalid advisory content')
        usage = payload['usage']
        _fields(usage, ('prompt_tokens', 'completion_tokens', 'total_tokens', 'is_byok', 'cost',
                        'completion_tokens_details'), ('prompt_tokens_details', 'cost_details'))
        prompt = _units(usage['prompt_tokens'], request.max_input_tokens, minimum=1)
        output = _units(usage['completion_tokens'], request.max_output_tokens, minimum=1)
        details = usage['completion_tokens_details']
        _fields(details, ('reasoning_tokens',), ('audio_tokens', 'image_tokens'))
        reasoning = _units(details['reasoning_tokens'], output)
        for key in ('audio_tokens', 'image_tokens'):
            _units(details.get(key, 0), 0)
        prompt_details = usage.get('prompt_tokens_details', {})
        _fields(prompt_details, (), ('cached_tokens', 'cache_write_tokens', 'audio_tokens', 'video_tokens'))
        for key in ('cached_tokens', 'cache_write_tokens'):
            _units(prompt_details.get(key, 0), prompt)
        for key in ('audio_tokens', 'video_tokens'):
            _units(prompt_details.get(key, 0), 0)
        if usage['is_byok'] is not False or _units(usage['total_tokens'], prompt + output) != prompt + output:
            raise ValueError('inconsistent completion usage')
        cost = _cost(usage['cost'], reservation.money_nano, positive=True)
        _validate_cost_details(usage.get('cost_details'), reservation.money_nano)
    except (ValueError, KeyError, TypeError, RecursionError, ArithmeticError):
        raise ExactCallError('PAID_SETTLEMENT_HELD', safe_metadata={'request_id': generation_id}) from None
    return PaidCompletion(reservation.request_digest, generation_id, content.strip(), prompt, output,
                          reasoning, _format_usd(cost), hashlib.sha256(raw).hexdigest())


def original_generation_readback(completion):
    try:
        query = urlencode({'id': _generation_id(completion.generation_id)})
    except ValueError:
        raise ExactCallError('PAID_SETTLEMENT_HELD') from None
    return PaidHTTPCall('GET', f'{GENERATION_URL}?{query}', None, READBACK_TIMEOUT_SECONDS, READBACK_MAX_BYTES)


@dataclass(frozen=True, slots=True)
class PaidReadback:
    prompt_tokens: int
    completion_tokens: int
    native_prompt_tokens: int
    native_output_tokens: int
    reasoning_tokens: int
    cost_usd: str
    upstream_cost_usd: str | None
    record_sha256: str


def _validate_generation_metadata(data, native_prompt_tokens, reserved_nano_usd):
    if (type(data['origin']) is not str or type(data['created_at']) is not str
            or datetime.fromisoformat(data['created_at']).utcoffset() is None):
        raise ValueError('invalid generation metadata')
    for key in (*_GENERATION_TEXT, *_GENERATION_OPTIONAL_TEXT):
        item = data.get(key)
        if item is not None and type(item) is not str:
            raise ValueError('invalid generation metadata')
    app_id = data['app_id']
    if app_id is not None and (type(app_id) is not int or app_id < 0):
        raise ValueError('invalid generation metadata')
    for key in _GENERATION_TIMINGS:
        timing = data[key]
        if timing is not None and (
            type(timing) not in (int, Decimal)
            or (type(timing) is Decimal and not timing.is_finite())
            or timing < 0
        ):
            raise ValueError('invalid generation timing')
    if (data['service_tier'] not in (None, 'default') or data['data_region'] != 'global'
            or data['provider_responses'] not in (None, []) or data['web_search_engine'] is not None
            or any(data.get(key) is not None for key in _GENERATION_UNSUPPORTED_EFFECTS)):
        raise ValueError('unreviewed routing or generation effects')
    _units(data['native_tokens_cached'], native_prompt_tokens)
    if data['cache_discount'] is not None:
        _cost(data['cache_discount'], reserved_nano_usd)


def verify_generation_readback(raw, request, reservation, completion, *, workspace_id=None):
    try:
        payload = _object(raw, READBACK_MAX_BYTES)
        _fields(payload, ('data',))
        data = payload['data']
        _fields(data, _GENERATION_REQUIRED, (*_GENERATION_OPTIONAL_TEXT, *_GENERATION_UNSUPPORTED_EFFECTS))
        if workspace_id is not None and (type(workspace_id) is not str or not workspace_id
                                         or data['workspace_id'] != workspace_id):
            raise ValueError('workspace changed')
        if (_generation_id(data['id']) != completion.generation_id or data['model'] != PAID_QUESTION_MODEL
                or type(data['provider_name']) is not str or data['provider_name'].lower() != PAID_QUESTION_UPSTREAM
                or data['api_type'] != 'completions' or data['finish_reason'] != 'stop'
                or data['native_finish_reason'] not in ('stop', 'STOP')
                or data['preset_id'] is not None or data['router'] not in (None, '')
                or any(data[name] is not False for name in ('is_byok', 'cancelled', 'streamed'))):
            raise ValueError('generation identity or effects mismatch')
        for key in _EFFECT_COUNTERS:
            _units(data[key], 0)
        prompt = _units(data['native_tokens_prompt'], request.max_input_tokens, minimum=1)
        _validate_generation_metadata(data, prompt, reservation.money_nano)
        output = _units(data['native_tokens_completion'], request.max_output_tokens, minimum=1)
        reasoning = _units(data['native_tokens_reasoning'], request.max_output_tokens - output)
        if (_units(data['tokens_prompt'], request.max_input_tokens) != completion.prompt_tokens
                or _units(data['tokens_completion'], request.max_output_tokens) != completion.completion_tokens
                or reasoning != completion.reasoning_tokens):
            raise ValueError('generation usage mismatch')
        amount = _cost(data['total_cost'], reservation.money_nano, positive=True)
        upstream = data['upstream_inference_cost']
        upstream_cost = None if upstream is None else _format_usd(_cost(upstream, reservation.money_nano))
        if amount != Decimal(completion.cost_usd) or amount != _cost(data['usage'], reservation.money_nano):
            raise ValueError('contradictory fees')
    except (ValueError, KeyError, TypeError, RecursionError, ArithmeticError):
        raise ExactCallError('PAID_SETTLEMENT_HELD', safe_metadata={'request_id': completion.generation_id}) from None
    return PaidReadback(completion.prompt_tokens, completion.completion_tokens, prompt, output, reasoning,
                        _format_usd(amount), upstream_cost, hashlib.sha256(raw).hexdigest())
