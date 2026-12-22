"""Read-only OpenRouter metadata for the existing ProviderManager."""

import http.client
import json
import re
import ssl
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal

from runtime.secret_redaction import contains_sensitive_material

from .config import FREE_READ_MODEL
from .exact import PAID_QUESTION_MODEL, CancellationToken, ExactCallError, _SettlementHTTPResponse, _unique_object

HOST = 'openrouter.ai'
KEY_PATH = '/api/v1/key'
MODELS_PATH = '/api/v1/models'
SCOPED_MODELS_PATH = '/api/v1/models/user'
PINNED_ENDPOINTS_PATH = f'{MODELS_PATH}/{FREE_READ_MODEL}/endpoints'
PAID_QUESTION_ENDPOINTS_PATH = f'{MODELS_PATH}/{PAID_QUESTION_MODEL}/endpoints'
PAID_QUESTION_UPSTREAM = 'alibaba'
CATALOG_PATH = '/api/providers/openrouter/catalog'
REFRESH_PATH = CATALOG_PATH + '/refresh'
REFRESH_INTENT = 'openrouter-catalog-read-v1'
MAX_KEY_BYTES = 64 * 1024
MAX_CATALOG_BYTES = 4 * 1024 * 1024
MAX_MODELS = 2048
TIMEOUT_SECONDS = 12
MODEL_ID = re.compile(r'~?[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._:-]*')
TOKEN = re.compile(r'[a-z][a-z0-9_-]{0,47}')
EXACT_MODEL_DENIED = {'openrouter/auto', 'openrouter/free', 'openrouter/router', 'free/router'}


def catalog_view(*, source_path=MODELS_PATH, reason=None, models=(), credential='UNCHECKED', authentication='NOT_VERIFIED',
                 omitted_presets=0):
    counts = Counter(model['price_class'] for model in models)
    return {
        'schema': 'aioa.openrouter-catalog.v1',
        'status': 'CATALOG_AVAILABLE' if models else 'CATALOG_HELD',
        'reason': reason,
        'source': f'https://{HOST}{source_path}',
        'source_kind': 'OPENROUTER',
        'retrieved_at': datetime.now(timezone.utc).isoformat() if models else None,
        'credential_status': credential,
        'authentication_status': authentication,
        'execution_status': 'EXECUTION_HELD',
        'live_status': 'LIVE_NOT_AUTHORIZED',
        'authority': 'NONE',
        'models': list(models),
        'omitted_presets': omitted_presets,
        'counts': {'total': len(models), 'free': counts['FREE'], 'paid': counts['PAID'],
                   'unknown': counts['UNKNOWN']},
    }


def _invalid_constant(_):
    raise ValueError('Non-finite JSON')


def _read_json(path, key, deadline, guard, *, search=None):
    limit = {
        KEY_PATH: MAX_KEY_BYTES, MODELS_PATH: MAX_CATALOG_BYTES, SCOPED_MODELS_PATH: MAX_CATALOG_BYTES,
        PINNED_ENDPOINTS_PATH: MAX_KEY_BYTES, PAID_QUESTION_ENDPOINTS_PATH: MAX_KEY_BYTES,
    }.get(path)
    if limit is None and re.fullmatch(
            r'/api/v1/models/[a-z0-9][a-z0-9._-]{0,62}/[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}/endpoints', path):
        limit = MAX_KEY_BYTES
    if limit is None:
        raise ExactCallError('CATALOG_DESTINATION_DENIED')
    guard()
    token = CancellationToken() if search is None else search.m.cancel
    token.check(deadline)
    if search is None:
        connection = http.client.HTTPSConnection(HOST, 443, timeout=deadline - time.monotonic(),
                                                 context=ssl.create_default_context())
    else:
        from .modular_openrouter import _SearchConnection
        deadline = min(deadline, search.m.native.session_expires)
        connection = _SearchConnection(search, HOST, path, key, deadline)
    connection.response_class = _SettlementHTTPResponse
    connection.auto_open = 0
    token.attach(connection)
    watchdog = threading.Timer(max(0, deadline - time.monotonic()), token.cancel)
    watchdog.daemon = True
    watchdog.start()
    try:
        connection.connect()
        transport = connection.sock
        token.track_socket(transport)
        guard()
        token.check(deadline)
        transport.settimeout(max(.001, deadline - time.monotonic()))
        # http.client performs no redirect following and does not inherit proxies.
        connection.request('GET', path, headers={'Authorization': 'Bearer ' + key,
                                                'Accept': 'application/json', 'Accept-Encoding': 'identity'})
        with connection.getresponse() as response:
            token.check(deadline)
            if 300 <= response.status < 400:
                raise ExactCallError('CATALOG_REDIRECT_DENIED')
            if response.status != 200:
                raise ExactCallError(f'CATALOG_HTTP_{response.status}')
            if search is not None and (len(response.headers.get_all('Content-Type', [])) != 1
                                       or response.headers.get_all('Content-Disposition')
                                       or response.headers.get_all('Content-Range')):
                raise ExactCallError('CATALOG_RESPONSE_MEDIA_INVALID')
            if (response.headers.get_content_type() != 'application/json'
                    or response.headers.get_all('Content-Encoding', []) not in ([], ['identity'])):
                raise ExactCallError('CATALOG_RESPONSE_MEDIA_INVALID')
            lengths = response.headers.get_all('Content-Length', [])
            transfer = [value.lower() for value in response.headers.get_all('Transfer-Encoding', [])]
            if (len(lengths) > 1 or (lengths and transfer)
                    or (lengths and not re.fullmatch(r'[0-9]{1,10}', lengths[0]))
                    or (not lengths and (transfer != ['chunked'] or not response.chunked))):
                raise ExactCallError('CATALOG_RESPONSE_FRAMING_INVALID')
            length = int(lengths[0]) if lengths else None
            if length is not None and length > limit:
                raise ExactCallError('CATALOG_BODY_LIMIT')
            body = bytearray()
            while not response.isclosed():
                token.check(deadline)
                transport.settimeout(max(.001, deadline - time.monotonic()))
                chunk = response.read1(min(65536, limit + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > limit:
                    raise ExactCallError('CATALOG_BODY_LIMIT')
            token.check(deadline)
            if (length is not None and len(body) != length) or (length is None and not response.trailers_complete):
                raise ExactCallError('CATALOG_RESPONSE_FRAMING_INVALID')
        decoded = json.loads(body.decode('utf-8'), object_pairs_hook=_unique_object,
                             parse_float=Decimal, parse_constant=_invalid_constant)
    except PermissionError:
        raise ExactCallError('CATALOG_NETWORK_DENIED') from None
    except TimeoutError:
        raise ExactCallError('CATALOG_TIMEOUT') from None
    except (OSError, http.client.HTTPException):
        raise ExactCallError('CATALOG_TIMEOUT' if token.cancelled else 'CATALOG_TRANSPORT_FAILED') from None
    except (ValueError, RecursionError):
        raise ExactCallError('CATALOG_JSON_INVALID') from None
    finally:
        watchdog.cancel()
        if search is not None:
            watchdog.join()
        token.detach()
        connection.close()
    if search is not None:
        token.check(deadline)
        search.metadata_step(connection.name, 'SEND_INTENT', 'OBSERVED')
    return decoded


def _validate_key_response(payload):
    data = payload.get('data') if type(payload) is dict else None
    usage = data.get('usage') if type(data) is dict else None
    if (type(data) is not dict or type(data.get('is_free_tier')) is not bool
            or type(usage) not in (int, Decimal) or not Decimal(usage).is_finite() or usage < 0):
        raise ExactCallError('CATALOG_KEY_RESPONSE_INVALID')


def _tokens(value):
    if value is None:
        return []
    if (type(value) is not list or len(value) > 80
            or any(type(item) is not str or not TOKEN.fullmatch(item) for item in value)):
        raise ExactCallError('CATALOG_MODEL_INVALID')
    return sorted(set(value))


def _pricing(value):
    if value is None:
        return {}, 'UNKNOWN', 0
    if type(value) is not dict or len(value) > 32:
        raise ExactCallError('CATALOG_PRICE_INVALID')
    rules = value.get('overrides', [])
    if rules is not None and (type(rules) is not list or len(rules) > 64
                              or any(type(rule) is not dict for rule in rules)):
        raise ExactCallError('CATALOG_PRICE_INVALID')
    # Override conditions are not a verified billing rule. Report their
    # presence without copying nested provider or workspace data into the UI.
    override_count = len(rules) if rules is not None else None
    prices = {}
    for field, raw in value.items():
        if field == 'overrides':
            continue
        if not TOKEN.fullmatch(field):
            raise ExactCallError('CATALOG_PRICE_INVALID')
        if raw is None or raw == '-1' or type(raw) in (int, Decimal) and raw == -1:
            prices[field] = None
            continue
        if type(raw) not in (str, int, Decimal):
            raise ExactCallError('CATALOG_PRICE_INVALID')
        text = str(raw)
        if len(text) > 36 or not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,2})?', text):
            raise ExactCallError('CATALOG_PRICE_INVALID')
        number = Decimal(text)
        if not -30 <= number.adjusted() <= 9:
            raise ExactCallError('CATALOG_PRICE_INVALID')
        whole, _, fraction = format(number, 'f').partition('.')
        fraction = fraction.rstrip('0')
        prices[field] = whole + ('.' + fraction if fraction else '')
    if any(price not in (None, '0') for price in prices.values()):
        return prices, 'PAID', override_count
    if override_count == 0 and prices.get('prompt') == prices.get('completion') == '0' and None not in prices.values():
        return prices, 'FREE', override_count
    return prices, 'UNKNOWN', override_count


def _tool_choice_limits(model_id, *rows):
    """Intersect declared choices. Never infer forced Aion support from parameter names."""
    choices = ('auto', 'none', 'required', 'function')
    limits = [row['supports_tool_choice'] for row in rows if 'supports_tool_choice' in row]
    # D-10. The scoped model list can omit the endpoint's auto-only restriction.
    if model_id == 'aion-labs/aion-2.0':
        limits.append({'auto': True})
    if not limits:
        return {}
    return {'supports_tool_choice': {
        mode: all(type(limit) is dict and limit.get(mode) is True for limit in limits)
        for mode in choices
    }}


def normalize_models(payload, *, credential):
    data = payload.get('data') if type(payload) is dict else None
    if type(data) is not list or not 1 <= len(data) <= MAX_MODELS:
        raise ExactCallError('CATALOG_MODEL_LIST_INVALID')
    models, seen, omitted = [], set(), 0
    for row in data:
        exact = row.get('id') if type(row) is dict else None
        if isinstance(exact, str) and exact.startswith('@preset/'):
            omitted += 1
            continue
        name = row.get('name') if type(row) is dict else None
        if (type(exact) is not str or len(exact) > 180 or not MODEL_ID.fullmatch(exact) or exact in seen
                or type(name) is not str or not 1 <= len(name) <= 180 or not name.isprintable() or not name.strip()):
            raise ExactCallError('CATALOG_MODEL_INVALID')
        seen.add(exact)
        architecture = row.get('architecture')
        context = row.get('context_length')
        if architecture is None:
            architecture = {}
        if (type(architecture) is not dict
                or context is not None and (type(context) is not int or not 1 <= context <= 20_000_000)):
            raise ExactCallError('CATALOG_MODEL_INVALID')
        parameters = _tokens(row.get('supported_parameters'))
        prices, price_class, override_count = _pricing(row.get('pricing'))
        kind = 'ALIAS' if exact.startswith('~') else 'ROUTER' if exact.lower() in EXACT_MODEL_DENIED else 'EXACT'
        model = {
            'id': exact, 'name': name, 'context_length': context,
            'pricing_usd': prices, 'price_class': price_class, 'pricing_override_count': override_count,
            'input_modalities': _tokens(architecture.get('input_modalities')),
            'output_modalities': _tokens(architecture.get('output_modalities')),
            'supported_parameters': parameters,
            'features': {
                'tool_calling': 'tools' in parameters,
                'structured_outputs': 'structured_outputs' in parameters,
                'response_format': 'response_format' in parameters,
                'reasoning': 'reasoning' in parameters or 'include_reasoning' in parameters,
            },
            'kind': kind, 'proposal_selectable': kind == 'EXACT',
        }
        model.update(_tool_choice_limits(exact, row))
        top_provider = row.get('top_provider')
        output = top_provider.get('max_completion_tokens') if type(top_provider) is dict else None
        if type(output) is int and 1 <= output <= 20_000_000:
            model['max_completion_tokens'] = output
        rendered = json.dumps(model, ensure_ascii=False)
        if credential in rendered or contains_sensitive_material(rendered):
            raise ExactCallError('CATALOG_UNSAFE_METADATA')
        models.append(model)
    if not models:
        raise ExactCallError('CATALOG_MODEL_LIST_INVALID')
    return sorted(models, key=lambda row: row['id']), omitted


def _paid_question_route(payload, credential):
    data = payload.get('data') if type(payload) is dict else None
    endpoints = data.get('endpoints') if type(data) is dict and data.get('id') == PAID_QUESTION_MODEL else None
    if type(endpoints) is not list:
        raise ExactCallError('PAID_QUESTION_ROUTE_INVALID')
    matches = [row for row in endpoints if type(row) is dict and row.get('tag') == PAID_QUESTION_UPSTREAM]
    if len(matches) != 1 or matches[0].get('provider_name') != 'Alibaba':
        raise ExactCallError('PAID_QUESTION_UPSTREAM_UNVERIFIED')
    row = matches[0]
    prices, classification, overrides = _pricing(row.get('pricing'))
    components = {'prompt', 'completion', 'input_cache_read', 'input_cache_write', 'request', 'discount'}
    if (classification != 'PAID' or overrides != 0 or not {'prompt', 'completion'} <= prices.keys()
            or any(value is None or (value != '0' and field not in components) for field, value in prices.items())
            or prices['prompt'] == '0' or prices['completion'] == '0'):
        raise ExactCallError('PAID_QUESTION_RATES_UNVERIFIED')
    context = row.get('context_length')
    output = row.get('max_completion_tokens')
    parameters = _tokens(row.get('supported_parameters'))
    if (type(context) is not int or type(output) is not int or not 1 <= output <= context <= 20_000_000
            or not {'max_tokens', 'reasoning', 'response_format'} <= set(parameters)):
        raise ExactCallError('PAID_QUESTION_LIMITS_UNVERIFIED')
    result = {'status': 'TARIFF_OBSERVED', 'model': PAID_QUESTION_MODEL, 'upstream': PAID_QUESTION_UPSTREAM,
              'endpoint': f'https://{HOST}/api/v1/chat/completions',
              'source': f'https://{HOST}{PAID_QUESTION_ENDPOINTS_PATH}', 'context_length': context,
              'max_completion_tokens': output, 'pricing_usd': prices}
    encoded = json.dumps(result, ensure_ascii=False)
    if credential in encoded or contains_sensitive_material(encoded):
        raise ExactCallError('CATALOG_UNSAFE_METADATA')
    return result


def _require_capacity(payload, minimum):
    """Check all account ceilings without returning key or balance data to a caller."""
    def amount(value):
        if type(value) not in (int, Decimal) or not Decimal(value).is_finite():
            raise ExactCallError('MOD_AGENT_BUDGET_UNAVAILABLE')
        return Decimal(value)

    try:
        account = payload['data']
        limits = []
        if account['limit'] is not None:
            limits.extend((amount(account['limit']), amount(account['limit_remaining'])))
        elif account['limit_remaining'] is not None:
            raise ValueError
        budgets = account.get('budgets', [])
        if type(budgets) is not list:
            raise ValueError
        for item in [*budgets, account.get('effective_budget')]:
            if item is not None:
                limits.append(amount(item['remaining_usd']))
        if not limits or amount(minimum) <= 0:
            raise ValueError
        if min(limits) < minimum:
            raise ExactCallError('MOD_AGENT_COST_LIMIT')
    except (ValueError, KeyError, TypeError, ArithmeticError):
        raise ExactCallError('MOD_AGENT_BUDGET_UNAVAILABLE') from None


def discover(resolve, *, guard=None, review_paid_question=False, scoped=False, required_remaining_usd=None,
             search=None):
    """Fetch once in order, and retain only the allowlisted metadata projection."""
    guard = guard if guard is not None else lambda: None
    path = SCOPED_MODELS_PATH if scoped else MODELS_PATH
    credential = 'UNCHECKED'
    authentication = 'NOT_VERIFIED'
    deadline = time.monotonic() + TIMEOUT_SECONDS
    try:
        guard()
        key = resolve()
        credential = 'BOUND'
        options = {} if search is None else {'search': search}
        account = _read_json(KEY_PATH, key, deadline, guard, **options)
        _validate_key_response(account)
        if search is not None and account['data']['is_free_tier'] is not False:
            raise ExactCallError('MOD_AGENT_BUDGET_UNAVAILABLE')
        if required_remaining_usd is not None:
            _require_capacity(account, required_remaining_usd)
        authentication = 'AUTHENTICATION_VERIFIED'
        models, omitted = normalize_models(_read_json(path, key, deadline, guard, **options), credential=key)
        guard()
        if time.monotonic() >= deadline:
            raise ExactCallError('CATALOG_TIMEOUT')
        view = catalog_view(source_path=path, models=models, credential=credential, authentication=authentication,
                            omitted_presets=omitted)
        if review_paid_question and any(row['id'] == PAID_QUESTION_MODEL for row in models):
            route_deadline = time.monotonic() + TIMEOUT_SECONDS
            try:
                view['paid_question_route'] = _paid_question_route(
                    _read_json(PAID_QUESTION_ENDPOINTS_PATH, key, route_deadline, guard), key)
            except ExactCallError as error:
                view['paid_question_route'] = {'status': 'HELD', 'reason': error.code}
            finally:
                guard()
            key_data = account['data']
            limit, reset = key_data.get('limit'), key_data.get('limit_reset')
            view['paid_question_key_budget'] = (
                'PROPOSED_MONTHLY_LIMIT_REPORTED' if type(limit) in (int, Decimal) and limit == 1 and reset == 'monthly'
                else 'NO_LIMIT_REPORTED' if 'limit' in key_data and limit is None else 'UNVERIFIED'
            )
        return view
    except ExactCallError as error:
        if search is not None and error.code == 'BROWSER_RECEIPT_WRITE_UNKNOWN':
            raise  # Never rewrite an uncertain durable metadata intent as a route rejection.
        return catalog_view(source_path=path, reason=error.code, credential=credential, authentication=authentication)


def coding_routes(view, model_id, *, resolve, guard=lambda: None, search=None):
    """Observe bounded, paid text routes for the managed Coding and CPL wire."""
    from runtime.memory_patch.contracts.serialization import canonical_sha256

    if (view.get('source') != f'https://{HOST}{SCOPED_MODELS_PATH}'
            or view.get('authentication_status') != 'AUTHENTICATION_VERIFIED' or view.get('reason') is not None
            or type(model_id) is not str or not re.fullmatch(
                r'[a-z0-9][a-z0-9._-]{0,62}/[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}', model_id)):
        raise ExactCallError('CODING_ROUTE_CATALOG_REQUIRED')
    models = [row for row in view['models'] if row['id'] == model_id and row['kind'] == 'EXACT'
              and 'text' in row['input_modalities'] and 'text' in row['output_modalities']
              and row['price_class'] == 'PAID' and row['pricing_override_count'] == 0]
    if len(models) != 1:
        return []
    path = f'{MODELS_PATH}/{model_id}/endpoints'
    key = resolve()
    options = {} if search is None else {'search': search}
    payload = _read_json(path, key, time.monotonic() + TIMEOUT_SECONDS, guard, **options)
    data = payload.get('data') if type(payload) is dict else None
    rows = data.get('endpoints') if type(data) is dict and data.get('id') == model_id else None
    if type(rows) is not list or len(rows) > 64 or any(type(row) is not dict for row in rows):
        raise ExactCallError('CODING_ROUTE_ENDPOINTS_INVALID')
    tags = Counter(row.get('tag', '').split('/')[0] for row in rows if type(row.get('tag')) is str)
    counts = Counter(row.get('tag') for row in rows if type(row.get('tag')) is str)
    routes = []
    for row in rows:
        tag = row.get('tag')
        if (type(tag) is not str or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,48}(?:/[a-z0-9][a-z0-9-]{0,48}){0,3}', tag)
                or counts[tag] != 1 or '/' not in tag and tags[tag] != 1
                or type(row.get('status')) is not int or row['status'] != 0):
            continue
        limits = row.get('context_length'), row.get('max_completion_tokens')
        if not (all(type(limit) is int for limit in limits)
                and 34816 <= limits[0] <= 20_000_000 and 2048 <= limits[1] <= limits[0]):
            continue
        try:
            parameters = _tokens(row.get('supported_parameters'))
            prices, classification, overrides = _pricing(row.get('pricing'))
        except ExactCallError:
            continue
        if (not {'tools', 'tool_choice', 'response_format'} <= set(parameters)
                or not {'max_tokens', 'max_completion_tokens'}.intersection(parameters)
                or classification != 'PAID' or overrides != 0
                or any(prices.get(name) in ('0', None) for name in ('prompt', 'completion'))
                or any(price != '0' and (name != 'input_cache_read' or price is None
                    or Decimal(price) > Decimal(prices['prompt']))
                    for name, price in prices.items() if name not in ('prompt', 'completion'))):
            continue
        route = {'schema': 'aioa.managed-openrouter-coding-route.v1', 'id': model_id, 'upstream': tag,
                 'source': f'https://{HOST}{path}', 'catalog_source': view['source'], 'currency': 'USD',
                 'context_length': limits[0], 'max_completion_tokens': limits[1],
                 'supported_parameters': parameters, 'pricing_usd': prices,
                 'price_class': classification, 'pricing_override_count': overrides}
        route.update(_tool_choice_limits(model_id, models[0], row))
        rendered = json.dumps(route, ensure_ascii=False)
        if key in rendered or contains_sensitive_material(rendered):
            raise ExactCallError('CATALOG_UNSAFE_METADATA')
        routes.append({**route, 'route_sha256': canonical_sha256(route)})
    return sorted(routes, key=lambda route: (Decimal(route['pricing_usd']['prompt']) * 32768
                                           + Decimal(route['pricing_usd']['completion']) * 2048, route['upstream']))
