"""One conversational OpenRouter generation for the private MOD LIVE profile."""
import hashlib
import hmac
import http.client
import json
import re
import ssl
import threading
import time
from decimal import Decimal, localcontext

from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.modular_capabilities import DISCOVER
from runtime.mission.modular_hsce import BIND, READ_TOOLS
from runtime.mission.spark_tool_contract import transport_name
from runtime.mission.warrant import WarrantError
from runtime.secret_redaction import contains_sensitive_material

from .config import read_openrouter_api_key
from .exact import (ExactCallError, ProviderResult, _SettlementHTTPResponse, _read_paid_frame,
                    exact_request_body, sanitize_diagnostics)
from .model_capabilities import ModelCapabilities
from .openrouter_catalog import HOST, coding_routes, discover
from .paid_openrouter import _format_usd, _object
from .tool_calling import ToolCall

_MAX_PUBLIC_READ_BATCH = 8
_PUBLIC_READ_WIRE_NAMES = frozenset(transport_name(name) or name for name in READ_TOOLS) | {BIND, DISCOVER}


def _tool_call(row):
    return ToolCall.from_provider('openrouter', row)


def _select_public_read_call(calls, budget):
    if len(calls) > _MAX_PUBLIC_READ_BATCH:
        raise ExactCallError('MOD_AGENT_TOOL_BATCH_LIMIT')
    proposals = [_tool_call(row) for row in calls]
    ids = {call.call_id for call in proposals}
    if len(ids) != len(proposals) or ids & budget.proposed_call_ids:
        raise ExactCallError('INVALID_TOOL_CALL')
    budget.proposed_call_ids.update(ids)
    if len(proposals) > 1:
        budget.selected_call_sha256 = canonical_sha256(proposals[0].to_wire())
        budget.model[-1]['tool_call_projection'] = {
            'batch_sha256': budget.proposal_sha256,
            'selected_call_sha256': budget.selected_call_sha256,
            'discarded_count': len(proposals) - 1,
            'discarded': [
                {'proposal_sha256': canonical_sha256(call.to_wire()), 'dispatch_state': 'NOT_SENT'}
                for call in proposals[1:]
            ],
            'reason': 'MOD_AGENT_PUBLIC_READ_SERIAL_PROJECTION',
        }
        budget.persist()
    return proposals[0]


def _routing_ceiling(prices):
    """Convert token prices to USD per million and keep the per-request ceiling in USD."""
    with localcontext(prec=50):
        ceiling = {name: _format_usd(Decimal(prices[name]).scaleb(6))
                   for name in ('prompt', 'completion')}
    ceiling['request'] = prices.get('request', '0')
    return ceiling


class _SearchConnection(http.client.HTTPSConnection):
    """The owner lane connects only to a validated numeric endpoint, once."""

    def __init__(self, search, host, path, key, deadline, body=None):
        from runtime.mission.owner_search_live import MODEL, ROUTE
        from runtime.mission.modular_read import check

        destinations = {'/api/v1/key': 'account', '/api/v1/models/user': 'catalog',
                        '/api/v1/models/' + MODEL + '/endpoints': 'route'}
        post = body is not None
        check(host == 'openrouter.ai' and (not post and path in destinations or
              post and path == '/api/v1/chat/completions' and type(body) is bytes), ROUTE)
        check(callable(search.require_credential), ROUTE)
        search.require_credential(key)
        if post:
            check(search.request_hash == hashlib.sha256(body).hexdigest(), ROUTE)
        self.name = (search.model_event(len(search.m.budget.model)) if post else destinations[path])
        self.path, self.body, self.search, self.started, self.sent = path, body, search, False, False
        self.until = min(deadline, search.m.native.session_expires)
        self.token = search.m.cancel
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_default_certs()
        super().__init__(host, 443, timeout=max(.001, self.until - time.monotonic()), context=tls)

    def fence(self):
        self.token.check(self.until)
        self.search.guard()
        self.token.check(self.until)
        return max(.001, self.until - time.monotonic())

    def connect(self):
        from runtime.tools import public_web
        from runtime.mission.modular_read import check

        check(not self.started and self.sock is None and not self.auto_open, 'CONNECT_NO_REPLAY')
        self.started = True
        self.search.model_fence()
        self.search.require_credential(read_openrouter_api_key())
        self.search.begin(self.name)
        self.fence()
        family, kind, protocol, address = public_web._resolve(
            self.host, self.fence, pinned=self.search.origin_ips, in_turn=True)
        if self.search.origin_peer is None:
            self.search.origin_peer = address
        check(address == self.search.origin_peer, 'WEB_DNS_CHANGED')
        self.fence()
        self.sock = public_web.socket.socket(family, kind, protocol)
        self.token.track_socket(self.sock)
        self.sock.settimeout(self.fence())
        self.search.require_credential(read_openrouter_api_key())
        self.token.check(self.until)
        self.sock.connect(address)
        check(self.sock.getpeername() == address, 'WEB_PEER_DENIED')
        self.fence()
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host, do_handshake_on_connect=False)
        self.token.track_socket(self.sock)
        self.sock.settimeout(self.fence())
        self.sock.do_handshake()
        check(self.sock.getpeername() == address, 'WEB_PEER_DENIED')
        self.fence()

    def request(self, method, url, body=None, headers=None, *, encode_chunked=False):
        from runtime.mission.modular_read import check

        m = self.search.m
        expected = {'Accept': 'application/json', 'Accept-Encoding': 'identity'}
        if self.body is not None:
            expected['Content-Type'] = 'application/json'
        check(type(headers) is dict, 'OWNER_SEARCH_ROUTE_DENIED')
        auth = headers.get('Authorization')
        check(self.host == 'openrouter.ai' and self.port == 443 and type(auth) is str
              and auth.startswith('Bearer ') and headers == dict(expected, Authorization=auth),
              'OWNER_SEARCH_ROUTE_DENIED')
        with m.profile.host.gate.hold(), m.profile.chat.lock:
            self.search.model_fence()
            check(self.started and not self.sent and self.sock is not None and not encode_chunked
                  and method == ('GET' if self.body is None else 'POST') and url == self.path
                  and body == self.body and self.search.events[-1] == self.name, 'CONNECT_NO_REPLAY')
            self.sock.settimeout(self.fence())
            self.search.require_credential(auth[7:])
            self.sent = True
            return super().request(method, url, body, dict(expected, Authorization=auth))

    def send(self, data):
        # http.client may split a POST into headers and body. Both remain fenced.
        if self.body is None:
            self.search.metadata_step(self.name, 'DNS_INTENT', 'SEND_INTENT')
        self.sock.settimeout(self.fence())
        self.search.require_credential(read_openrouter_api_key())
        self.token.check(self.until)
        return super().send(data)


class ModularOpenRouter:
    def __init__(self):
        self._catalog = {}
        self._refresh = threading.Lock()
        self._reason = 'REFRESH_REQUIRED'
        self.catalog_evidence = None
        self._catalog_view = None
        self._coding_routes = {}

    def catalog(self, *, refresh=False):
        if refresh and self._refresh.acquire(blocking=False):
            try:
                view = discover(read_openrouter_api_key, scoped=True)
                self._catalog_view = view
                if view['reason'] is not None:
                    self._coding_routes = {}
                self._catalog = {
                    row['id']: row for row in view['models']
                    if row['kind'] == 'EXACT' and 'text' in row['input_modalities']
                    and 'text' in row['output_modalities']
                    and {'max_tokens', 'max_completion_tokens'}.intersection(row['supported_parameters'])
                }
                self._reason = view['reason'] or (None if self._catalog else 'MOD_NO_CHAT_MODELS')
                self.catalog_evidence = {key: view[key] for key in
                                         ('source', 'retrieved_at', 'credential_status',
                                          'authentication_status', 'reason')}
            finally:
                self._refresh.release()
        return list(self._catalog.values()), self._reason

    def observe_coding_routes(self, model_id):
        # Serialize refresh with catalogue replacement. No inference is performed here.
        with self._refresh:
            if self._catalog_view is None:
                raise ExactCallError('CODING_ROUTE_CATALOG_REQUIRED')
            try:
                routes = coding_routes(self._catalog_view, model_id, resolve=read_openrouter_api_key)
            except ExactCallError:
                self._coding_routes = {}
                raise
            now = time.monotonic()
            self._coding_routes = {route['route_sha256']: (now + 900, route) for route in routes}
            return routes

    def coding_route(self, model_id, digest):
        row = self._coding_routes.get(digest)
        if row is None or row[0] <= time.monotonic() or row[1]['id'] != model_id or model_id not in self._catalog:
            raise ExactCallError('CODING_ROUTE_NOT_OBSERVED')
        from runtime.memory_patch.contracts.serialization import canonical_sha256

        route = row[1]
        if canonical_sha256(route, exclude_fields=('route_sha256',)) != digest:
            raise ExactCallError('CODING_ROUTE_NOT_OBSERVED')
        return route

    def generate(self, request, cancel):
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import ModelEntrypoint

        model = self._catalog.get(request.requested_model)
        if (model is None or request.provider_connection_id != 'openrouter'
                or request.transport_scope != 'LIVE' or request.direct_chat
                or request.free_openrouter_route or request.response_schema_json and (
                    request.invocation is None or request.invocation.role is not InvocationRole.INTENT_PLANNER
                    or 'response_format' not in model['supported_parameters'])):
            raise ExactCallError('MOD_MODEL_UNAVAILABLE')

        deadline = time.monotonic() + request.timeout_seconds
        key = read_openrouter_api_key()
        if any(key in message.content for message in request.messages):
            raise ExactCallError('MOD_PROTECTED_VALUE')
        payload = self._body(request, model)
        self._bound_output(payload, request, model)
        body = json.dumps(payload, allow_nan=False).encode('utf-8')
        receipt = ModelEntrypoint.wire(request, body)
        planner = request.invocation.role is InvocationRole.INTENT_PLANNER
        options = {}
        post_intent = False

        def mark_post():
            nonlocal post_intent
            ModelEntrypoint.record(request, receipt, state='POST_INTENT')
            post_intent = True

        if planner:
            ModelEntrypoint.record(request, receipt, state='WIRE_VALIDATED')
            options['before_send'] = mark_post
        try:
            raw = _complete(body, key, request.max_response_bytes, cancel, deadline, **options)
            result = _decode_chat(raw, request, key)
        except ExactCallError as error:
            if planner:
                # 5xx, timeouts and in-band errors can have unknown outcomes.
                status = error.safe_metadata.get('http_status')
                rejected = (status in (400, 401, 403, 404, 405, 413, 415, 422, 429)
                            and error.code == f'PROVIDER_HTTP_{status}')
                ModelEntrypoint.record(request, receipt, error=error,
                                       state='REJECTED' if rejected else
                                       'STOPPED' if cancel.cancelled and not post_intent else 'UNKNOWN')
            raise
        ModelEntrypoint.observe(request, receipt, usage=result.usage, cost=result.cost_usd)
        return result

    @staticmethod
    def _body(request, model):
        payload = json.loads(exact_request_body(request))
        payload.pop('temperature')
        if 'max_completion_tokens' in model['supported_parameters']:
            payload['max_completion_tokens'] = payload.pop('max_tokens')
        payload['provider'] = {'allow_fallbacks': False, 'require_parameters': True}
        if model.get('upstream') is not None:
            payload['provider'].update(only=[model['upstream']], order=[model['upstream']])
        if model['price_class'] == 'FREE':
            payload['provider']['max_price'] = {'prompt': '0', 'completion': '0', 'request': '0'}
        payload['plugins'] = [{'id': name, 'enabled': False}
                              for name in ('web', 'file-parser', 'response-healing')]
        return payload

    @staticmethod
    def _bound_output(payload, request, model, tools=(), turns=()):
        # Count additional tool schemas and observations in conservative input units.
        extra = sum(len(json.dumps(item, ensure_ascii=False).encode()) + 64
                    for item in [*tools, *turns])
        available = request.max_output_tokens
        if model.get('context_length'):
            available = min(available, model['context_length'] - request.input_bound() - extra)
        if model.get('max_completion_tokens'):
            available = min(available, model['max_completion_tokens'])
        if available < 1:
            raise ExactCallError('MOD_MODEL_CONTEXT_LIMIT')
        parameter = 'max_completion_tokens' if 'max_completion_tokens' in payload else 'max_tokens'
        payload[parameter] = available

    def search_route(self, search):
        """Use only the scoped catalogue and one exact, newly observed paid route."""
        from runtime.mission.owner_search_live import CAP, MODEL, ROUTE, LiveTurn
        from runtime.mission.modular_read import check

        check(type(search) is LiveTurn and search.provider is self and not search.events, ROUTE)
        search.model_fence()
        with self._refresh:
            check(not self._catalog and not self._coding_routes and search.require_credential is None, ROUTE)
            key = read_openrouter_api_key()
            check(type(key) is str and key and key.isascii() and key.isprintable(), ROUTE)

            if search.m.profile.session_search:
                search.ports.require_key(key)

            # Bind every GET and POST to the first validated key, even if both
            # credential stores rotate together. The turn drops the verifier in finally.
            def require_credential(candidate):
                if search.m.profile.session_search:
                    search.ports.require_key(candidate)
                check(type(candidate) is str and candidate.isascii() and hmac.compare_digest(key, candidate), ROUTE)

            search.require_credential = require_credential
            view = discover(lambda: key, scoped=True, guard=search.guard,
                            required_remaining_usd=CAP, search=search)
            check(view.get('reason') is None, ROUTE)

            def affordable(record):
                prices = record['pricing_usd']
                check(record['price_class'] == 'PAID' and record['pricing_override_count'] == 0
                      and Decimal(0) < Decimal(prices['prompt']) <= Decimal('0.0000004')
                      and Decimal(0) < Decimal(prices['completion']) <= Decimal('0.0000016')
                      and all(p == '0' or k in ('prompt', 'completion') or
                              k == 'input_cache_read' and Decimal(p) <= Decimal(prices['prompt'])
                              for k, p in prices.items()), ROUTE)

            model, = [r for r in view['models'] if r['id'] == MODEL]
            affordable(model)
            routes = coding_routes(view, MODEL, resolve=lambda: key, guard=search.guard, search=search)
            exact = [r for r in routes if r['upstream'] == 'openai']
            check(len(exact) == 1, ROUTE)
            route, = exact
            affordable(route)
            check('max_completion_tokens' in route['supported_parameters'], ROUTE)
            if search.m.profile.session_search:
                check(self.supports_agent(route) and {'tool_choice', 'tools'} <= set(route['supported_parameters'])
                      and ModelCapabilities.from_catalog('openrouter', route).supports_choice('none'), ROUTE)
            self._catalog = {MODEL: model}
            self._coding_routes = {route['route_sha256']: (search.m.native.session_expires, route)}
            return route

    def close_search(self, search):
        """Retire only this completed turn's route. Never reuse stale account metadata."""
        from runtime.mission.owner_search_live import MODEL, ROUTE, LiveTurn
        from runtime.mission.modular_read import check

        check(type(search) is LiveTurn and search.provider is self and search.m.profile.session_search
              and search.m.profile.ports is search.ports and search.thread == threading.get_ident(), ROUTE)
        with self._refresh:
            if search.route is None:
                check(not self._catalog and not self._coding_routes, ROUTE)
                return
            key = search.route['route_sha256']
            check(set(self._catalog) == {MODEL} and set(self._coding_routes) == {key}
                  and self._coding_routes[key][1] is search.route, ROUTE)
            self._coding_routes.clear()
            self._catalog.clear()
            search.route = None

    def generate_search(self, request, search, stage, rows):
        """Reserve the exact CPL invocation before any DNS, even if the outcome is lost."""
        from runtime.mission.model_entrypoint import ModelEntrypoint
        from runtime.mission.modular_read import check
        from runtime.mission.owner_search_live import MODEL, RESERVES, ROUTE, check_rows, LiveTurn
        from runtime.mission.owner_search_scope import instruction

        from runtime.mission import owner_session_tools as native
        check(type(search) is LiveTurn and search.provider is self, ROUTE)
        m = search.m
        receipt = None
        route = self.coding_route(MODEL, m.claim['route_sha256'])
        prices = route['pricing_usd']
        session = m.profile.session_search
        reserve_usd = native.RESERVE if session else RESERVES[stage]
        check(len(m.budget.model) == stage, ROUTE)
        if session:
            check(stage < native.MAX_MODEL_ROUNDS, ROUTE)
            final = m.final_reason is not None
            expected = native.request(m, final)
            check(request.messages == expected.messages and request.invocation.grant == expected.invocation.grant
                  and request.invocation.phase == expected.invocation.phase
                  and request.invocation.role == expected.invocation.role
                  and request.invocation.instructions == native.INSTRUCTION and not request.invocation.inventory
                  and not request.invocation.skill and request.invocation.limits == expected.invocation.limits
                  and request.invocation.turn_id_sha256 == expected.invocation.turn_id_sha256
                  and request.invocation.session_sha256 == expected.invocation.session_sha256
                  and rows == native.model_rows(m), ROUTE)
        else:
            check(stage in (0, 1, 2) and not request.invocation.grant.names
              and request.invocation.turn_id_sha256 == hashlib.sha256(m.turn.turn.encode()).hexdigest()
              and request.invocation.session_sha256 == hashlib.sha256(m.turn.session.encode()).hexdigest()
              and request.max_input_tokens == 24576 and request.max_output_tokens == (192, 384, 2048)[stage]
              and request.max_response_bytes == 32768 and request.timeout_seconds == 8
              and request.invocation.role.value == ('INTENT_PLANNER', 'BROWSER_PROPOSER', 'SYNTHESIZER')[stage]
              and request.invocation.phase.value == ('INITIAL', 'AFTER_TOOL', 'FINAL')[stage], ROUTE)

        def reserve(body):
            nonlocal receipt
            search.model_fence()
            if session:
                check(rows == native.model_rows(m), ROUTE)
            else:
                check_rows(m, stage, rows)
            data = json.loads(body)
            if session:
                check(data.pop('tools') == native.definitions()
                      and data.pop('tool_choice') == request.invocation.grant.choice
                      and data.pop('parallel_tool_calls', False) is False, ROUTE)
            check(receipt is None and set(data) == {'model', 'messages', 'max_completion_tokens', 'provider',
                                                   'stream', 'n', 'plugins'}
                  and data['model'] == MODEL and data['n'] == 1 and data['stream'] is False
                  and data['max_completion_tokens'] == request.max_output_tokens
                  and data['provider'] == dict(only=['openai'], order=['openai'], require_parameters=True,
                                               allow_fallbacks=False, max_price=_routing_ceiling(prices))
                  and data['plugins'] == [{'id': name, 'enabled': False} for name in
                                          ('web', 'file-parser', 'response-healing')]
                  and data['messages'][0]['role'] == 'system', ROUTE)
            if not session:
                check(len(data['messages']) == 2
                  and (not m.natural or (request.invocation.instructions == instruction(stage)
                       and not request.invocation.inventory and not request.invocation.skill))
                  and data['messages'][1] == dict(role='user', content=json.dumps(dict(
                      question=search.ports.bound['question'], limit=2, untrusted_web_data=rows), ensure_ascii=False))
                  and not re.search(rb'https?://', body, re.I), ROUTE)
            search.request_hash = hashlib.sha256(body).hexdigest()
            receipt = dict(ModelEntrypoint.wire(request, body, observations=rows if session else ()),
                           route_sha256=route['route_sha256'], authorization_sha256=search.binding)
            check(receipt['transport_scope'] == 'LIVE'
                  and receipt['operations'] == (list(native.NAMES) if session else []), ROUTE)
            if session:
                receipt.update(after_reads=len(m.attempts), observations_sha256=canonical_sha256(rows))
            m.budget.reserve_model(reserve_usd, receipt)

        try:
            result = self.generate_cpl(request, m.cancel, m.native.session_expires, model_id=MODEL,
                                       prices=prices, route_sha256=route['route_sha256'],
                                       before_send=reserve, search=search)
            search.model_fence()
            if session:
                result, message = result
            usage = result.usage
            check(receipt is not None and result.transport_scope == 'LIVE' and result.reported_model == MODEL
                  and result.request_id and (session or result.finish_reason == 'stop') and type(usage) is dict
                  and 0 < usage.get('prompt_tokens', 0) <= request.max_input_tokens
                  and 0 < usage.get('completion_tokens', 0) <= request.max_output_tokens
                  and usage.get('total_tokens') == usage['prompt_tokens'] + usage['completion_tokens']
                  and result.cost_usd is not None and Decimal(result.cost_usd) >= 0, 'OWNER_SEARCH_MODEL_ACK_UNKNOWN')
            quoted = (Decimal(prices['prompt']) * usage['prompt_tokens']
                      + Decimal(prices['completion']) * usage['completion_tokens'])
            if Decimal(result.cost_usd) > reserve_usd:
                # Retain even an unexpected reported overrun instead of losing it on rejection.
                m.budget.settle_model(receipt, 'UNKNOWN', cost=result.cost_usd, usage=usage)
            check(Decimal(result.cost_usd) <= quoted, 'MOD_AGENT_COST_UNEXPECTED')
            m.agent._observe(result.request_id, result.cost_usd, usage)
            check(m.agent._native_model_ack(stage), 'OWNER_SEARCH_MODEL_ACK_UNKNOWN')
            generation = m.agent.generations[stage]['generation_sha256']
            if session:
                check(generation not in search.ports.intake.journal.generations, 'OWNER_SEARCH_MODEL_ACK_UNKNOWN')
                m.budget.model[stage].update(finish=result.finish_reason, response_sha256=canonical_sha256(message))
            m.budget.model[stage]['generation_sha256'] = generation
            m.budget.settle_model(receipt, 'OBSERVED', cost=result.cost_usd, usage=usage)
            if session:
                # The cost is final even when the subsequent semantic proposal is invalid.
                return _session_proposal(message, result.finish_reason, m.protected)
            return result
        except Exception as error:
            reason = error.code if isinstance(error, ExactCallError) else 'OWNER_SEARCH_MODEL_UNKNOWN'
            if (len(m.budget.model) > stage and m.budget.model[stage]['state'] == 'POST_INTENT'
                    and reason != 'BROWSER_RECEIPT_WRITE_UNKNOWN'):
                m.budget.settle_model(receipt, 'UNKNOWN', reason=reason)
            raise

    def generate_cpl(self, request, cancel, deadline, *, model_id, prices, before_send, route_sha256=None,
                     search=None):
        """Guard the exact priced CPL wire request at its POST boundary."""
        from runtime.mission.model_entrypoint import ModelEntrypoint

        request.validate()
        model = (self.coding_route(model_id, route_sha256) if route_sha256 is not None
                 else self._catalog.get(model_id))
        if (model is None or request.requested_model != model_id or request.provider_connection_id != 'openrouter'
                or request.transport_scope != 'LIVE' or request.direct_chat or request.free_openrouter_route
                or request.response_schema_json and 'response_format' not in model['supported_parameters']):
            raise ExactCallError('CPL_CODING_PROVIDER_DENIED')
        deadline = min(deadline, time.monotonic() + request.timeout_seconds)
        cancel.check(deadline)
        payload = self._body(request, model)
        session = search is not None and search.m.profile.session_search
        observations = []
        if session:
            from runtime.mission import owner_session_tools as native
            observations = native.model_rows(search.m)
            _attach_tools(payload, observations, native.definitions(), request.invocation.grant.choice, model)
        self._bound_output(payload, request, model, payload.get('tools', []), observations)
        payload['provider']['max_price'] = _routing_ceiling(prices)
        body = json.dumps(payload, allow_nan=False, ensure_ascii=False).encode()
        key = read_openrouter_api_key()
        if len(body) > 32768 or key.encode() in body or contains_sensitive_material(body.decode()):
            raise ExactCallError('MOD_PROTECTED_VALUE')
        receipt = ModelEntrypoint.wire(request, body, observations=observations)
        if search is not None:
            search.require_credential(key)
            before_send(body)  # Durable POST_INTENT before the search transport can resolve.
            raw = _complete(body, key, request.max_response_bytes, cancel, deadline, search=search)
            response = _object(raw, request.max_response_bytes)
            # Preserve a larger liability even if the remaining acknowledgement
            # (provider, id, finish reason, etc.) is malformed. Never lower the
            # reservation on partial evidence.
            cost, diagnostics = _telemetry(response, key)
            row = search.m.budget.model[-1]
            if cost is not None and Decimal(cost) > Decimal(row['reserved_usd']):
                search.m.budget.settle_model(row, 'UNKNOWN', cost=cost, usage=diagnostics.get('usage'))
            usage = response.get('usage')
            if (response.get('provider') not in ('OpenAI', 'openai') or type(usage) is not dict
                    or usage.get('is_byok') is not False):
                raise ExactCallError('OWNER_SEARCH_PROVIDER_UNKNOWN')
            if session:
                message, finish, _ = _completion_payload(response, request)
                if cost is None or finish not in ('stop', 'tool_calls', 'length'):
                    raise ExactCallError('OWNER_SEARCH_MODEL_ACK_UNKNOWN')
                encoded = json.dumps(message, ensure_ascii=False)
                if key in encoded or contains_sensitive_material(encoded):
                    message = {'role': 'assistant', 'blocked': True}
                value = ProviderResult('', 'openrouter', model_id, model_id, 'EXACT_MATCH',
                                       diagnostics.get('request_id'), diagnostics.get('usage'), finish,
                                       'LIVE', cost_usd=cost)
                ModelEntrypoint.observe(request, receipt, usage=value.usage, cost=cost)
                return value, message
        else:
            raw = _complete(body, key, request.max_response_bytes, cancel, deadline,
                            before_send=lambda: before_send(body))
        value = _decode_chat(raw, request, key)
        if value.finish_reason != 'stop' or value.cost_usd is None:
            raise ExactCallError('CPL_CODING_PROVIDER_RECEIPT_REQUIRED')
        ModelEntrypoint.observe(request, receipt, usage=value.usage, cost=value.cost_usd)
        return value

    def generate_lab(self, request, cancel, deadline, *, budget, ceiling, continuous):
        """One priced CPL invocation. Only a fresh Lab turn has an initial proposal."""
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import InvocationPhase, ModelEntrypoint

        request.validate()
        context = request.invocation
        index = len(budget.model)
        proposing = continuous and index == 0
        if (type(continuous) is not bool or context is None or index > int(continuous)
                or context.role != (InvocationRole.BROWSER_PROPOSER if proposing else InvocationRole.SYNTHESIZER)
                or context.phase != (InvocationPhase.INITIAL if proposing else InvocationPhase.FINAL)
                or not context.session_sha256 or not context.turn_id_sha256
                or context.grant.names or bool(request.response_schema_json) != proposing or request.direct_chat
                or request.free_openrouter_route or request.provider_connection_id != 'openrouter'
                or request.transport_scope != 'LIVE' or request.requested_model != 'openai/gpt-4.1-mini'
                or request.max_input_tokens > 1536 or request.max_output_tokens > 128
                or not Decimal(0) < ceiling <= Decimal('0.0008192')):
            raise ExactCallError('LAB_COMPOSITION_DENIED')
        if index:
            first = budget.model[0]
            if (first['state'] != 'OBSERVED' or first['role'] != InvocationRole.BROWSER_PROPOSER
                    or first['phase'] != InvocationPhase.INITIAL or first['operations']
                    or first['session_sha256'] != context.session_sha256
                    or first['turn_id_sha256'] != context.turn_id_sha256
                    or first['invocation_id'] == context.invocation_id or first['model'] != request.requested_model):
                raise ExactCallError('LAB_COMPOSITION_DENIED')
        total = ceiling * (1 + int(continuous))
        if min(budget.turn_cap, budget.month_cap - budget.prior_cost) < total:
            raise ExactCallError('MOD_AGENT_COST_LIMIT')

        def guard():
            cancel.check(deadline)

        # A stale catalogue, a default router or an unknown extra charge cannot fund a report.
        guard()
        with self._refresh:
            key = read_openrouter_api_key()
            view = discover(lambda: key, scoped=True, guard=guard,
                            required_remaining_usd=total if proposing else ceiling)
            guard()
            row = next((r for r in view['models'] if r['id'] == request.requested_model), None)
            if (view['reason'] or view['authentication_status'] != 'AUTHENTICATION_VERIFIED'
                    or not row or row['kind'] != 'EXACT' or row['price_class'] != 'PAID'
                    or 'text' not in row['input_modalities'] or 'text' not in row['output_modalities']
                    or 'max_completion_tokens' not in row['supported_parameters']
                    or (proposing and 'response_format' not in row['supported_parameters'])):
                raise ExactCallError(view['reason'] or 'MOD_MODEL_UNAVAILABLE')
            prices = _agent_prices(row)
            rates = {k: Decimal(v) for k, v in prices.items()}
            for name, price in row['pricing_usd'].items():
                if name in rates or price == '0':
                    continue
                if name != 'input_cache_read' or price is None or Decimal(price) > rates['prompt']:
                    raise ExactCallError('MOD_AGENT_PRICE_UNKNOWN')
            reserve = (rates['prompt'] * request.max_input_tokens + rates['completion'] * request.max_output_tokens)
            if (not 0 < rates['prompt'] <= Decimal('0.0000004')
                    or not 0 < rates['completion'] <= Decimal('0.0000016')
                    or rates['request'] or reserve > ceiling):
                raise ExactCallError('MOD_AGENT_COST_LIMIT')
            receipt = None

            def before_send(body):
                nonlocal receipt
                guard()
                if receipt is not None or len(budget.model) != index or read_openrouter_api_key() != key:
                    raise ExactCallError('LAB_REPORT_CHANGED')
                receipt = ModelEntrypoint.wire(request, body)
                budget.reserve_model(reserve, receipt)
                guard()

            # The live provider is dedicated to this profile. Clear the entry even on STOP.
            self._catalog = {row['id']: row}
            try:
                result = self.generate_cpl(request, cancel, deadline, model_id=row['id'],
                                           prices=prices, before_send=before_send)
                if receipt is None or budget.model_state() != 'POST_INTENT':
                    raise ExactCallError('LAB_RESERVATION_REQUIRED')
                budget.settle_model(receipt, 'OBSERVED', cost=result.cost_usd, usage=result.usage)
                guard()
                return result
            except BaseException as error:
                if receipt is not None and budget.model_state() == 'POST_INTENT':
                    status = error.safe_metadata.get('http_status') if isinstance(error, ExactCallError) else None
                    rejected = (status in (400, 401, 403, 404, 405, 413, 415, 422, 429)
                                and error.code == f'PROVIDER_HTTP_{status}')
                    budget.settle_model(receipt, 'REJECTED' if rejected else 'UNKNOWN',
                                        reason=error.code if isinstance(error, ExactCallError) else 'MOD_OUTCOME_UNKNOWN')
                raise
            finally:
                self._catalog = {}

    @staticmethod
    def supports_agent(model):
        return ModelCapabilities.from_catalog('openrouter', model).supports_choice('auto')

    def generate_agent(self, request, turns, tools, cancel, deadline, *, final, observe, required=False, guard=None,
                       serial_tools=False, route_sha256=None, budget=None, forced_tool=None, native_public_read=False):
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import InvocationPhase, ModelEntrypoint

        model = (self.coding_route(request.requested_model, route_sha256) if route_sha256 is not None
                 else self._catalog.get(request.requested_model))
        if (model is None or tools and not self.supports_agent(model) or request.provider_connection_id != 'openrouter'
                or request.transport_scope != 'LIVE' or request.direct_chat
                or request.free_openrouter_route or request.response_schema_json):
            raise ExactCallError('MOD_AGENT_MODEL_UNAVAILABLE')
        deadline = min(deadline, time.monotonic() + request.timeout_seconds)
        cancel.check(deadline)
        if budget is not None:
            budget.proposal_sha256 = None
            budget.selected_call_sha256 = None
        phase = InvocationPhase.FINAL if final else InvocationPhase.AFTER_TOOL if turns else InvocationPhase.INITIAL
        choice = ('none' if final else 'required' if required else 'auto') if tools else None
        if forced_tool is not None:
            if budget is None or final:
                raise ExactCallError('MODEL_TOOL_GRANT_MISMATCH')
            choice = {'type': 'function', 'function': {'name': forced_tool}}
        if tools and not ModelCapabilities.from_catalog('openrouter', model).supports_choice(
                'function' if isinstance(choice, dict) else choice):
            raise ExactCallError('MODEL_TOOL_CHOICE_UNSUPPORTED')
        request = ModelEntrypoint.round(request, tools, choice, phase)
        if native_public_read and (budget is None or serial_tools or route_sha256 is not None
                                   or request.invocation.role is not InvocationRole.PRIMARY_AGENT
                                   or set(request.invocation.grant.names) - _PUBLIC_READ_WIRE_NAMES):
            raise ExactCallError('MODEL_TOOL_GRANT_MISMATCH')
        key = read_openrouter_api_key()
        payload = self._body(request, model)
        if serial_tools:
            payload['provider']['max_price'] = _routing_ceiling(model['pricing_usd'])
        prices = None
        if budget is not None:
            prices = _agent_prices(model)
            payload['provider']['max_price'] = _routing_ceiling(prices)
        observations = [turn.to_wire() for turn in turns]
        _attach_tools(payload, observations, tools, choice, model)
        self._bound_output(payload, request, model, tools, observations)
        body = json.dumps(payload, allow_nan=False, ensure_ascii=False).encode('utf-8')
        if len(body) > 32768:
            raise ExactCallError('INPUT_LIMIT_EXCEEDED')
        if key.encode() in body or contains_sensitive_material(body.decode()):
            raise ExactCallError('MOD_PROTECTED_VALUE')
        receipt = ModelEntrypoint.wire(request, body, observations=observations)
        if budget is not None:
            receipt['parallel_tool_calls'] = payload.get('parallel_tool_calls')
        options = {} if guard is None else {'before_send': guard}
        if budget is not None:
            output_bound = payload.get('max_completion_tokens', payload.get('max_tokens'))
            with localcontext(prec=70):
                ceiling = (Decimal(prices['prompt']) * request.max_input_tokens
                           + Decimal(prices['completion']) * output_bound + Decimal(prices['request']))

            def before_send():
                if guard is not None:
                    guard()
                budget.reserve_model(ceiling, receipt)

            options['before_send'] = before_send
        try:
            raw = _complete(body, key, request.max_response_bytes, cancel, deadline, **options)
            reply, finish, payload = _completion(raw, request)
            cost, metadata = _telemetry(payload, key)
            if budget is not None:
                route = payload.get('provider')
                if (budget.model and type(route) is str and 0 < len(route) <= 80
                        and all(c.isalnum() or c in ' ._-' for c in route)
                        and key not in route and not contains_sensitive_material(route)):
                    budget.model[-1]['observed_route'] = route
                budget.settle_model(receipt, 'OBSERVED', cost=cost, usage=metadata.get('usage'))
                if finish == 'tool_calls' or reply.get('tool_calls') or reply.get('function_call'):
                    encoded = json.dumps([reply.get('tool_calls'), reply.get('function_call')],
                                         default=str, sort_keys=True, ensure_ascii=True).encode()
                    budget.proposal_sha256 = hashlib.sha256(encoded).hexdigest()
            ModelEntrypoint.observe(request, receipt, usage=metadata.get('usage'), cost=cost)
            observe(metadata.get('request_id'), cost, metadata.get('usage'))
            if finish != 'tool_calls':
                if forced_tool is not None:
                    raise ExactCallError('MOD_AGENT_FORCED_TOOL_NOT_RETURNED')
                return _text(reply, finish, request, key), finish, None
            calls = reply.get('tool_calls')
            if serial_tools:
                if final:
                    raise ExactCallError('CODING_TOOL_CALL_AFTER_LIMIT')
                if reply.get('function_call'):
                    raise ExactCallError('CODING_LEGACY_FUNCTION_CALL')
                if type(calls) is not list or not calls:
                    raise ExactCallError('CODING_TOOL_CALL_LIST_REQUIRED')
                if len(calls) > 1:
                    raise ExactCallError('CODING_MULTIPLE_TOOL_CALLS')
            if (final or reply.get('function_call') or native_public_read and reply.get('function_call') is not None
                    or type(calls) is not list or not calls):
                raise ExactCallError('MOD_AGENT_TOOL_CALL_UNSUPPORTED')
            if len(calls) > 1 and (not native_public_read or forced_tool is not None or not tools):
                raise ExactCallError('MOD_AGENT_MULTIPLE_TOOL_CALLS' if budget is not None else
                                     'MOD_AGENT_TOOL_CALL_UNSUPPORTED')
            tool = (_select_public_read_call(calls, budget) if native_public_read else _tool_call(calls[0]))
            if tool.name not in request.invocation.grant.names:
                raise ExactCallError('MOD_AGENT_TOOL_DENIED')
            if any(key in value or contains_sensitive_material(value) for value in (tool.call_id, tool.arguments_json)):
                raise ExactCallError('MOD_PROTECTED_VALUE')
            return None, finish, tool
        except ExactCallError as error:
            if budget is not None and budget.model and budget.model[-1]['state'] == 'POST_INTENT':
                status = error.safe_metadata.get('http_status')
                rejected = status in (400, 401, 403, 404, 405, 413, 415, 422, 429)
                budget.settle_model(receipt, 'REJECTED' if rejected else 'UNKNOWN', reason=error.code)
            raise
        except WarrantError:
            # Preserve the Guardian denial for the owning turn boundary.
            raise
        except (ValueError, TypeError, RecursionError, ArithmeticError):
            if budget is not None and budget.model and budget.model[-1]['state'] == 'POST_INTENT':
                budget.settle_model(receipt, 'UNKNOWN', reason='INVALID_PROVIDER_RESPONSE')
            raise ExactCallError('INVALID_PROVIDER_RESPONSE') from None


def _attach_tools(payload, observations, tools, choice, model):
    """Use one native wire format for the agent and the owner-authorized route."""
    payload['messages'].extend(observations)
    if tools:
        payload.update(tools=tools, tool_choice=choice)
        if 'parallel_tool_calls' in model['supported_parameters']:
            payload['parallel_tool_calls'] = False


def _session_proposal(message, finish, protected):
    # A bad proposal is repairable, an unsafe proposal is terminal. Neither creates a READ.
    if message.get('blocked') or protected(json.dumps(message, ensure_ascii=False)):
        raise ExactCallError('MOD_PROTECTED_VALUE')
    calls = message.get('tool_calls')
    if not message.get('function_call'):
        if finish == 'stop' and not calls and type(message.get('content')) is str:
            return message['content'], None
        if finish == 'tool_calls' and type(calls) is list and len(calls) == 1:
            try:
                return None, _tool_call(calls[0])
            except (ValueError, TypeError, RecursionError, ExactCallError):
                pass
    return None, None


def _agent_prices(model):
    prices = model.get('pricing_usd', {})
    # Only bounded text and client tools enter this path. Unknown billing
    # rules, pricing overrides and extra reasoning fees require another route.
    try:
        regular = {key: Decimal(prices[key]) for key in ('prompt', 'completion')}
        regular['request'] = Decimal(prices.get('request', '0'))
        reasoning = Decimal(prices.get('internal_reasoning', '0'))
        if model.get('pricing_override_count', 0) != 0 or reasoning != 0 or any(
                not value.is_finite() or value < 0 for value in regular.values()):
            raise ValueError
    except (KeyError, ArithmeticError, TypeError, ValueError):
        raise ExactCallError('MOD_AGENT_PRICE_UNKNOWN') from None
    return {key: _format_usd(value) for key, value in regular.items()}


def _complete(body, key, limit, cancel, deadline, *, host=HOST, path='/api/v1/chat/completions',
              before_send=None, search=None):
    cancel.check(deadline)
    connection = (http.client.HTTPSConnection(host, timeout=max(.001, deadline - time.monotonic()),
                                              context=ssl.create_default_context())
                  if search is None else _SearchConnection(search, host, path, key, deadline, body))
    connection.response_class = _SettlementHTTPResponse
    connection.auto_open = 0
    watchdog = threading.Timer(max(.001, deadline - time.monotonic()), cancel.interrupt_transport)
    watchdog.daemon = True
    try:
        cancel.attach(connection)
        watchdog.start()
        connection.connect()
        transport = connection.sock
        cancel.track_socket(transport)

        def check():
            cancel.check(deadline)
            transport.settimeout(max(.001, deadline - time.monotonic()))

        check()
        if before_send is not None:
            before_send()
            check()
        connection.request('POST', path, body, {
            'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json',
            'Accept': 'application/json', 'Accept-Encoding': 'identity',
        })
        check()
        with connection.getresponse() as response:
            check()
            if response.status != 200:
                raise ExactCallError(f'PROVIDER_HTTP_{response.status}',
                                     safe_metadata=_error_metadata(response, check))
            return _read_paid_frame(response, limit, check)
    except TimeoutError:
        raise ExactCallError('TRANSPORT_TIMEOUT') from None
    except WarrantError:
        raise
    except (OSError, http.client.HTTPException, ValueError):
        code = 'TRANSPORT_TIMEOUT' if time.monotonic() >= deadline else 'TRANSPORT_ERROR'
        raise ExactCallError(code) from None
    finally:
        watchdog.cancel()
        if search is not None:
            watchdog.join()
        cancel.detach()
        connection.close()


def _error_metadata(response, check):
    """Bounded diagnostics. Preserve the HTTP status, never upstream free text."""
    metadata = {'provider': 'openrouter', 'http_status': response.status,
                'provider_error_code': f'PROVIDER_HTTP_{response.status}'}
    check()
    try:
        # One sentinel byte detects an oversized body. Existing transport
        # watchdog and socket deadline still apply to this optional read.
        raw = response.read(8193)
    except (OSError, http.client.HTTPException, ExactCallError, ValueError):
        raw = b''
    try:
        check()  # STOP/deadline is not swallowed by diagnostic parsing.
    except ExactCallError as error:
        raise ExactCallError(error.code, safe_metadata=metadata) from None
    try:
        error = _object(raw, 8192).get('error')
        if type(error) is dict:
            param = error.get('param')
            if type(param) is str:
                metadata['error_param'] = param
            code = error.get('code')
            if type(code) is int and 400 <= code <= 599:
                metadata['provider_error_code'] = f'PROVIDER_CODE_{code}'
    except (ValueError, TypeError, RecursionError, ArithmeticError, UnicodeError):
        pass
    return sanitize_diagnostics(metadata)


def _completion(raw, request):
    return _completion_payload(_object(raw, request.max_response_bytes), request)


def _completion_payload(payload, request):
    error = payload.get('error')
    choices = payload.get('choices')
    choice = choices[0] if type(choices) is list and len(choices) == 1 and type(choices[0]) is dict else {}
    if error is None:
        error = choice.get('error')
    if error is not None:
        code = error.get('code') if type(error) is dict else None
        param = error.get('param') if type(error) is dict else None
        metadata = {'provider': 'openrouter', 'http_status': 200}
        if type(code) is int and 400 <= code <= 599:
            metadata['provider_error_code'] = f'PROVIDER_CODE_{code}'
        if type(param) is str:
            metadata['error_param'] = param
        # This is an error object within HTTP 200, not a transport HTTP 400.
        raise ExactCallError('MOD_PROVIDER_ERROR', safe_metadata=metadata)
    if payload.get('model') != request.requested_model:
        raise ExactCallError('MODEL_IDENTITY_MISMATCH')
    message = choice.get('message')
    if type(message) is not dict or message.get('role') != 'assistant':
        raise ExactCallError('INCOMPLETE_COMPLETION')
    return message, choice.get('finish_reason'), payload


def _text(message, finish, request, key):
    if finish not in ('stop', 'length') or message.get('tool_calls') or message.get('function_call'):
        raise ExactCallError('INCOMPLETE_COMPLETION')
    content = message.get('content')
    if type(content) is not str or not content.strip() or len(content.encode()) > request.max_output_tokens * 16:
        raise ExactCallError('MOD_NO_TEXT_REPLY')
    if key in content or contains_sensitive_material(content):
        raise ExactCallError('MOD_SENSITIVE_RESPONSE')
    return content.strip()


def _telemetry(payload, key):
    telemetry = payload.get('usage')
    billed = telemetry.get('cost') if type(telemetry) is dict else None
    cost = None
    if type(billed) in (str, Decimal, int) and re.fullmatch(r'[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,2})?', str(billed)[:37]):
        amount = Decimal(billed)
        if amount.is_finite() and amount >= 0 and -30 <= amount.adjusted() <= 9:
            cost = _format_usd(amount)
    metadata = sanitize_diagnostics({'request_id': payload.get('id'), 'usage': telemetry})
    if key in str(metadata):
        metadata = {}
    return cost, metadata


def _decode_chat(raw, request, key):
    try:
        message, finish, payload = _completion(raw, request)
        content = _text(message, finish, request, key)
        cost, metadata = _telemetry(payload, key)
        return ProviderResult(content, 'openrouter', request.requested_model, request.requested_model,
                              'EXACT_MATCH', metadata.get('request_id'), metadata.get('usage'), finish,
                              'LIVE', cost_usd=cost)
    except (ValueError, TypeError, RecursionError, ArithmeticError):
        raise ExactCallError('INVALID_PROVIDER_RESPONSE') from None
