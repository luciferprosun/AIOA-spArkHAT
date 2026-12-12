"""One private, synthetic Nosana qualification turn through the Modular profile."""
import hashlib
import http.client
from dataclasses import replace
from pathlib import Path
import re
import sqlite3
import time
from decimal import Decimal

from runtime.secret_redaction import contains_sensitive_material

from .config import _read_provider_store
from .exact import ExactCallError, NOSANA_MODEL_ID, ProviderResult, sanitize_diagnostics
from .live_gate import (LiveCallBlocked, LiveCallGate, LiveCallPermit, PermitUsageLedger,
                        RepositorySourceStateReader, require_transport_authorization)
from .modular_openrouter import _complete, _completion_payload, _text
from .paid_openrouter import _object

HOST = 'inference.nosana.com'
ACCOUNT_HOST = 'api.nosana.com'
CHAT_PATH = '/v1/chat/completions'
MODEL = 'nosana/' + NOSANA_MODEL_ID  # Selector identity includes the provider.
PHASE = 'AGENT-08-NOSANA-DIRECT-CHAT'
PROMPT = 'Reply with the single word Juniper.'
PRICES = {'prompt': '0.000000200', 'completion': '0.000002000'}
MAX_INPUT = 256
MAX_OUTPUT = 256
TIMEOUT = 20
RESPONSE_BYTES = 16384
MAX_ESTIMATE = MAX_INPUT * Decimal(PRICES['prompt']) + MAX_OUTPUT * Decimal(PRICES['completion'])


def read_key():
    key = _read_provider_store(Path.home(), ('.config', 'sparkhat', 'secrets', 'nosana.key'), 'NOSANA').strip()
    if not re.fullmatch(r'nos_[a-zA-Z0-9._-]{16,160}', key):
        raise ExactCallError('NOSANA_CREDENTIAL_FORMAT_INVALID')
    return key


def read_json(host, path, key, *, deadline):
    """Bounded GET to a fixed Nosana origin, with no redirects or response logging."""
    if host not in (HOST, ACCOUNT_HOST):
        raise ExactCallError('NOSANA_READBACK_DESTINATION_DENIED')
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ExactCallError('TRANSPORT_TIMEOUT')
    connection = http.client.HTTPSConnection(host, timeout=min(remaining, 7))
    try:
        connection.request('GET', path, headers={'Authorization': 'Bearer ' + key, 'Accept': 'application/json'})
        with connection.getresponse() as response:
            if response.status != 200:
                raise ExactCallError(f'NOSANA_READBACK_HTTP_{response.status}')
            return _object(response.read(RESPONSE_BYTES + 1), RESPONSE_BYTES)
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        raise ExactCallError('NOSANA_READBACK_UNAVAILABLE') from None
    finally:
        connection.close()


def check_tariff_and_balance(key, deadline):
    catalog = read_json(HOST, '/v1/models', key, deadline=deadline)
    balance = read_json(ACCOUNT_HOST, '/credits/balance', key, deadline=deadline)
    transactions = read_json(ACCOUNT_HOST, '/credits/transactions?limit=20&offset=0', key, deadline=deadline)
    try:
        models = [row for row in catalog['data'] if row['id'] == NOSANA_MODEL_ID]
        model, = models
        if (model['available'] is not True or model['pricing'] != PRICES
                or model['context_length'] < MAX_INPUT + MAX_OUTPUT
                or model['max_output_tokens'] < MAX_OUTPUT):
            raise ValueError()
        assigned, reserved, settled = (balance[field] for field in
                                       ('assignedCredits', 'reservedCredits', 'settledCredits'))
        rows = transactions['transactions']
        if (type(rows) is not list or transactions['total'] != len(rows)
                or any(type(value) not in (int, Decimal) or not 0 <= value < 10**9
                       for value in (assigned, reserved, settled))):
            raise ValueError()
        purchased = sum(row['amountUsd'] for row in rows if row['type'] == 'purchase')
        # Count only the observed prior purchase. All exposed balance is
        # charged against that amount for this admission calculation.
        if min(Decimal(assigned), Decimal(purchased)) - reserved - settled < MAX_ESTIMATE:
            raise ValueError()
    except (KeyError, TypeError, ValueError, ArithmeticError):
        raise ExactCallError('NOSANA_TARIFF_OR_FUNDING_HELD') from None


class ModularNosana:
    requested_model = NOSANA_MODEL_ID
    max_response_bytes = RESPONSE_BYTES
    max_output_tokens = MAX_OUTPUT

    def __init__(self, state):
        self.state = state

    def _gate(self):
        try:
            raw = _read_provider_store(self.state.parent, (self.state.name, 'nosana-live-permit.json'),
                                       'NOSANA_PERMIT')
            permit = LiveCallPermit.from_json_bytes(raw)
            if (permit.phase != PHASE or permit.transport_scope != 'LIVE'
                    or permit.provider_id != 'nosana' or permit.model_id != NOSANA_MODEL_ID):
                raise ValueError()
            reader = RepositorySourceStateReader()
            gate = LiveCallGate(permit, source_reader=reader,
                                usage_ledger=PermitUsageLedger(self.state / 'nosana-permit-usage.sqlite3'),
                                clock=lambda: int(time.time()))
            gate.require('nosana', NOSANA_MODEL_ID, 'LIVE')
            return gate
        except ExactCallError as error:
            if error.code == 'NOSANA_PERMIT_STORE_MISSING':
                raise ExactCallError('NOSANA_LIVE_QUALIFICATION_REQUIRED') from None
            raise
        except LiveCallBlocked as error:
            raise ExactCallError('NOSANA_' + error.reason) from None
        except (OSError, ValueError, sqlite3.Error):
            raise ExactCallError('NOSANA_PERMIT_INVALID') from None

    @staticmethod
    def _prepare(prompt):
        from runtime.mission.agent_identity import InvocationRole
        from runtime.mission.model_entrypoint import ModelEntrypoint

        try:
            return ModelEntrypoint.prepare_json({
                'model': NOSANA_MODEL_ID, 'messages': [{'role': 'user', 'content': prompt}],
                'max_tokens': MAX_OUTPUT, 'stream': False,
            }, provider='nosana', role=InvocationRole.TRANSPORT_QUALIFICATION, transport_scope='LIVE',
                output_limit=MAX_OUTPUT, input_limit=MAX_INPUT, response_limit=RESPONSE_BYTES,
                timeout=TIMEOUT)
        except ExactCallError as error:
            if error.code == 'INPUT_LIMIT_EXCEEDED':
                raise ExactCallError('NOSANA_AGENT_CONTEXT_UNQUALIFIED') from None
            raise

    def catalog(self):
        try:
            self._gate()
            self._prepare(PROMPT)
        except ExactCallError as error:
            return None, {'state': 'HELD', 'reason': error.code}
        return {
            'id': MODEL, 'name': 'Nosana · Qwen 3.8 27B qualification', 'price_class': 'PAID',
            'pricing_usd': PRICES, 'provider': 'nosana', 'agent_supported': False,
        }, {'state': 'QUALIFICATION_READY', 'reason': None}

    def generate(self, prompt, cancel):
        if prompt != PROMPT:
            raise ExactCallError('NOSANA_SYNTHETIC_PROMPT_REQUIRED')
        deadline = time.monotonic() + TIMEOUT
        cancel.check(deadline)
        gate = self._gate()
        prepared = self._prepare(prompt)
        body = prepared.canonical_body
        prepared.validate(body)
        key = read_key()
        check_tariff_and_balance(key, deadline)
        if key.encode() in body or contains_sensitive_material(body.decode()):
            raise ExactCallError('MOD_PROTECTED_VALUE')

        def before_send():
            try:
                binding = dict(transport=self, payload=body, timeout=TIMEOUT, max_bytes=RESPONSE_BYTES)
                authorization = gate.authorize('nosana', NOSANA_MODEL_ID, 'LIVE', **binding)
                require_transport_authorization(authorization, 'LIVE', provider_id='nosana',
                                                model_id=NOSANA_MODEL_ID, **binding)
            except LiveCallBlocked as error:
                raise ExactCallError('NOSANA_' + error.reason) from None

        started = time.monotonic()
        raw = _complete(body, key, RESPONSE_BYTES, cancel, deadline, host=HOST, path=CHAT_PATH,
                        before_send=before_send)
        latency = round((time.monotonic() - started) * 1000)
        return replace(self._decode(raw, key), latency_ms=latency)

    def _decode(self, raw, key):
        metadata = {}
        try:
            payload = _object(raw, self.max_response_bytes)
            identifier = payload.get('id')
            metadata = sanitize_diagnostics({'request_id': identifier})
            if key in str(metadata):
                metadata = {}
            message, finish, _ = _completion_payload(payload, self)
            usage = payload.get('usage')
            prompt, output, total = (usage[field] for field in
                                      ('prompt_tokens', 'completion_tokens', 'total_tokens'))
            if (not metadata.get('request_id') or finish != 'stop'
                    or any(type(value) is not int for value in (prompt, output, total))
                    or not 0 < prompt <= MAX_INPUT or not 0 < output <= MAX_OUTPUT or total != prompt + output):
                raise ValueError()
            content = _text(message, finish, self, key)
            if content.lower().strip(' .') != 'juniper':
                raise ValueError()
            units = {'prompt_tokens': prompt, 'completion_tokens': output, 'total_tokens': total}
            return ProviderResult(content, 'nosana', NOSANA_MODEL_ID, NOSANA_MODEL_ID, 'EXACT_MATCH',
                                  metadata['request_id'], units, finish, 'LIVE')
        except (ExactCallError, KeyError, TypeError, ValueError, RecursionError):
            # Keep the original identifier for owner reconciliation even if the answer is inadmissible.
            request_id = metadata.get('request_id')
            safe = {'request_id': request_id} if request_id else {}
            raise ExactCallError('NOSANA_COMPLETION_RECEIPT_REQUIRED', safe_metadata=safe) from None


def original_usage(key, generation_sha256, deadline):
    """Look up the original completion only. An unmatched row is unresolved."""
    if not re.fullmatch(r'[0-9a-f]{64}', generation_sha256):
        raise ExactCallError('NOSANA_RECEIPT_ID_REQUIRED')
    result = read_json(ACCOUNT_HOST, '/credits/llm/usage?limit=20', key, deadline=deadline)
    for row in result.get('usage', []):
        identifier = row.get('requestId')
        if type(identifier) is str and hashlib.sha256(identifier.encode()).hexdigest() == generation_sha256:
            return {field: row.get(field) for field in (
                'model', 'promptTokens', 'completionTokens', 'costNano', 'unmetered', 'estimated',
                'streamed', 'status', 'createdAt')}
    return None
