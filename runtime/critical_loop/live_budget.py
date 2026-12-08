"""One reviewed LIVE mission and its independent, zero-cost readback.

Local admission reserves a maximum. An owner review binds the separate
provider controls. A generation receipt must still be read independently.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import ssl
import threading
import time
from typing import ClassVar
from urllib.parse import urlencode

from providers.exact import ExactCallError, _SettlementHTTPResponse, _unique_object
from .policy import Limits
from .review import canonical_sha256


PROVIDER = 'openrouter'
UPSTREAM = 'liquid'
MODEL = 'liquid/lfm-3-1.7b:free'
BASE_URL = 'https://openrouter.ai/api/v1'
_GENERATION_ID = re.compile(r'gen-[0-9A-Za-z-]{1,124}')
_HASH = re.compile(r'[a-f0-9]{64}')
_CREDENTIAL_BINDING = re.compile(r'pbkdf2-sha256-v1:[a-f0-9]{64}')
_CREDENTIAL_DOMAIN = b'aioa.live-mission-credential.v1\x00'
_PROCESS_VERIFIER_KEY = secrets.token_bytes(32)
_READBACK_MAX_BYTES = 16_384
_READBACK_MAX_SECONDS = 8


def all_in_request_nano_usd(*, input_tokens, output_tokens, input_nano_per_million,
                            output_nano_per_million, fixed_nano, tax_bps, rounding_nano):
    """Round one reviewed quote upward. Output includes all reasoning tokens."""
    inputs = (input_tokens, output_tokens, input_nano_per_million, output_nano_per_million,
              fixed_nano, tax_bps, rounding_nano)
    if any(type(value) is not int or not 0 <= value <= 10**14 for value in inputs) or rounding_nano == 0:
        raise ExactCallError('LIVE_MISSION_INVALID_ALL_IN_QUOTE')
    base = input_tokens * input_nano_per_million + output_tokens * output_nano_per_million + fixed_nano * 1_000_000
    divisor = 1_000_000 * 10_000 * rounding_nano
    return ((base * (10_000 + tax_bps) + divisor - 1) // divisor) * rounding_nano


def _credential_bytes(credential):
    if (type(credential) is not str or not 1 <= len(credential) <= 4096
            or any(not 32 < ord(char) < 127 for char in credential)):
        raise ExactCallError('LIVE_MISSION_EXACT_PROVIDER_REQUIRED')
    return credential.encode('ascii')


def credential_binding(credential, owner_evidence_sha256):
    """Derive a review-scoped binding without persisting the provider key."""
    if type(owner_evidence_sha256) is not str or not _HASH.fullmatch(owner_evidence_sha256):
        raise ExactCallError('LIVE_MISSION_EXACT_PROVIDER_REQUIRED')
    # The evidence digest is a public, per-review salt. Domain separation
    # prevents the verifier from being reused by other credential protocols.
    salt = _CREDENTIAL_DOMAIN + bytes.fromhex(owner_evidence_sha256)
    value = hashlib.pbkdf2_hmac('sha256', _credential_bytes(credential), salt, 600_000, dklen=32)
    return 'pbkdf2-sha256-v1:' + value.hex()


@dataclass(frozen=True, kw_only=True)
class LiveMissionBudget:
    """Host-owned evidence for an exclusive, verified free-route enrollment."""

    owner_evidence_sha256: str
    credential_binding: str = field(repr=False)
    reviewed_utc: str
    expires_utc: str
    max_turns: int
    # The per-instance tag is process-only and is outside the serialized enrollment.
    _verified_credential: ClassVar[tuple[int, bytes] | None] = None

    def __post_init__(self):
        if (type(self.max_turns) is not int or not 1 <= self.max_turns <= 12
                or type(self.owner_evidence_sha256) is not str or not _HASH.fullmatch(self.owner_evidence_sha256)
                or self.owner_evidence_sha256 == '0' * 64
                or type(self.credential_binding) is not str or not _CREDENTIAL_BINDING.fullmatch(self.credential_binding)):
            raise ExactCallError('LIVE_MISSION_BILLING_EVIDENCE_REQUIRED')
        reviewed, expires = (self._timestamp(value) for value in (self.reviewed_utc, self.expires_utc))
        if not timedelta() < expires - reviewed <= timedelta(days=1):
            raise ExactCallError('LIVE_MISSION_BILLING_EVIDENCE_STALE')

    @staticmethod
    def _timestamp(value):
        if type(value) is not str or len(value) > 40:
            raise ExactCallError('LIVE_MISSION_BILLING_EVIDENCE_REQUIRED')
        try:
            timestamp = datetime.fromisoformat(value)
        except ValueError:
            raise ExactCallError('LIVE_MISSION_BILLING_EVIDENCE_REQUIRED') from None
        if timestamp.utcoffset() != timedelta():
            raise ExactCallError('LIVE_MISSION_BILLING_EVIDENCE_REQUIRED')
        return timestamp

    def require_current(self):
        now = datetime.now(timezone.utc)
        expires = self._timestamp(self.expires_utc)
        if not self._timestamp(self.reviewed_utc) <= now < expires:
            raise ExactCallError('LIVE_MISSION_BILLING_EVIDENCE_STALE')
        return time.monotonic() + (expires - now).total_seconds()

    def require_manager(self, manager):
        from providers.config import ProviderManager
        from providers.openai_compatible import OpenAICompatibleProvider

        self.require_current()
        if (type(manager) is not ProviderManager or not manager.free_openrouter
                or manager.fixture_base_url is not None
                or manager._exact_identity != (PROVIDER, MODEL, BASE_URL)
                or type(manager._exact_adapter) is not OpenAICompatibleProvider):
            raise ExactCallError('LIVE_MISSION_EXACT_PROVIDER_REQUIRED')
        adapter = manager._exact_adapter
        if (adapter.provider, adapter.model, adapter.base_url) != (PROVIDER, MODEL, BASE_URL):
            raise ExactCallError('LIVE_MISSION_EXACT_PROVIDER_REQUIRED')
        credential = adapter.api_key
        tag = hmac.digest(_PROCESS_VERIFIER_KEY, _credential_bytes(credential), 'sha256')
        pid = os.getpid()
        verified = self._verified_credential
        if verified is None or verified[0] != pid:
            expected = credential_binding(credential, self.owner_evidence_sha256)
            if not hmac.compare_digest(self.credential_binding, expected):
                raise ExactCallError('LIVE_MISSION_EXACT_PROVIDER_REQUIRED')
            # Store only a process-keyed tag. A new review or a fork verifies the KDF again.
            object.__setattr__(self, '_verified_credential', (pid, tag))
        elif not hmac.compare_digest(verified[1], tag):
            raise ExactCallError('LIVE_MISSION_EXACT_PROVIDER_REQUIRED')
        return credential

    def quote(self, *, limits, turns):
        self.require_current()
        if type(limits) is not Limits or type(turns) is not int or turns != self.max_turns:
            raise ExactCallError('LIVE_MISSION_RESERVATION_MISMATCH')
        limits = Limits.from_dict(limits.to_dict())
        outputs = (limits.draft_tokens, limits.critic_tokens, limits.critic_tokens,
                   limits.critic_tokens, limits.revision_tokens)
        per_call = [all_in_request_nano_usd(input_tokens=limits.input_tokens, output_tokens=output,
                    input_nano_per_million=0, output_nano_per_million=0, fixed_nano=0,
                    tax_bps=0, rounding_nano=1) for output in outputs]
        projection = {'provider_connection_id': PROVIDER, 'requested_model': MODEL,
                      'upstream': UPSTREAM, 'endpoint': BASE_URL + '/chat/completions',
                      'owner_evidence_sha256': self.owner_evidence_sha256, 'expires_utc': self.expires_utc,
                      'max_turns': turns, 'max_calls': turns * len(outputs),
                      'input_units_per_call': limits.input_tokens, 'output_tokens_by_stage': list(outputs),
                      'max_total_input_units': turns * len(outputs) * limits.input_tokens,
                      'max_total_output_tokens': turns * sum(outputs), 'request_cost_nano_usd_by_stage': per_call,
                      'reserved_nano_usd': turns * sum(per_call), 'upper_bound_usd': '0',
                      'billing_basis': 'OWNER_VERIFIED_ZERO_ALL_IN_REQUIRED'}
        projection['budget_sha256'] = canonical_sha256([projection, self.credential_binding, self.reviewed_utc])
        return projection


def _zero_number(value):
    return (type(value) in (int, Decimal) and value == 0)


def _readback_evidence(raw, request, result):
    try:
        body = json.loads(raw, parse_float=Decimal, object_pairs_hook=_unique_object)
        if not isinstance(body, dict) or set(body) != {'data'} or not isinstance(body['data'], dict):
            raise ValueError()
        data = body['data']
        lookup_id = data['id']
        reasoning = data['native_tokens_reasoning']
        native_input, native_output = data['native_tokens_prompt'], data['native_tokens_completion']
        upstream_cost = data['upstream_inference_cost']
        if (lookup_id != result.request_id or data['model'] != request.requested_model
                or data['api_type'] != 'completions'
                or type(data['provider_name']) is not str or data['provider_name'].lower() != UPSTREAM
                or data['is_byok'] is not False or data['cancelled'] is not False or data['streamed'] is not False
                or data['finish_reason'] != 'stop' or data.get('preset_id') is not None
                or data.get('router') not in (None, '')
                or not _zero_number(data['total_cost']) or not _zero_number(data['usage'])
                or (upstream_cost is not None and not _zero_number(upstream_cost))
                or any(type(data.get(name, 0)) is not int or data.get(name, 0) != 0
                       for name in ('num_fetches', 'num_search_results', 'num_media_prompt', 'num_media_completion',
                                    'num_input_audio_prompt', 'native_tokens_completion_images'))
                or any(type(number) is not int or number < 0 for number in (reasoning, native_input, native_output))
                or native_input > request.max_input_tokens or native_output + reasoning > request.max_output_tokens
                or type(data['tokens_prompt']) is not int or type(data['tokens_completion']) is not int
                or data['tokens_prompt'] != result.usage['prompt_tokens']
                or data['tokens_completion'] != result.usage['completion_tokens']):
            raise ValueError()
    except (ValueError, KeyError, TypeError, RecursionError, ArithmeticError):
        raise ExactCallError('CPL_LIVE_SETTLEMENT_HELD') from None
    return {'request_id': lookup_id, 'model': request.requested_model, 'upstream': UPSTREAM,
            'cost_usd': '0', 'upstream_cost_usd': None if upstream_cost is None else '0',
            'usage': dict(result.usage), 'native_prompt_tokens': native_input,
            'native_output_tokens': native_output, 'native_reasoning_tokens': reasoning,
            'provider_record_sha256': hashlib.sha256(raw).hexdigest()}


def read_openrouter_settlement(manager, budget, request, result, cancel, deadline):
    """One HTTPS GET to the pinned original provider identity. Never retries."""
    if (type(result.request_id) is not str or not _GENERATION_ID.fullmatch(result.request_id)
            or result.cost_usd != '0' or request.provider_connection_id != PROVIDER
            or request.requested_model != MODEL or request.transport_scope != 'LIVE'):
        raise ExactCallError('CPL_LIVE_SETTLEMENT_HELD')
    api_key = budget.require_manager(manager)
    deadline = min(deadline, time.monotonic() + _READBACK_MAX_SECONDS)
    cancel.check(deadline)
    connection = http.client.HTTPSConnection('openrouter.ai', timeout=max(.001, deadline - time.monotonic()),
                                             context=ssl.create_default_context())
    connection.response_class = _SettlementHTTPResponse
    connection.auto_open = 0
    cancel.attach(connection)
    timer = threading.Timer(max(.001, deadline - time.monotonic()), cancel.interrupt_transport)
    timer.daemon = True
    timer.start()
    try:
        connection.connect()
        cancel.track_socket(connection.sock)
        cancel.check(deadline)
        connection.request('GET', '/api/v1/generation?' + urlencode({'id': result.request_id}),
                           headers={'Authorization': 'Bearer ' + api_key, 'Accept': 'application/json'})
        reply = connection.getresponse()
        if reply.status != 200:
            raise ExactCallError('CPL_LIVE_SETTLEMENT_HELD')
        length = reply.getheader('Content-Length')
        transfer = reply.getheader('Transfer-Encoding')
        if (reply.chunked and (transfer is None or transfer.lower() != 'chunked' or length is not None)
                or not reply.chunked and (transfer is not None or length is None or not length.isascii()
                                          or not length.isdigit() or len(length) > 5
                                          or int(length) > _READBACK_MAX_BYTES)):
            raise ExactCallError('CPL_LIVE_SETTLEMENT_HELD')
        raw = reply.read(_READBACK_MAX_BYTES + 1)
        cancel.check(deadline)
        if (not raw or len(raw) > _READBACK_MAX_BYTES
                or (not reply.trailers_complete if reply.chunked else len(raw) != int(length))):
            raise ExactCallError('CPL_LIVE_SETTLEMENT_HELD')
        return _readback_evidence(raw, request, result)
    except (OSError, http.client.HTTPException, ExactCallError):
        raise ExactCallError('CPL_LIVE_SETTLEMENT_HELD') from None
    finally:
        timer.cancel()
        cancel.detach()
        connection.close()
