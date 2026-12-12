"""Offline quote and reservation data for an exact direct or five-stage CPL turn.

Core owns the durable state and the dispatch decision. These functions prepare
and compare data without obtaining a credential, mutating a ledger or sending it.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import math
import re

from runtime.mission.direct_chat import DirectChatTurn
from runtime.mission.governor_contracts import MAX_AMOUNT, ReservationRequest
from runtime.providers.nvidia import ProviderRequest
from runtime.secret_redaction import contains_sensitive_material

from providers.exact import CancellationToken, ExactCallError, ExactRequest
from providers.live_gate import transport_request_digest
from providers.messages import ChatMessage
from providers.openrouter_catalog import (PAID_QUESTION_ENDPOINTS_PATH, PAID_QUESTION_MODEL,
                                          PAID_QUESTION_UPSTREAM)
from providers.paid_openrouter import (BASE_URL, COMPLETIONS_URL, READBACK_TIMEOUT_SECONDS, PaidCompletion,
                                       PaidHTTPCall, PaidReadback, decode_paid_completion,
                                       original_generation_readback, paid_request_body, verify_generation_readback)

from .evidence import valid_run_id
from .live_budget import LiveMissionBudget, all_in_request_nano_usd
from .policy import DIRECT_CHAT_CONTRACT, DIRECT_CHAT_STAGE, DirectChatLimits, Limits
from .review import OBSERVER_RESPONSE_JSON_SCHEMA, SUPPORTED_ROLES, canonical_json, canonical_sha256
from .service import SEQUENCE


# Evidence topics required for this wire contract. A matching tuple is data
# for review. Only the owning Core can authenticate the underlying evidence.
REQUIRED_ENFORCEMENT = (
    'provider.only-pins-alibaba',
    'provider.allow_fallbacks-false-and-require_parameters-true',
    'provider.max_price-prompt-and-completion-usd-per-million',
    'provider.max_price-request-usd-per-call',
    'max_tokens-bounds-visible-and-reasoning',
    'temperature-single-choice-nonstreaming-and-strict-json-schema',
    'text-only-no-presets-plugins-tools-or-byok',
    'cache-and-extra-fees-tax-and-rounding-bounded',
    'generation-readback-complete-billed-cost-usage-and-effects',
    'exclusive-credential-budget-and-reset-bound',
)
_ROUTE = ('openrouter', PAID_QUESTION_MODEL, PAID_QUESTION_UPSTREAM, COMPLETIONS_URL)
_HASH = re.compile(r'[a-f0-9]{64}')
_AMOUNT = re.compile(r'[0-9]{1,10}(?:\.[0-9]{1,30})?')
_RATE_FIELDS = ('prompt', 'completion', 'input_cache_read', 'input_cache_write')
_RESERVATION_FIELDS = {item.name for item in fields(ReservationRequest)}
_LEDGER_FIELDS = _RESERVATION_FIELDS | {'binding_digest', 'epoch', 'state', 'evidence_digest', 'no_dispatch_proof'}


@dataclass(frozen=True, slots=True, kw_only=True)
class PaidChatBinding:
    source_sha256: str
    session_sha256: str
    plan_sha256: str
    credential_sha256: str


@dataclass(frozen=True, slots=True, kw_only=True)
class PaidBillingReview:
    binding: PaidChatBinding
    route_sha256: str
    owner_evidence_sha256: str
    budget_evidence_sha256: str
    reviewed_utc: str
    expires_utc: str
    budget_expires_utc: str
    available_nano_usd: int
    request_nano_usd: int
    extra_nano_usd: int
    tax_bps: int
    rounding_nano_usd: int
    enforced: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PaidTurnQuote:
    review: PaidBillingReview
    run_id: str
    limits: Limits | DirectChatLimits
    epoch: int
    expires_utc: str
    max_price_nano: tuple[int, int, int]
    input_nano_per_million: int
    request_nano_usd_by_stage: tuple[int, ...]

    @property
    def reserved_nano_usd(self):
        return sum(self.request_nano_usd_by_stage)

    @property
    def sequence(self):
        return (DIRECT_CHAT_STAGE,) if type(self.limits) is DirectChatLimits else SEQUENCE

    @property
    def digest(self):
        profile = 'paid-openrouter-direct-v1' if type(self.limits) is DirectChatLimits else 'paid-openrouter-cpl-v1'
        return canonical_sha256([profile, _ROUTE, asdict(self)])


def _is_digest(value):
    return type(value) is str and _HASH.fullmatch(value) is not None and value != '0' * 64


def _require_review(review, binding, plan, route, now):
    if (type(review) is not PaidBillingReview or type(binding) is not PaidChatBinding
            or type(review.binding) is not PaidChatBinding or review.binding != binding
            or not all(_is_digest(value) for value in (
                *asdict(binding).values(), review.route_sha256, review.owner_evidence_sha256,
                review.budget_evidence_sha256))):
        raise ExactCallError('PAID_REVIEW_BINDING_CHANGED')
    try:
        unchanged = (type(plan) is dict and type(route) is dict and binding.plan_sha256 == canonical_sha256(plan)
                     and review.route_sha256 == canonical_sha256(route))
    except (ValueError, TypeError, RecursionError):
        unchanged = False
    if not unchanged:
        raise ExactCallError('PAID_REVIEW_BINDING_CHANGED')
    if type(review.enforced) is not tuple or review.enforced != REQUIRED_ENFORCEMENT:
        raise ExactCallError('PAID_PARAMETER_SUPPORT_HELD')
    observed, reviewed, expires, budget_expires, plan_expires = map(LiveMissionBudget._timestamp, (
        route.get('retrieved_at'), review.reviewed_utc, review.expires_utc, review.budget_expires_utc,
        plan.get('expires_utc'),
    ))
    if not timedelta() < expires - reviewed <= timedelta(days=1) or not observed <= reviewed <= now:
        raise ExactCallError('PAID_REVIEW_EXPIRED')
    if (type(review.available_nano_usd) is not int or not 1 <= review.available_nano_usd <= MAX_AMOUNT
            or now >= budget_expires):
        raise ExactCallError('PAID_BUDGET_HELD')
    expiry = min(expires, budget_expires, plan_expires)
    return observed + timedelta(days=1) if expiry - observed > timedelta(days=1) else expiry


def _plan_limits(plan, route, binding):
    if plan.get('contract_version') == DIRECT_CHAT_CONTRACT:
        turn = DirectChatTurn.from_plan(plan)
        if (turn.scope != 'LIVE' or turn.binding.model != PAID_QUESTION_MODEL
                or turn.session_sha256 != binding.session_sha256
                or turn.binding.catalog_retrieved_at != route.get('retrieved_at')
                or turn.binding.route_sha256 != canonical_sha256(route)):
            raise ExactCallError('PAID_PLAN_BINDING_CHANGED')
        return DirectChatLimits(**plan['limits'])
    if (plan.get('scope') != 'LIVE' or plan.get('provider_connection_id') != _ROUTE[0]
            or plan.get('models') != [PAID_QUESTION_MODEL] * 4 or plan.get('upstream') != PAID_QUESTION_UPSTREAM
            or plan.get('endpoint') != COMPLETIONS_URL or plan.get('sequence') != list(SEQUENCE)
            or plan.get('roles') != list(SUPPORTED_ROLES) or plan.get('expected_generation_requests') != len(SEQUENCE)
            or {'coding_candidate', 'read_turn', 'live_mission', 'prior_provider_outcome', 'direct_chat'}.intersection(plan)):
        raise ExactCallError('PAID_PLAN_BINDING_CHANGED')
    values = plan.get('limits')
    if type(values) is not dict or values.keys() != Limits.__dataclass_fields__.keys():
        raise ExactCallError('PAID_PLAN_BINDING_CHANGED')
    limits = Limits.from_dict(values)
    if (max(limits.draft_tokens, limits.critic_tokens, limits.revision_tokens) > 512
            or limits.input_tokens > 16384 or type(limits.request_timeout_seconds) is not int
            or limits.request_timeout_seconds > 20 or limits.run_deadline_seconds > 110):
        raise ExactCallError('PAID_PLAN_BINDING_CHANGED')
    return limits


def _output_limits(limits):
    if type(limits) is DirectChatLimits:
        return (limits.output_tokens,)
    return (limits.draft_tokens, *([limits.critic_tokens] * 3), limits.revision_tokens)


def _ceil_nano(amount, scale):
    if type(amount) is not str or len(amount) > 41 or not _AMOUNT.fullmatch(amount):
        raise ExactCallError('PAID_BILLING_TERMS_HELD')
    numerator, denominator = Decimal(amount).as_integer_ratio()
    return (numerator * 10**scale + denominator - 1) // denominator


def _all_in(review, input_tokens, output_tokens, input_rate, output_rate):
    return all_in_request_nano_usd(
        input_tokens=input_tokens, output_tokens=output_tokens, input_nano_per_million=input_rate,
        output_nano_per_million=output_rate, fixed_nano=review.request_nano_usd + review.extra_nano_usd,
        tax_bps=review.tax_bps, rounding_nano=review.rounding_nano_usd)


def _route_prices(route, review, limits, max_output):
    if (route.get('status') != 'TARIFF_OBSERVED' or route.get('model') != PAID_QUESTION_MODEL
            or route.get('upstream') != PAID_QUESTION_UPSTREAM or route.get('endpoint') != COMPLETIONS_URL
            or route.get('source') != BASE_URL.removesuffix('/api/v1') + PAID_QUESTION_ENDPOINTS_PATH
            or type(route.get('max_completion_tokens')) is not int or route['max_completion_tokens'] < max_output
            or type(route.get('context_length')) is not int or route['context_length'] < limits.input_tokens + max_output):
        raise ExactCallError('PAID_ROUTE_HELD')
    prices = route.get('pricing_usd')
    if (type(prices) is not dict or not set(_RATE_FIELDS) <= prices.keys()
            or any(value != '0' for key, value in prices.items() if key not in (*_RATE_FIELDS, 'request', 'discount'))
            or ('discount' in prices and _ceil_nano(prices['discount'], 9) > 10**9)):
        raise ExactCallError('PAID_BILLING_TERMS_HELD')
    prompt, output, cache_read, cache_write = (_ceil_nano(prices[name], 15) for name in _RATE_FIELDS)
    if (prompt == 0 or output == 0 or type(review.request_nano_usd) is not int
            or review.request_nano_usd < _ceil_nano(prices.get('request', '0'), 9)
            or type(review.extra_nano_usd) is not int or review.extra_nano_usd < 0):
        raise ExactCallError('PAID_BILLING_TERMS_HELD')
    # Charge all input at the sum of the possible rates. This also covers
    # a cache surcharge that can be charged alongside the normal input rate.
    return prompt, output, prompt + cache_read + cache_write


def _history(history):
    if (type(history) is not dict or history.get('schema') != 'aioa-dual-governor-v1'
            or history.get('global_scope') != 'SINGLE_OWNER_CORE_NAMESPACE' or history.get('kill') is not False
            or type(history.get('epoch')) is not int or not 1 <= history['epoch'] <= MAX_AMOUNT
            or type(history.get('reservations')) is not dict):
        raise ExactCallError('PAID_PROVIDER_HISTORY_HELD')
    entries = history['reservations']
    exposure = 0
    try:
        for key, row in entries.items():
            if (type(row) is not dict or row.keys() != _LEDGER_FIELDS or row['request_id'] != key
                    or row['state'] not in ('COMMITTED', 'RELEASED')):
                raise ValueError()
            reservation = ReservationRequest(**{name: row[name] for name in _RESERVATION_FIELDS})
            if row['binding_digest'] != canonical_sha256(asdict(reservation)):
                raise ValueError()
            if row['state'] == 'COMMITTED':
                if not _is_digest(row['evidence_digest']) or row['no_dispatch_proof'] is not None:
                    raise ValueError()
                exposure += reservation.money_nano
            else:
                proof = row['no_dispatch_proof']
                if (type(proof) is not dict or proof.get('kind') != 'DURABLE_NO_DISPATCH_MARKER'
                        or proof.get('request_digest') != reservation.request_digest or row['evidence_digest'] is not None):
                    raise ValueError()
        reported = history['exposure']['global']['money_nano']
        if type(reported) is not int or exposure != reported:
            raise ValueError()
    except (TypeError, ValueError, KeyError):
        raise ExactCallError('PAID_PROVIDER_HISTORY_HELD') from None
    return entries, exposure


def _quote(plan, route, review, binding, history, now, stages):
    if type(now) is not datetime or now.utcoffset() != timedelta():
        raise ExactCallError('PAID_REVIEW_EXPIRED')
    expiry = _require_review(review, binding, plan, route, now)
    limits = _plan_limits(plan, route, binding)
    window = limits.run_deadline_seconds if stages == 0 else limits.request_timeout_seconds + READBACK_TIMEOUT_SECONDS
    if expiry - now < timedelta(seconds=window):
        raise ExactCallError('PAID_REVIEW_EXPIRED')
    run_id = valid_run_id(plan.get('run_id'))
    outputs = _output_limits(limits)
    prompt, output, all_input = _route_prices(route, review, limits, max(outputs))
    costs = tuple(_all_in(review, limits.input_tokens, limit, all_input, output) for limit in outputs)
    entries, exposure = _history(history)
    if exposure + sum(costs[stages:]) > review.available_nano_usd:
        raise ExactCallError('PAID_BUDGET_HELD')
    return PaidTurnQuote(review, run_id, limits, history['epoch'], expiry.isoformat(),
                         (prompt, output, review.request_nano_usd), all_input, costs), entries


def quote_paid_turn(*, plan, route, review, binding, history, now=None):
    """Compute an all-in ceiling from already-reviewed data and existing Core exposure."""
    quote, entries = _quote(plan, route, review, binding, history,
                            datetime.now(timezone.utc) if now is None else now, 0)
    if any(entry['task_id'] == quote.run_id for entry in entries.values()):
        raise ExactCallError('PAID_PROVIDER_HISTORY_HELD')
    return quote


@dataclass(frozen=True, slots=True)
class PaidSettlement:
    quote_sha256: str
    stage: str
    reservation_id: str
    request_digest: str
    generation_id: str
    completion_sha256: str
    readback: PaidReadback

    @property
    def digest(self):
        return canonical_sha256(asdict(self))

    @property
    def cost_usd(self):
        return self.readback.cost_usd

    @property
    def reasoning_tokens(self):
        return self.readback.reasoning_tokens


def _require_prefix(quote, entries, prior):
    task = {key: row for key, row in entries.items() if row['task_id'] == quote.run_id}
    if set(task) != {f'{quote.run_id}:{stage}' for stage in quote.sequence[:len(prior)]}:
        raise ExactCallError('PAID_PROVIDER_HISTORY_HELD')
    seen = set()
    for stage, settlement in zip(quote.sequence, prior):
        key = f'{quote.run_id}:{stage}'
        row = task[key]
        if (type(settlement) is not PaidSettlement or settlement.quote_sha256 != quote.digest
                or settlement.stage != stage or settlement.reservation_id != key or row['state'] != 'COMMITTED'
                or settlement.request_digest != row['request_digest'] or settlement.digest != row['evidence_digest']
                or row['epoch'] != quote.epoch or settlement.generation_id in seen):
            raise ExactCallError('PAID_PROVIDER_HISTORY_HELD')
        seen.add(settlement.generation_id)


@dataclass(frozen=True, slots=True, repr=False)
class PaidStageCall:
    quote: PaidTurnQuote
    stage: str
    exact: ExactRequest
    previous_generation_ids: tuple[str, ...]
    authorization_sha256: str | None = None
    request: ProviderRequest = field(init=False)
    reservation: ReservationRequest = field(init=False)
    post: PaidHTTPCall = field(init=False)

    def __post_init__(self):
        exact, quote, stage = self.exact, self.quote, self.stage
        index = quote.sequence.index(stage)
        prompt, completion, fixed = quote.max_price_nano
        try:
            body = paid_request_body(exact, prompt_nano_per_million=prompt,
                                     completion_nano_per_million=completion, request_nano=fixed)
        except UnicodeError:
            raise ExactCallError('PAID_REQUEST_BINDING_CHANGED') from None
        post = PaidHTTPCall('POST', COMPLETIONS_URL, body, exact.timeout_seconds, exact.max_response_bytes)
        authorization = self.authorization_sha256
        key = f'{quote.run_id}:{stage}'
        schema = OBSERVER_RESPONSE_JSON_SCHEMA['name'] if exact.response_schema_json is not None else 'text'
        request = ProviderRequest(request_id=key, trace_id=authorization or quote.run_id,
                                  provider_id=exact.provider_connection_id, model_id=exact.requested_model,
                                  input_text=exact.messages[-1].content, budget_reservation_id=key,
                                  max_output_tokens=exact.max_output_tokens, request_timeout=exact.timeout_seconds,
                                  requested_output_schema=schema)
        binding = [
            quote.digest, stage, post.method, post.url, exact.max_input_tokens, self.previous_generation_ids,
            transport_request_digest(body, post.timeout_seconds, post.max_response_bytes),
        ]
        if authorization is not None:
            if not exact.direct_chat or exact.transport_scope != 'LIVE' or not _is_digest(authorization):
                raise ExactCallError('PAID_REQUEST_BINDING_CHANGED')
            binding.extend(('direct-chat-authorization-v1', asdict(request)))
        digest = canonical_sha256(binding)
        reservation = ReservationRequest(key, quote.run_id, request.provider_id, request.model_id, digest,
                                         quote.request_nano_usd_by_stage[index], 1)
        object.__setattr__(self, 'request', request)
        object.__setattr__(self, 'reservation', reservation)
        object.__setattr__(self, 'post', post)

    def _require_reservation(self, record):
        expected = asdict(self.reservation)
        if (type(record) is not dict or record.keys() != _LEDGER_FIELDS
                or record['state'] != 'DISPATCHED' or type(record['epoch']) is not int or record['epoch'] != self.quote.epoch
                or record['evidence_digest'] is not None or record['no_dispatch_proof'] is not None
                or record['binding_digest'] != canonical_sha256(expected)
                or any(type(record[key]) is not type(value) or record[key] != value for key, value in expected.items())):
            raise ExactCallError('PAID_SETTLEMENT_HELD')

    def _require_completion(self, completion):
        if (type(completion) is not PaidCompletion or completion.request_digest != self.reservation.request_digest
                or completion.generation_id in self.previous_generation_ids):
            raise ExactCallError('PAID_SETTLEMENT_HELD')

    @staticmethod
    def _check(cancel, deadline, generation_id=None):
        if type(cancel) is not CancellationToken or type(deadline) not in (int, float) or not math.isfinite(deadline):
            raise ExactCallError('PAID_SETTLEMENT_HELD')
        try:
            cancel.check(deadline)
        except ExactCallError:
            raise ExactCallError('PAID_SETTLEMENT_HELD', safe_metadata={'request_id': generation_id}) from None

    def _parse_completion(self, record, raw):
        self._require_reservation(record)
        result = decode_paid_completion(raw, self.exact, self.reservation)
        self._require_completion(result)
        return result

    def decode_completion(self, record, raw, cancel, deadline):
        result = self._parse_completion(record, raw)
        self._check(cancel, deadline, result.generation_id)
        return result

    def readback(self, completion):
        self._require_completion(completion)
        return original_generation_readback(completion)

    def verify_settlement(self, record, completion, raw, cancel, deadline, *, workspace_id=None):
        self._require_reservation(record)
        self._require_completion(completion)
        self._check(cancel, deadline, completion.generation_id)
        if self.authorization_sha256 is not None and not workspace_id:
            raise ExactCallError('PAID_WORKSPACE_BINDING_REQUIRED')
        readback = verify_generation_readback(raw, self.exact, self.reservation, completion, workspace_id=workspace_id)
        usage_bound = _all_in(self.quote.review, max(readback.prompt_tokens, readback.native_prompt_tokens),
                              max(readback.completion_tokens, readback.native_output_tokens + readback.reasoning_tokens),
                              self.quote.input_nano_per_million, self.quote.max_price_nano[1])
        if Decimal(readback.cost_usd) > Decimal(usage_bound).scaleb(-9):
            raise ExactCallError('PAID_SETTLEMENT_HELD', safe_metadata={'request_id': completion.generation_id})
        self._check(cancel, deadline, completion.generation_id)
        return PaidSettlement(self.quote.digest, self.stage, self.reservation.request_id,
                              self.reservation.request_digest, completion.generation_id,
                              completion.response_sha256, readback)


def prepare_paid_stage(quote, stage, messages, *, plan, route, review, binding, history, prior=(), now=None,
                       authorization_sha256=None):
    """Bind one exact wire body and its bounds to an existing Core reservation request."""
    if (type(quote) is not PaidTurnQuote or type(prior) is not tuple or len(prior) >= len(quote.sequence)
            or stage != quote.sequence[len(prior)]):
        raise ExactCallError('PAID_PLAN_BINDING_CHANGED')
    current, entries = _quote(plan, route, review, binding, history,
                              datetime.now(timezone.utc) if now is None else now, len(prior))
    if quote != current:
        raise ExactCallError('PAID_REVIEW_BINDING_CHANGED')
    _require_prefix(quote, entries, prior)
    if (type(messages) is not tuple or any(type(m) is not ChatMessage for m in messages)
            or any(type(m.content) is not str or contains_sensitive_material(m.content) for m in messages)):
        raise ExactCallError('PAID_REQUEST_BINDING_CHANGED')
    if type(quote.limits) is DirectChatLimits:
        exact = DirectChatTurn.from_plan(plan).request()
        if messages != exact.messages:
            raise ExactCallError('PAID_REQUEST_BINDING_CHANGED')
        return PaidStageCall(quote, stage, exact, (), authorization_sha256)
    if authorization_sha256 is not None or tuple(m.role for m in messages) != ('system', 'user'):
        raise ExactCallError('PAID_REQUEST_BINDING_CHANGED')
    limits = quote.limits
    index = len(prior)
    schema = OBSERVER_RESPONSE_JSON_SCHEMA if 1 <= index <= 3 else None
    output = _output_limits(limits)[index]
    exact = ExactRequest('openrouter', PAID_QUESTION_MODEL, messages, output, limits.input_tokens,
                         limits.response_bytes, limits.request_timeout_seconds,
                         canonical_json(schema) if schema else None, 'TEST')
    return PaidStageCall(quote, stage, exact, tuple(result.generation_id for result in prior))
