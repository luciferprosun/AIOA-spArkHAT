"""Pinned managed Coding+CPL route policy for OpenRouter (RECOVERY-12, part C).

Pure policy, no network, no credentials, no inference.

Sol's proposed fix for the failed LIVE-08 route (PROVIDER_HTTP_404) is pinned
here as data, not as a live call:

* model ``openai/gpt-4o-mini``
* upstream provider ``openai`` (exact provider pin, no fallbacks)
* planned ceiling for Coding + CPL: 0.0474624 USD

What this module does and does not do:

* It validates an *observed* route (the dict shape produced by
  ``runtime.providers.openrouter_catalog.coding_routes``) against the pinned
  model/upstream/cap and against the capability gates the managed wire
  already requires (EXACT kind, PAID, no pricing overrides, tools +
  tool_choice + response_format, context >= 34816, max completion >= 2048).
* It prices the worst case with the same token weights
  ``coding_routes`` uses to sort observed routes (32768 prompt + 2048
  completion tokens) and refuses any route whose worst case exceeds the cap.
* It enforces the cap cumulatively: ``check_cumulative_spend`` refuses a
  next call once spent + next would exceed 0.0474624 USD.
* It performs NO observation and NO inference. Observing a live route still
  requires the scoped catalog, the bound OpenRouter key and an exact owner
  GO; until then ``status()`` reports the route HELD. Nothing here reads a
  key, touches the network, or changes any provider default.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation

MANAGED_CODING_PROVIDER = "openrouter"
MANAGED_CODING_MODEL = "openai/gpt-4o-mini"
MANAGED_CODING_UPSTREAM = "openai"
MANAGED_CODING_CAP_USD = Decimal("0.0474624")

# Worst-case token weights, identical to the sort key in
# ``runtime.providers.openrouter_catalog.coding_routes``.
ROUTE_SORT_PROMPT_TOKENS = 32768
ROUTE_SORT_COMPLETION_TOKENS = 2048
MIN_CONTEXT_LENGTH = 34816
MIN_MAX_COMPLETION_TOKENS = 2048
MAX_CONTEXT_LENGTH = 20_000_000
REQUIRED_PARAMETERS = frozenset({"tools", "tool_choice", "response_format"})
OUTPUT_PARAMETER_NAMES = frozenset({"max_tokens", "max_completion_tokens"})


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _price(value, code):
    """Parse one USD-per-token price exactly; never accept floats."""
    if type(value) in (int, Decimal):
        price = Decimal(value)
    elif type(value) is str:
        try:
            price = Decimal(value)
        except InvalidOperation:
            raise ValueError(code) from None
    else:
        raise ValueError(code)
    _require(price.is_finite() and price >= 0, code)
    return price


def worst_case_cost_usd(pricing):
    """Worst-case USD for 32768 prompt + 2048 completion tokens (+ request fee)."""
    _require(type(pricing) is dict, "MANAGED_ROUTE_PRICING_INVALID")
    prompt = _price(pricing.get("prompt"), "MANAGED_ROUTE_PRICING_INVALID")
    completion = _price(pricing.get("completion"), "MANAGED_ROUTE_PRICING_INVALID")
    request = _price(pricing.get("request", "0"), "MANAGED_ROUTE_PRICING_INVALID")
    _require(prompt > 0 and completion > 0, "MANAGED_ROUTE_PRICING_INVALID")
    return prompt * ROUTE_SORT_PROMPT_TOKENS + completion * ROUTE_SORT_COMPLETION_TOKENS + request


def check_managed_route(route):
    """Validate one observed route against the pinned model/upstream/cap.

    ``route`` is the dict shape returned by ``coding_routes`` (already
    observed from the live scoped catalog). Returns a small summary dict;
    raises ``ValueError`` with a ``MANAGED_ROUTE_*`` code otherwise.
    """
    _require(type(route) is dict, "MANAGED_ROUTE_INVALID")
    _require(route.get("id") == MANAGED_CODING_MODEL, "MANAGED_ROUTE_MODEL_MISMATCH")
    _require(route.get("upstream") == MANAGED_CODING_UPSTREAM, "MANAGED_ROUTE_UPSTREAM_MISMATCH")
    _require(route.get("kind", "EXACT") == "EXACT", "MANAGED_ROUTE_KIND_DENIED")
    _require(route.get("price_class") == "PAID", "MANAGED_ROUTE_NOT_PAID")
    _require(route.get("pricing_override_count") == 0, "MANAGED_ROUTE_PRICING_OVERRIDES")
    parameters = route.get("supported_parameters")
    _require(
        type(parameters) is list
        and REQUIRED_PARAMETERS <= set(parameters)
        and bool(OUTPUT_PARAMETER_NAMES & set(parameters)),
        "MANAGED_ROUTE_CAPABILITIES_DENIED",
    )
    context = route.get("context_length")
    output = route.get("max_completion_tokens")
    _require(
        type(context) is int
        and MIN_CONTEXT_LENGTH <= context <= MAX_CONTEXT_LENGTH
        and type(output) is int
        and MIN_MAX_COMPLETION_TOKENS <= output <= context,
        "MANAGED_ROUTE_LIMITS_DENIED",
    )
    worst = worst_case_cost_usd(route.get("pricing"))
    _require(worst <= MANAGED_CODING_CAP_USD, "MANAGED_ROUTE_CAP_EXCEEDED")
    return {
        "schema": "aioa.managed-coding-route-check.v1",
        "provider": MANAGED_CODING_PROVIDER,
        "model": MANAGED_CODING_MODEL,
        "upstream": MANAGED_CODING_UPSTREAM,
        "context_length": context,
        "max_completion_tokens": output,
        "worst_case_cost_usd": str(worst),
        "cap_usd": str(MANAGED_CODING_CAP_USD),
        "within_cap": True,
        "execution": "HELD",
        "authority": "NONE",
    }


def check_cumulative_spend(*, spent_usd, next_cost_usd):
    """Refuse the next call once spent + next would exceed the 0.0474624 USD cap."""
    spent = _price(spent_usd, "MANAGED_ROUTE_SPEND_INVALID")
    nxt = _price(next_cost_usd, "MANAGED_ROUTE_SPEND_INVALID")
    _require(spent + nxt <= MANAGED_CODING_CAP_USD, "MANAGED_ROUTE_CAP_EXCEEDED")
    return {
        "schema": "aioa.managed-coding-spend-check.v1",
        "spent_usd": str(spent),
        "next_cost_usd": str(nxt),
        "remaining_usd": str(MANAGED_CODING_CAP_USD - spent - nxt),
        "cap_usd": str(MANAGED_CODING_CAP_USD),
    }


def status():
    """HELD status: the pinned route exists as policy only, never as a live call."""
    return {
        "schema": "aioa.managed-coding-route.v1",
        "provider": MANAGED_CODING_PROVIDER,
        "model": MANAGED_CODING_MODEL,
        "upstream": MANAGED_CODING_UPSTREAM,
        "cap_usd": str(MANAGED_CODING_CAP_USD),
        "status": "HELD",
        "execution_status": "EXECUTION_HELD",
        "live_status": "LIVE_NOT_AUTHORIZED",
        "authority": "NONE",
        "observation_requires": [
            "scoped-catalog-authentication",
            "openrouter-key-binding",
            "exact-owner-go",
        ],
        "reason": "MANAGED_ROUTE_LIVE_NOT_AUTHORIZED",
    }
