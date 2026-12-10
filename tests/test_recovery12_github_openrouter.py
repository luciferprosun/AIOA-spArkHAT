"""RECOVERY-12 part C (adapted for the a122ad8e line): pinned managed route.

Pure unit tests: no network, no credentials, no live inference, no GitHub
calls. The inert binary Contents-API plan (BinaryContentsPlan) and its
three tests were removed in this adaptation: the class does not exist on
the ACR-05 line (a122ad8e) — see the port README. PDF publication goes
through the RECOVERY-13 PdfArtifactPlan instead.
"""

from decimal import Decimal

import pytest

from runtime.providers.managed_coding_route import (
    MANAGED_CODING_CAP_USD,
    MANAGED_CODING_MODEL,
    MANAGED_CODING_UPSTREAM,
    check_cumulative_spend,
    check_managed_route,
    status,
    worst_case_cost_usd,
)

def _route(**overrides):
    route = {
        "id": MANAGED_CODING_MODEL,
        "upstream": MANAGED_CODING_UPSTREAM,
        "kind": "EXACT",
        "price_class": "PAID",
        "pricing_override_count": 0,
        "supported_parameters": ["tools", "tool_choice", "response_format", "max_tokens"],
        "context_length": 128000,
        "max_completion_tokens": 16384,
        # gpt-4o-mini-class pricing: worst case 0.006144 USD, inside the cap.
        "pricing": {"prompt": "0.00000015", "completion": "0.0000006"},
    }
    route.update(overrides)
    return route


# --- Managed Coding+CPL route (openai/gpt-4o-mini, upstream openai, cap 0.0474624) ---


def test_managed_route_accepts_priced_openai_route():
    summary = check_managed_route(_route())
    assert summary["model"] == "openai/gpt-4o-mini"
    assert summary["upstream"] == "openai"
    assert summary["within_cap"] is True
    assert summary["execution"] == "HELD" and summary["authority"] == "NONE"
    assert worst_case_cost_usd({"prompt": "0.00000015", "completion": "0.0000006"}) == Decimal("0.006144")


def test_managed_route_rejects_wrong_model_upstream_and_kind():
    with pytest.raises(ValueError, match="MANAGED_ROUTE_MODEL_MISMATCH"):
        check_managed_route(_route(id="openai/gpt-4.1-mini"))
    with pytest.raises(ValueError, match="MANAGED_ROUTE_UPSTREAM_MISMATCH"):
        check_managed_route(_route(upstream="azure"))
    with pytest.raises(ValueError, match="MANAGED_ROUTE_KIND_DENIED"):
        check_managed_route(_route(kind="ROUTER"))


def test_managed_route_rejects_free_or_overridden_pricing():
    with pytest.raises(ValueError, match="MANAGED_ROUTE_NOT_PAID"):
        check_managed_route(_route(price_class="FREE"))
    with pytest.raises(ValueError, match="MANAGED_ROUTE_PRICING_OVERRIDES"):
        check_managed_route(_route(pricing_override_count=1))


def test_managed_route_rejects_missing_tool_capabilities_and_small_limits():
    with pytest.raises(ValueError, match="MANAGED_ROUTE_CAPABILITIES_DENIED"):
        check_managed_route(_route(supported_parameters=["response_format", "max_tokens"]))
    with pytest.raises(ValueError, match="MANAGED_ROUTE_LIMITS_DENIED"):
        check_managed_route(_route(context_length=8192))
    with pytest.raises(ValueError, match="MANAGED_ROUTE_LIMITS_DENIED"):
        check_managed_route(_route(max_completion_tokens=512))


def test_managed_route_rejects_worst_case_above_cap():
    # prompt 0.000002 USD/token * 32768 = 0.065536 USD > 0.0474624 USD cap.
    with pytest.raises(ValueError, match="MANAGED_ROUTE_CAP_EXCEEDED"):
        check_managed_route(_route(pricing={"prompt": "0.000002", "completion": "0.0000006"}))


def test_cumulative_spend_enforces_cap():
    ok = check_cumulative_spend(spent_usd="0.04", next_cost_usd="0.007")
    assert ok["remaining_usd"] == str(MANAGED_CODING_CAP_USD - Decimal("0.047"))
    with pytest.raises(ValueError, match="MANAGED_ROUTE_CAP_EXCEEDED"):
        check_cumulative_spend(spent_usd="0.04", next_cost_usd="0.008")


def test_managed_route_status_is_held_not_live():
    view = status()
    assert view["status"] == "HELD"
    assert view["live_status"] == "LIVE_NOT_AUTHORIZED"
    assert view["cap_usd"] == "0.0474624"
    assert view["reason"] == "MANAGED_ROUTE_LIVE_NOT_AUTHORIZED"
