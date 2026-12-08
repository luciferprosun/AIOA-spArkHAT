"""Read-only preflight for the versioned Native GitHub review and exact Coding routes.

Run with the verified candidate on PYTHONPATH. Supplying a model authorizes only
the existing authenticated OpenRouter catalogue GETs. No service is started.
"""
import argparse
from decimal import Decimal
import json

from providers.exact import ExactCallError
from providers.modular_openrouter import ModularOpenRouter
from runtime.mission.mission_capabilities import selected_publication_qualification
from runtime.mission.openrouter_cpl import _LIMITS


def draft_and_cpl_quote(route):
    prices = route['pricing_usd']
    prompt, completion = Decimal(prices['prompt']), Decimal(prices['completion'])
    draft = 6 * (32768 * prompt + 2048 * completion)
    cpl = 5 * _LIMITS.input_tokens * prompt + (
        _LIMITS.draft_tokens + 3 * _LIMITS.critic_tokens + _LIMITS.revision_tokens) * completion
    return {'currency': 'USD', 'draft_max_generations': 6, 'draft_estimate_usd': format(draft, 'f'),
            'formal_cpl_upper_usd': format(cpl, 'f'), 'formal_cpl_within_policy_max': cpl <= Decimal('0.04'),
            'automatic_retry': False, 'approval_state': 'FRESH_EXACT_OWNER_REVIEW_REQUIRED'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', action='append', default=[], help='Exact paid model ID to observe by GET')
    args = parser.parse_args()
    if len(args.model) > 3 or len(set(args.model)) != len(args.model):
        parser.error('Choose up to three distinct exact model IDs.')
    result = {'github': selected_publication_qualification(), 'openrouter': []}
    if args.model:
        provider = ModularOpenRouter()
        _models, reason = provider.catalog(refresh=True)
        result['openrouter_catalog'] = provider.catalog_evidence
        for model in args.model:
            try:
                routes = [] if reason else provider.observe_coding_routes(model)
            except ExactCallError as error:
                result['openrouter'].append({'model': model, 'routes': [], 'reason': error.code})
                continue
            result['openrouter'].append({'model': model,
                'routes': [{**route, 'quote': draft_and_cpl_quote(route)} for route in routes],
                'reason': reason or ('CODING_ROUTE_NOT_OBSERVED' if not routes else None)})
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if all(row['routes'] for row in result['openrouter']) else 3


if __name__ == '__main__':
    raise SystemExit(main())
