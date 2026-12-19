import json
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from providers.exact import ExactCallError
from providers.modular_openrouter import ModularOpenRouter
from providers.openrouter_catalog import HOST, SCOPED_MODELS_PATH, coding_routes


MODEL = 'openai/gpt-4.1-mini'
CATALOG = {
    'source': f'https://{HOST}{SCOPED_MODELS_PATH}', 'authentication_status': 'AUTHENTICATION_VERIFIED',
    'reason': None, 'models': [{'id': MODEL, 'kind': 'EXACT', 'input_modalities': ['text'],
        'output_modalities': ['text'], 'price_class': 'PAID', 'pricing_override_count': 0}],
}
ENDPOINT = {
    'tag': 'azure', 'status': 0, 'context_length': 100000, 'max_completion_tokens': 8192,
    'supported_parameters': ['tools', 'tool_choice', 'response_format', 'max_completion_tokens'],
    'pricing': {'prompt': '0.0000004', 'completion': '0.0000016', 'input_cache_read': '0.0000001'},
}


def endpoints(monkeypatch, rows):
    read = Mock(return_value={'data': {'id': MODEL, 'endpoints': rows}})
    monkeypatch.setattr('providers.openrouter_catalog._read_json', read)
    return read


def test_route_selection_uses_scoped_catalog_price_and_endpoint_capabilities(monkeypatch):
    unpriced = {**ENDPOINT, 'tag': 'openai', 'pricing': {**ENDPOINT['pricing'], 'request': '0.02'}}
    no_tools = {**ENDPOINT, 'tag': 'openrouter', 'supported_parameters': ['response_format', 'max_tokens']}
    down = {**ENDPOINT, 'tag': 'deepinfra', 'status': -1}
    getter = endpoints(monkeypatch, [ENDPOINT, unpriced, no_tools, down])
    rows = coding_routes(CATALOG, MODEL, resolve=lambda: 'fixture-key')
    assert [row['upstream'] for row in rows] == ['azure']
    assert rows[0]['currency'] == 'USD'
    assert getter.call_args.args[0] == f'/api/v1/models/{MODEL}/endpoints'
    assert coding_routes(CATALOG, 'openai/missing', resolve=lambda: 'fixture-key') == []
    getter.assert_called_once()
    with pytest.raises(ExactCallError, match='CODING_ROUTE_CATALOG_REQUIRED'):
        coding_routes({**CATALOG, 'authentication_status': 'NOT_VERIFIED'}, MODEL, resolve=lambda: 'fixture-key')
    with pytest.raises(ExactCallError, match='CODING_ROUTE_CATALOG_REQUIRED'):
        coding_routes(CATALOG, 'openai/../unscoped', resolve=lambda: 'fixture-key')


def test_pinned_route_is_rechecked_and_only_exact_provider_is_sent(monkeypatch):
    endpoints(monkeypatch, [ENDPOINT])
    provider = ModularOpenRouter()
    provider._catalog_view = CATALOG
    provider._catalog = {MODEL: CATALOG['models'][0]}
    monkeypatch.setattr('providers.modular_openrouter.read_openrouter_api_key', lambda: 'fixture-key')
    route, = provider.observe_coding_routes(MODEL)
    from providers.exact import ExactRequest
    from providers.messages import ChatMessage
    from runtime.mission.agent_identity import InvocationRole
    from runtime.mission.model_entrypoint import ModelEntrypoint

    request = ModelEntrypoint.prepare(
        ExactRequest('openrouter', MODEL, (ChatMessage('user', 'Review the proposed file.'),),
                     256, max_input_tokens=16384, timeout_seconds=5, max_response_bytes=8192),
        InvocationRole.CODING_WORKER)
    tools = [{'type': 'function', 'function': {'name': 'file_read', 'parameters': {'type': 'object'}}}]
    transport = Mock(side_effect=ExactCallError('PROVIDER_HTTP_404'))
    monkeypatch.setattr('providers.modular_openrouter._complete', transport)
    cancel = SimpleNamespace(check=lambda deadline: None)
    with pytest.raises(ExactCallError, match='PROVIDER_HTTP_404'):
        provider.generate_agent(request, [], tools, cancel, time.monotonic() + 5,
            final=False, observe=Mock(), serial_tools=True, route_sha256=route['route_sha256'])
    wire = json.loads(transport.call_args.args[0])
    assert wire['provider'] == {'only': ['azure'], 'order': ['azure'], 'allow_fallbacks': False,
        'require_parameters': True, 'max_price': {'prompt': '0.4', 'completion': '1.6', 'request': '0'}}
    assert 'parallel_tool_calls' not in wire and wire['max_completion_tokens'] == 256
    changed = {**ENDPOINT, 'pricing': {**ENDPOINT['pricing'], 'prompt': '0.0000005'}}
    endpoints(monkeypatch, [changed])
    assert provider.observe_coding_routes(MODEL)[0]['route_sha256'] != route['route_sha256']
    with pytest.raises(ExactCallError, match='CODING_ROUTE_NOT_OBSERVED'):
        provider.generate_agent(request, [], tools, cancel, time.monotonic() + 5,
            final=False, observe=Mock(), serial_tools=True, route_sha256=route['route_sha256'])
    transport.assert_called_once()


def test_provider_route_pin_changes_private_enrollment_digest(tmp_path):
    from dataclasses import asdict, replace
    from runtime.mission.rapid_coding import ManagedPythonEnrollment
    from test_native_openrouter_composition import profile

    _, legacy = profile(tmp_path)
    candidate = replace(legacy, provider_route_sha256='a' * 64)
    assert legacy.digest != candidate.digest
    path = tmp_path / 'coding-enrollment.json'
    path.write_text(json.dumps(asdict(candidate)))
    path.chmod(0o600)
    assert ManagedPythonEnrollment.load(path) == candidate
    document = asdict(legacy)
    del document['provider_route_sha256']
    path.write_text(json.dumps(document))
    assert ManagedPythonEnrollment.load(path).digest == legacy.digest
