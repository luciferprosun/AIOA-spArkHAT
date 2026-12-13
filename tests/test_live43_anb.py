"""Offline capability, discovery and wire fixtures for Stage II."""
from dataclasses import replace
from types import SimpleNamespace
import json

import pytest

from providers.exact import ExactCallError
from providers.model_capabilities import CapabilityEvidence, ModelCapabilities, Verification
from providers.tool_calling import ExecutionReceipt, ToolCall, ToolObservation
from runtime.mission.infrastructure_snapshot import InfrastructureSnapshot
from runtime.mission.modular_capabilities import DISCOVER, discover_public_tools
from test_live40_native_auto import MODEL, bound, hub, tool


def test_endpoint_verification_is_feature_scoped_and_expires():
    row = {'id': 'fixture', 'upstream': 'test', 'supported_parameters': ['tools', 'tool_choice'],
           'context_length': 10240, 'supports_tool_choice': {'auto': True, 'function': False}}
    model = ModelCapabilities.from_catalog('openrouter', row)
    assert model.status('native_tool_calling', now=1) == Verification.DECLARED
    assert model.status('streaming', now=1) == Verification.UNKNOWN
    assert not model.supports_choice('function')
    fixture = CapabilityEvidence(model.identity, frozenset({'native_tool_calling'}), Verification.FIXTURE_VERIFIED,
                                 1, 5, 'a' * 64)
    assert model.status('native_tool_calling', evidence=fixture, now=2) == Verification.FIXTURE_VERIFIED
    assert model.status('native_tool_calling', evidence=fixture, now=5) == Verification.DECLARED
    live = replace(fixture, verification=Verification.LIVE_VERIFIED)
    assert model.status('native_tool_calling', evidence=live, now=2) == Verification.LIVE_VERIFIED
    for changed in ({**row, 'upstream': 'other'}, {**row, 'context_length': 20480}):
        new = ModelCapabilities.from_catalog('openrouter', changed)
        assert new.status('native_tool_calling', evidence=live, now=2) == Verification.DECLARED


@pytest.mark.parametrize('family', ['openrouter', 'openai-compat', 'deepseek', 'local', 'gemini', 'anthropic'])
def test_provider_specific_calls_preserve_correlation(family):
    if family == 'gemini':
        value = {'functionCall': {'id': 'case-001', 'name': 'web_search', 'args': {'query': 'surveys'}}}
    elif family == 'anthropic':
        value = {'type': 'tool_use', 'id': 'case-001', 'name': 'web_search', 'input': {'query': 'surveys'}}
    else:
        value = tool('web_search', {'query': 'surveys'}, 'case-001')
    result = ToolCall.from_provider(family, value)
    assert result.call_id == 'case-001'
    assert json.loads(result.arguments_json) == {'query': 'surveys'}
    observation = ToolObservation('untrusted_web_data', {'status': 'OBSERVED'}).message(result)
    assert observation.tool_call_id == result.call_id


def test_missing_gemini_correlation_and_opaque_state_are_held():
    with pytest.raises(ExactCallError, match='MODEL_TOOL_CORRELATION_REQUIRED'):
        ToolCall.from_provider('gemini', {'functionCall': {'name': 'web_search', 'args': {}}})
    with pytest.raises(ExactCallError, match='MODEL_TOOL_PROVIDER_STATE_UNSUPPORTED'):
        ToolCall.from_provider('gemini', {'thoughtSignature': 'opaque', 'functionCall': {}})


def test_snapshot_is_bounded_and_fails_closed_when_stale():
    usage = SimpleNamespace(turn_cap='0.03', month_cap='0.10', brave_cap=2)
    scope = SimpleNamespace(permits_effect=False, backend=None, secret='never-project-this')
    view = InfrastructureSnapshot.capture(scope, {}, usage, dispatches=6, searches=3, deadline=100)
    assert view.model_view(view.expires_at - 1)['public_scope'] == 'HELD'
    assert view.model_view(view.expires_at)['state'] == 'STALE'
    assert 'never-project-this' not in repr(view)


def test_progressive_discovery_is_not_execution_or_authorization(hub, monkeypatch):
    monkeypatch.setenv('AIOA_AGENT_PROGRESSIVE_DISCOVERY', '1')
    prompt = 'Find public records about harbour surveys.'
    hub.responses = [
        tool(DISCOVER, {'query': 'publication record', 'names': ['zenodo_search']}, 'discover'),
        bound('zenodo_search', {'query': 'harbour surveys'}, prompt, evidence='SEARCH'),
        hub.search_result,
    ]
    reply = hub.ask(prompt)[1]
    first = {row['function']['name'] for row in hub.posts[0]['tools']}
    second = {row['function']['name'] for row in hub.posts[1]['tools']}
    assert first == {DISCOVER, 'task_bind'}
    assert second == first | {'zenodo_search'}
    assert reply['state'] == 'SEARCH_OBSERVED' and len(hub.searches) == 1
    assert reply['execution']['discovery'][0]['external_effect'] is False
    attempt = reply['execution']['attempts'][0]
    assert attempt['receipt_sha256'] == ExecutionReceipt.seal(attempt)
    assert ExecutionReceipt.seal({**attempt, 'result_sha256': 'changed'}) != attempt['receipt_sha256']


def test_discovery_cannot_invent_protected_schema(hub, monkeypatch):
    monkeypatch.setenv('AIOA_AGENT_PROGRESSIVE_DISCOVERY', '1')
    hub.responses = [tool(DISCOVER, {'names': ['github_push']}, 'discover')]
    reply = hub.ask('Show the available public tools.')[1]
    assert reply['execution']['reason'] == 'DISCOVERY_SCHEMA_UNAVAILABLE'
    assert not hub.searches and not reply['execution']['tool_dispatches']


def test_discovery_unknown_names_fail_explicitly():
    with pytest.raises(ExactCallError, match='DISCOVERY_SCHEMA_UNAVAILABLE'):
        discover_public_tools({}, {'names': ['web_search']})


def test_catalog_projection_is_metadata_only():
    from pathlib import Path
    from providers.config import ProviderManager

    manager = ProviderManager(Path('.'), direct_catalog={'models': [
        {'id': MODEL, 'supported_parameters': ['tools', 'tool_choice'], 'context_length': 2048},
    ]})
    model = manager.model_capabilities(MODEL)
    assert model.endpoint is None and model.context_limit == 2048
    assert model.status('native_tool_calling', now=1) == Verification.DECLARED
    with pytest.raises(ExactCallError, match='MODEL_CAPABILITIES_UNKNOWN'):
        manager.model_capabilities('not-in-catalog')
