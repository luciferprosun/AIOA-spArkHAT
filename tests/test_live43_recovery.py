"""Offline recovery gates using the existing Native AUTO fixture."""
from dataclasses import replace
import json
import os
from pathlib import Path

import pytest

from providers.config import ProviderManager, read_brave_search_api_key
from providers.exact import ExactCallError
from providers.tool_calling import ToolObservation
from runtime.critical_loop.review import PublicAutoReview
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.model_entrypoint import ToolGrant
from runtime.mission.modular_capabilities import DISCOVER
from runtime.mission.modular_web_agent import WebAgentTurn
from runtime.tools import public_web
from test_live40_native_auto import RECORD, bound, hub, task, tool


def test_private_brave_store_is_read_without_exporting(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, 'home', classmethod(lambda cls: tmp_path))
    monkeypatch.delenv('BRAVE_SEARCH_API_KEY', raising=False)
    monkeypatch.setenv('AIOA_SEARCH_PROVIDER', 'brave')
    store = tmp_path / '.config/aoia/secrets'
    for path in (store.parent.parent, store.parent, store):
        path.mkdir(mode=0o700)
    key = store / 'brave.env'
    assert public_web.search_provider() is None
    key.write_text('BRAVE_SEARCH_API_KEY=offline-fixture-brave-value\n')
    key.chmod(0o600)
    assert public_web.search_provider() is public_web.BRAVE
    assert read_brave_search_api_key() == 'offline-fixture-brave-value'
    assert 'BRAVE_SEARCH_API_KEY' not in os.environ
    key.chmod(0o644)
    with pytest.raises(ExactCallError, match='BRAVE_SEARCH_STORE_INVALID'):
        read_brave_search_api_key()


def test_additive_schema_projection_preserves_existing_and_denies_widening():
    def schema(name):
        return {'type': 'function', 'function': {'name': name, 'parameters': {'type': 'object'}}}

    base = [schema('zenodo_search')]
    extra = [schema('selected_commander_read')]
    assert ToolGrant.compose(base, extra, admitted_names=('selected_commander_read',)) == base + extra
    with pytest.raises(ExactCallError, match='MODEL_TOOL_GRANT_MISMATCH'):
        ToolGrant.compose(base, extra, admitted_names=())
    with pytest.raises(ExactCallError, match='MODEL_TOOL_GRANT_MISMATCH'):
        ToolGrant.compose(base, base, admitted_names=('zenodo_search',))


@pytest.mark.parametrize('family', ['gemini', 'anthropic', 'local', 'deepseek'])
def test_native_continuation_keeps_correlation_and_original_provider_state(family):
    name, ident = 'zenodo_search', 'read_123'
    if family == 'gemini':
        proposal = {'functionCall': {'id': ident, 'name': name, 'args': {'query': 'surveys'}}}
        previous = {'role': 'model', 'parts': [{**proposal, 'thoughtSignature': 'b3BhcXVl'}]}
        correlation = lambda result: result['parts'][0]['functionResponse']['id']
    elif family == 'anthropic':
        proposal = {'type': 'tool_use', 'id': ident, 'name': name, 'input': {'query': 'surveys'}}
        previous = {'role': 'assistant', 'content': [{'type': 'redacted_thinking', 'data': 'opaque'}, proposal]}
        correlation = lambda result: result['content'][0]['tool_use_id']
    else:
        proposal = tool(name, {'query': 'surveys'}, ident)
        previous = {'role': 'assistant', 'tool_calls': [proposal]}
        correlation = lambda result: result['tool_call_id']
    call = ProviderManager.normalize_tool_call(family, proposal)
    observation = ToolObservation('untrusted_web_data', {'status': 'SEARCH_OBSERVED'})
    replay, response = ProviderManager.tool_continuation(family, previous, call, observation)
    assert replay == previous and correlation(response) == ident
    with pytest.raises(ExactCallError, match='MODEL_TOOL_CORRELATION_REQUIRED'):
        ProviderManager.tool_continuation(family, previous, replace(call, call_id='different'), observation)
    with pytest.raises(ExactCallError, match='MODEL_TOOL_CORRELATION_REQUIRED'):
        ProviderManager.tool_continuation(family, previous, replace(call, arguments_json='{"query":true}'), observation)


def test_discovery_returns_exact_next_round_schema_and_cpl_reviews_observation(hub, monkeypatch):
    monkeypatch.setenv('AIOA_AGENT_PROGRESSIVE_DISCOVERY', '1')
    prompt = 'Find public records about harbour surveys.'
    hub.responses = [
        tool(DISCOVER, {'names': ['zenodo_search']}, 'discover'),
        bound('zenodo_search', {'query': 'harbour surveys'}, prompt, evidence='SEARCH'),
        hub.search_result,
    ]
    reply = hub.ask(prompt)[1]
    result = next(row for row in hub.posts[1]['messages'] if row['role'] == 'tool')
    discovered = json.loads(result['content'])['capability_discovery']['schemas']
    exposed = [row for row in hub.posts[1]['tools'] if row['function']['name'] == 'zenodo_search']
    assert discovered == exposed
    reviews = reply['execution']['cpl_reviews']
    assert len(reviews) == 1
    assert reviews[0]['evidence'] == 'SEARCH_ONLY'
    assert reviews[0]['receipt_sha256'] == reply['execution']['attempts'][0]['receipt_sha256']
    assert 'CPL evidence assessment' in hub.posts[2]['messages'][0]['content']
    assert len(hub.searches) == 1


def test_cpl_rejects_tampered_observation_before_continuation():
    from providers.tool_calling import ExecutionReceipt

    result = {'status': 'SEARCH_OBSERVED', 'results': []}
    attempt = {'state': 'OBSERVED', 'dispatch_state': 'OBSERVED', 'outcome': 1,
               'tool': 'zenodo_search', 'task_id': 'task', 'session_id': 'session',
               'evidence_scope_id': 'scope', 'effect_sha256': 'effect',
               'readback_status': result['status'], 'result_sha256': canonical_sha256(result)}
    attempt['receipt_sha256'] = ExecutionReceipt.seal(attempt)
    payload = {**result, 'outcome': 1, 'receipt_sha256': attempt['receipt_sha256']}
    with pytest.raises(ExactCallError, match='CPL_OBSERVATION_EVIDENCE_MISMATCH'):
        PublicAutoReview().observe({**payload, 'status': 'PAGE_READ_VERIFIED'}, attempt)


def test_cpl_rejected_read_does_not_enter_session_context(hub, monkeypatch):
    native_proposal = WebAgentTurn._native_proposal

    def tamper_after_readback(turn, *args, **kwargs):
        result, terminal = native_proposal(turn, *args, **kwargs)
        if result.get('status') == 'PAGE_READ_VERIFIED':
            result = {**result, 'title': 'Changed after the receipt was sealed'}
        return result, terminal

    monkeypatch.setattr(WebAgentTurn, '_native_proposal', tamper_after_readback)
    prompt = 'Find and read a source about wetland restoration.'
    hub.responses = [bound('zenodo_search', {'query': 'wetland restoration'}, prompt),
                     tool('web_fetch', {'url': RECORD}, 'read')]
    code, reply = hub.ask(prompt)
    assert code == 200 and reply['state'] == 'HELD'
    assert reply['execution']['reason'] == 'CPL_OBSERVATION_EVIDENCE_MISMATCH'
    attempt = reply['execution']['attempts'][-1]
    assert attempt['state'] == 'OBSERVED' and attempt['receipt_sha256']
    assert reply['page_reads'][0]['receipt_sha256'] == attempt['receipt_sha256']
    assert not reply['task_frame']['source_references'] and not reply['sources']
    assert not hub.question.modular.zenodo_records
    assert len(hub.posts) == len(hub.reviews) == 2

    hub.responses = [tool('task_bind', task(relation='CONTINUE_TASK', target=reply['task_frame']['task_id']))]
    code, followup = hub.ask('What did the source say?', ident='2')
    assert code == 200 and followup['state'] == 'NO_VERIFIED_SOURCE'
    assert followup['task_frame']['task_id'] == reply['task_frame']['task_id']
    assert not followup['sources'] and followup['execution']['tool_dispatches'] == 0
    assert len(hub.posts) == 3 and len(hub.reviews) == 2


@pytest.mark.parametrize('state', ['UNKNOWN', 'POLICY_DENIED'])
def test_cpl_has_no_repair_after_dispatch_or_policy_denial(state):
    review = PublicAutoReview()
    diagnostic = {'dispatch_started': state == 'UNKNOWN', 'repair_allowed': False}
    assert not review.allow_repair(diagnostic, {'state': state, 'dispatch_state': 'POSSIBLY_SENT'},
                                   dispatches=int(state == 'UNKNOWN'), rounds_available=True)


def test_task_binding_repairs_nonverbatim_instruction_once(hub):
    from test_live40_native_auto import task

    prompt = 'Find public records about harbour surveys.'
    accepted = task(prompt, [('harbour surveys', 'zenodo_search', 'SEARCH')])
    paraphrase = {**accepted, 'instruction': 'Look up harbour surveys in the public index.'}
    hub.responses = [
        tool('zenodo_search', {'task': paraphrase, 'query': 'harbour surveys'}, 'bad-span'),
        tool('zenodo_search', {'task': accepted, 'query': 'harbour surveys'}, 'fixed-span'),
        hub.search_result,
    ]
    reply = hub.ask(prompt)[1]
    diagnostic = reply['execution']['attempts'][0]['diagnostic']
    assert diagnostic['field_path'] == '/instruction' and diagnostic['dispatch_started'] is False
    assert reply['state'] == 'SEARCH_OBSERVED' and len(hub.searches) == 1


def test_binding_repair_cannot_change_search_arguments(hub):
    from test_live40_native_auto import task

    prompt = 'Find public records about harbour surveys.'
    accepted = task(prompt, [('harbour surveys', 'zenodo_search', 'SEARCH')])
    hub.responses = [
        tool('zenodo_search', {'task': {**accepted, 'instruction': ''}, 'query': 'harbour surveys'}, 'empty-span'),
        tool('zenodo_search', {'task': accepted, 'query': 'flood prevention'}, 'changed-query'),
    ]
    reply = hub.ask(prompt)[1]
    assert reply['execution']['reason'] == 'HSCE_REPAIR_SCOPE_CHANGED'
    assert not hub.searches


def test_capability_chat_repair_empties_outcomes_without_adding_effect(hub):
    from test_live40_native_auto import task

    safe = {**task(relation='CHAT', language='en'), 'capability_explanation': True}
    hub.responses = [
        tool('task_bind', {**safe, 'outcomes': [{'scope': 'tool', 'via': 'none', 'evidence': 'SEARCH'}]}, 'bad-chat'),
        tool('task_bind', safe, 'fixed-chat'),
    ]
    reply = hub.ask('Can an available search tool prove it has read an article?')[1]
    assert reply['execution']['attempts'][0]['diagnostic']['field_path'] == '/outcomes'
    assert reply['state'] == 'CAPABILITY_STATUS' and not hub.searches


def test_commander_holds_mismatched_readback_and_refuses_replay(monkeypatch, hub):
    import time
    from providers.exact import CancellationToken
    from runtime.mission import modular_commander as commander

    from d9_support import commander_turn
    turn = commander_turn(hub)
    execute = turn._mcp

    def change_readback(*args):
        result = execute(*args)
        result['observation']['metadata']['data']['text'] += 'changed after the receipt'
        return result

    monkeypatch.setattr(turn, '_mcp', change_readback)
    cancel, deadline = CancellationToken(), time.monotonic() + 5
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_READBACK_MISMATCH'):
        turn.dispatch(commander.LICENSE, {}, lambda _: False, cancel, deadline)
    assert turn.outcome_unknown(commander.LICENSE) and not turn.results
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
        turn.dispatch(commander.LICENSE, {}, lambda _: False, cancel, deadline)
