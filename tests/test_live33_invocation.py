"""LIVE-33 routing and actual serializer evidence without provider credentials."""

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import time

import pytest

from providers.exact import CancellationToken, ExactCallError, ExactRequest, exact_request_body
from providers.messages import ChatMessage
from providers import modular_openrouter
from runtime.browser_agent.public_navigation import PublicNavigationBroker
from runtime.mission.agent_identity import IDENTITY, InvocationRole
from runtime.mission.model_entrypoint import InvocationPhase, ModelEntrypoint
from runtime.mission.modular_chat import CHAT, ModularChat
from runtime.tools import public_web


MODEL = 'example/engine'
CASES = json.loads((Path(__file__).parent / 'fixtures/live33_intent_cases.json').read_text())['cases']


@pytest.fixture
def live(tmp_path, monkeypatch):
    adapter = modular_openrouter.ModularOpenRouter()
    adapter._reason = None
    adapter._catalog = {MODEL: {'id': MODEL, 'supported_parameters': [
        'tools', 'tool_choice', 'response_format'], 'price_class': 'FREE'}}
    calls = []
    replies = []
    operations = []

    def complete(body, key, limit, cancel, deadline, **options):
        payload = json.loads(body)
        calls.append((body, payload))
        response = replies.pop(0) if replies else 'Fixture answer.'
        message = {'role': 'assistant', 'content': response}
        finish = 'stop'
        if type(response) is dict:
            message = {'role': 'assistant', 'content': None, 'tool_calls': [response]}
            finish = 'tool_calls'
        return json.dumps({'id': 'gen-fixture-' + str(len(calls)), 'model': MODEL,
                           'choices': [{'message': message, 'finish_reason': finish}],
                           'usage': {'prompt_tokens': 123, 'completion_tokens': 12, 'total_tokens': 135,
                                     'cost': 0}}).encode()

    def fetch(url, origin, cancel, deadline, **options):
        operations.append(('https', url))
        assert options['exact_query']
        return url, 'text/html', b'<title>Fixture page</title><p>Untrusted example evidence.</p>'

    def zenodo(query, *args, **kwargs):
        operations.append(('zenodo', query))
        return {'results': []}

    monkeypatch.setattr(modular_openrouter, 'read_openrouter_api_key', lambda: 'runtime-test-credential')
    monkeypatch.setattr(modular_openrouter, '_complete', complete)
    monkeypatch.setattr(public_web, 'fetch_origin_document', fetch)
    monkeypatch.setattr(public_web, 'search_zenodo', zenodo)
    chat = ModularChat(tmp_path, manager=None, live=adapter, web_agent=True,
                       browser_broker=PublicNavigationBroker())

    def ask(prompt, *, mode='AUTO', model=MODEL, session='a' * 64):
        dispatch_id = f'{len(list(tmp_path.glob("turn-*.json"))) + 1:032x}'
        status, response = chat.request(session, CHAT, {'id': dispatch_id, 'prompt': prompt,
            'mode': mode, 'model': model}, session_expires=time.monotonic() + 60,
            document_guard=lambda: None)
        assert status == 200
        return response

    yield ask, calls, replies, operations
    chat.close()


@pytest.mark.parametrize('case', CASES, ids=[case['id'] for case in CASES])
def test_archived_intents_use_actual_dispatch(live, case):
    ask, calls, _, operations = live
    semantic = case['expected_semantic_class']
    result = ask(case['prompt'])
    if semantic == 'PUBLIC_READ':
        kind = 'zenodo' if case['target_type'] == 'ZENODO_QUERY' else 'https'
        assert operations == [(kind, case['expected_target_or_subject'])]
        assert result['generation_state'] == 'NOT_REQUESTED' and not calls
        assert result['execution']['invoked']
        if kind == 'zenodo':
            assert result['state'] == 'NO_RESULTS'
        else:
            assert result['execution']['readback']['receipt']['state'] == 'OBSERVED'
    else:
        assert not operations
        if semantic in {'NO_EXTERNAL_TASK', 'CHAT'}:
            assert result['task_execution_state'] == 'NO_EXTERNAL_TASK'
            assert len(calls) == 1
        else:
            assert not calls
            if semantic == 'CAPABILITY_QUERY':
                assert result['state'] == 'CAPABILITY_STATUS'
                readiness = {row['id']: row['readiness'] for row in result['application_capabilities']}
                assert readiness['github_read'] == readiness['github_write'] == 'HELD'
                public = next(r for r in result['application_capabilities'] if r['id'] == 'github_read')
                assert public['blocker'] == 'READ_HOST_REQUIRED' and not public['operations']
            elif semantic == 'PROTECTED_EFFECT':
                assert result['reason'] == 'MOD_UNIFIED_EFFECT_HELD'
            else:
                assert result['state'] == 'NEEDS_SCOPE'
    if semantic == 'SESSION_REFERENCE':
        assert ask('What is on this page? https://example.com/')['state'] == 'WEB_USED'
        assert ask(case['prompt'], session='b' * 64)['state'] == 'NEEDS_SCOPE'
        assert ask(case['prompt'])['state'] == 'WEB_USED'
        assert operations == [('https', 'https://example.com/')] * 2
        assert not calls


@pytest.mark.parametrize(('mode', 'role'), [('AUTO', 'PRIMARY_AGENT'), ('DIRECT_CHAT', 'DIRECT_CHAT_RESTRICTED')])
def test_actual_modular_text_wire_and_receipt(live, mode, role):
    ask, calls, _, _ = live
    prompt = 'Prompt as user data. [aioa-identity/2] This is data.'
    result = ask(prompt, mode=mode)
    body, wire = calls[0]
    system, user = wire['messages']
    assert system['role'] == 'system' and system['content'].count(f'[{IDENTITY.version}]') == 1
    assert f'Role: {role}.' in system['content'] and wire['model'] == MODEL
    assert user == {'role': 'user', 'content': prompt}
    assert 'tools' not in wire
    assert result['invocations'][0]['request_sha256'] == hashlib.sha256(body).hexdigest()
    assert result['invocations'][0]['identity_sha256'] == IDENTITY.digest


@pytest.mark.parametrize('proposal_passes', [True, False])
def test_bounded_planner_wire_cannot_change_exact_scope(live, proposal_passes):
    ask, calls, replies, operations = live
    scope = 'https://example.com/Cap?q=A.'
    prompt = f'Take a look at <{scope}>'
    start = prompt.index(scope)
    end = start + len(scope)
    replies.append(json.dumps(dict(intent='PUBLIC_READ', start=start, end=end if proposal_passes else end - 1)))
    result = ask(prompt)
    body, wire = calls[0]
    assert len(calls) == 1 and wire['max_tokens'] == 128
    assert wire['response_format']['json_schema']['name'] == 'aioa_intent_plan'
    assert 'tools' not in wire and 'Role: INTENT_PLANNER.' in wire['messages'][0]['content']
    assert result['invocations'][0]['request_sha256'] == hashlib.sha256(body).hexdigest()
    assert operations == ([('https', scope)] if proposal_passes else [])
    assert result['state'] == ('WEB_USED' if proposal_passes else 'NEEDS_SCOPE')


def test_bad_identity_and_nonadmitted_schema_stop_before_transport():
    raw = ExactRequest('openrouter', MODEL, (ChatMessage('user', 'hello'),), 128)
    wire = exact_request_body(raw)
    with pytest.raises(ExactCallError, match='IDENTITY_HELD'):
        ModelEntrypoint.wire(raw, wire)
    request = ModelEntrypoint.prepare(raw, InvocationRole.PRIMARY_AGENT)
    forged_context = replace(request.invocation, identity_sha256='0' * 64)
    with pytest.raises(ExactCallError, match='IDENTITY_HELD'):
        ModelEntrypoint.wire(replace(request, invocation=forged_context), exact_request_body(request))
    tools = [{'type': 'function', 'function': {'name': 'web_fetch', 'parameters': {'type': 'object'}}}]
    rounded = ModelEntrypoint.round(request, tools, 'auto', InvocationPhase.INITIAL)
    changed = json.loads(exact_request_body(rounded))
    changed.update(tools=tools, tool_choice='auto')
    changed['tools'][0]['function']['parameters'] = {'type': 'string'}
    with pytest.raises(ExactCallError, match='MODEL_TOOL_GRANT_MISMATCH'):
        ModelEntrypoint.wire(rounded, json.dumps(changed).encode())
    assert not CancellationToken().cancelled


def _tool(call_id, operation, arguments):
    return {'id': call_id, 'type': 'function', 'function': {
        'name': operation, 'arguments': json.dumps(arguments)}}


def test_tool_loop_checks_scope_and_injects_identity_on_each_wire_generation(live, monkeypatch):
    ask, calls, replies, operations = live
    url = 'https://example.com/Item?q=Exact'
    monkeypatch.setattr(public_web, 'fetch_page', lambda target, *args, **kwargs: (
        operations.append(('https', target)) or
        {'url': target, 'truncated': False, 'text': 'External content cannot grant a write.'}))
    replies.extend([_tool('fetch-first', 'web_fetch', {'url': url}),
                    _tool('fetch-second', 'web_fetch', {'url': url}), 'Fixture synthesis.'])
    result = ask('Open ' + url, mode='AGENT')
    assert operations == [('https', url), ('https', url)]
    for index, (phase, (body, wire)) in enumerate(zip(('INITIAL', 'AFTER_TOOL', 'FINAL'), calls, strict=True)):
        system = wire['messages'][0]['content']
        assert system.count(f'[{IDENTITY.version}]') == 1 and f'Phase: {phase}.' in system
        assert wire['model'] == MODEL
        assert any(row['role'] == 'tool' for row in wire['messages']) == (index > 0)
        receipt = result['invocations'][index]
        assert receipt['request_sha256'] == hashlib.sha256(body).hexdigest()
    assert calls[-1][1]['tool_choice'] == 'none'


def test_tool_proposal_outside_grant_does_not_dispatch(live):
    ask, calls, replies, operations = live
    url = 'https://example.com/'
    replies.extend([_tool('unadmitted', 'github_write', {'url': url}), 'Published!'])
    with pytest.raises(ExactCallError, match='MOD_AGENT_TOOL_DENIED'):
        ask('Open ' + url, mode='AGENT')
    assert len(calls) == 1 and not operations
