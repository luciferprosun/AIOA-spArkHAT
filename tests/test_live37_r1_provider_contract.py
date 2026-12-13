"""LIVE37-R1 Architect: exact wire, durable planner evidence, offline only."""
import hashlib
import json
import time

import pytest
from providers import modular_openrouter as provider
from providers.exact import ExactCallError, ExactRequest, sanitize_diagnostics
from providers.messages import ChatMessage
from runtime.browser_agent.public_navigation import PublicNavigationBroker
from runtime.mission.agent_identity import InvocationRole
from runtime.mission.intent_planner import (
    GENERAL_PLAN_SCHEMA, GENERAL_PLAN_RESPONSE_FORMAT, admit_general_plan,
    owner_constraints,
)
from runtime.mission.model_entrypoint import ModelEntrypoint
from runtime.mission.modular_chat import CHAT, ModularChat
from runtime.tools import public_web

MODEL = 'openai/gpt-4o-mini'
T1 = ('Find one publication about the LuciferSun Constant on Zenodo. Open the record '
      'and give the title, year, DOI and link. Based on the abstract, describe in one '
      'sentence what the constant is about. If reading the record fails, report the '
      'status and do not guess. Do not save files and do not use GitHub.')
T4 = 'find lsc on zenodo about neutrino'


def adapter():
    a = provider.ModularOpenRouter()
    a._reason = None
    a._catalog = {MODEL: {'id': MODEL, 'supported_parameters': [
        'tools', 'tool_choice', 'response_format', 'max_tokens'], 'price_class': 'PAID'}}
    return a


def plan_for(prompt):
    subject = 'LuciferSun Constant' if prompt == T1 else 'lsc'
    start = prompt.index(subject)
    return {'decision': 'PUBLIC_SEARCH', 'message': 'current', 'start': start,
            'end': start + len(subject), 'read_sources': True, 'metadata': [],
            'steps': [{'tool': 'zenodo_search', 'purpose': 'search'},
                      {'tool': 'web_fetch', 'purpose': 'read_record'},
                      {'tool': 'synthesize', 'purpose': 'synthesize'}],
            'constraints': {'no_files': False, 'no_github': False, 'no_download': False},
            'requirements': ['title', 'year', 'doi', 'link', 'abstract_summary', 'status_if_fail'],
            'language': 'en'}


@pytest.mark.parametrize('bad', [GENERAL_PLAN_SCHEMA,
    {'name': 'outer', 'strict': True, 'schema': GENERAL_PLAN_RESPONSE_FORMAT},
    {**GENERAL_PLAN_RESPONSE_FORMAT, 'extra': 1},
    {**GENERAL_PLAN_RESPONSE_FORMAT, 'strict': False},
    '{broken'])
def test_invalid_wrapper_never_sends(monkeypatch, bad):
    a = adapter()
    monkeypatch.setattr(provider, 'read_openrouter_api_key', lambda: 'runtime-test-credential')
    monkeypatch.setattr(provider, '_complete', lambda *args, **kw: pytest.fail('unexpected POST'))
    events = []
    request = ModelEntrypoint.prepare(ExactRequest('openrouter', MODEL,
        (ChatMessage('user', T1),), 256, max_input_tokens=16384,
        response_schema_json=bad if type(bad) is str else json.dumps(bad)),
        InvocationRole.INTENT_PLANNER, sink=events.append)
    from providers.exact import CancellationToken
    with pytest.raises(ExactCallError, match='MODEL_RESPONSE_CONTRACT_MISMATCH|INVALID_RESPONSE_SCHEMA'):
        a.generate(request, CancellationToken())
    assert events == []


class Response:
    def __init__(self, status, body):
        self.status, self.body = status, body
    def read(self, count):
        assert count <= 8193
        return self.body[:count]


@pytest.mark.parametrize('status', [400, 401, 403, 429, 500, 503])
def test_bounded_error_body(status):
    body = json.dumps({'error': {'code': 422, 'param': 'response_format.json_schema.schema',
                                  'message': 'private response text'}}).encode()
    meta = provider._error_metadata(Response(status, body), lambda: None)
    assert meta == {'provider': 'openrouter', 'http_status': status,
                    'provider_error_code': 'PROVIDER_CODE_422',
                    'error_param': 'response_format.json_schema.schema'}


def test_untrusted_fields_and_oversized_body():
    for body in (b'{"error":{"param":"messages.PRIVATEVALUE","code":"PRIVATEVALUE"}}',
                 b'<html>bad gateway', b'{"error":{"param":"model"}}' + b' ' * 9000,
                 b'{"error":{"param":"model","param":"messages"}}'):
        meta = provider._error_metadata(Response(400, body), lambda: None)
        assert meta == {'provider': 'openrouter', 'http_status': 400,
                        'provider_error_code': 'PROVIDER_HTTP_400'}
    assert not sanitize_diagnostics({'error_param': 'messages.PRIVATEVALUE',
                                     'provider_error_code': 'PRIVATEVALUE'})


def test_stop_not_swallowed_during_diagnostics():
    checks = []
    def check():
        checks.append(True)
        if len(checks) == 2:
            raise ExactCallError('CANCELLED')
    with pytest.raises(ExactCallError, match='CANCELLED'):
        provider._error_metadata(Response(400, b'{}'), check)


# T4 is included here to exercise the planner transport and journal, not to
# certify semantic relevance of a noncontiguous subject ('lsc ... neutrino').
@pytest.mark.parametrize('prompt, outcome', [(T1, 'ok'), (T4, 'ok'), (T4, '400'),
    (T4, '503'), (T4, 'body_error'), (T4, 'timeout'), (T4, 'invalid')])
def test_real_core_serializer_and_durable_claim(tmp_path, monkeypatch, prompt, outcome):
    a = adapter()
    monkeypatch.setattr(provider, 'read_openrouter_api_key', lambda: 'runtime-test-credential')
    calls, searches = [], []
    def claim():
        paths = list(tmp_path.glob('turn-*.json'))
        assert len(paths) == 1
        return json.loads(paths[0].read_text())
    def complete(body, key, limit, cancel, deadline, **options):
        payload = json.loads(body)
        calls.append(payload)
        assert payload['response_format'] == {'type': 'json_schema', 'json_schema': GENERAL_PLAN_RESPONSE_FORMAT}
        assert payload['provider'] == {'allow_fallbacks': False, 'require_parameters': True}
        assert 'temperature' not in payload and payload['max_tokens'] == 256
        assert 'tools' not in payload
        record = claim()
        assert record['state'] == 'CLAIMED'
        row, = record['invocations']
        assert row['state'] == 'WIRE_VALIDATED'
        assert row['request_sha256'] == hashlib.sha256(body).hexdigest()
        canonical = json.dumps(GENERAL_PLAN_SCHEMA, ensure_ascii=False, sort_keys=True,
                               separators=(',', ':')).encode()
        assert row['schema_sha256'] == hashlib.sha256(canonical).hexdigest()
        options['before_send']()
        row, = claim()['invocations']
        assert row['lifecycle'] == ['WIRE_VALIDATED', 'POST_INTENT']
        assert row['state'] == 'POST_INTENT'
        if outcome in ('400', '503'):
            status = int(outcome)
            meta = provider._error_metadata(Response(status, b'{"error":{"param":"response_format"}}'), lambda: None)
            raise ExactCallError(f'PROVIDER_HTTP_{status}', safe_metadata=meta)
        if outcome == 'body_error':
            return b'{"error":{"code":400,"param":"response_format"}}'
        if outcome == 'timeout':
            raise ExactCallError('TRANSPORT_TIMEOUT')
        if outcome == 'invalid':
            return b'not-json'
        return json.dumps({'id': 'gen-fixture-1', 'model': MODEL,
            'choices': [{'message': {'role': 'assistant', 'content': json.dumps(plan_for(prompt))},
                         'finish_reason': 'stop'}], 'usage': {'prompt_tokens': 100,
                         'completion_tokens': 100, 'total_tokens': 200, 'cost': 0}}).encode()
    def search(query, *args, **kw):
        searches.append(query)
        return {'index': 'Zenodo', 'results': []}
    monkeypatch.setattr(provider, '_complete', complete)
    monkeypatch.setattr(public_web, 'search_zenodo', search)
    monkeypatch.setattr(public_web, 'fetch_page', lambda *args, **kw: pytest.fail('unexpected read'))
    chat = ModularChat(tmp_path, manager=None, live=a, web_agent=True,
                       browser_broker=PublicNavigationBroker())
    try:
        def ask():
            return chat.request('a' * 64, CHAT, {'id': '1' * 32, 'prompt': prompt,
                'mode': 'AUTO', 'model': MODEL}, session_expires=time.monotonic() + 60,
                document_guard=lambda: None)
        if outcome == 'ok':
            ask()
            assert len(searches) == 1
        else:
            with pytest.raises(ExactCallError):
                ask()
            assert searches == []
        row, = claim()['invocations']
        terminal = 'OBSERVED' if outcome == 'ok' else 'REJECTED' if outcome == '400' else 'UNKNOWN'
        assert row['lifecycle'] == ['WIRE_VALIDATED', 'POST_INTENT', terminal]
        assert row['state'] == terminal and row['automatic_retry'] is False
        assert len(calls) == 1
        if outcome == '400':
            assert row['http_status'] == 400 and row['error_param'] == 'response_format'
        elif outcome == '503':
            assert row['http_status'] == 503
        elif outcome == 'body_error':
            assert row['http_status'] == 200 and row['provider_error_code'] == 'PROVIDER_CODE_400'
            assert row['error_code'] == 'MOD_PROVIDER_ERROR'
        if outcome != 'ok':
            assert claim()['state'] == 'UNKNOWN' and claim()['automatic_retry'] is False
        with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
            ask()
        assert len(calls) == 1
    finally:
        chat.close()


def test_owner_bans_and_single_result_remain_binding():
    assert owner_constraints(T1) == frozenset({'no_files', 'no_github'})
    plan = admit_general_plan(plan_for(T1), T1)
    assert plan is not None and plan.result_limit == 1
    assert plan.constraints == frozenset({'no_files', 'no_github'})
