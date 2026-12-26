"""Two-source OPR-03 review specimen. No live transport, credential or browser."""
from decimal import Decimal
import hashlib
import json

import pytest

from providers.exact import ExactCallError
from providers.modular_openrouter import ModularOpenRouter, _routing_ceiling
from runtime.mission.model_entrypoint import ModelEntrypoint
from runtime.mission.modular_agent_usage import AgentUsage
from runtime.mission.owner_public_search import INDEX, EXCERPT_BYTES, READ_SECONDS, TURN_SECONDS
from runtime.tools import public_web
import test_owner_public_search as fixture
from test_owner_public_read import OwnerWire, counts

QUESTION = 'Compare the distance to the Andromeda Galaxy from two independent sources.'
MODEL = 'openai/gpt-4.1-mini'
RATES = dict(prompt='0.0000004', completion='0.0000016', request='0')
ROLES = ('INTENT_PLANNER', 'BROWSER_PROPOSER', 'SYNTHESIZER')
OUTPUT = (192, 384, 2048)
INPUT = 24576
TOTAL = Decimal('0.0336896')


def _price(output):
    return INPUT * Decimal(RATES['prompt']) + output * Decimal(RATES['completion'])


def _project(request, step):
    """Build only a price-limited CPL byte projection, never call a paid adapter."""
    assert request.transport_scope == 'TEST' and request.requested_model == MODEL
    assert request.provider_connection_id == 'openrouter' and not request.direct_chat
    assert request.max_output_tokens == OUTPUT[step] and request.max_input_tokens == INPUT
    assert request.max_response_bytes == 32768 and request.timeout_seconds == 8
    assert request.invocation.phase.value == ('INITIAL', 'AFTER_TOOL', 'FINAL')[step]
    assert not request.invocation.grant.names and request.invocation.role.value == ROLES[step]
    data = json.loads(request.messages[1].content)
    assert set(data) == {'question', 'untrusted_web_data', 'limit'}
    assert data['question'] == QUESTION and data['limit'] == 2
    rows = data['untrusted_web_data']
    fields = (set(), {'id', 'host', 'title', 'snippet'}, {'id', 'excerpt', 'truncated'})[step]
    assert len(rows) == (0, 2, 2)[step] and all(set(row) == fields for row in rows)
    if step == 2:
        assert all(len(row['excerpt'].encode()) <= EXCERPT_BYTES and not row['truncated'] for row in rows)
    # This is the requested ceiling, not a discovery result or an authorized route.
    proposed = dict(upstream='openai', price_class='PAID', supported_parameters=['max_completion_tokens'])
    draft = ModularOpenRouter._body(request, proposed)
    ModularOpenRouter._bound_output(draft, request, proposed)
    draft['provider']['max_price'] = _routing_ceiling(RATES)
    assert draft['provider'] == dict(only=['openai'], order=['openai'], require_parameters=True,
                                     allow_fallbacks=False, max_price=dict(prompt='0.4', completion='1.6', request='0'))
    assert set(draft) == {'model', 'messages', 'max_completion_tokens', 'provider', 'stream', 'n', 'plugins'}
    assert {plugin['id'] for plugin in draft['plugins']} == {'web', 'file-parser', 'response-healing'}
    assert all(plugin['enabled'] is False for plugin in draft['plugins'])
    encoded = json.dumps(draft, allow_nan=False, ensure_ascii=False).encode()
    assert len(encoded) <= 32768 and not any(k in encoded for k in (b'https://', b'http://', b'Authorization:'))
    receipt = ModelEntrypoint.wire(request, encoded)
    assert not receipt['operations'] and receipt['transport_scope'] == 'TEST'
    return dict(role=receipt['role'], phase=receipt['phase'], scope='TEST', model=receipt['model'],
                input_cap=INPUT, fixture_input_bound=request.input_bound(), output_cap=OUTPUT[step],
                timeout_s=request.timeout_seconds, max_response_bytes=request.max_response_bytes,
                allowed_row_fields=sorted(fields), row_count=len(rows), system_sha256=receipt['system_sha256'],
                projected_body_sha256=hashlib.sha256(encoded).hexdigest(),
                ceiling_usd=format(_price(OUTPUT[step]), 'f'))


def test_ceiling_is_not_credit(tmp_path, monkeypatch):
    assert sum(map(_price, OUTPUT)) == TOTAL
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', str(TOTAL))
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', str(TOTAL))
    counter = AgentUsage(tmp_path, lambda: None)
    for n, cap in enumerate(OUTPUT):
        counter.reserve_model(_price(cap), dict(invocation_id=str(n)))
    assert counter._charged(counter.model) == TOTAL
    with pytest.raises(ExactCallError, match='MOD_AGENT_COST_LIMIT'):
        counter.reserve_model(Decimal('0.0000001'), {})
    assert len(counter.model) == 3


def test_two_source_composition_test_only(tmp_path, monkeypatch):
    assert INDEX is public_web.WIBY and (READ_SECONDS, TURN_SECONDS, EXCERPT_BYTES) == (10, 180, 1900)
    monkeypatch.setattr(fixture, 'MODEL', MODEL)
    with fixture.local(tmp_path, monkeypatch, risk=3) as h:
        urls = ['https://alpha.example.org/atlas', 'https://beta.example.net/atlas']
        rows = [dict(URL=url, Title='Andromeda Galaxy', Snippet='Synthetic description') for url in urls]
        texts = ['Andromeda Galaxy distance sample 21.', 'Andromeda Galaxy distance sample 22.']
        h.wire.responses[:] = [OwnerWire.ok(json.dumps(rows).encode(), b'Content-Type: application/json\r\n')]
        h.wire.responses.extend(OwnerWire.ok(('<main>' + s + '</main>').encode()) for s in reversed(texts))

        def dom(ack):
            text = texts[1 if h.wire.sni[-1] == 'beta.example.net' else 0]
            assert text in h.process.markup
            return counts(dict(ack, title='Andromeda Galaxy', text=text, full_text=text))

        h.process.edit_ack = dom

        def model(step, answer):
            if step == 0:
                return {'query': 'Andromeda Galaxy'}
            if step == 2:
                answer['term'] = 'distance'
            return answer

        h.model.rewrite = model
        calls = []
        test_exact = h.manager.generate_exact

        def inspect(request, *args, **kwargs):
            calls.append(_project(request, len(calls)))
            return test_exact(request, *args, **kwargs)

        monkeypatch.setattr(h.manager, 'generate_exact', inspect)
        body = fixture.payload(prompt=QUESTION, limit=2)
        code, result = fixture.run(h, body)
        assert code == 200 and result['state'] == 'OBSERVED', result.get('error')
        assert result['formal_live44'] == 'HELD' and result['offline'] and not result['automatic_retry']
        assert result['cost_usd'] == '0' and result['model_calls'] == len(calls) == 3
        assert [c['role'] for c in calls] == list(ROLES)
        assert sum(Decimal(c['ceiling_usd']) for c in calls) == TOTAL
        assert [v['target'] for v in h.reviews] == [INDEX.host, *reversed(urls)]
        assert all(v['max_gets'] == 3 and v['transport'] == 'OFFLINE_FIXTURE' for v in h.reviews)
        assert len(h.wire.requests) == 3 and not h.wire.open_sockets and len(h.process.fds) == 2
        assert all(b'github.com/' not in frame for frame in h.wire.requests)
        assert not any(v in c for c in h.wire.requests for v in (b'Cookie:', b'Authorization:'))
        assert result['lines'] == [f'“{s}”\n{url}' for s, url in reversed(list(zip(texts, urls)))]
        assert [v['value'] for v in result['values']] == ['22', '21']
        assert all(page['receipt']['render_mode'] == 'OFFLINE_FIXTURE' for page in result['sources'])
        proof = fixture.evidence(h, body)
        assert proof['answer_sha256'] == fixture.digest(result)
        assert len({a['warrant_sha256'] for a in proof['attempts'] if a['state'] == 'OBSERVED'}) == 3
    assert h.q.modular.writer is None
    print('OPR03_TEST_ONLY ' + json.dumps(dict(
        question=QUESTION, model=MODEL, index=INDEX.host, projected=calls, cost_usd='0',
        max_requested_usd=str(TOTAL), effect_count=3, read_evidence_sha256=proof['answer_sha256'],
        model_and_browser='FIXTURES', writer_released=True, live_enabled=False), sort_keys=True))
