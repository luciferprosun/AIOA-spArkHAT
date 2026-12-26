"""One real Native AUTO turn per fixture, with in-memory provider envelopes."""
from dataclasses import replace
import hashlib
import json
import time

import pytest

from providers.config import ProviderManager
from providers.exact import CancellationToken, ChatMessage, ExactCallError, ExactRequest
from providers.model_capabilities import CapabilityEvidence, ModelCapabilities, Verification
from providers.tool_calling import ExecutionReceipt, native_response
from runtime.core_admission import Capability
from runtime.mission.agent_identity import InvocationRole
from runtime.mission.model_entrypoint import ModelEntrypoint
from runtime.mission.modular_agent_policy import PublicReadScope
from runtime.mission.modular_agent_usage import AgentUsage
from runtime.mission.modular_hsce import TaskFrame
from runtime.mission.modular_read import PATH, ReadTurn
from runtime.mission.modular_web_agent import WebAgentTurn
from runtime.tools import public_web
from test_live40_native_auto import MODEL, bound, hub
from test_spark_browser_pdf import request


GOAL = 'Find an article about forest restoration.'
ID = 'provider_call_321'
FAMILIES = ('gemini', 'anthropic', 'deepseek', 'local', 'openai-compat')


def envelope(family, answer=None):
    call = bound('web_search', {'query': 'forest'}, GOAL, ident=ID, evidence='SEARCH')
    args = json.loads(call['function']['arguments'])
    ack = 'gen_2' if answer else 'gen_1'
    if family == 'gemini':
        parts = [{'text': answer}] if answer else [
            {'text': 'Search'}, {'functionCall': dict(id=ID, name='web_search', args=args)}]
        return dict(modelVersion=MODEL, responseId=ack,
                    candidates=[dict(finishReason='STOP', content=dict(role='model', parts=parts))])
    if family == 'anthropic':
        blocks = [dict(type='text', text=answer or 'Search')]
        if not answer:
            blocks.append(dict(type='tool_use', name='web_search', input=args, id=ID))
        return dict(model=MODEL, id=ack, type='message', role='assistant', content=blocks,
                    stop_reason='end_turn' if answer else 'tool_use')
    message = dict(role='assistant', content=answer)
    if not answer:
        message['tool_calls'] = [call]
    return dict(model=MODEL, id=ack, choices=[dict(message=message, finish_reason='stop' if answer else 'tool_calls')])


def conversation(hub, family, fault=None):
    q, token = hub.question, hub.tokens[0]
    root = hub.state / 'manager'
    state = root / 'state'
    state.mkdir(parents=True)
    (state / 'providers.json').write_text(json.dumps({'providers': [dict(name=family, model=MODEL, enabled=True)]}))
    (state / 'model_config.json').write_text(json.dumps({'model': family + '/' + MODEL}))
    endpoint = 'fixture://' + family
    manager = ProviderManager(root, state_dir=root, fixture_base_url=endpoint)
    cap = ModelCapabilities.from_catalog(family, dict(id=MODEL, endpoint_id=endpoint, context_length=64000,
        supported_parameters=['tools', 'tool_choice'], supports_tool_choice={'auto': fault != 'choice'}))
    first = json.dumps(envelope(family)).encode()
    # Actual local wire vector, scoped to TEST only. Never upgrade a catalog or an endpoint.
    _, assistant, proposal, _ = native_response(family, MODEL, first, final=False)
    assert manager.normalize_tool_call(family, proposal).call_id == ID
    now = time.time()
    evidence = CapabilityEvidence(cap.identity, frozenset({'native_tool_calling'}), Verification.FIXTURE_VERIFIED,
                                  now - 60, now - 1 if fault == 'expired' else now + 120,
                                  hashlib.sha256(first).hexdigest())
    session = q._sessions[token].identity_sha256
    frame = TaskFrame.start(hashlib.sha256(session.encode()).hexdigest(), hub.turn_id, GOAL, frozenset())
    scope = PublicReadScope(frame, (), True, False, public_web.BRAVE, time.monotonic() + 30, None, True)
    def guard():
        assert request(q, PATH, token=token)[0] == 200
    read = ReadTurn(q.modular.read_host, session, hub.turn_id, GOAL, MODEL, guard)
    agent = WebAgentTurn(native=scope, read_turn=read)
    prepared = ModelEntrypoint.prepare(ExactRequest('fixture-' + family, MODEL,
        (ChatMessage('user', GOAL),), 512, transport_scope='TEST'),
        InvocationRole.PRIMARY_AGENT, turn_id=hub.turn_id, session=session)
    claim = q.modular.state / ('turn-' + hub.turn_id + '.json')
    def persist():
        claim.write_text(json.dumps(dict(execution=agent.execution, agent_usage=budget.snapshot())))
    budget = AgentUsage(q.modular.state, persist, claim=claim)
    cancel = CancellationToken()
    seen = []

    def boundary(identity, body, cancellation, deadline):
        assert identity == cap.identity and cancellation is cancel
        assert budget.model[-1]['state'] == 'POST_INTENT'
        assert budget.model[-1]['request_sha256'] == hashlib.sha256(body).hexdigest()
        payload = json.loads(body)
        seen.append(payload)
        if len(seen) == 1:
            assert not hub.reviews and not hub.searches and payload['tools']
            if fault == 'stop_before':
                cancel.cancel()
            if fault == 'lost_ack':
                raise TimeoutError
            return first
        assert len(seen) == 2 and 'tools' not in payload and len(hub.searches) == 1
        assert len(hub.reviews) == 1
        review, view, _ = hub.reviews[0]
        assert view['route'] == endpoint and view['capability_revision'] == cap.revision
        assert view['arguments'] == {'query': 'forest'}
        host = read.host
        reader = host.core.local_operator(Capability.READ)
        assert host.journal.inspect(reader, review.warrant)['outcome']['contract_type'] == 'Applied'
        consumption = host.ledger.inspect(reader, review.warrant)
        assert consumption['effect_verified'] is False and consumption['grants_replay'] is False
        previous, result = payload.get('contents', payload.get('messages'))[-2:]
        assert previous == json.loads(assistant)
        if family == 'gemini':
            part = result['parts'][0]['functionResponse']
            assert part['id'] == ID and part['name'] == 'web_search'
            data = part['response']
        elif family == 'anthropic':
            block = result['content'][0]
            assert block['type'] == 'tool_result' and block['tool_use_id'] == ID
            data = json.loads(block['content'])
        else:
            assert result['role'] == 'tool' and result['tool_call_id'] == ID
            data = json.loads(result['content'])
        attempt, = agent.execution['attempts']
        assert attempt['operation_sha256'] == review.warrant.operation_hash
        assert data['untrusted_web_data']['receipt_sha256'] == ExecutionReceipt.seal(attempt)
        assert 'warrant_sha256' not in str(payload) and view['review_digest'] not in str(payload)
        if fault == 'lost_final':
            raise TimeoutError
        return json.dumps(envelope(family, hub.search_result())).encode()

    manager.bind_tool_fixture(cap, evidence, boundary)
    if fault == 'denied':
        hub.decide = lambda view: 'deny'
    if fault == 'budget':
        (budget.state / 'turn-prior.json').write_text(json.dumps({'agent_usage': dict(
            month=budget.month, model=[dict(charged_usd=str(budget.month_cap + 1))], brave=0)}))
    if fault == 'revoked':
        manager.provider_chain[0].enabled = False
    if fault == 'wrong_model':
        prepared = replace(prepared, requested_model='foreign/model')
    if fault == 'foreign_session':
        agent.task = replace(agent.task, session_id='0' * 64)
    if fault == 'foreign_turn':
        agent.task = replace(agent.task, turn_id='e' * 32)
    if fault == 'foreign_family':
        manager.fixture_base_url = 'fixture://other'
    if fault in ('route', 'revision', 'task', 'receipt', 'stop_after', 'wrong_id', 'args', 'name',
                 'forged', 'duplicate', 'reorder', 'assistant_state'):
        append = agent._append_observation
        def tamper(turns, call, namespace, result):
            append(turns, call, namespace, result)
            if fault == 'route':
                manager.current_model = 'changed/' + MODEL
            elif fault == 'revision':
                manager._tool_fixture = replace(cap, revision='changed'), evidence, boundary
            elif fault == 'task':
                agent.task = replace(agent.task, task_id='e' * 32)
            elif fault == 'stop_after':
                cancel.cancel()
            elif fault == 'wrong_id':
                turns[-1] = replace(turns[-1], tool_call_id='changed')
            elif fault in ('name', 'args'):
                changed = replace(call, **({'name': 'web_fetch'} if fault == 'name' else {'arguments_json': '{}'}))
                turns[0] = replace(turns[0], tool_calls=(changed,))
            elif fault == 'assistant_state':
                pending = list(manager._tool_pending)
                pending[3] = pending[3].replace('Search', 'Other')
                assert pending[3] != manager._tool_pending[3]
                manager._tool_pending = tuple(pending)
            elif fault == 'duplicate':
                turns.extend(turns[:])
            elif fault == 'reorder':
                turns.reverse()
            else:
                data = json.loads(turns[-1].content)
                data[namespace]['receipt_sha256' if fault == 'receipt' else 'status'] = 'foreign'
                turns[-1] = replace(turns[-1], content=json.dumps(data))
        agent._append_observation = tamper
    try:
        answer, _, status = agent.run(manager, prepared, cancel, (), lambda *a: None, generation_guard=guard,
                                      budget=budget, persist=persist)
    except ExactCallError as error:
        if fault == 'wrong_model':
            assert error.code == 'IDENTITY_HELD' and not seen and not hub.reviews and not budget.model
            answer, status = '', error.code
        else:
            assert fault in ('stop_before', 'stop_after') and error.code == 'CANCELLED'
            answer, status = '', 'STOPPED'
    assert manager._tool_phase == 'terminal' and manager._tool_pending is None
    return agent, manager, budget, seen, answer, status


@pytest.mark.parametrize('family', FAMILIES)
def test_managed_round(hub, family):
    agent, manager, budget, seen, answer, status = conversation(hub, family)
    assert status == 'SEARCH_OBSERVED', (status, agent.execution.get('reason'))
    assert answer and len(seen) == 2 and len(hub.searches) == 1 and len(hub.reviews) == 1
    assert [r['state'] for r in budget.model] == ['OBSERVED', 'OBSERVED']
    assert manager._tool_phase == 'terminal' and manager._tool_pending is None
    attempt, = agent.execution['attempts']
    print('MANAGED_PROOF', json.dumps(dict(family=family, route='fixture://' + family,
        approval=hub.reviews[0][0].warrant.approval_digest, correlation=hashlib.sha256(ID.encode()).hexdigest(),
        capability_revision=budget.model[0]['capability_revision'], requests=[r['request_sha256'] for r in budget.model],
        generations=[r['generation_sha256'] for r in agent.generations], call=attempt['native_call_sha256'],
        operation=attempt['operation_sha256'], readback=attempt['readback_sha256'],
        result=attempt['result_sha256'], receipt=attempt['receipt_sha256'], status=status)))


@pytest.mark.parametrize('fault,posts,effects', [
    *[(name, 0, 0) for name in ('choice', 'expired', 'revoked', 'wrong_model', 'foreign_session',
                                'foreign_turn', 'foreign_family', 'budget')],
    *[(name, 1, 0) for name in ('denied', 'stop_before', 'lost_ack')],
    *[(name, 1, 1) for name in ('route', 'revision', 'task', 'receipt', 'stop_after', 'wrong_id',
                                'args', 'name', 'forged', 'duplicate', 'reorder', 'assistant_state')],
    ('lost_final', 2, 1),
])
def test_no_fallback(hub, fault, posts, effects):
    agent, manager, budget, seen, _, status = conversation(hub, 'gemini', fault)
    if fault == 'wrong_model':
        assert status == 'IDENTITY_HELD'
    else:
        assert status in ('HELD', 'UNKNOWN', 'STOPPED', 'MODEL_ERROR')
    assert len(seen) == posts and len(hub.searches) == effects
    if fault.startswith('lost'):
        assert status == 'UNKNOWN' and budget.model_state() == 'UNKNOWN'
    assert all(not row['automatic_retry'] for row in budget.model)


@pytest.mark.parametrize('bad', ['missing_id', 'signature', 'duplicate', 'malformed', 'oversize',
                                 'wrong_model', 'nonfinite', 'opaque_block', 'duplicate_key'])
def test_closed_native_state(bad):
    family = 'anthropic' if bad == 'opaque_block' else 'gemini'
    data = envelope(family)
    if family == 'gemini':
        parts = data['candidates'][0]['content']['parts']
        if bad == 'missing_id':
            del parts[-1]['functionCall']['id']
        elif bad == 'signature':
            parts[-1]['thoughtSignature'] = 'opaque'
        elif bad == 'duplicate':
            parts.append(parts[-1])
        elif bad == 'malformed':
            data['candidates'] = []
        elif bad == 'oversize':
            parts[0]['text'] = 'x' * 32768
        elif bad == 'wrong_model':
            data['modelVersion'] = 'other/model'
        elif bad == 'nonfinite':
            parts[-1]['functionCall']['args']['unbounded'] = float('inf')
    else:
        data['content'].insert(0, dict(type='thinking', signature='opaque'))
    raw = json.dumps(data).encode()
    if bad == 'duplicate_key':
        raw = b'{"responseId":"foreign",' + raw[1:]
    with pytest.raises(ExactCallError):
        native_response(family, MODEL, raw, final=False)


@pytest.mark.parametrize('family', FAMILIES)
def test_fixture_route_never_live(family):
    request = ExactRequest('fixture-' + family, MODEL, (ChatMessage('user', GOAL),), 512)
    with pytest.raises(ExactCallError, match='UNSUPPORTED_STRICT_CPL'):
        request.validate()
