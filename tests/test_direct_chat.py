"""Exercise the owner composer, the existing worker and real fixture response code offline."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from email.message import Message
from io import BytesIO
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from critical_loop.service import SEQUENCE
from providers.config import FREE_READ_MODEL, ProviderManager
from providers.exact import ExactCallError
from providers.openrouter_catalog import PAID_QUESTION_MODEL, PAID_QUESTION_UPSTREAM, PAID_QUESTION_ENDPOINTS_PATH
from runtime.mission.question import QuestionMission


MODEL = PAID_QUESTION_MODEL
OTHER = 'example/unenrolled'
CATALOG_ROUTE = {
    'status': 'TARIFF_OBSERVED', 'model': MODEL, 'upstream': PAID_QUESTION_UPSTREAM,
    'endpoint': 'https://openrouter.ai/api/v1/chat/completions',
    'source': 'https://openrouter.ai' + PAID_QUESTION_ENDPOINTS_PATH,
    'context_length': 65536, 'max_completion_tokens': 4096,
    'pricing_usd': {'prompt': '0.00000006', 'completion': '0.00000036',
                    'input_cache_read': '0.000000003', 'input_cache_write': '0.000000075'},
}


@pytest.fixture
def owner(tmp_path):
    operator = tmp_path / 'operator.env'
    operator.write_text('AIOA_QUESTION_TOKEN=' + '1' * 64 + '\n')
    operator.chmod(0o600)
    catalog = {
        'status': 'CATALOG_AVAILABLE', 'retrieved_at': datetime.now(timezone.utc).isoformat(),
        'models': [{'id': model, 'kind': 'EXACT', 'proposal_selectable': True, 'price_class': price,
                    'context_length': 65536, 'input_modalities': ['text'], 'output_modalities': ['text'],
                    'supported_parameters': ['response_format'] if model == MODEL else [],
                    'pricing_override_count': 0, 'pricing_usd': {'prompt': '0', 'completion': '0'}}
                   for model, price in ((MODEL, 'PAID'), (FREE_READ_MODEL, 'FREE'), (OTHER, 'FREE'))],
        'paid_question_route': deepcopy(CATALOG_ROUTE), 'paid_question_key_budget': 'NO_LIMIT_REPORTED',
    }
    server = Mock(server_address=('127.0.0.1', 8173))
    server.serve_forever.return_value = None

    def connect(host, port, **_kwargs):
        assert (host, port) == server.server_address
        connection = Mock(sock=None)

        def post(method, path, body, headers):
            assert method == 'POST'
            handler_type = make_server.call_args.args[1]
            handler = object.__new__(handler_type)
            handler.path = path
            handler.headers = {**headers, 'Content-Length': str(len(body))}
            handler.rfile, handler.wfile = BytesIO(body), BytesIO()
            handler.send_response = Mock()
            handler.send_error = Mock()
            handler.send_header = Mock()
            handler.end_headers = Mock()
            handler.do_POST()
            response_body = handler.wfile.getvalue()
            sent_headers = dict(call.args for call in handler.send_header.call_args_list)
            status, = handler.send_response.call_args.args
            reply = Mock(status=status, chunked=False)
            reply.getheader.side_effect = sent_headers.get
            reply.isclosed.side_effect = [False, True]
            reply.read1.return_value = response_body
            connection.getresponse.return_value = reply

        connection.request.side_effect = post
        return connection

    with (patch('critical_loop.fixture.ThreadingHTTPServer', return_value=server) as make_server,
          patch('http.client.HTTPConnection', side_effect=connect) as transport,
          patch('http.client.HTTPSConnection', side_effect=AssertionError('unexpected network')) as https,
          patch('providers.config.read_openrouter_api_key', side_effect=AssertionError('unexpected key')) as secret):
        question = QuestionMission(tmp_path, fixture=True, openrouter_catalog=True, owner_model_control=True)
        question.loop.manager._openrouter_catalog = catalog
        try:
            yield question, question.create_session()['token'], catalog, transport
        finally:
            if not question._closed:
                question.close()
            https.assert_not_called()
            secret.assert_not_called()


def propose(owner, prompt, *, token=None, mode='plain', scope='TEST', model=MODEL, memory=True, knowledge='general'):
    question, current, catalog, _ = owner
    selection = {'primary': model, 'catalog_retrieved_at': catalog['retrieved_at']}
    payload = {'mode': mode, 'prompt': prompt, 'model_selection': selection, 'knowledge_profile': knowledge}
    if mode == 'plain':
        payload.update(execution_scope=scope, memory_hat=memory)
    else:
        selection['critics'] = [None] * 3
    return question.request(token or current, 'POST', '/api/chat', payload)[1]


def approval(view):
    return {name: view[name] for name in ('run_id', 'plan_hash', 'nonce')}


def complete(owner, view, *, token=None):
    question, current, _, _ = owner
    assert question.request(token or current, 'POST', '/api/cpl/start', approval(view))[0] == 202
    result = question.loop.wait(view['run_id'], timeout=5)
    assert result['execution_status'] == 'COMPLETED', result['error']
    return result


def test_plain_default_one_fixture_call_per_message_and_session_history(owner):
    question, token, _, transport = owner
    status = question.request(token, 'GET', '/api/status')[1]
    assert status['assistant']['default_mode'] == 'plain'
    assert status['direct_chat']['preferred_model'] == MODEL
    first = 'Zapamiętaj w tej rozmowie liczbę 47 i słowo „żuraw”.'
    one = propose(owner, first)['direct_chat']
    assert one['plan']['expected_generation_requests'] == 1
    assert one['plan']['roles'] == []
    assert one['plan']['models'] == [MODEL]
    transport.assert_not_called()
    answer = complete(owner, one)
    assert first in answer['final_answer']
    assert answer['generation_requests'] == 1
    assert answer['reviews'] == [] and answer['draft'] is None
    assert answer['plan']['scope'] == 'TEST'
    assert answer['provider_results'][0].get('reported_model') is None
    assert answer['provider_results'][0]['fixture_request_id'] == 'local-fixture-1'
    assert question.loop.verify(one['run_id'], answer['evidence_chain'])['ok']

    second = '/literal text · co podałem wcześniej?'
    followup = propose(owner, second, knowledge='german-law')['direct_chat']
    two = complete(owner, followup)
    assert question._fixture.requests[1]['model'] == MODEL
    messages = question._fixture.requests[1]['messages']
    assert [message['role'] for message in messages] == ['system', 'user', 'assistant', 'user']
    context, separator, prompt = messages[-1]['content'].partition('\n\nCurrent user message:\n')
    assert separator
    assert [messages[1]['content'], messages[2]['content'], prompt] == [first, answer['final_answer'], second]
    assert 'de-minimum-wage-2026' in context and '"hat"' in context
    assert 'de-minimum-wage-2026' not in messages[0]['content']
    assert first in two['final_answer'] and second in two['final_answer']
    assert len(question._fixture.requests) == transport.call_count == 2
    assert all(not {'tools', 'response_format', 'plugins'} & body.keys() for body in question._fixture.requests)
    with pytest.raises(ExactCallError, match='AUTHORIZATION_ALREADY_CONSUMED'):
        question.request(token, 'POST', '/api/cpl/start', approval(followup))

    held = propose(owner, 'Keep TEST output out of LIVE context.', scope='LIVE')['direct_chat']
    assert held['plan']['direct_chat']['history'] == []
    assert question.loop.get(followup['run_id'])['final_answer'] == two['final_answer']

    other_token = question.create_session()['token']
    with pytest.raises(ExactCallError, match='RUN_NOT_FOUND'):
        question.request(other_token, 'GET', '/api/cpl/runs/' + one['run_id'])
    complete(owner, propose(owner, 'Nowa sesja, bez HAT.', token=other_token, memory=False)['direct_chat'],
             token=other_token)
    messages = question._fixture.requests[-1]['messages']
    assert len(messages) == 2 and '"hat"' not in messages[0]['content']
    assert first not in json.dumps(messages)


def test_plain_and_cpl_keep_the_same_session_context_and_exact_roles(owner):
    question, token, _, transport = owner
    plain = complete(owner, propose(owner, 'An arbitrary plain topic.')['direct_chat'])
    cpl = propose(owner, 'Check this with CPL.', mode='cpl')['cpl']
    assert cpl['plan']['sequence'] == list(SEQUENCE)
    assert len(cpl['plan']['roles']) == 3
    assert json.loads(cpl['plan']['evidence'])['previous_exchange']['question'] == plain['plan']['prompt']
    reviewed = complete(owner, cpl)
    assert reviewed['generation_requests'] == 5 and len(reviewed['reviews']) == 3
    next_plain = complete(owner, propose(owner, 'Return to the normal conversation.')['direct_chat'])
    assert 'Check this with CPL.' in [row['content'] for row in question._fixture.requests[-1]['messages']]
    assert next_plain['generation_requests'] == 1 and transport.call_count == 7
    assert question.request(token, 'GET', '/api/cpl/runs/' + cpl['run_id'] + '/trace')[1]['ok']


def test_held_live_and_unqualified_model_do_not_run_the_fixture(owner):
    question, _, catalog, transport = owner
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_ROUTE_HELD'):
        propose(owner, 'An unenrolled proposal.', model=OTHER)
    held = propose(owner, 'An exact LIVE proposal.', scope='LIVE')
    assert held['status'] == 'HELD' and held['transcript'] is None
    assert held['reason'] == 'DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'
    view = held['direct_chat']
    assert 'nonce' not in view
    assert view['generation_requests'] == 0 and view['provider_results'] == []
    assert view['plan']['models'] == [MODEL] and view['plan']['scope'] == 'LIVE'
    assert view['plan']['cost']['upper_bound_usd'] is None
    assert view['plan']['cost']['published_rate_estimate_usd'] == '0.001413120'
    catalog['retrieved_at'] = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_CATALOG_HELD'):
        propose(owner, 'An expired tariff.')
    assert question._fixture.requests == []
    transport.assert_not_called()


def test_default_local_reply_works_without_a_catalog_credential(owner):
    question, _, catalog, transport = owner
    catalog.update(status='CATALOG_HELD', retrieved_at=None, models=[])
    planned = propose(owner, 'Czy mój lokalny test działa bez klucza?')['direct_chat']
    assert planned['plan']['models'] == [MODEL]
    assert planned['plan']['direct_chat']['binding']['catalog_retrieved_at'] is None
    assert planned['plan']['direct_chat']['binding']['published_rate_estimate_usd'] is None
    completed = complete(owner, planned)
    assert completed['final_answer'].startswith('Local TEST fixture received:')
    assert completed['plan']['cost']['upper_bound_usd'] == '0'
    assert question._fixture.requests[0]['model'] == MODEL
    transport.assert_called_once()


def test_plain_history_keeps_only_recent_complete_pairs_and_bounds_utf8(owner):
    question, _, _, transport = owner
    for index in range(4):
        complete(owner, propose(owner, f'Turn {index}.')['direct_chat'])
    long_prompt = 'ż' * 2048
    bounded = propose(owner, long_prompt)['direct_chat']
    assert [row['question'] for row in bounded['plan']['direct_chat']['history']] == ['Turn 1.', 'Turn 2.', 'Turn 3.']
    complete(owner, bounded)
    assert len(question._fixture.requests[-1]['messages']) == 8
    assert question._fixture.requests[-1]['messages'][-1]['content'].split('\n\nCurrent user message:\n', 1)[-1] == long_prompt
    with pytest.raises(ExactCallError, match='INVALID_QUESTION'):
        propose(owner, long_prompt + 'a')
    assert transport.call_count == 5


def test_selected_model_is_exact_and_plain_rejects_critic_bindings(owner):
    question, token, catalog, transport = owner
    payload = {'mode': 'plain', 'prompt': 'Use the explicit selection.', 'execution_scope': 'TEST',
               'model_selection': {'primary': FREE_READ_MODEL, 'catalog_retrieved_at': catalog['retrieved_at'],
                                   'critics': [MODEL] * 3}}
    with pytest.raises(ExactCallError, match='OWNER_MODEL_SELECTION_INVALID'):
        question.request(token, 'POST', '/api/chat', payload)
    specified = propose(owner, payload['prompt'], model=FREE_READ_MODEL)['direct_chat']
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_FIXTURE_FENCE_REQUIRED'):
        question.loop.start(**approval(specified))
    result = complete(owner, specified)
    assert [body['model'] for body in question._fixture.requests] == [FREE_READ_MODEL]
    assert result['provider_results'][0]['requested_model'] == FREE_READ_MODEL
    transport.assert_called_once()


@pytest.mark.parametrize('change', ['model', 'quote', 'expired', 'superseded'])
def test_changed_binding_cannot_start_or_replay(owner, change):
    question, token, catalog, transport = owner
    planned = propose(owner, 'Original prompt for exact binding.')['direct_chat']
    original = deepcopy(catalog)
    if change == 'model':
        catalog['models'][0]['id'] = 'example/substitution'
    elif change == 'quote':
        catalog['paid_question_route']['pricing_usd']['prompt'] = '0.00000007'
    elif change == 'expired':
        catalog['retrieved_at'] = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    else:
        propose(owner, 'A proposal with another model.', model=FREE_READ_MODEL)
    with pytest.raises(ExactCallError, match='(OWNER_MODEL_(EXACT_ID_REQUIRED|PLAN_SUPERSEDED)|DIRECT_CHAT_(PLAN_CHANGED|CATALOG_HELD))'):
        question.request(token, 'POST', '/api/cpl/start', approval(planned))
    catalog.update(original)
    with pytest.raises(ExactCallError, match='OWNER_MODEL_PLAN_SUPERSEDED'):
        question.request(token, 'POST', '/api/cpl/start', approval(planned))
    transport.assert_not_called()


def test_changed_quote_before_the_test_post_consumes_no_dispatch(owner):
    question, token, catalog, transport = owner
    make_connection = transport.side_effect

    def connect(*args, **kwargs):
        connection = make_connection(*args, **kwargs)
        connection.connect.side_effect = lambda: catalog['paid_question_route']['pricing_usd'].update(
            prompt='0.00000007')
        return connection

    transport.side_effect = connect
    view = propose(owner, 'Keep the route sealed until the attempt.')['direct_chat']
    question.request(token, 'POST', '/api/cpl/start', approval(view))
    result = question.loop.wait(view['run_id'], timeout=5)
    assert (result['execution_status'], result['error']) == ('FAILED', 'DIRECT_CHAT_PLAN_CHANGED')
    assert result['generation_requests'] == 0
    assert question._fixture.requests == []


@pytest.mark.parametrize('in_flight', [False, True])
def test_stop_prevents_answer_and_refuses_replay(owner, in_flight):
    question, token, _, transport = owner
    view = propose(owner, 'This message must stay in the composer after STOP.')['direct_chat']
    if in_flight:
        question._fixture.faults[1] = 'delay'
        question.request(token, 'POST', '/api/cpl/start', approval(view))
        assert question._fixture.entered.wait(2)
    _, cancelled = question.request(token, 'POST', '/api/cpl/cancel', {'run_id': view['run_id']})
    question._fixture.release.set()
    result = question.loop.wait(view['run_id'], timeout=5)
    assert cancelled['execution_status'] == result['execution_status'] == 'CANCELLED'
    assert result['generation_requests'] == int(in_flight)
    assert result['provider_results'] == [] and result['final_answer'] is None
    assert question.loop.verify(view['run_id'], result['evidence_chain'])['ok']
    with pytest.raises(ExactCallError, match='AUTHORIZATION_ALREADY_CONSUMED'):
        question.request(token, 'POST', '/api/cpl/start', approval(view))
    assert transport.call_count == len(question._fixture.requests) == int(in_flight)


@pytest.mark.parametrize('fault, expected', [('wrong_model', 'MODEL_IDENTITY_MISMATCH'), ('timeout', 'TRANSPORT_TIMEOUT')])
def test_uncertain_or_wrong_fixture_completion_is_held_without_retry(owner, fault, expected):
    question, token, _, transport = owner
    if fault == 'timeout':
        make_connection = transport.side_effect

        def connect(*args, **kwargs):
            connection = make_connection(*args, **kwargs)
            connection.getresponse.side_effect = TimeoutError
            return connection

        transport.side_effect = connect
    else:
        question._fixture.faults[1] = fault
    view = propose(owner, 'One attempt has a bounded outcome.')['direct_chat']
    question.request(token, 'POST', '/api/cpl/start', approval(view))
    result = question.loop.wait(view['run_id'], timeout=5)
    assert result['execution_status'] == 'FAILED' and result['error'] == expected
    assert result['generation_requests'] == 1 and result['final_answer'] is None
    assert result['provider_results'] == []
    with pytest.raises(ExactCallError, match='AUTHORIZATION_ALREADY_CONSUMED'):
        question.request(token, 'POST', '/api/cpl/start', approval(view))
    assert len(question._fixture.requests) == transport.call_count == 1


def test_restart_interrupts_unstarted_plan_and_never_adopts_another_session(owner):
    question, _, catalog, transport = owner
    planned = propose(owner, 'This plan must not survive restart as executable.')['direct_chat']
    retained = question.loop.trace.reopen(planned['run_id'])
    question.close()
    assert retained['execution_status'] == 'PLANNED'
    replacement = QuestionMission(question._state.parent, fixture=True, openrouter_catalog=True,
                                  owner_model_control=True)
    try:
        replacement.loop.manager._openrouter_catalog = catalog
        recovered = replacement.loop.get(planned['run_id'])
        assert recovered['execution_status'] == 'INTERRUPTED'
        assert recovered['error'] == 'PROCESS_RESTART_NO_AUTOMATIC_RETRY'
        with pytest.raises(ExactCallError, match='PLAN_NOT_AVAILABLE'):
            replacement.loop.start(**approval(planned))
        token = replacement.create_session()['token']
        with pytest.raises(ExactCallError, match='RUN_NOT_FOUND'):
            replacement.request(token, 'POST', '/api/cpl/start', approval(planned))
    finally:
        replacement.close()
    transport.assert_not_called()


def test_private_http_route_retains_basic_session_and_loopback_checks(owner):
    from runtime.webapp import AOIAWebHandler, WebRuntimeService

    question, token, catalog, transport = owner
    service = WebRuntimeService(question=question)

    def http(method, path, payload=None, *, auth=True, session=token, origin='http://127.0.0.1:8173'):
        handler = object.__new__(AOIAWebHandler)
        handler.runtime_service = service
        handler.client_address = ('127.0.0.1', 12345)
        handler.server = SimpleNamespace(server_address=('127.0.0.1', 8173))
        handler.connection = Mock()
        handler.command, handler.path = method, path
        handler.headers = Message()
        handler.headers['Host'] = '127.0.0.1:8173'
        handler.headers['Origin'] = origin
        if auth:
            handler.headers['Authorization'] = question._authorization.decode()
        if session is not None:
            handler.headers['X-AIOA-Session-Token'] = session
        if payload is not None:
            raw = json.dumps(payload).encode()
            handler.headers['Content-Length'] = str(len(raw))
            handler.headers['Content-Type'] = 'application/json'
            handler.rfile = BytesIO(raw)
        handler._write_json = Mock()
        (handler.do_POST if method == 'POST' else handler.do_GET)()
        return handler._write_json.call_args.args

    message = {'mode': 'plain', 'prompt': 'Private HTTP entry point.', 'execution_scope': 'TEST',
               'model_selection': {'primary': MODEL, 'catalog_retrieved_at': catalog['retrieved_at']}}
    assert http('POST', '/api/chat', message, auth=False)[0] == 401
    assert http('POST', '/api/chat', message, session=None)[0] == 403
    assert http('POST', '/api/chat', message, origin='http://elsewhere.invalid')[0] == 403
    status, planned = http('POST', '/api/chat', message)
    assert status == 201 and planned['mode'] == 'plain'
    view = planned['direct_chat']
    other_token = question.create_session()['token']
    assert http('POST', '/api/cpl/start', approval(view), session=other_token)[0] == 404
    transport.assert_not_called()
    assert http('POST', '/api/cpl/start', approval(view))[0] == 202
    question.loop.wait(view['run_id'], timeout=5)
    status, result = http('GET', '/api/cpl/runs/' + view['run_id'])
    assert status == 200 and result['final_answer'].endswith(message['prompt'])
    assert result['transport'] == 'LOCAL_HTTP_FIXTURE'
    transport.assert_called_once()
