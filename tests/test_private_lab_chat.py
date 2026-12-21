"""Offline unit tests for the private chat glue. No provider, browser or qualification evidence."""
from dataclasses import replace
import hashlib
import json
from types import SimpleNamespace

import pytest

from providers.config import FREE_READ_MODEL, FREE_READ_UPSTREAM
from providers.exact import ExactCallError, ProviderResult, exact_request_body
from runtime import webapp
from runtime.mission import modular_commander as commander, question
from runtime.mission.model_entrypoint import ModelEntrypoint
from runtime.mission.modular_chat import CHAT, READ
from test_spark_browser_lab import LabFixture


LAB = commander.PrivateLabTurn
PLAN = ['FILL', 'PREVIEW', 'OPEN_DETAILS', 'RETURN']
ANSWER = 'Sample preview: Spark 44\nBrowser Lab → Sensor details → Browser Lab'


@pytest.fixture
def lab(tmp_path, monkeypatch):
    (tmp_path / 'operator.env').write_text('AIOA_QUESTION_TOKEN=' + 'f' * 64 + '\n')
    (tmp_path / 'operator.env').chmod(0o600)
    browser = LabFixture()
    calls = []
    responses = [json.dumps({'actions': PLAN}), ANSWER]

    def offline(request, cancel):
        index = len(calls) if not current.report else 1
        assert index < 2 and request.require_framed_response and not request.direct_chat
        assert request.requested_model == FREE_READ_MODEL and not request.free_openrouter_route
        routed = replace(request, free_openrouter_route=FREE_READ_UPSTREAM)
        wire = exact_request_body(routed)
        receipt = ModelEntrypoint.wire(routed, wire)
        data = json.loads(wire)
        assert data['max_completion_tokens'] == 2048 and 'max_tokens' not in data
        assert data['provider']['only'] == [FREE_READ_UPSTREAM]
        assert set(data['provider']['max_price'].values()) == {'0'}
        assert data['provider']['allow_fallbacks'] is False
        assert data['provider']['require_parameters'] is True
        assert not any(plugin['enabled'] for plugin in data['plugins'])
        assert not receipt['operations'] and not data.get('tools')
        assert receipt['role'] == ('BROWSER_PROPOSER', 'SYNTHESIZER')[index]
        assert len(data['messages']) == 2 and current.token.encode() not in wire
        assert b'file://' not in wire and b'http' not in wire and not b'f' * 64 in wire
        if index:
            assert browser.closed and browser.cleaned and 'response_format' not in data
            prompt, evidence = data['messages'][1]['content'].split('\n')
            assert prompt == LAB.GOAL and json.loads(evidence) == {
                'preview': 'Sample preview: Spark 44', 'route': ['Browser Lab', 'Sensor details', 'Browser Lab']}
        else:
            assert data['messages'][1]['content'] == LAB.GOAL
            assert data['response_format']['json_schema']['strict'] is True
        calls.append(cancel)
        current.on_call(index)
        usage = {'prompt_tokens': 10, 'completion_tokens': 10, 'total_tokens': 20}
        ModelEntrypoint.observe(routed, receipt, usage=usage, cost=current.cost)
        return ProviderResult(responses[index], 'openrouter', FREE_READ_MODEL, FREE_READ_MODEL, 'EXACT_MATCH',
                              'offline-unit-' + str(index), usage, 'stop', 'LIVE', cost_usd=current.cost)

    def manager(root, *, free_openrouter):
        assert root == tmp_path and free_openrouter
        return SimpleNamespace(free_openrouter=True, modular_free_chat=offline)

    monkeypatch.setattr(question, '_exact_manager', manager)
    monkeypatch.setattr(commander, 'agent_preview_blocker', lambda: None)
    monkeypatch.setattr(commander, 'run_agent_lab', browser.run)
    args = webapp._parser().parse_args(['--modular-question', 'FREE', '--state-dir', str(tmp_path),
                                        '--private-lab-provider', str(tmp_path)])
    with webapp._modular_question(args) as q:
        token = q.create_session()['token']
        view = q.request(token, 'GET', READ)[1]['private_lab']
        assert view['ready']
        body = {'id': 'a' * 32, 'mode': 'AUTO', 'prompt': view['prompt'], 'model': view['model'],
                'browser_lab': view['profile']}
        current = SimpleNamespace(q=q, token=token, body=body, browser=browser, calls=calls, responses=responses,
                                  on_call=lambda index: None, cost='0', report=False,
                                  send=lambda: q.request(token, 'POST', CHAT, body),
                                  stop=lambda: q.request(token, 'POST', '/api/mod/stop', {}))
        yield current
        assert not q.modular.pending


@pytest.mark.parametrize('steps', [PLAN, PLAN[2:] + PLAN[:2]])
def test_model_controls_order_and_replay_stays_closed(lab, steps):
    lab.responses[0] = json.dumps({'actions': steps})
    status, result = lab.send()
    assert status == 200 and result['reply'] == ANSWER and result['live44'] is False
    assert result['actions'] == steps and result['automatic_retry'] is False
    assert [c['target'] for c in lab.browser.commands[1:-1]] == [LAB.TARGETS[step] for step in steps]
    assert len(lab.calls) == 2 and lab.calls[0] is lab.calls[1]
    assert not lab.q.request(lab.token, 'GET', READ)[1]['private_lab']['ready']
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        lab.q.request(lab.q.create_session()['token'], 'POST', CHAT, dict(lab.body, id='b' * 32))


@pytest.mark.parametrize('extra', [{'prompt': 'Open a private file'}, {'model': 'other'}, {'browser_lab': None},
                                   {'mode': 'AGENT'}, {'workspace': {}}, {'id': 'short'}, {'url': 'https://test.invalid'}])
def test_owner_scope_and_closed_payload(lab, extra):
    lab.body.update(extra)
    with pytest.raises(ExactCallError, match='LAB_SCOPE_DENIED'):
        lab.send()
    assert not lab.calls and not lab.browser.commands


def test_no_fallthrough_or_foreign_session(lab):
    with pytest.raises(ExactCallError, match='QUESTION_SESSION_REQUIRED'):
        lab.q.request('not-an-owner', 'POST', CHAT, lab.body)
    with pytest.raises(ExactCallError, match='LAB_SCOPE_DENIED'):
        lab.q.request(lab.token, 'POST', '/api/mod/connections', {})
    with pytest.raises(ExactCallError, match='LAB_SCOPE_DENIED'):
        lab.q.modular.request('no-session', CHAT, lab.body)
    assert not lab.calls and not lab.browser.commands


def test_profile_is_opt_in(lab, tmp_path):
    other = tmp_path / 'other'
    other.mkdir(mode=0o700)
    (other / 'operator.env').write_text('AIOA_QUESTION_TOKEN=' + 'e' * 64 + '\n')
    (other / 'operator.env').chmod(0o600)
    with pytest.raises(ExactCallError, match='LAB_COMPOSITION_DENIED'):
        question.QuestionMission(other, modular='TEST', private_lab_provider=other)
    q = question.QuestionMission(other, modular='TEST')
    try:
        token = q.create_session()['token']
        assert 'private_lab' not in q.request(token, 'GET', READ)[1]
        with pytest.raises(ExactCallError, match='LAB_COMPOSITION_DENIED'):
            q.request(token, 'POST', CHAT, lab.body)
    finally:
        q.close()


@pytest.mark.parametrize('bad', [
    'no', '{"actions":[],"actions":[]}', '{"actions":["OPEN_URL"]}',
    json.dumps({'actions': PLAN, 'authority': True}), json.dumps({'actions': PLAN[::-1]}),
    json.dumps({'actions': ['FILL', 'OPEN_DETAILS', 'RETURN', 'PREVIEW']}),
    json.dumps({'actions': ['FILL', 'PREVIEW'] * 2}),
])
def test_bad_proposal_never_launches_or_retries(lab, bad):
    lab.responses[0] = bad
    with pytest.raises(ExactCallError, match='LAB_PLAN_DENIED'):
        lab.send()
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        lab.send()
    assert len(lab.calls) == 1 and not lab.browser.commands


@pytest.mark.parametrize('phase', [0, 1, 'browser'])
def test_stop_same_session_suppresses_every_next_step(lab, phase):
    if phase == 'browser':
        lab.browser.after_command = lambda _: lab.stop()
    else:
        lab.on_call = lambda i: lab.stop() if phase == i else None
    with pytest.raises(ExactCallError, match='CANCELLED'):
        lab.send()
    assert lab.calls[0].cancelled and len(lab.calls) == (2 if phase == 1 else 1)
    if phase == 'browser':
        assert lab.browser.cleaned and len(lab.browser.commands) == 1
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        lab.send()


def test_no_parallel_turn(lab):
    def reenter(_):
        with pytest.raises(ExactCallError, match='MOD_BUSY'):
            lab.send()
    lab.on_call = reenter
    lab.send()
    assert len(lab.calls) == 2


def test_unconfirmed_charge_denied_before_browser(lab):
    lab.cost = None
    with pytest.raises(ExactCallError, match='MOD_ZERO_COST_RECEIPT_REQUIRED'):
        lab.send()
    assert not lab.browser.commands


def test_changed_ack_prevents_synthesis(lab):
    lab.browser.edit_ack = lambda _, ack: dict(ack, result='foreign')
    with pytest.raises(ExactCallError, match='LAB_ACK_UNKNOWN'):
        lab.send()
    assert len(lab.calls) == 1 and lab.browser.cleaned


def test_false_answer_is_withheld(lab):
    lab.responses[1] = ANSWER + ' LIVE successful'
    with pytest.raises(ExactCallError, match='LAB_ANSWER_UNVERIFIED'):
        lab.send()
    assert len(lab.calls) == 2


def test_missing_browser_does_not_spend_call(lab, monkeypatch):
    monkeypatch.setattr(commander, 'agent_preview_blocker', lambda: 'CHROME_LOCAL_DEPENDENCY_UNAVAILABLE')
    with pytest.raises(ExactCallError, match='CHROME_LOCAL_DEPENDENCY_UNAVAILABLE'):
        lab.send()
    assert not lab.calls


def test_source_profile_cannot_change_mid_plan(lab):
    lab.on_call = lambda _: setattr(lab.q.modular, 'private_lab', False)
    with pytest.raises(ExactCallError, match='LAB_COMPOSITION_DENIED'):
        lab.send()
    assert len(lab.calls) == 1 and not lab.browser.commands


def test_lab_status_never_probes_another_provider(lab, monkeypatch):
    from runtime.mission import modular_chat

    monkeypatch.setattr(modular_chat, 'runtime_inventory', lambda *_args, **_kw: pytest.fail('unrelated providers'))
    status = lab.q.request(lab.token, 'GET', READ)[1]
    assert status['private_lab']['ready'] and not status['tools']
    assert set(status['modes'].values()) == {'HELD'} and 'unified' not in status


@pytest.mark.parametrize('status,finish', [(429, None), (200, 'length'), (200, 'content_filter')])
def test_failure_retains_only_safe_terminal_evidence(lab, status, finish):
    code = 'PROVIDER_HTTP_429' if status == 429 else 'INCOMPLETE_COMPLETION'

    def fail(_):
        raise ExactCallError(code, safe_metadata={
            'http_status': status, 'finish_reason': finish, 'request_id': 'gen-unit-0001',
            'reported_model': FREE_READ_MODEL, 'usage': {'completion_tokens': 1024, 'text': 'unsafe'},
            'content': 'unsafe', 'credential': 'unsafe'})

    lab.on_call = fail
    with pytest.raises(ExactCallError, match=code):
        lab.send()
    path = lab.q.modular.connect._claim_path(LAB.PROFILE)
    record = json.loads(path.read_text())
    reason = record['model_failure']
    assert reason['http_status'] == status and reason.get('finish_reason') == finish
    assert reason['role'] == 'BROWSER_PROPOSER' and reason['model_match']
    assert reason['usage'] == {'completion_tokens': 1024}
    assert reason['code'] == code and len(reason['generation_sha256']) == 64
    assert 'unsafe' not in path.read_text() and 'gen-unit' not in path.read_text()
    assert record['state'] == 'HELD' and not record['generations'] and not lab.browser.commands


def test_new_report_can_only_summarize_a_pinned_429_readback(lab, tmp_path, monkeypatch):
    def reject_second(index):
        if index:
            raise ExactCallError('PROVIDER_HTTP_429', safe_metadata={'http_status': 429})

    lab.on_call = reject_second
    status, held = lab.send()
    assert status == 429 and held['state'] == 'HELD' and 'reply' not in held and not held['automatic_retry']
    assert held['lab_readback']['preview'] == 'Sample preview: Spark 44'
    assert held['lab_readback']['route'] == ['Browser Lab', 'Sensor details', 'Browser Lab']
    registry = lab.q.modular.connect
    turn = json.loads(registry._claim_path(LAB.PROFILE).read_text())
    browser = json.loads(registry._claim_path(lab.body['id']).read_text())
    raw = json.dumps({'turn': turn, 'browser': browser}).encode()
    pinned = hashlib.sha256(raw).hexdigest()
    receipt = browser['receipt']
    assert held['lab_readback']['receipt_sha256'] == receipt['receipt_sha256']
    assert turn['state'] == 'HELD' and turn['reply_sha256'] is None
    binding = dict(expected=pinned, source=receipt['source_sha'], capsule=receipt['capsule_digest'])
    monkeypatch.setattr(commander, 'run_agent_lab', lambda *_a, **_kw: pytest.fail('must not launch'))
    monkeypatch.setattr(commander, 'agent_preview_blocker', lambda: 'BROWSER_UNAVAILABLE')
    private = tmp_path / 'answer'
    private.mkdir(mode=0o700)
    (private / 'operator.env').write_text('AIOA_QUESTION_TOKEN=' + 'd' * 64 + '\n')
    (private / 'operator.env').chmod(0o600)
    q = question.QuestionMission(private, modular='FREE', private_lab_provider=tmp_path)
    try:
        token = q.create_session()['token']
        with pytest.raises(ExactCallError, match='LAB_READBACK_DENIED'):
            q.modular.bind_lab_observation(raw + b' ', **binding)
        for key, value in [('model_failure', {}), ('observed', {'preview': 'foreign'}), ('state', 'UNKNOWN')]:
            changed = json.dumps({'turn': {**turn, key: value}, 'browser': browser}).encode()
            with pytest.raises(ExactCallError, match='LAB_READBACK_DENIED'):
                q.modular.bind_lab_observation(changed, **dict(binding, expected=hashlib.sha256(changed).hexdigest()))
        q.modular.bind_lab_observation(raw, **binding)
        view = q.request(token, 'GET', READ)[1]['private_lab']
        assert view['summary_only'] and view['profile'] == LAB.REPORT and view['ready']
        with pytest.raises(ExactCallError, match='LAB_SCOPE_DENIED'):
            q.request(token, 'POST', CHAT, dict(lab.body, id='d' * 32))
        with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
            q.request(token, 'POST', CHAT, dict(lab.body, browser_lab=LAB.REPORT))
        lab.on_call = lambda i: None
        lab.report = True
        report = dict(lab.body, id='b' * 32, browser_lab=LAB.REPORT)
        status, result = q.request(token, 'POST', CHAT, report)
        assert status == 200 and result['state'] == 'PRIVATE_LAB_REPORT_COMPLETE' and result['reply'] == ANSWER
        assert not result['actions'] and result['prior_record_sha256'] == pinned and len(lab.calls) == 3
        assert [x['role'] for x in result['generations']] == ['SYNTHESIZER']
        with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
            q.request(token, 'POST', CHAT, dict(report, id='c' * 32))
        assert not q.modular.pending
    finally:
        q.close()


def test_stop_prevents_partial_release_on_terminal_throttle(lab):
    def interrupted(index):
        if index:
            lab.stop()
            raise ExactCallError('PROVIDER_HTTP_429', safe_metadata={'http_status': 429})

    lab.on_call = interrupted
    with pytest.raises(ExactCallError, match='CANCELLED'):
        lab.send()
    assert json.loads(lab.q.modular.connect._claim_path(LAB.PROFILE).read_text())['state'] == 'STOPPED'


@pytest.fixture
def paid(lab, tmp_path, monkeypatch):
    """Synthetic unit-only provider frames and DOM, no network or access to the user's files."""
    from providers import modular_openrouter as transport, openrouter_catalog as catalog

    def reject(index):
        if index:
            raise ExactCallError('PROVIDER_HTTP_429', safe_metadata={'http_status': 429})

    lab.on_call = reject
    assert lab.send()[0] == 429
    registry = lab.q.modular.connect
    old = json.loads(registry._claim_path(LAB.PROFILE).read_text())
    browser = json.loads(registry._claim_path(lab.body['id']).read_text())
    raw = json.dumps({'turn': old, 'browser': browser}).encode()
    receipt = browser['receipt']
    file = tmp_path / 'pinned.json'
    file.write_bytes(raw)
    file.chmod(0o400)
    pins = [str(file), hashlib.sha256(raw).hexdigest(), receipt['source_sha'], receipt['capsule_digest']]
    private = tmp_path / 'paid'
    private.mkdir(mode=0o700)
    (private / 'operator.env').write_text('AIOA_QUESTION_TOKEN=' + 'd' * 64 + '\n')
    (private / 'operator.env').chmod(0o600)
    monkeypatch.setattr(commander, 'run_agent_lab', lambda *_a, **_kw: pytest.fail('must not launch'))
    monkeypatch.setattr(transport, 'read_openrouter_api_key', lambda: 'TEST_ONLY_DONT_SEND')
    for key in ('AIOA_AGENT_TURN_USD', 'AIOA_AGENT_MONTHLY_USD'):
        monkeypatch.setenv(key, '0.001')
    account = {'data': {'usage': 0, 'is_free_tier': False, 'limit': 1, 'limit_remaining': 1}}
    rates = {'prompt': '0.0000004', 'completion': '0.0000016', 'input_cache_read': '0.0000001'}
    model = {'id': LAB.PAID_MODEL, 'name': 'unit', 'pricing': rates,
             'architecture': {'input_modalities': ['text'], 'output_modalities': ['text']},
             'supported_parameters': ['max_completion_tokens']}
    result = {'id': 'gen-test-summary', 'model': LAB.PAID_MODEL,
              'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': ANSWER}}],
              'usage': {'cost': '0.0001408', 'prompt_tokens': 320, 'completion_tokens': 8, 'total_tokens': 328}}
    reads, posts = [], []

    def read(path, key, deadline, guard):
        guard()
        assert key == 'TEST_ONLY_DONT_SEND'
        assert path in (catalog.KEY_PATH, catalog.SCOPED_MODELS_PATH)
        reads.append(path)
        return account if path == catalog.KEY_PATH else {'data': [model]}

    def complete(body, key, limit, cancel, deadline, *, before_send):
        assert key == 'TEST_ONLY_DONT_SEND'
        data = json.loads(body)
        assert set(data) == {'model', 'messages', 'provider', 'plugins', 'max_completion_tokens', 'n', 'stream'}
        assert data['max_completion_tokens'] == 128 and data['model'] == LAB.PAID_MODEL
        assert data['provider'] == {'allow_fallbacks': False, 'require_parameters': True,
                                    'max_price': {'prompt': '0.4', 'completion': '1.6', 'request': '0'}}
        assert all(not x['enabled'] for x in data['plugins'])
        assert len(data['messages']) == 2 and 'SYNTHESIZER' in data['messages'][0]['content']
        assert data['messages'][1]['content'] == LAB.GOAL + '\n' + json.dumps(old['observed'], ensure_ascii=False)
        assert not any(v.encode() in body for v in (str(file), pins[1], key, token, 'd' * 64))
        current.before_reserve()
        before_send()
        pending = json.loads(current.ledger.read_text())['agent_usage']['model']
        assert len(pending) == 1 and pending[0]['state'] == 'POST_INTENT'
        assert pending[0]['request_sha256'] == hashlib.sha256(body).hexdigest()
        assert pending[0]['charged_usd'] == pending[0]['reserved_usd'] == '0.0008192'
        posts.append(pending[0])
        current.after_reserve()
        return json.dumps(result).encode()

    monkeypatch.setattr(catalog, '_read_json', read)
    monkeypatch.setattr(transport, '_complete', complete)
    args = webapp._parser().parse_args(['--modular-question', 'LIVE', '--state-dir', str(private),
                                        '--private-lab-report', *pins])
    with webapp._modular_question(args) as q:
        token = q.create_session()['token']
        view = q.request(token, 'GET', READ)[1]['private_lab']
        assert view['paid'] and view['funded'] and view['ready'] and view['summary_only']
        assert view['model'] == LAB.PAID_MODEL and not q.modular.web_agent and not q.modular.agent_loop
        assert q.modular.nosana is None and not q.modular.allow_test
        payload = dict(lab.body, id='c' * 32, model=LAB.PAID_MODEL, browser_lab=LAB.PAID_REPORT)
        current = SimpleNamespace(account=account['data'], model=model, result=result, pins=pins,
            q=q, token=token, reads=reads, posts=posts, before_reserve=lambda: None, after_reserve=lambda: None,
            ledger=q.modular.state / ('turn-' + payload['id'] + '.json'),
            claim=q.modular.connect._claim_path(LAB.PROFILE), private=private,
            send=lambda **kw: q.request(token, 'POST', CHAT, dict(payload, **kw)),
            stop=lambda: q.request(token, 'POST', '/api/mod/stop', {}))
        yield current
        assert not q.modular.pending


def test_paid_reuses_only_dom_and_settles_one_call(paid):
    assert not paid.reads and not paid.posts
    status, reply = paid.send()
    assert status == 200 and reply['reply'] == ANSWER and reply['state'] == 'PRIVATE_LAB_REPORT_COMPLETE'
    assert reply['cost_usd'] == '0.0001408' and not reply['actions'] and not reply['live44']
    assert reply['prior_record_sha256'] == paid.pins[1] and reply['ceiling_usd'] == '0.0008192'
    assert reply['agent_usage'] == json.loads(paid.ledger.read_text())['agent_usage']
    assert reply['agent_usage']['model'][0]['charged_usd'] == reply['cost_usd']
    assert json.loads(paid.claim.read_text())['reply_sha256'] == hashlib.sha256(ANSWER.encode()).hexdigest()
    assert not paid.q.request(paid.token, 'GET', READ)[1]['private_lab']['ready']
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        paid.send(id='4' * 32)
    assert len(paid.posts) == 1 and len(paid.reads) == 2


@pytest.mark.parametrize('which', ['limit', 'effective', 'month', 'turn', 'pricing', 'fee', 'unknown', 'override'])
def test_paid_limits_hold_before_post(paid, monkeypatch, which):
    if which == 'limit':
        paid.account['limit_remaining'] = 0
    elif which == 'effective':
        paid.account['effective_budget'] = {'remaining_usd': 0}
    elif which in ('month', 'turn'):
        monkeypatch.delenv('AIOA_AGENT_MONTHLY_USD' if which == 'month' else 'AIOA_AGENT_TURN_USD')
    elif which == 'pricing':
        paid.model['pricing']['completion'] = '0.0000017'
    elif which == 'fee':
        paid.model['pricing']['extra_charge'] = '0.000001'
    elif which == 'override':
        paid.model['pricing']['overrides'] = [{}]
    else:
        paid.account['limit'] = paid.account['limit_remaining'] = None
    with pytest.raises(ExactCallError, match='MOD_AGENT_(COST_LIMIT|BUDGET_UNAVAILABLE|PRICE_UNKNOWN)'):
        paid.send()
    assert not paid.posts and not paid.ledger.exists()


@pytest.mark.parametrize('change', [{'browser_lab': LAB.PROFILE}, {'model': FREE_READ_MODEL},
                                    {'receipt': 'forged'}, {'prompt': 'other'}, {'mode': 'AGENT'}])
def test_paid_scope_denies_browser_or_model_substitution(paid, change):
    with pytest.raises(ExactCallError, match='LAB_SCOPE_DENIED'):
        paid.send(**change)
    assert not paid.posts and not paid.reads


def test_paid_host_binding_and_no_mixed_profile(paid):
    pins = paid.pins
    with pytest.raises(ExactCallError, match='LAB_COMPOSITION_DENIED'):
        question.QuestionMission(paid.private, modular='LIVE', private_lab_report=pins, modular_web_agent=True)
    with pytest.raises(ExactCallError, match='LAB_READBACK_DENIED'):
        commander.LabObservation.from_host([pins[0], 'e' * 64, *pins[2:]])
    with pytest.raises(ExactCallError, match='LAB_COMPOSITION_DENIED'):
        paid.q.run_offline_browser_lab(paid.token, 'e' * 32, {}, None, _turn_cancel=object())
    assert not paid.posts and not paid.reads


@pytest.mark.parametrize('when', ['before', 'after', 'unknown'])
def test_paid_stop_and_lost_transport(paid, when):
    def interrupted():
        if when == 'unknown':
            raise ExactCallError('TRANSPORT_TIMEOUT')
        paid.stop()

    if when == 'before':
        paid.before_reserve = interrupted
    else:
        paid.after_reserve = interrupted
    with pytest.raises(ExactCallError, match='CANCELLED|TRANSPORT_TIMEOUT'):
        paid.send()
    assert not paid.posts if when == 'before' else len(paid.posts) == 1
    assert json.loads(paid.claim.read_text())['state'] == ('HELD' if when == 'unknown' else 'STOPPED')
    if when == 'unknown':
        row = json.loads(paid.ledger.read_text())['agent_usage']['model'][0]
        assert row['state'] == 'UNKNOWN' and row['charged_usd'] == row['reserved_usd']
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        paid.send(id='3' * 32)


@pytest.mark.parametrize('change', ['amount', 'missing', 'model', 'answer'])
def test_paid_invalid_response_not_released(paid, change):
    if change == 'amount':
        paid.result['usage']['cost'] = '0.5'
    elif change == 'missing':
        del paid.result['usage']['cost']
    elif change == 'model':
        paid.result['model'] = FREE_READ_MODEL
    else:
        paid.result['choices'][0]['message']['content'] = 'Fabricated Lab result'
    with pytest.raises(ExactCallError, match='UNEXPECTED|RECEIPT_REQUIRED|MODEL_IDENTITY_MISMATCH|UNVERIFIED'):
        paid.send()
    record = json.loads(paid.claim.read_text())
    assert record['state'] == 'HELD' and record['reply_sha256'] is None and len(paid.posts) == 1


@pytest.fixture
def continuous(tmp_path, monkeypatch):
    """Exercise one real dispatch path with unit-only provider frames and an in-memory lab."""
    from providers import modular_openrouter as transport, openrouter_catalog as catalog

    (tmp_path / 'operator.env').write_text('AIOA_QUESTION_TOKEN=' + 'd' * 64 + '\n')
    (tmp_path / 'operator.env').chmod(0o600)
    browser = LabFixture()
    monkeypatch.setattr(commander, 'agent_preview_blocker', lambda: None)
    monkeypatch.setattr(commander, 'run_agent_lab', browser.run)
    monkeypatch.setattr(transport, 'read_openrouter_api_key', lambda: 'TEST_ONLY_DONT_SEND')
    for key in ('AIOA_AGENT_TURN_USD', 'AIOA_AGENT_MONTHLY_USD'):
        monkeypatch.setenv(key, '0.0016384')
    account = {'usage': 0, 'is_free_tier': False, 'limit': 1, 'limit_remaining': 1}
    rates = {'prompt': '0.0000004', 'completion': '0.0000016', 'input_cache_read': '0.0000001'}
    entry = {'id': LAB.PAID_MODEL, 'name': 'unit', 'pricing': rates,
             'architecture': {'input_modalities': ['text'], 'output_modalities': ['text']},
             'supported_parameters': ['max_completion_tokens', 'response_format']}
    reads, posts = [], []

    def read(path, key, deadline, guard):
        guard()
        assert key == 'TEST_ONLY_DONT_SEND' and path in (catalog.KEY_PATH, catalog.SCOPED_MODELS_PATH)
        reads.append(path)
        return {'data': account if path == catalog.KEY_PATH else [entry]}

    def complete(body, key, limit, cancel, deadline, *, before_send):
        i = len(posts)
        assert i < 2 and key == 'TEST_ONLY_DONT_SEND'
        payload = json.loads(body)
        fields = {'model', 'messages', 'provider', 'plugins', 'max_completion_tokens', 'n', 'stream'}
        assert set(payload) == fields | (set() if i else {'response_format'})
        assert payload['model'] == LAB.PAID_MODEL and payload['max_completion_tokens'] == 128
        assert payload['provider'] == {'allow_fallbacks': False, 'require_parameters': True,
                                       'max_price': {'prompt': '0.4', 'completion': '1.6', 'request': '0'}}
        assert all(not x['enabled'] for x in payload['plugins'])
        assert not any(v.encode() in body for v in (str(tmp_path), token, key, 'd' * 64))
        messages = payload['messages']
        assert len(messages) == 2 and ('SYNTHESIZER' if i else 'BROWSER_PROPOSER') in messages[0]['content']
        if i:
            assert posts[0] is cancel and browser.closed and browser.cleaned
            prompt, observed = messages[1]['content'].split('\n')
            assert prompt == view['prompt'] and json.loads(observed) == {
                'preview': 'Sample preview: ' + sample, 'route': ['Browser Lab', 'Sensor details', 'Browser Lab']}
            assert json.loads(current.browser_path.read_text())['receipt']['profile_cleanup'] == 'VERIFIED'
        else:
            assert not browser.commands and messages[1]['content'] == view['prompt']
            assert payload['response_format']['json_schema']['strict'] is True
        current.before_reserve(i)
        before_send()
        pending = json.loads(current.ledger.read_text())['agent_usage']['model']
        assert len(pending) == i + 1 and pending[-1]['state'] == 'POST_INTENT'
        assert pending[-1]['request_sha256'] == hashlib.sha256(body).hexdigest()
        assert pending[-1]['reserved_usd'] == pending[-1]['charged_usd'] == '0.0008192'
        if i:
            assert pending[0]['state'] == 'OBSERVED'
        posts.append(cancel)
        current.on_post(i)
        return json.dumps({'id': current.ids[i], 'model': LAB.PAID_MODEL,
            'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': current.replies[i]}}],
            'usage': {'cost': '0.0001408', 'prompt_tokens': 320, 'completion_tokens': 8, 'total_tokens': 328}}).encode()

    monkeypatch.setattr(catalog, '_read_json', read)
    monkeypatch.setattr(transport, '_complete', complete)
    args = webapp._parser().parse_args(['--modular-question', 'LIVE', '--state-dir', str(tmp_path),
                                        '--private-lab-continuous'])
    with webapp._modular_question(args) as q:
        token = q.create_session()['token']
        view = q.request(token, 'GET', READ)[1]['private_lab']
        assert view['paid'] and view['funded'] and view['ready'] and not view['summary_only']
        assert view['profile'] == LAB.PAID_CONTINUOUS and view['ceiling_usd'] == '0.0016384'
        assert not q.modular.web_agent and not q.modular.agent_loop and q.modular.lab_observation is None
        sample = q._lab_sample
        assert sample != LAB.SAMPLE and sample in view['prompt']
        body = dict(id='b' * 32, model=LAB.PAID_MODEL, browser_lab=LAB.PAID_CONTINUOUS,
                    mode='AUTO', prompt=view['prompt'])
        current = SimpleNamespace(account=account, entry=entry, browser=browser, q=q, token=token,
            sample=sample, reads=reads, posts=posts, before_reserve=lambda i: None, on_post=lambda i: None,
            ledger=q.modular.state / ('turn-' + body['id'] + '.json'),
            claim=q.modular.connect._claim_path(LAB.PROFILE), browser_path=q.modular.connect._claim_path(body['id']),
            ids=['gen-unit-plan', 'gen-unit-answer'], replies=[json.dumps({'actions': PLAN}), ANSWER.replace(LAB.SAMPLE, sample)],
            send=lambda **kw: q.request(token, 'POST', CHAT, dict(body, **kw)),
            stop=lambda: q.request(token, 'POST', '/api/mod/stop', {}))
        yield current
        assert not q.modular.pending
    assert q.modular.writer is None


@pytest.mark.parametrize('steps', [PLAN, PLAN[2:] + PLAN[:2]])
def test_continuous_two_calls_same_fresh_turn(continuous, steps):
    task = continuous
    task.replies[0] = json.dumps({'actions': steps})
    status, result = task.send()
    assert status == 200 and result['reply'] == task.replies[1]
    assert result['prior_record_sha256'] is None and result['actions'] == steps and not result['live44']
    assert result['state'] == 'PRIVATE_LAB_COMPLETE' and result['cost_usd'] == '0.0002816'
    assert result['browser_receipt_sha256'] == json.loads(task.browser_path.read_text())['receipt']['receipt_sha256']
    rows = result['agent_usage']['model']
    assert [r['role'] for r in rows] == ['BROWSER_PROPOSER', 'SYNTHESIZER']
    assert all(r['state'] == 'OBSERVED' and not r['operations'] and not r['automatic_retry'] for r in rows)
    assert rows[0]['session_sha256'] == rows[1]['session_sha256']
    assert rows[0]['turn_id_sha256'] == rows[1]['turn_id_sha256'] == hashlib.sha256(result['id'].encode()).hexdigest()
    assert len(task.posts) == 2 and len(task.reads) == 4 and len(task.browser.commands) == 6
    assert not task.q.request(task.token, 'GET', READ)[1]['private_lab']['ready']
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        task.send(id='6' * 32)


@pytest.mark.parametrize('change', [dict(prompt=LAB.GOAL), dict(browser_lab=LAB.PAID_REPORT),
    dict(browser_lab=LAB.PROFILE), dict(model=FREE_READ_MODEL), dict(observed={}), dict(url='https://invalid.test')])
def test_continuous_no_stale_input(continuous, change):
    with pytest.raises(ExactCallError, match='LAB_SCOPE_DENIED'):
        continuous.send(**change)
    assert not continuous.posts and not continuous.reads and not continuous.browser.commands


@pytest.mark.parametrize('point', ['plan', 'browser', 'answer', 'unknown', 'final_unknown'])
def test_continuous_fences(continuous, point):
    task = continuous

    def stop_or_fail(i):
        if (point == 'unknown' and not i) or (point == 'final_unknown' and i):
            raise ExactCallError('TRANSPORT_TIMEOUT')
        if (point == 'plan' and not i) or (point == 'answer' and i):
            task.stop()

    task.on_post = stop_or_fail
    if point == 'browser':
        task.browser.after_command = lambda _: task.stop()
    with pytest.raises(ExactCallError):
        task.send()
    assert len(task.posts) == (2 if point in ('answer', 'final_unknown') else 1)
    if point in ('plan', 'unknown'):
        assert not task.browser.commands
    else:
        assert task.browser.cleaned
    row = json.loads(task.ledger.read_text())['agent_usage']['model'][-1]
    if 'unknown' in point:
        assert row['state'] == 'UNKNOWN' and row['charged_usd'] == row['reserved_usd']
    record = json.loads(task.claim.read_text())
    assert record['state'] == ('HELD' if 'unknown' in point else 'STOPPED') and record['reply_sha256'] is None
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        task.send(id='4' * 32)


@pytest.mark.parametrize('reason', ['turn', 'month', 'key', 'fees', 'schema', 'no_browser'])
def test_continuous_preconditions_prevent_post(continuous, monkeypatch, reason):
    task = continuous
    if reason in ('turn', 'month'):
        monkeypatch.setenv('AIOA_AGENT_' + ('TURN' if reason == 'turn' else 'MONTHLY') + '_USD', '0.001')
    elif reason == 'key':
        task.account['limit_remaining'] = 0.001
    elif reason == 'fees':
        task.entry['pricing']['request'] = '0.00001'
    elif reason == 'no_browser':
        monkeypatch.setattr(commander, 'agent_preview_blocker', lambda: 'CHROME_LOCAL_DEPENDENCY_UNAVAILABLE')
    else:
        task.entry['supported_parameters'] = ['max_completion_tokens']
    with pytest.raises(ExactCallError):
        task.send()
    assert not task.posts and not task.browser.commands


@pytest.mark.parametrize('change', ['bad_plan', 'bad_ack', 'old_answer', 'same_generation', 'price_change'])
def test_continuous_mismatch_holds(continuous, change):
    task = continuous
    if change == 'bad_plan':
        task.replies[0] = json.dumps({'actions': PLAN[::-1]})
    elif change == 'old_answer':
        task.replies[1] = ANSWER
    elif change == 'bad_ack':
        task.browser.edit_ack = lambda _, ack: dict(ack, binding='a' * 64)
    elif change == 'price_change':
        task.on_post = lambda _: task.entry['pricing'].update(completion='0.0000017')
    else:
        task.ids[1] = task.ids[0]
    with pytest.raises(ExactCallError):
        task.send()
    assert len(task.posts) == (2 if change in ('old_answer', 'same_generation') else 1)
    if change == 'bad_plan':
        assert not task.browser.commands
    assert json.loads(task.claim.read_text())['reply_sha256'] is None


@pytest.mark.parametrize('bad', [dict(modular_web_agent=True), dict(private_lab_report=['x'] * 4),
                                  dict(modular_read_only=True), dict(private_lab_provider='x')])
def test_continuous_cannot_mix_profiles(tmp_path, bad):
    (tmp_path / 'operator.env').write_text('AIOA_QUESTION_TOKEN=' + 'e' * 64 + '\n')
    (tmp_path / 'operator.env').chmod(0o600)
    expected = 'READ_PROFILE_DENIED' if 'modular_read_only' in bad else 'LAB_COMPOSITION_DENIED'
    with pytest.raises(ExactCallError, match=expected):
        question.QuestionMission(tmp_path, modular='LIVE', private_lab_continuous=True, **bad)
