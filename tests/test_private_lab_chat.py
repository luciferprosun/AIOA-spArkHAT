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
