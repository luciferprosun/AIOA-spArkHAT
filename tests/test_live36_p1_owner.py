"""Exercise the normal owner dispatcher with an offline qualification double."""

import functools
import secrets
import threading
from pathlib import Path

import pytest

from providers.exact import ExactCallError
from runtime.browser_agent.sparkhat_browser.p1_bridge import P1QualificationBridge
from runtime.browser_agent.sparkhat_browser.p1_launch import ATTEMPT_PLAN
from runtime.mission import spark_p1_qualification
from runtime.mission.question import QuestionMission, _OPERATOR_TOKEN

PATH = spark_p1_qualification.PATH
COMPOSITION = 'f' * 64
SITE = 'e' * 64


@pytest.fixture
def owner(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    operator = tmp_path / 'operator.env'
    operator.write_text(f'{_OPERATOR_TOKEN}={secrets.token_hex(32)}\n')
    operator.chmod(0o600)
    calls = []
    pause = threading.Event()
    entered = threading.Event()
    cancelled = threading.Event()

    class QualificationFixture:
        def __init__(self, *, cancel, **kwargs):
            self.cancel = cancel

        def qualification_readback(self):
            return {'composition': {'composition_sha256': COMPOSITION}, 'budget': {'attempts': 0},
                    'cleanup': 'NOT_LAUNCHED'}

        def dispatch_exact(self, digest):
            calls.append(digest)
            if pause.is_set():
                entered.set()
                assert cancelled.wait(5)
                self.cancel.check(float('inf'))
            return {'cleanup': 'SIMULATED', 'budget': {'attempts': 13, 'attempt_order': ATTEMPT_PLAN}}

    monkeypatch.setattr(spark_p1_qualification, 'P1QualificationBridge',
                        functools.partial(P1QualificationBridge, reviewed_factory=QualificationFixture))
    question = QuestionMission(tmp_path, modular='LIVE', modular_web_agent=True, spark_p1_site_sha256=SITE)
    try:
        yield question, question.create_session()['token'], calls, pause, entered, cancelled
    finally:
        question.close()


def post(question, token, action, **fields):
    return question.request(token, 'POST', PATH, {'action': action, **fields})[1]


def compose(question, token):
    plan = post(question, token, 'plan')['plan']
    return post(question, token, 'approve_plan', plan_sha256=plan['plan_sha256'])


def test_plan_and_composition_are_separate_and_session_bound(owner):
    question, token, calls, _, _, _ = owner
    other = question.create_session()['token']
    with pytest.raises(ExactCallError, match='QUESTION_SESSION_REQUIRED'):
        post(question, 'wrong-session', 'plan')
    plan = post(question, token, 'plan')['plan']
    assert tuple(plan['attempt_plan']) == ATTEMPT_PLAN
    directory = Path(question.modular.spark_p1.active.directory.name)
    assert not list(directory.glob('*.sock'))
    with pytest.raises(ExactCallError, match='P1_REVIEW_REQUIRED'):
        post(question, other, 'approve_plan', plan_sha256=plan['plan_sha256'])
    with pytest.raises(ExactCallError, match='P1_COMPOSITION_REQUIRED'):
        post(question, token, 'dispatch', composition_sha256=plan['plan_sha256'])
    composition = post(question, token, 'approve_plan', plan_sha256=plan['plan_sha256'])
    assert composition['composition_sha256'] == COMPOSITION
    assert calls == []
    with pytest.raises(ExactCallError, match='P1_BRIDGE_COMPOSITION_CONSENT_DENIED'):
        post(question, token, 'dispatch', composition_sha256=plan['plan_sha256'])
    assert question.modular.spark_p1.active is None
    assert not directory.exists()
    assert calls == []


def test_fixture_readback_stays_held_and_claim_prevents_replay(owner):
    question, token, calls, _, _, _ = owner
    composition = compose(question, token)
    receipt = post(question, token, 'dispatch', composition_sha256=composition['composition_sha256'])
    assert calls == [COMPOSITION]
    assert receipt['state'] == 'HELD' and receipt['cleanup'] == 'SIMULATED'
    assert receipt['trial_consumed'] is True
    assert question.request(token, 'GET', PATH)[1]['trial_consumed'] is True
    with pytest.raises(ExactCallError, match='P1_PLAN_UNAVAILABLE'):
        post(question, token, 'plan')


def test_core_stop_cancels_running_qualification_and_settles_receipt(owner):
    question, token, _, pause, entered, cancelled = owner
    compose(question, token)
    result = []
    pause.set()
    runner = threading.Thread(target=lambda: result.append(post(question, token, 'dispatch',
                                                                 composition_sha256=COMPOSITION)))
    runner.start()
    try:
        assert entered.wait(5)
        assert question.request(token, 'POST', '/api/mod/stop', {})[1]['state'] == 'STOP_REQUESTED'
    finally:
        cancelled.set()
        runner.join(5)
    assert not runner.is_alive()
    assert result[0]['state'] == 'HELD'
    assert result[0]['reason'] == 'CANCELLED'
    assert question.modular.spark_p1.active is None
