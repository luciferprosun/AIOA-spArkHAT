import base64
from email.message import Message
from threading import RLock
from types import SimpleNamespace

import pytest

from providers.exact import ExactCallError
from runtime.mission.question import QuestionMission
from runtime.web_operator_login import cookie_value, set_cookie


def test_browser_session_requires_operator_and_stays_bound_to_origin():
    question = object.__new__(QuestionMission)
    question._authorization = b'Basic ' + base64.b64encode(b'operator:' + b'a' * 64)
    question._lock = RLock()
    question._sessions = {}
    question._browser_sessions = {}
    question._closed = False
    question.agent = None
    question.modular = SimpleNamespace(prune=lambda _: None)
    question.private_chat_readiness = False
    origin = 'http://127.0.0.1:40920'

    with pytest.raises(ExactCallError, match='QUESTION_OPERATOR_REQUIRED'):
        question.create_browser_session('operator', 'wrong', origin)
    assert question._sessions == {} and question._browser_sessions == {}
    cookie, lifetime = question.create_browser_session('operator', 'a' * 64, origin)
    token = question.browser_session(cookie, origin)
    assert token and token != cookie and lifetime > 0
    assert question.browser_session(cookie, 'http://127.0.0.1:40917') is None
    assert question.browser_session(token, origin) is None
    question.revoke_browser_session(cookie, origin)
    assert question.browser_session(cookie, origin) is None and not question._sessions


def test_cookie_reader_accepts_one_port_bound_value_and_refuses_duplicates():
    name = 'aioa-operator-40920'
    token = 'a' * 43
    headers = Message()
    headers['Cookie'] = f'other=1; {name}={token}'
    assert cookie_value(headers, name) == token
    assert cookie_value(headers, 'aioa-operator-40917') is None
    assert all(flag in set_cookie(name, token, 1800) for flag in ('HttpOnly', 'SameSite=Strict', 'Secure'))
    headers.replace_header('Cookie', f'{name}={token}; {name}={token}')
    assert cookie_value(headers, name) is None
