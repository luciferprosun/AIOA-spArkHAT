from runtime.mission.modular_chat import ModuleControl, RuntimeMode, ModularChat
from providers.exact import ExactCallError
import pytest


def test_registry_persists_memory_and_requires_governed_modules(tmp_path):
    modules = ModuleControl(tmp_path)
    assert modules.view(RuntimeMode.DIRECT_CHAT)['memory_hat']['state'] == 'DISABLED'
    modules.configure({'memory_hat': True})
    assert ModuleControl(tmp_path).view(RuntimeMode.DIRECT_CHAT)['memory_hat']['state'] == 'ENABLED'
    assert modules.view(RuntimeMode.GOVERNED)['guardian']['state'] == 'REQUIRED'
    with pytest.raises(ExactCallError):
        modules.configure({'guardian': False})


def test_chat_no_paid_path_and_thread_history(tmp_path):
    chat = ModularChat(tmp_path, manager=None, allow_test=True)
    first = 'a' * 32
    second = 'b' * 32
    def send(turn, prompt, model='fixture/synthetic'):
        return chat.request('session-one', '/api/mod/chat',
                            {'id': turn, 'prompt': prompt, 'model': model, 'mode': 'DIRECT_CHAT'})

    with pytest.raises(ExactCallError, match='MOD_MODEL_HELD'):
        send(first, 'alpha', 'qwen/qwen4-35b-a3b')
    assert send(first, 'alpha')[1]['state'] == 'TEST'
    assert send(second, 'beta')[1]['history_turns'] == 1
    with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
        send(second, 'beta')
    with pytest.raises(ExactCallError, match='MOD_STATE_ALREADY_IN_USE'):
        ModularChat(tmp_path, manager=None)
    chat.close()
    restarted = ModularChat(tmp_path, manager=None, allow_test=True)
    with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
        restarted.request('new-session', '/api/mod/chat',
                          {'id': second, 'prompt': 'beta', 'model': 'fixture/synthetic', 'mode': 'DIRECT_CHAT'})
    restarted.close()


def test_question_uses_private_core_and_no_cpl(tmp_path):
    import base64

    from runtime.mission.question import QuestionMission
    operator = 'b' * 64
    credential = tmp_path / 'operator.env'
    credential.write_text('AIOA_QUESTION_TOKEN=' + operator + '\n')
    credential.chmod(0o600)
    question = QuestionMission(tmp_path, modular='TEST')
    try:
        assert not hasattr(question, 'loop')
        assert not question.authenticates([])
        assert question.authenticates(['Basic ' + base64.b64encode(('operator:' + operator).encode()).decode()])
        token = question.create_session()['token']
        with pytest.raises(ExactCallError, match='QUESTION_SESSION_REQUIRED'):
            question.request('bad-token', 'GET', '/api/mod/status')
        with pytest.raises(ExactCallError, match='MOD_ROUTE_DENIED'):
            question.request(token, 'POST', '/api/cpl/start', {})
        with pytest.raises(ExactCallError, match='MOD_MODE_HELD'):
            question.request(token, 'POST', '/api/mod/mode', {'mode': 'GOVERNED'})
        payload = {'id': 'e' * 32, 'prompt': operator, 'model': 'fixture/synthetic', 'mode': 'DIRECT_CHAT'}
        with pytest.raises(ExactCallError, match='MOD_INVALID_PROMPT'):
            question.request(token, 'POST', '/api/mod/chat', payload)
        payload['prompt'] = 'Hello'
        assert question.request(token, 'POST', '/api/mod/chat', payload)[1]['state'] == 'TEST'
        assert question.request(token, 'GET', '/api/mod/status')[1]['paid_budget_nano_usd'] == 0
    finally:
        question.close()


def test_stop_inflight_and_isolate_sessions(tmp_path):
    import threading

    from providers.config import FREE_READ_MODEL

    entered = threading.Event()
    release = threading.Event()

    class ScriptedManager:
        def modular_free_chat(self, request, cancel):
            assert request.requested_model == FREE_READ_MODEL
            entered.set()
            assert release.wait(5)
            assert cancel.cancelled
            raise ExactCallError('SCRIPTED_CANCEL')

    chat = ModularChat(tmp_path, manager=ScriptedManager(), allow_test=True)
    data = {'id': 'c' * 32, 'prompt': 'Hello', 'model': FREE_READ_MODEL, 'mode': 'DIRECT_CHAT'}
    errors = []

    def send():
        try:
            chat.request('one', '/api/mod/chat', data)
        except ExactCallError as error:
            errors.append(error.code)

    worker = threading.Thread(target=send)
    worker.start()
    try:
        assert entered.wait(5)
        with pytest.raises(ExactCallError, match='MOD_BUSY'):
            chat.request('one', '/api/mod/chat', {**data, 'id': 'd' * 32})
        chat.request('other', '/api/mod/stop', {})
        assert not chat.pending['one'].cancelled
        chat.request('one', '/api/mod/stop', {})
    finally:
        release.set()
        worker.join(timeout=5)
        chat.close()
    assert errors == ['MOD_STOPPED']
    assert 'UNKNOWN' in (tmp_path / ('turn-' + data['id'] + '.json')).read_text()


def test_http_denies_bad_origin_basic_and_session(tmp_path):
    from email.message import Message
    from io import BytesIO
    from types import SimpleNamespace
    from unittest.mock import Mock
    import json

    from runtime.mission.question import QuestionMission
    from runtime.webapp import AOIAWebHandler, WebRuntimeService
    file = tmp_path / 'operator.env'
    file.write_text('AIOA_QUESTION_TOKEN=' + 'd' * 64 + '\n')
    file.chmod(0o600)
    question = QuestionMission(tmp_path, modular='TEST')
    try:
        service = WebRuntimeService(question=question)
        token = question.create_session()['token']
        options = {'id': '9' * 32, 'prompt': 'Test chat', 'model': 'fixture/synthetic', 'mode': 'DIRECT_CHAT'}

        def send(*, auth=True, session=token, origin='http://127.0.0.1:8123', path='/api/mod/chat'):
            handler = object.__new__(AOIAWebHandler)
            handler.runtime_service = service
            handler.connection = Mock()
            handler.server = SimpleNamespace(server_address=('127.0.0.1', 8123))
            handler.client_address = ('127.0.0.1', 12345)
            handler.path, handler.command = path, 'POST'
            handler.headers = Message()
            handler.headers['Host'] = '127.0.0.1:8123'
            if origin is not None:
                handler.headers['Origin'] = origin
            if auth:
                handler.headers['Authorization'] = question._authorization.decode()
            handler.headers['X-AIOA-Session-Token'] = session
            body = json.dumps(options).encode()
            handler.headers['Content-Type'] = 'application/json'
            handler.headers['Content-Length'] = str(len(body))
            handler.rfile = BytesIO(body)
            handler._write_json = Mock()
            handler.do_POST()
            return handler._write_json.call_args.args

        assert send(auth=False)[0] == 401
        assert send(origin=None)[0] == 403
        assert send(origin='http://untrusted.invalid')[0] == 403
        assert send(session='wrong')[0] == 403
        assert send(path='/api/agent/run')[0] == 403
        assert send()[1]['state'] == 'TEST'
        assert send()[1]['error'] == 'MOD_NO_REPLAY'
    finally:
        question.close()


def test_provider_manager_requires_current_zero_catalog_and_pins_model(tmp_path, monkeypatch):
    from providers.config import FREE_READ_MODEL, ProviderManager
    from providers.exact import CancellationToken, ChatMessage, ExactRequest, ProviderResult
    from providers.openai_compatible import OpenAICompatibleProvider

    adapter = OpenAICompatibleProvider(provider='openrouter', api_key='mock-value',
        model=FREE_READ_MODEL, base_url='https://openrouter.ai/api/v1')
    manager = ProviderManager(tmp_path, exact_adapter=adapter)
    observed = []

    def exact(request, cancel, deadline):
        observed.append(request)
        return ProviderResult('Scripted reply', 'openrouter', FREE_READ_MODEL, FREE_READ_MODEL,
                              'EXACT_MATCH', 'gen-scripted', {}, 'stop', 'LIVE', cost_usd='0')

    monkeypatch.setattr(manager, 'generate_exact', exact)
    monkeypatch.setattr(manager, 'openrouter_catalog',
        lambda **kw: {'authentication_status': 'AUTHENTICATION_VERIFIED', 'models': []})
    request = ExactRequest('openrouter', FREE_READ_MODEL, (ChatMessage('user', 'Hello'),), 512,
                           require_framed_response=True)
    with pytest.raises(ExactCallError, match='MOD_FREE_CATALOG_HELD'):
        manager.modular_free_chat(request, CancellationToken())
    assert not observed
    monkeypatch.setattr(manager, 'openrouter_catalog', lambda **kw: {
        'authentication_status': 'AUTHENTICATION_VERIFIED',
        'models': [{'id': FREE_READ_MODEL, 'price_class': 'FREE'}]})
    assert manager.modular_free_chat(request, CancellationToken()).cost_usd == '0'
    assert observed == [request]
