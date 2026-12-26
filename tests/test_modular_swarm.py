import base64
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Event
import time
from types import SimpleNamespace

import pytest

from providers.exact import ExactCallError
from providers.tool_calling import ToolCall
from runtime.mission.modular_chat import DOCUMENTS, MISSION, ModularChat


class RepairProvider:
    def __init__(self):
        self.calls = []

    def catalog(self):
        return [{'id': 'example/model'}], None

    def supports_agent(self, model):
        return True

    def generate_agent(self, request, observations, tools, cancel, deadline, *, final, observe, required=False):
        system = request.messages[0].content
        role = next(role for role in ('Planner', 'Executor', 'Reviewer') if f'the {role}' in system)
        self.calls.append(role)
        count = self.calls.count(role)
        observe('fixture-' + str(len(self.calls)), '0.01', None)
        if role == 'Planner':
            return json.dumps([
                dict(id='read', role='Executor', tool='file_read', depends_on=[], inputs=[],
                     criterion='Observe the enrolled note'),
                dict(id='draft', role='Executor', tool='draft_report', depends_on=['read'], inputs=['read'],
                     criterion='Draft a cited report'),
            ]), 'stop', None
        context = json.loads(request.messages[1].content)
        if role == 'Reviewer':
            repair = {'step': 'read', 'hint': 'Read starting at line 1'} if count == 1 else None
            assert context['repairable_steps'] == (['read'] if repair else [])
            return json.dumps(dict(verdict='INCOMPLETE' if repair else 'MET',
                                   report='Receipt review.', repair=repair)), 'stop', None
        assert required and not final
        name, = [item['function']['name'] for item in tools]
        if name == 'file_read':
            fields = {'path': 'note.md', 'line': 10 if count == 1 else 1}
        else:
            assert 'orchard-451' in context['untrusted_observations']['read']
            fields = {'path': 'README.md', 'content': 'Synthetic orchard-451 (note.md:1)'}
        return None, 'tool_calls', ToolCall('call_fixture', name, json.dumps(fields))


def test_swarm_repairs_once_then_passes_the_observed_excerpt_and_recovers_read_only(tmp_path):
    provider = RepairProvider()
    payload = dict(action='start', id='1' * 32, recovery='2' * 64, goal='Read my note and make a short report',
                   model='example/model', roles={}, files=['note.md'], draft=True, coding=False,
                   commander=[], github=None, destination=None)
    chat = ModularChat(tmp_path, manager=None, live=provider, web_agent=True)
    try:
        chat.request('owner', DOCUMENTS, {'name': 'note.md', 'data': base64.b64encode(b'orchard-451').decode()})
        status, _ = chat.request('owner', MISSION, payload, session_expires=time.monotonic() + 10)
        assert status == 202
        thread = chat.swarm.thread
        thread.join(timeout=5)
        assert not thread.is_alive()
        record = chat.request('owner', MISSION, None)[1]
        assert record['state'] == 'COMPLETED'
        assert [row['state'] for row in record['receipts']] == ['FAILED', 'COMPLETED', 'COMPLETED']
        assert sum(row['repair'] for row in record['calls']) == 1
        assert provider.calls == ['Planner', 'Executor', 'Reviewer', 'Executor', 'Executor', 'Reviewer']
        assert record['cost_usd'] == '0.06'
        assert chat.request('other', MISSION, None)[1] is None
        assert record['artifact']['text'] == 'Synthetic orchard-451 (note.md:1)'
    finally:
        chat.close()


    path = tmp_path / ('turn-' + payload['id'] + '.json')
    stored = json.loads(path.read_text())
    stored['mission']['state'] = 'RUNNING'  # Simulate interruption after the claim was written.
    path.write_text(json.dumps(stored))
    chat = ModularChat(tmp_path, manager=None, live=provider, web_agent=True)
    try:
        recover = dict(action='recover', id=payload['id'], recovery=payload['recovery'])
        with pytest.raises(ExactCallError, match='MOD_MISSION_RECOVERY_DENIED'):
            chat.request('new', MISSION, {**recover, 'recovery': '3' * 64})
        recovered = chat.request('new', MISSION, recover)[1]
        assert recovered['state'] == 'UNKNOWN' and recovered['reason'] == 'MOD_MISSION_RESTART_READ_ONLY'
        assert recovered['receipts'] == record['receipts']
        chat.request('new', DOCUMENTS, {'name': 'note.md', 'data': base64.b64encode(b'orchard-451').decode()})
        with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
            chat.request('new', MISSION, payload, session_expires=time.monotonic() + 10)
        assert len(provider.calls) == 6
    finally:
        chat.close()


def test_unified_live_chat_serializes_model_calls_across_sessions(tmp_path):
    entered, finish = Event(), Event()

    class BlockingProvider(RepairProvider):
        def generate(self, request, cancel):
            self.calls.append(request.requested_model)
            entered.set()
            assert finish.wait(5)
            return SimpleNamespace(request_id='fixture', content='Fixture reply', cost_usd='0',
                                   usage=None, finish_reason='stop')

    provider = BlockingProvider()
    chat = ModularChat(tmp_path, manager=None, live=provider, web_agent=True)
    turn = {'id': 'a' * 32, 'prompt': 'Reply briefly', 'model': 'example/model', 'mode': 'DIRECT_CHAT'}
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(chat.request, 'owner', '/api/mod/chat', turn)
            try:
                assert entered.wait(5)
                with pytest.raises(ExactCallError, match='MOD_BUSY'):
                    chat.request('other', '/api/mod/chat', {**turn, 'id': 'b' * 32})
                assert provider.calls == ['example/model']
            finally:
                finish.set()
            assert first.result(timeout=5)[1]['state'] == 'LIVE'
        assert chat.request('other', '/api/mod/chat', {**turn, 'id': 'b' * 32})[1]['state'] == 'LIVE'
    finally:
        chat.close()


def test_swarm_roles_at_actual_serialization(monkeypatch, tmp_path):
    from providers import modular_openrouter

    model = 'example/model'
    provider = modular_openrouter.ModularOpenRouter()
    provider._catalog = {model: {'id': model, 'supported_parameters': ['tools', 'tool_choice'],
                                 'price_class': 'FREE'}}
    provider._reason = None
    requests = []

    def fixture_transport(raw, key, limit, cancel, deadline, **callbacks):
        wire = json.loads(raw)
        requests.append(wire)
        system = wire['messages'][0]['content']
        if 'Role: SWARM_PLANNER.' in system:
            text = json.dumps([dict(id='read', role='Executor', tool='file_read', depends_on=[], inputs=[],
                                    criterion='Observe the enrolled note')])
            message, reason = {'role': 'assistant', 'content': text}, 'stop'
        elif 'Role: SWARM_EXECUTOR.' in system:
            assert wire['tool_choice'] == 'required'
            assert [row['function']['name'] for row in wire['tools']] == ['file_read']
            call = {'id': 'fixture-read', 'type': 'function', 'function': {
                'name': 'file_read', 'arguments': '{"path":"note.md","line":1}'}}
            message, reason = {'role': 'assistant', 'content': None, 'tool_calls': [call]}, 'tool_calls'
        else:
            assert 'Role: SWARM_REVIEWER.' in system
            message = {'role': 'assistant', 'content': '{"verdict":"MET","report":"Observed.","repair":null}'}
            reason = 'stop'
        return json.dumps({'id': f'gen-swarm-{len(requests)}', 'model': model, 'choices': [
            {'message': message, 'finish_reason': reason}], 'usage': {
            'cost': 0, 'prompt_tokens': 100, 'completion_tokens': 20, 'total_tokens': 120},
        }).encode()

    monkeypatch.setattr(modular_openrouter, 'read_openrouter_api_key', lambda: 'runtime-test-credential')
    monkeypatch.setattr(modular_openrouter, '_complete', fixture_transport)
    chat = ModularChat(tmp_path, manager=None, live=provider, web_agent=True)
    try:
        chat.request('owner', DOCUMENTS, {'name': 'note.md', 'data': base64.b64encode(b'fixture note').decode()})
        payload = dict(action='start', id='1' * 32, recovery='2' * 64, goal='Read my note.',
                       model=model, roles={}, files=['note.md'], draft=False, coding=False, commander=[],
                       github=None, destination=None)
        assert chat.request('owner', MISSION, payload, session_expires=time.monotonic() + 10)[0] == 202
        chat.swarm.thread.join(5)
        record = chat.request('owner', MISSION, None)[1]
        assert record['state'] == 'COMPLETED', record.get('reason')
        for role, wire in zip(('SWARM_PLANNER', 'SWARM_EXECUTOR', 'SWARM_REVIEWER'), requests, strict=True):
            assert f'Role: {role}.' in wire['messages'][0]['content']
            assert wire['messages'][0]['content'].count('[aioa-identity/2]') == 1
            if role != 'SWARM_EXECUTOR':
                assert 'tools' not in wire
    finally:
        chat.close()
