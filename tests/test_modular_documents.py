import base64
import hashlib
import json
import uuid

import pytest

from providers.exact import ExactCallError
from providers.tool_calling import ToolCall
from runtime.mission import modular_documents
from runtime.mission.modular_chat import DOCUMENTS, MEMORY, ModularChat
from runtime.mission.modular_documents import AgentDocuments, DocumentTools


def upload(name, raw):
    return {'name': name, 'data': base64.b64encode(raw).decode()}


def test_file_enrollment_binds_identity_and_rejects_escapes(tmp_path):
    workspace = AgentDocuments(tmp_path)
    try:
        text = b'# Ledger\n' + b'A' * 510 + b' marker-639\n'
        workspace.change_file(upload('ledger.md', text), ())
        workspace.change_file(upload('private.csv', b'restricted,42'), ())
        tools = DocumentTools(workspace.read_scope(['ledger.md']))
        denied = lambda value: False
        assert tools.dispatch('file_list', {}, denied) == {'files': ['ledger.md']}
        hit = tools.dispatch('file_search', {'query': 'marker-639'}, denied)['matches'][0]
        assert hit['path'] == 'ledger.md' and hit['line_number'] == 2 and 'marker-639' in hit['excerpt']
        assert hit['text_sha256'] == hashlib.sha256(text).hexdigest()
        assert tools.dispatch('file_read', {'path': 'ledger.md', 'line': 2, 'column': 511}, denied
                              )['matches'][0]['excerpt'] == ' marker-639'
        for name in ('private.csv', '../outside.md', '/tmp/outside.md', 'nested/x.md'):
            with pytest.raises(ExactCallError, match='READ_.*DENIED|READ_ALLOWLIST_REQUIRED'):
                tools.dispatch('file_read', {'path': name, 'line': 1}, denied)
        for name in ('../outside.md', '.env', 'credentials.json', 'script.py'):
            with pytest.raises(ExactCallError, match='MOD_DOCUMENT_NAME_DENIED'):
                workspace.change_file(upload(name, text), ())
        with pytest.raises(ExactCallError, match='MOD_DOCUMENT_UNSAFE_TEXT'):
            workspace.change_file(upload('config.json', b'{"api_key":"synthetic-credential"}'), ())
        outside = tmp_path / 'outside.md'
        outside.write_bytes(text)
        enrolled = workspace.root / 'ledger.md'
        enrolled.unlink()
        enrolled.symlink_to(outside)
        with pytest.raises(ExactCallError, match='READ_FILE_DENIED'):
            tools.dispatch('file_read', {'path': 'ledger.md', 'line': 1}, denied)
    finally:
        workspace.close()


def test_pdf_fails_explicitly_without_parser(tmp_path, monkeypatch):
    monkeypatch.setattr(modular_documents.shutil, 'which', lambda _: None)
    workspace = AgentDocuments(tmp_path)
    try:
        with pytest.raises(ExactCallError, match='MOD_PDF_PARSER_UNAVAILABLE'):
            workspace.change_file(upload('test.pdf', b'%PDF-1.0'), ())
        assert workspace.view() == {'files': []}
    finally:
        workspace.close()


def test_session_memory_and_private_tool_payload_isolation(tmp_path):
    turns = []

    class Provider:
        def catalog(self):
            return [{'id': 'example/model'}], None

        def supports_agent(self, model):
            return True

        def generate_agent(self, request, observations, tools, cancel, deadline, *, final, observe):
            turns.append((request, observations[:], tools))
            observe('fixture-receipt', '0.01', None)
            names = {definition['function']['name'] for definition in tools}
            if 'file_read' in names and not observations:
                return None, 'tool_calls', ToolCall('call_fixture', 'file_read', '{"path":"ledger.md","line":2}')
            return 'synthetic fixture response', 'stop', None

    def request(prompt, selection=None):
        data = {'id': uuid.uuid4().hex, 'model': 'example/model', 'mode': 'AGENT', 'prompt': prompt}
        if selection:
            data['workspace'] = selection
        return chat.request('one', '/api/mod/chat', data)[1]

    chat = ModularChat(tmp_path, manager=None, live=Provider(), web_agent=True)
    try:
        chat.request('one', '/api/mod/modules', {'memory_hat': True})
        _, memory = chat.request('one', MEMORY, {'remember': 'Session favorite is synthetic violet'})
        entry_id = memory['entries'][0]['id']
        assert memory['hat'] == 'research' and memory['hats'] == ['research'] and memory['durable'] == 'HELD'
        with pytest.raises(ExactCallError, match='MOD_MEMORY_HAT_UNAVAILABLE'):
            chat.request('one', MEMORY, {'hat': 'coding'})
        chat.request('one', DOCUMENTS, upload('ledger.md', b'# Ledger\ncanopy-93842'))
        chat.request('one', DOCUMENTS, upload('private.md', b'owner-only-document'))
        assert chat.request('two', DOCUMENTS, None)[1] == {'files': []}
        assert chat.request('two', MEMORY, None)[1]['entries'] == []
        with pytest.raises(ExactCallError, match='MOD_MEMORY_ENTRY_UNAVAILABLE'):
            chat.request('two', MEMORY, {'forget': entry_id})
        scope = {'files': ['ledger.md'], 'memory': entry_id, 'draft': False}
        result = request('Read and recall', scope)
        assert result['file_sources'][0]['excerpt'] == 'canopy-93842'
        assert result['memory_context']['recall_source'] == 'Owner-saved session entry'
        assert result['cost_usd'] == '0.02'
        assert set(turns[0][2][0]['function']) == {'name', 'description', 'parameters'}
        assert {tool['function']['name'] for tool in turns[0][2]} == {'file_list', 'file_read', 'file_search'}
        assert 'synthetic violet' in turns[0][0].messages[-1].content
        assert 'owner-only-document' not in turns[1][1][-1].content
        assert 'canopy-93842' in json.loads(turns[1][1][-1].content)['untrusted_workspace_data']['matches'][0]['excerpt']
        chat.request('one', '/api/mod/modules', {'memory_hat': False})
        with pytest.raises(ExactCallError, match='MOD_MEMORY_DISABLED'):
            request('Recall while disabled', scope)
        result = request('Ordinary turn')
        assert result['memory_context'] == {'enabled': False, 'hat': None, 'recall_source': None, 'history_turns': 0}
        assert all('synthetic violet' not in message.content for message in turns[-1][0].messages)
        assert {tool['function']['name'] for tool in turns[-1][2]} == {'web_search', 'web_fetch'}
        chat.prune({'two'})
        assert 'one' not in chat.documents
    finally:
        chat.close()
