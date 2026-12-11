import json
from unittest.mock import Mock, patch

import pytest

from providers.exact import CancellationToken, ExactCallError, NOSANA_MODEL_ID
from providers.modular_nosana import MODEL, PROMPT, ModularNosana
from runtime.mission.modular_chat import ModularChat


def test_unqualified_nosana_is_held_without_credential_or_transport(tmp_path):
    with patch('providers.modular_nosana.read_key') as credential:
        adapter = ModularNosana(tmp_path)
        row, state = adapter.catalog()
        assert row is None
        assert state['reason'] == 'NOSANA_LIVE_QUALIFICATION_REQUIRED'
        with pytest.raises(ExactCallError, match=state['reason']):
            adapter.generate(PROMPT, CancellationToken())
        credential.assert_not_called()


def test_nosana_selector_keeps_history_and_tool_roles_local(tmp_path):
    adapter = ModularNosana(tmp_path)
    row = {'id': MODEL, 'agent_supported': False}
    openrouter = Mock()
    openrouter.catalog.return_value = ([], 'CATALOG_HTTP_503')
    payload = {
        'id': '1' * 32, 'prompt': PROMPT, 'model': MODEL, 'mode': 'AUTO',
    }
    raw = json.dumps({
        'id': 'chatcmpl-demo', 'model': NOSANA_MODEL_ID,
        'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'Juniper'}}],
        'usage': {'prompt_tokens': 17, 'completion_tokens': 3, 'total_tokens': 20},
    }).encode()
    chat = ModularChat(tmp_path, manager=None, live=openrouter, nosana=adapter, web_agent=True)
    try:
        with patch.object(adapter, 'catalog', return_value=(row, {'state': 'QUALIFICATION_READY'})), \
                patch.object(adapter, 'generate', return_value=adapter._decode(raw, 'unused-test-key')) as generate:
            _, catalog = chat.catalog()
            assert catalog['models'] == [row]
            assert catalog['reason'] == 'CATALOG_HTTP_503'
            chat.history['owner'] = (('private question', 'private answer'),)
            for request, denial in (
                ({**payload, 'mode': 'AGENT'}, 'MOD_AGENT_MODEL_UNAVAILABLE'),
                ({**payload, 'hat': 'research'}, 'MOD_AGENT_MODEL_UNAVAILABLE'),
                ({**payload, 'prompt': 'Some private prompt'}, 'NOSANA_SYNTHETIC_PROMPT_REQUIRED'),
            ):
                with pytest.raises(ExactCallError, match=denial):
                    chat.request('owner', '/api/mod/chat', request)
            assert generate.call_count == 0
            status, reply = chat.request('owner', '/api/mod/chat', payload)
            assert status == 200 and reply['provider'] == 'nosana' and reply['model'] == NOSANA_MODEL_ID
            assert reply['cost_usd'] is None and reply['history_turns'] == 0
            assert chat.history['owner'] == (('private question', 'private answer'),)
            assert generate.call_args.args[0] == PROMPT
            with pytest.raises(ExactCallError, match='MOD_NO_REPLAY'):
                chat.request('owner', '/api/mod/chat', payload)
            assert generate.call_count == 1
            openrouter.generate.assert_not_called()
    finally:
        chat.close()


def test_prior_permit_does_not_expand_the_reviewed_input_bound(tmp_path):
    adapter = ModularNosana(tmp_path)
    with patch.object(adapter, '_gate'), patch('providers.modular_nosana.read_key') as credential:
        row, state = adapter.catalog()
        assert row is None and state['reason'] == 'NOSANA_AGENT_CONTEXT_UNQUALIFIED'
        with pytest.raises(ExactCallError, match=state['reason']):
            adapter.generate(PROMPT, CancellationToken())
        credential.assert_not_called()


@pytest.mark.parametrize('fault', [
    {'model': 'wrong/model'},
    {'usage': {'prompt_tokens': 17, 'completion_tokens': 3, 'total_tokens': 19}},
    {'choices': [{'finish_reason': 'length', 'message': {'role': 'assistant', 'content': 'Juniper'}}]},
])
def test_bad_nosana_completion_keeps_original_identifier_for_readback(tmp_path, fault):
    adapter = ModularNosana(tmp_path)
    payload = {
        'id': 'chatcmpl-demo', 'model': NOSANA_MODEL_ID,
        'choices': [{'finish_reason': 'stop', 'message': {'role': 'assistant', 'content': 'Juniper'}}],
        'usage': {'prompt_tokens': 17, 'completion_tokens': 3, 'total_tokens': 20},
        **fault,
    }
    with pytest.raises(ExactCallError, match='NOSANA_COMPLETION_RECEIPT_REQUIRED') as caught:
        adapter._decode(json.dumps(payload).encode(), 'unused-test-key')
    assert caught.value.safe_metadata['request_id'] == 'chatcmpl-demo'
