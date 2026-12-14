import hashlib
import time

import pytest

from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent.chrome_read_adapter import BrowserReadError
from runtime.mission import modular_commander as commander


from test_live40_native_auto import hub


def test_commander_reads_actual_public_license_and_refuses_replay(hub):
    from d9_support import commander_turn
    turn = commander_turn(hub)
    cancel = CancellationToken()
    deadline = time.monotonic() + 5
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
        turn.dispatch('mcp_arbitrary_dispatch', {}, lambda _: False, cancel, deadline)
    result = turn.dispatch(commander.LICENSE, {}, lambda _: False, cancel, deadline)
    assert result['receipt']['transport'] == 'LOCAL_PUBLIC_FILE_READ'
    assert result['observation']['can_authorize_effects'] is False
    data = result['observation']['metadata']['data']
    assert data['sha256'] == hashlib.sha256((commander.ROOT / 'LICENSE').read_bytes()).hexdigest()
    assert data['local_readback_verified'] and not data['live_verified']
    with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
        turn.dispatch(commander.LICENSE, {}, lambda _: False, cancel, deadline)


def test_browser_scope_rejects_external_url_and_model_supplied_text(monkeypatch):
    monkeypatch.setattr(commander, 'agent_preview_blocker', lambda: None)
    monkeypatch.setattr(commander, 'read_agent_preview', lambda *args, **kwargs: pytest.fail('browser launched'))
    cancel = CancellationToken()
    deadline = time.monotonic() + 5
    settings = {'sample_text': 'invented text', 'follow_details': False, 'screenshot': False}
    for fields, code in (({**settings, 'url': 'https://example.org/'}, 'MOD_AGENT_ARGUMENTS_DENIED'),
                         (settings, 'MOD_BROWSER_ARGUMENTS_DENIED')):
        turn = commander.CommanderTurn([commander.BROWSER], 'Use the Browser Lab', '0' * 32)
        with pytest.raises(ExactCallError, match=code):
            turn.dispatch(commander.BROWSER, fields, lambda _: False, cancel, deadline)


def test_browser_stop_records_no_observation_and_disallows_replay(monkeypatch):
    monkeypatch.setattr(commander, 'agent_preview_blocker', lambda: None)
    cancel = CancellationToken()

    def stop(fields, *, cancel, deadline):
        cancel.cancel()
        raise BrowserReadError('BROWSER_STOPPED')

    monkeypatch.setattr(commander, 'read_agent_preview', stop)
    turn = commander.CommanderTurn([commander.BROWSER], 'Use the Browser Lab', '0' * 32)
    fields = {'sample_text': '', 'follow_details': False, 'screenshot': False}
    deadline = time.monotonic() + 5
    with pytest.raises(ExactCallError, match='READ_HOST_REQUIRED'):
        turn.dispatch(commander.BROWSER, fields, lambda _: False, cancel, deadline)
    # D9 refuses browser dispatch. Exercise the original cancellation path at its mocked boundary.
    with pytest.raises(ExactCallError, match='BROWSER_STOPPED'):
        turn._browser(fields, lambda _: False, cancel, deadline)
    assert turn.results == []
    assert turn.receipts[0]['state'] == 'UNKNOWN' and not turn.receipts[0]['automatic_retry']
    with pytest.raises(ExactCallError, match='CANCELLED'):
        turn.dispatch(commander.BROWSER, fields, lambda _: False, cancel, deadline)
