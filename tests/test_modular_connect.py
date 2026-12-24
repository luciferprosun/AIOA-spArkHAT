"""Registry contracts with synthetic data and a stubbed public transport."""
from dataclasses import replace
import json
from threading import Event, Thread
import time

import pytest

from providers.exact import ExactCallError
from runtime.mission import modular_github
from runtime.mission.modular_chat import CONNECTIONS, ModularChat

REPOSITORY = next(iter(modular_github.REPOSITORIES))
EXPIRES = 60
SESSION = 'owner-session'
OTHER = 'distinct-session'


@pytest.fixture
def chat(tmp_path):
    instance = ModularChat(tmp_path, manager=None, live=object(), web_agent=True)
    yield instance
    instance.close()


def allow():
    pass


def request(chat, service, action, session=SESSION, *, guard=allow, **fields):
    return chat.request(session, CONNECTIONS, {'service': service, 'action': action, **fields},
                        session_expires=time.monotonic() + EXPIRES, connect_guard=guard)[1]


def service_view(chat, service, session=SESSION):
    _, registry = chat.request(session, CONNECTIONS, None)
    return next(row for row in registry['services'] if row['id'] == service)


def synthetic(chat, id_='b' * 32, **kwargs):
    fields = {'operation': 'sample_read', 'arguments': {}, 'grant': 'a' * 32, 'id': id_, **kwargs}
    return request(chat, 'synthetic', 'read', **fields)


def preview(chat, prompt):
    _, prepared = chat.request(
        SESSION, '/api/mod/chat', {'id': 'e' * 32, 'prompt': prompt, 'mode': 'AUTO', 'model': ''},
        session_expires=time.monotonic() + EXPIRES)
    return prepared


def approve(chat, proposal, **kwargs):
    fields = {'id': proposal['id'], 'operation': proposal['operation'], 'arguments': proposal['scope'], **kwargs}
    return request(chat, 'github_public', 'approve', **fields)


def test_typed_registry_authority_disconnect_and_readback(chat):
    assert service_view(chat, 'synthetic')['state'] == 'DISCONNECTED'
    held = service_view(chat, 'nosana')
    assert held['state'] == 'HELD' and held['reason'] == 'BLOCKED_ENVIRONMENT'
    private = service_view(chat, 'github_private')
    assert private['implemented'] and private['state'] == 'HELD' and private['reason'] == 'NEEDS_OWNER_CONNECTION'
    assert all(not operation['available'] for operation in private['operations'])
    with pytest.raises(ExactCallError, match='NEEDS_OWNER_CONNECTION'):
        request(chat, 'github_private', 'connect', id='a' * 32)
    for id_ in ('gmail', 'drive', 'calendar', 'browser_login'):
        assert service_view(chat, id_)['operations'] == []
        with pytest.raises(ExactCallError, match='CONNECT_HELD'):
            request(chat, id_, 'connect', id='a' * 32)
    with pytest.raises(ExactCallError, match='CONNECT_OWNER_REQUIRED'):
        chat.request(SESSION, CONNECTIONS, {'service': 'synthetic', 'action': 'connect', 'id': 'a' * 32},
                     session_expires=time.monotonic() + EXPIRES)
    request(chat, 'synthetic', 'connect', id='a' * 32)
    enrolled = service_view(chat, 'synthetic')
    assert enrolled['state'] == 'CONNECTED' and enrolled['authorized'] and not enrolled['verified']
    assert enrolled['operations'][0]['arguments']['additionalProperties'] is False
    assert service_view(chat, 'synthetic', OTHER)['grant'] is None
    with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
        synthetic(chat, session=OTHER)
    with pytest.raises(ExactCallError, match='CONNECT_UNKNOWN_OPERATION'):
        synthetic(chat, operation='sample_export')
    with pytest.raises(ExactCallError, match='CONNECT_ARGUMENTS_DENIED'):
        synthetic(chat, arguments={'change': True})
    result = synthetic(chat)
    verified = service_view(chat, 'synthetic')
    assert verified['state'] == 'VERIFIED' and verified['readback'] == result
    assert result['receipt']['transport'] == 'LOCAL_SYNTHETIC_FIXTURE'
    assert json.loads((chat.state / ('connect-' + 'b' * 32 + '.json')).read_text()) == result
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        synthetic(chat)
    request(chat, 'synthetic', 'disconnect')
    assert service_view(chat, 'synthetic')['state'] == 'DISCONNECTED'
    assert service_view(chat, 'synthetic')['readback'] == result
    with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
        synthetic(chat, 'c' * 32)
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        request(chat, 'synthetic', 'connect', id='a' * 32)


def test_expiry_and_stop_revoke_unconsumed_grants(chat):
    request(chat, 'synthetic', 'connect', id='a' * 32)
    connection = chat.connect.sessions[SESSION]['synthetic']
    connection.grant = replace(connection.grant, expires=time.monotonic() - 1)
    assert service_view(chat, 'synthetic')['state'] == 'DISCONNECTED'
    with pytest.raises(ExactCallError, match='CONNECT_EXPIRED'):
        synthetic(chat)
    request(chat, 'synthetic', 'connect', id='c' * 32)
    proposal = preview(chat, 'Read GitHub repository ' + REPOSITORY)['connect_proposal']
    chat.request(SESSION, '/api/mod/stop', {})
    with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
        synthetic(chat, grant='c' * 32)
    with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
        approve(chat, proposal)


@pytest.mark.parametrize('prompt', [
    'Read GitHub repository other/unknown',
    f'Read GitHub repository {REPOSITORY} or other/unknown',
    f'Read GitHub repository {REPOSITORY} on branch other',
    f'Read GitHub issues in {REPOSITORY}',
    f'Read the diff for README.md from GitHub repository {REPOSITORY}',
])
def test_composer_does_not_prepare_mismatched_or_unsupported_targets(chat, prompt):
    assert 'connect_proposal' not in preview(chat, prompt)


def test_composer_exact_approval_and_stop_cancel_in_flight(chat, monkeypatch):
    prepared = preview(chat, f'Read file README.md from GitHub repository {REPOSITORY}')
    proposal = prepared['connect_proposal']
    assert proposal['operation'] == 'github_source'
    assert proposal['scope'] == {'repository': REPOSITORY, 'branch': 'main', 'path': 'README.md'}
    started, release = Event(), Event()
    calls = []

    def transport(method, path, payload, bearer, cancel, timeout):
        calls.append((method, path, payload, bearer))
        pytest.fail('public READ without a registered host')

    def guard():
        # Pause after the exact grant has been consumed and the request claimed.
        if SESSION in chat.pending:
            started.set()
            assert release.wait(5)

    monkeypatch.setattr(modular_github.github_remote, '_https_once', transport)
    with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
        approve(chat, proposal, session=OTHER)
    with pytest.raises(ExactCallError, match='CONNECT_ARGUMENTS_DENIED'):
        approve(chat, proposal, arguments={**proposal['scope'], 'path': 'LICENSE'})
    assert not calls

    errors = []

    def run():
        try:
            approve(chat, proposal, guard=guard)
        except ExactCallError as error:
            errors.append(error.code)

    thread = Thread(target=run)
    thread.start()
    try:
        assert started.wait(5)
        assert service_view(chat, 'github_public')['state'] == 'AUTHORIZED'
        chat.request(SESSION, '/api/mod/stop', {})
    finally:
        release.set()
        thread.join(5)
    assert errors == ['CANCELLED']
    row = service_view(chat, 'github_public')
    assert row['state'] == 'DISCONNECTED'
    assert row['readback']['receipt']['state'] == 'STOPPED'
    assert not thread.is_alive() and not calls
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        approve(chat, proposal)
