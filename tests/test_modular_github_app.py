"""Synthetic GitHub App acceptance through the Question owner boundary."""
import base64
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from threading import Event, Thread
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from providers.exact import ExactCallError
from runtime.mcp_bridge.github_app_read import GitHubAppReadProvider, READ_PERMISSIONS
from runtime.mission import git_recipe, modular_github
from runtime.mission.modular_chat import CONNECTIONS
from runtime.mission.question import QuestionMission


REPO = 'fixture-owner/fixture-private'
BRANCH = 'release/test'
PATH = 'src/sample.py'
ROOT = '/repos/' + REPO
INSTALLATION = '/app/installations/17'
TOKEN_SCOPE = '/installation/repositories?per_page=100&page=1'
TOKEN = 'fixture-00000-00000-00000-00000'
SOURCE = b'VALUE = 42\n'
HEAD, TREE, SUBTREE = 'a' * 40, 'b' * 40, 'c' * 40
SCOPE = {'installation_id': 17, 'repository_id': 19, 'repository': REPO, 'branch': BRANCH, 'path': PATH}


def encoded(value):
    return json.dumps(value).encode()


def receipt_path(state, id_):
    return state / 'modular-chat' / ('connect-' + id_ + '.json')


class GitHubFixture:
    def __init__(self, state):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.now = 1800000000
        self.calls = []
        self.jwt = None
        self.mutate = None
        provider_root = state / 'github-app'
        provider_root.mkdir(mode=0o700)
        for name, value in {
            'app.json': encoded({'schema': 'aioa.github-app.v1', 'client_id': 'fixture-app-client',
                                 'installation_id': 17}),
            'private-key.pem': self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()),
        }.items():
            file = provider_root / name
            file.write_bytes(value)
            file.chmod(0o600)
        owner = {'id': 23, 'login': 'fixture-owner'}
        repo = {'id': 19, 'full_name': REPO, 'html_url': 'https://github.com/' + REPO,
                'visibility': 'private', 'private': True, 'default_branch': BRANCH, 'owner': owner}
        self.responses = {
            INSTALLATION: (200, {'id': 17, 'app_id': 29, 'account': owner, 'target_id': 23,
                                 'target_type': 'Organization', 'repository_selection': 'selected',
                                 'permissions': {'contents': 'write', 'metadata': 'read'}, 'suspended_at': None}),
            INSTALLATION + '/access_tokens': (201, {'token': TOKEN, 'permissions': dict(READ_PERMISSIONS),
                                                    'repository_selection': 'selected', 'repositories': [repo],
                                                    'expires_at': datetime.fromtimestamp(
                                                        self.now + 3600, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}),
            TOKEN_SCOPE: (200, {'total_count': 1, 'repositories': [repo]}),
            ROOT: (200, repo),
            ROOT + '/branches/release%2Ftest': (200, {'name': BRANCH, 'protected': False, 'commit': {'sha': HEAD}}),
            ROOT + '/git/commits/' + HEAD: (200, {'sha': HEAD, 'message': 'Sample', 'parents': [],
                                                'url': 'https://api.github.com' + ROOT + '/git/commits/' + HEAD,
                                                'tree': {'sha': TREE}}),
            ROOT + '/git/trees/' + TREE: (200, {'sha': TREE, 'truncated': False, 'tree': [
                {'path': 'src', 'sha': SUBTREE, 'mode': '040000', 'type': 'tree'},
            ]}),
        }
        self.set_source(SOURCE)
        self.source = GitHubAppReadProvider(provider_root, mode='OFFLINE_FIXTURE', transport=self.send,
                                            clock=lambda: self.now)

    def set_source(self, raw):
        blob = hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest()
        self.responses[ROOT + '/git/trees/' + SUBTREE] = (200, {'sha': SUBTREE, 'truncated': False, 'tree': [
            {'path': 'sample.py', 'sha': blob, 'mode': '100644', 'type': 'blob'},
        ]})
        self.responses[ROOT + '/git/blobs/' + blob] = (200, {'sha': blob, 'size': len(raw), 'encoding': 'base64',
                                                            'content': base64.b64encode(raw).decode()})
        return blob

    def send(self, method, path, payload, bearer, cancel, timeout):
        self.calls.append((method, path))
        assert 0 < timeout <= 8
        assert method == ('POST' if path.endswith('/access_tokens') else 'GET')
        if method == 'POST':
            assert payload == {'repository_ids': [19], 'permissions': READ_PERMISSIONS}
        else:
            assert payload is None
        if path.startswith(INSTALLATION) or path == ROOT + '/installation':
            self.jwt = bearer
            header, claims, signature = bearer.split('.')
            self.key.public_key().verify(base64.urlsafe_b64decode(signature + '=='), f'{header}.{claims}'.encode(),
                                         padding.PKCS1v15(), hashes.SHA256())
            assert json.loads(base64.urlsafe_b64decode(claims + '==='))['iss'] == 'fixture-app-client'
        else:
            assert bearer == TOKEN
        status, response = self.responses[INSTALLATION if path == ROOT + '/installation' else path]
        if self.mutate:
            status, response = self.mutate(path, status, response)
        return status, response if isinstance(response, bytes) else encoded(response)


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    operator = tmp_path / 'operator.env'
    operator.write_text('AIOA_QUESTION_TOKEN=' + 'f' * 64 + '\n')
    operator.chmod(0o600)
    upstream = GitHubFixture(tmp_path)
    question = QuestionMission(tmp_path, modular='LIVE', modular_web_agent=True)
    def deny_model_call(*args, **kwargs):
        pytest.fail('A private GitHub operation attempted to contact the model provider')

    for method in ('catalog', 'generate', 'generate_agent'):
        monkeypatch.setattr(type(question.modular.live), method, deny_model_call)
    assert question.modular.connect.github_app.configured()
    question.modular.connect.github_app = upstream.source
    owner = question.create_session()['token']
    other = question.create_session()['token']
    yield question, upstream, owner, other
    question.close()


def connection(question, token, action=None, **fields):
    if action:
        return question.request(token, 'POST', CONNECTIONS, {'service': 'github_private', 'action': action, **fields})[1]
    result = question.request(token, 'GET', CONNECTIONS)[1]
    return next(row for row in result['services'] if row['id'] == 'github_private')


def enroll(question, token, **changes):
    return connection(question, token, 'enroll', **{'id': uuid4().hex, **SCOPE, **changes})


def prepare(question, token, prompt):
    return question.request(token, 'POST', '/api/mod/chat',
                            {'id': uuid4().hex, 'prompt': prompt, 'mode': 'AUTO', 'model': ''})[1]


def approve(question, token, proposal, **changes):
    return connection(question, token, 'approve', **{'id': proposal['id'], 'operation': proposal['operation'],
                                                    'arguments': proposal['scope'], **changes})


def prompt(path=None):
    target = f'GitHub repository {REPO} on branch {BRANCH}'
    return f'Read file `{path}` from {target}' if path else 'Read ' + target


def test_owner_enrollment_and_private_reads_with_receipts(runtime, tmp_path):
    question, upstream, owner, other = runtime
    before = connection(question, owner)
    assert before['state'] == 'DISCONNECTED' and before['reason'] == 'NEEDS_OWNER_CONNECTION'
    assert prepare(question, owner, prompt())['reason'] == 'NEEDS_OWNER_CONNECTION'
    assert not upstream.calls
    binding = enroll(question, owner)
    assert binding['receipt']['transport'] == 'OFFLINE_GITHUB_APP_FIXTURE'
    assert binding['receipt']['upstream']['http_statuses'] == {'installation': [200], 'repository_installation': [200], 'token': [201], 'token_scope': [200]}
    assert connection(question, owner)['state'] == 'CONNECTED'
    assert connection(question, other)['enrollment'] is None
    assert 'connect_proposal' not in prepare(question, other, prompt(PATH))

    for path in (None, PATH):
        proposal = prepare(question, owner, prompt(path))['connect_proposal']
        assert proposal['service'] == 'github_private'
        with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
            approve(question, other, proposal)
        result = approve(question, owner, proposal)
        assert result['data']['visibility'] == 'private'
        assert result['receipt']['upstream']['identity']['account_id'] == 23
        statuses = result['receipt']['upstream']['http_statuses']
        assert statuses == {'installation': [200], 'repository_installation': [200], 'token': [201], 'token_scope': [200],
                            'repository_read': [200] * (7 if path else 4)}
        assert result['receipt']['provenance']['head_sha'] == HEAD
        if path:
            assert result['data']['text'] == SOURCE.decode()
            assert result['receipt']['provenance']['sha256'] == hashlib.sha256(SOURCE).hexdigest()
        wire = encoded(result)
        retained = receipt_path(tmp_path, proposal['id']).read_bytes()
        assert TOKEN.encode() not in wire + retained and upstream.jwt.encode() not in wire + retained
        assert b'VALUE = 42' not in retained and 'data' not in json.loads(retained)
        with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
            approve(question, owner, proposal)
    assert connection(question, owner)['state'] == 'VERIFIED'
    assert not question.modular.history


def test_public_repository_uses_enrolled_transport_and_pins_visibility(runtime):
    question, upstream, owner, _ = runtime
    upstream.responses[ROOT][1].update(private=False, visibility='public')
    binding = enroll(question, owner)
    assert binding['receipt']['upstream']['identity']['visibility'] == 'public'
    result = approve(question, owner, prepare(question, owner, prompt(PATH))['connect_proposal'])
    assert result['data']['visibility'] == 'public'
    assert result['data']['text'] == SOURCE.decode()
    calls = list(upstream.calls)
    change = ('VALUE = 42', 'VALUE = 43')
    diff, text = modular_github.replacement_preview(result['data'], change, lambda _: False)
    assert diff['state'] == 'PROPOSED' and diff['authority'] == 'NONE'
    assert '-VALUE = 42\n+VALUE = 43' in text
    assert all(diff[key] == result['receipt']['provenance'][key]
               for key in ('head_sha', 'tree_sha', 'blob_sha'))
    with pytest.raises(ExactCallError, match='MOD_GITHUB_PR_FILES_DENIED'):
        modular_github.replacement_preview(result['data'], change, lambda text: '43' in text)
    assert upstream.calls == calls
    proposal = prepare(question, owner, prompt(PATH))['connect_proposal']
    upstream.responses[ROOT][1].update(private=True, visibility='private')
    with pytest.raises(ExactCallError, match='GITHUB_INSTALLATION_BINDING'):
        approve(question, owner, proposal)


def test_account_data_is_isolated_from_synthetic_git_and_receipt_uses_sha256(runtime, monkeypatch):
    question, upstream, owner, _ = runtime
    raw_source = b'value=23\n'  # Valid fixture syntax, but supplied by an enrolled repository.
    blob = upstream.set_source(raw_source)
    wire_inputs = []
    wire_object = modular_github.git_object

    def record_wire_object(kind, raw):
        wire_inputs.append((kind, raw))
        return wire_object(kind, raw)

    def reject_fixture_object(*args):
        pytest.fail('An account operation entered the synthetic Git fixture')

    monkeypatch.setattr(modular_github, 'git_object', record_wire_object)
    monkeypatch.setattr(git_recipe, '_fixture_object_id', reject_fixture_object)

    for result in (enroll(question, owner),
                   approve(question, owner, prepare(question, owner, prompt())['connect_proposal'])):
        assert not wire_inputs
        assert result['receipt']['data_sha256'] == hashlib.sha256(
            json.dumps(result['data'], sort_keys=True).encode()).hexdigest()

    result = approve(question, owner, prepare(question, owner, prompt(PATH))['connect_proposal'])
    assert wire_inputs == [('blob', raw_source)]
    assert result['data']['blob_sha'] == blob
    assert result['receipt']['provenance']['sha256'] == hashlib.sha256(raw_source).hexdigest()
    assert result['receipt']['data_sha256'] == hashlib.sha256(
        json.dumps(result['data'], sort_keys=True).encode()).hexdigest()


def test_denied_scope_and_disconnect_revoke_pending_proposal(runtime):
    question, upstream, owner, _ = runtime
    with pytest.raises(ExactCallError, match='GITHUB_INSTALLATION_BINDING'):
        enroll(question, owner, installation_id=18)
    assert not upstream.calls
    enroll(question, owner)
    with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
        prepare(question, owner, prompt('src/other.py'))
    proposal = prepare(question, owner, prompt(PATH))['connect_proposal']
    before = list(upstream.calls)
    with pytest.raises(ExactCallError, match='CONNECT_ARGUMENTS_DENIED'):
        approve(question, owner, proposal, arguments={**proposal['scope'], 'path': 'src/other.py'})
    with pytest.raises(ExactCallError, match='CONNECT_UNKNOWN_OPERATION'):
        approve(question, owner, proposal, operation='github_push')
    connection(question, owner, 'disconnect')
    assert connection(question, owner)['readback'] is None
    with pytest.raises(ExactCallError, match='CONNECT_SCOPE_DENIED'):
        approve(question, owner, proposal)
    assert upstream.calls == before


@pytest.mark.parametrize('path', ['src/Makefile', 'src/push.py'])
def test_composer_accepts_exact_enrolled_file_names(runtime, path):
    question, _, owner, _ = runtime
    enroll(question, owner, path=path)
    proposal = prepare(question, owner, prompt(path))['connect_proposal']
    assert proposal['service'] == 'github_private'
    assert proposal['scope']['path'] == path


@pytest.mark.parametrize(('stage', 'error', 'response'), [
    ('installation', 'GITHUB_APP_ACCESS_LOST', (404, {})),
    ('installation', 'GITHUB_INSTALLATION_BINDING', (200, {'id': 17, 'suspended_at': '2026-12-06'})),
    ('repository_installation', 'GITHUB_APP_REPOSITORY_NOT_VISIBLE', (404, {})),
    ('repository_installation', 'GITHUB_INSTALLATION_BINDING', (200, {'id': 42})),
    ('token', 'GITHUB_APP_SCOPED_TOKEN_REJECTED', (422, {'message': 'untrusted'})),
    ('token', 'GITHUB_CREDENTIAL_SCOPE_DENIED', (201, {'permissions': {'contents': 'write'}})),
    ('token_scope', 'GITHUB_CREDENTIAL_SCOPE_DENIED', (200, {'total_count': 2, 'repositories': []})),
    ('repository_read', 'MOD_GITHUB_READ_UNVERIFIED', (200, b'{"id":19,"id":20}')),
    ('commit', 'GITHUB_APP_ACCESS_LOST', (403, {})),
])
def test_upstream_revocation_wrong_scope_and_malformed_response(runtime, tmp_path, stage, error, response):
    question, upstream, owner, _ = runtime
    enroll(question, owner)
    proposal = prepare(question, owner, prompt(PATH))['connect_proposal']
    path = {'installation': INSTALLATION, 'repository_installation': ROOT + '/installation', 'token': INSTALLATION + '/access_tokens',
            'token_scope': TOKEN_SCOPE, 'repository_read': ROOT, 'commit': ROOT + '/git/commits/' + HEAD}[stage]
    upstream.mutate = lambda seen, status, value: response if seen == path else (status, value)
    before = len(upstream.calls)
    with pytest.raises(ExactCallError, match=error):
        approve(question, owner, proposal)
    assert upstream.calls[-1][1] == path and upstream.calls[before][1] == INSTALLATION
    record = json.loads(receipt_path(tmp_path, proposal['id']).read_bytes())['receipt']
    statuses = record['upstream']['http_statuses']['repository_read' if stage == 'commit' else stage]
    assert record['state'] == 'UNAVAILABLE' and statuses[-1] == response[0]
    assert 'provenance' not in record
    assert bool(connection(question, owner)['enrollment']) == (stage == 'repository_read')
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        approve(question, owner, proposal)


def test_local_and_upstream_expiry(runtime):
    question, upstream, owner, _ = runtime
    enroll(question, owner)
    identity = question._sessions[owner].identity_sha256
    bound = question.modular.connect.sessions[identity]['github_private']
    proposal = prepare(question, owner, prompt(PATH))['connect_proposal']
    bound.enrollment = replace(bound.enrollment, expires=0)
    upstream.calls.clear()
    with pytest.raises(ExactCallError, match='CONNECT_EXPIRED'):
        approve(question, owner, proposal)
    assert connection(question, owner)['state'] == 'DISCONNECTED' and not upstream.calls
    enroll(question, owner)
    proposal = prepare(question, owner, prompt(PATH))['connect_proposal']

    def expire(path, status, body):
        if path == TOKEN_SCOPE:
            upstream.now += 3600
        return status, body

    upstream.mutate = expire
    with pytest.raises(ExactCallError, match='GITHUB_CREDENTIAL_EXPIRED'):
        approve(question, owner, proposal)
    assert upstream.calls[-1][1] == TOKEN_SCOPE


def test_source_echoing_active_bearer_is_withheld(runtime, tmp_path):
    question, upstream, owner, _ = runtime
    enroll(question, owner)
    upstream.set_source(TOKEN.encode())
    proposal = prepare(question, owner, prompt(PATH))['connect_proposal']
    with pytest.raises(ExactCallError, match='MOD_GITHUB_PROTECTED_OR_OVERSIZED'):
        approve(question, owner, proposal)
    assert TOKEN.encode() not in receipt_path(tmp_path, proposal['id']).read_bytes()


@pytest.mark.parametrize('action', ['stop', 'disconnect', 'stop_public_get'])
def test_stop_and_disconnect_fence_in_flight_authentication(runtime, tmp_path, action):
    question, upstream, owner, other = runtime
    public_get = action == 'stop_public_get'
    if public_get:
        upstream.responses[ROOT][1].update(private=False, visibility='public')
    pause_at = ROOT if public_get else INSTALLATION + '/access_tokens'
    enroll(question, owner)
    proposal = prepare(question, owner, prompt(PATH))['connect_proposal']
    entered, finish = Event(), Event()
    errors = []

    def pause(path, status, body):
        if path == pause_at:
            entered.set()
            assert finish.wait(5)
        return status, body

    def read():
        try:
            approve(question, owner, proposal)
        except ExactCallError as error:
            errors.append(error.code)

    upstream.mutate = pause
    worker = Thread(target=read)
    worker.start()
    try:
        assert entered.wait(5)
        if action in ('stop', 'stop_public_get'):
            question.request(other, 'POST', '/api/mod/stop', {})
            assert connection(question, owner)['enrollment']
            question.request(owner, 'POST', '/api/mod/stop', {})
        else:
            connection(question, owner, 'disconnect')
    finally:
        finish.set()
        worker.join(timeout=5)
    assert not worker.is_alive() and errors == ['CANCELLED']
    record = json.loads(receipt_path(tmp_path, proposal['id']).read_bytes())
    assert record['receipt']['state'] == 'STOPPED'
    assert upstream.calls[-1] == ('GET' if public_get else 'POST', pause_at)
    if public_get:
        assert upstream.calls.count(('GET', ROOT)) == 1
    assert connection(question, owner)['readback'] is None
    with pytest.raises(ExactCallError, match='CONNECT_NO_REPLAY'):
        approve(question, owner, proposal)
