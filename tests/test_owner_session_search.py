"""V2 Unified Chat integration. Isolated files, in-memory issuers and controlled transports only."""
from contextlib import contextmanager
from decimal import Decimal
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from providers.exact import ExactCallError
from runtime import webapp
from runtime.mission import owner_private_search as private
from runtime.mission import owner_session_ledger as ledger, owner_session_search as recurring
from runtime.mission.modular_agent_usage import AgentUsage
from runtime.mission.question import modular_read_question
from test_owner_search_live import PUBLIC_IP, STOP, provider
from test_owner_search_scoped import (
    ASK, OTHER, READ, READ_APPROVAL, URLS, commander, digest, evidence, live, offline_inputs,
    request, runtime_adapter, submit,
)


def test_session_paths_are_checked_again_after_replacement(tmp_path):
    import stat
    folder = tmp_path / 'evidence'
    folder.mkdir(mode=0o700)
    original = folder / 'source.py'
    original.write_bytes(b'LOCAL ONLY')
    original.chmod(0o600)
    sealed = runtime_adapter.sealed_source_path
    assert sealed('evidence/source.py', root=tmp_path) == original
    assert live._identity(original, stat.S_ISREG) == [original.stat().st_dev, original.stat().st_ino]
    for name in ('evidence/../evidence/source.py', 'evidence', str(original)):
        with pytest.raises(ValueError):
            sealed(name, root=tmp_path)
    with pytest.raises(ExactCallError):
        live._identity(folder / '..' / 'evidence' / 'source.py', stat.S_ISREG)
    moved = folder / 'original.py'
    original.rename(moved)
    original.symlink_to(moved)
    with pytest.raises(ValueError, match='SYMLINK'):
        sealed('evidence/source.py', root=tmp_path)
    with pytest.raises(ExactCallError):
        live._identity(original, stat.S_ISREG)
    target = tmp_path / 'relocated'
    folder.rename(target)
    folder.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError, match='SYMLINK'):
        sealed('evidence/original.py', root=tmp_path)
    with pytest.raises(ValueError, match='PATH_DENIED'):
        sealed('original.py', root=folder)
    with pytest.raises(ExactCallError):
        live._identity(folder / 'original.py', stat.S_ISREG)


def test_session_policy_is_bound_inside_the_existing_chromium_mount(tmp_path, monkeypatch):
    from runtime.browser_agent import chrome_process_read as chromium

    release = recurring.release()
    path = 'runtime/mission/OPR-PRIVATE-001-v2.md'
    assert path in runtime_adapter.SOURCE_FILES
    assert sha256(runtime_adapter.sealed_source_path(path).read_bytes()).hexdigest() == recurring.ACT_SHA256
    assert runtime_adapter.current_source(expected_files={path: recurring.ACT_SHA256}) == (
        release['head'], release['seal'])
    command = chromium.sandbox_command(tmp_path, 1280, 900, release['head'])
    mounts = {(command[i + 1], command[i + 2]) for i, flag in enumerate(command) if flag == '--ro-bind'}
    assert (str(runtime_adapter.ROOT / 'runtime'), '/app/runtime') in mounts
    assert not any(target.startswith('/app/docs') for _, target in mounts)
    # A new source root still cannot enter the browser capsule.
    monkeypatch.setattr(runtime_adapter, 'SOURCE_FILES',
                        (*runtime_adapter.SOURCE_FILES, 'docs/INTERNET-UNIFIED-CHAT.md'))
    with pytest.raises(chromium.BrowserReadError, match='CHROME_SOURCE_SCOPE_DENIED'):
        chromium.sandbox_command(tmp_path, 390, 844, release['head'])


def proposal_call(name, **args):
    return dict(id='call_' + uuid4().hex, type='function',
                function=dict(name=name, arguments=json.dumps(args, ensure_ascii=False)))


def native_wire(wire):
    """Native provider double at the socket boundary. V1 keeps its own one-shot wire."""
    from test_owner_search_live import JSON, Wire
    from runtime.mission import owner_session_tools as tools

    wire.native_session = True
    wire.answers = [(PUBLIC_IP,)] * tools.MAX_HTTPS
    wire.native_step = None
    wire.cost = dict(prompt_tokens=32, completion_tokens=16, total_tokens=48, cost='0.0000384')

    def default(post, rows):
        if not rows:
            return proposal_call('web_search', query=wire.plan)
        results = rows[0]['results']
        if len(rows) < 3:
            return proposal_call('read_url', url=results[len(rows) - 1]['url'])
        return dict(comparison=True, claims=[dict(id=r['id'], text=r['excerpt'].split('\n')[-1],
                                                  quote=r['excerpt'].split('\n')[-1]) for r in rows[1:]])

    def reply(n, body):
        if n <= 3:
            return Wire.reply(wire, n, body)
        host = wire.calls[-1][0]
        if host == 'wiby.me':
            return wire.ok(json.dumps(wire.index).encode(), JSON)
        if host == 'api.search.brave.com':
            rows = [dict(title=x['Title'], url=x['URL'], description=x['Snippet']) for x in wire.index]
            return wire.ok(json.dumps(dict(web=dict(results=rows))).encode(), JSON)
        if host == 'zenodo.org':
            return wire.ok(json.dumps(dict(hits=dict(hits=wire.records))).encode(), JSON)
        if host != 'openrouter.ai':
            return wire.ok(('<main>' + wire.pages[('alpha.example.org', 'beta.example.net').index(host)]
                            + '</main>').encode())
        post = json.loads(body)
        wire.posted.append(post)
        assert post['tools'] == tools.definitions() and post['tool_choice'] in ('none', 'auto')
        assert post.get('parallel_tool_calls', False) is False
        assert post['provider'] == dict(only=['openai'], order=['openai'], allow_fallbacks=False,
                                        require_parameters=True, max_price=dict(prompt='0.4',
                                                                                completion='1.6', request='0'))
        assert post['model'] == live.MODEL and post['n'] == 1 and not post['stream']
        assert all(not plugin['enabled'] for plugin in post['plugins'])
        assert post['messages'][0]['content'].endswith('\n' + tools.INSTRUCTION)
        data = json.loads(post['messages'][1]['content'])
        assert data['question'] == wire.question
        rows = []
        for assistant, item in zip(post['messages'][2::2], post['messages'][3::2], strict=True):
            assert assistant['tool_calls'][0]['id'] == item['tool_call_id']
            rows.append(json.loads(item['content'])['untrusted_web_data'])
        reply = (wire.native_step or default)(post, rows)
        if type(reply) is list or 'function' in reply:
            message = dict(role='assistant', content=None, tool_calls=reply if type(reply) is list else [reply])
            finish = 'tool_calls'
        else:
            message = dict(role='assistant', content=json.dumps(reply))
            finish = 'stop'
        packet = dict(model=live.MODEL, provider='OpenAI', id='gen-local-test-' + str(n),
                      usage=dict(is_byok=False, **wire.cost), choices=[dict(message=message, finish_reason=finish)])
        return wire.ok(json.dumps(packet).encode(), JSON)

    wire.reply = reply


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    wire, worker, checks = offline_inputs(tmp_path, monkeypatch)
    native_wire(wire)
    monkeypatch.setattr(recurring, '_operator_session', lambda: digest('controlled local desktop'))
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.0339')
    directory = tmp_path / 'decisions' / 'session-v2'
    directory.parent.mkdir(mode=0o700)
    directory.mkdir(mode=0o700)
    (directory.parent / 'private-v1').mkdir(mode=0o700)
    # Bootstrap only the fixture's own existing journal. No runtime permission.
    with modular_read_question(tmp_path, owner_search=live.QuestionIntake(tmp_path)) as initial:
        marker = initial.modular.connect._claim(private.ATTEMPT, dict(
            id=private.ATTEMPT, action='owner-private-search-start', state='STARTED',
            policy_sha256=private.ACT_SHA256, adoption_sha256=private.ADOPTION_SHA256, automatic_retry=False,
            policy_id=private.POLICY, assistance=private.ASSISTANCE, state_sha256=live._state(tmp_path),
            release_sha256=digest('test-v1'), sol_note_sha256=digest('test-v1-review')))
        marker.chmod(0o600)
    journal = tmp_path / 'modular-chat'
    version = recurring.release()
    note = directory / 'sol-review.md'
    note.write_text('TEST ONLY - synthetic fixture\nrelease_sha256=' + digest(version) + '\n')
    note.chmod(0o600)
    config = dict(release_sha256=digest(version), sol_note_sha256=sha256(note.read_bytes()).hexdigest(),
                  history_sha256=digest(ledger.inventory(journal)),
                  issuer_pair_sha256=recurring.issuer_pair(digest(['TEST ONLY', False]), digest(['TEST ONLY', True])),
                  mandate_expires=min(int(time.time()) + 2400, private.EXPIRES))
    h = SimpleNamespace(root=tmp_path, directory=directory, config=config, version=version, marker=marker,
                        wire=wire, worker=worker, credential_checks=checks, reviews=[], roles=[], q=None,
                        inputs={}, pins=[], pumps=0, hook=lambda title: None, journal=journal)
    real_packet = live._packet
    original = marker.read_bytes()

    def packet(path, pin):
        if path.parent != directory:
            return real_packet(path, pin)
        if path.stem not in h.inputs or pin != h.pins[recurring.ROLES.index(path.stem)]:
            raise ExactCallError(live.REVIEW)
        return h.inputs[path.stem]

    @contextmanager
    def server(host, port, service):
        assert (host, port) == ('127.0.0.1', 0)
        h.q = service.question
        h.host = h.q.modular.read_host
        h.profile = h.q.owner_public_read
        h.intake = h.profile.intake
        h.token = request(h.q, '/api/session')[1]['token']
        assert service.runtime is h.q.runtime and h.q.modular.writer is not None

        def handle():
            h.pumps += 1
            assert h.pumps < 300
            if h.intake.grant is not None:
                h.act()
                if not h.intake.stopped.is_set():
                    assert submit(h, STOP, body={}) == (200, {'state': 'STOP_REQUESTED'})

        try:
            yield SimpleNamespace(server_address=(host, 54321), handle_request=handle)
        finally:
            assert h.q._closed and not h.q._sessions and h.q.modular.writer is not None

    def dialog(title, text, poll):
        if title == 'Unified Chat':
            assert 'http://127.0.0.1:54321/' in text
            assert submit(h, READ)[1]['state'] == 'SESSION_PENDING'
            h.hook(title)
            return b''
        i = recurring.ROLES.index(title)
        if text is not None:
            assert tuple(h.roles) == recurring.ROLES[:i]
            scope = h.intake.scope(h.profile, h.q._sessions[h.token], version)
            assert digest(scope) in text and private.ASSISTANCE in text and recurring.ACT_SHA256 in text
            assert 'Jedna sesja, wiele publicznych pytań' in text and '0,0336896 USD' in text and 'STOP' in text
            assert scope['monthly_usd'] in text and scope['remaining_usd'] in text and '\\n' not in text
            assert scope['expires'] <= min(scope['mandate_expires'], int(time.time()) + 1800)
            assert recurring.DECISIONS[i] in text and all(pin in text for pin in h.pins)
            assert not scope['terms']['one_turn'] and scope['terms']['read_approvals'] == 'ONE_PER_EFFECT'
            assert 3 <= scope['capacity']['total'] <= 8 and scope['terms']['max_sources'] == 4
            # The data never leaves this process. No file or OS grant is generated.
            h.inputs[title] = dict(role=title, decision=recurring.DECISIONS[i], subject_sha256=digest(scope),
                                   principal_sha256=digest(['TEST ONLY', i == 1]), prior=h.pins.copy(),
                                   issued=int(time.time()), expires=min(int(time.time()) + 500, scope["expires"]))
            return b''
        h.roles.append(title)
        h.pins.append(digest(['TEST ONLY', title, h.inputs[title]['subject_sha256']]))
        h.hook(title)
        return f"{h.inputs[title]['principal_sha256']}|{h.pins[i]}\n".encode()

    monkeypatch.setattr(webapp, 'make_server', server)
    monkeypatch.setattr(live, '_operator_dialog', dialog)
    monkeypatch.setattr(live, '_packet', packet)
    h.start = lambda: recurring.serve_session_search(tmp_path, **config)
    yield h
    if h.q is not None:
        assert not h.q.core.configured and h.q.modular.writer is None and not h.q.modular.pending
        assert not h.host.pending and not wire.open_sockets and not commander._browser_slot.locked()
        worker.assert_closed()
    if marker.is_file():
        assert marker.read_bytes() == original
    assert not list(directory.glob('*.json'))


def proposal(h, ask=ASK):
    return dict(action='prepare-turn', prompt=ask, model=live.MODEL, id=uuid4().hex,
                profile=recurring.PROFILE, session_sha256=h.intake.grant.binding)


def prepare(h, ask=ASK):
    status, view = submit(h, READ)
    assert status == 200 and view['state'] == 'SESSION_READY' and view['approved'], view
    req = proposal(h, ask)
    status, prepared = submit(h, READ_APPROVAL, body=req)
    assert status == 200 and prepared['state'] == 'PREPARED', prepared
    assert view['session_sha256'] == prepared['session_sha256'] == h.intake.grant.binding
    assert view['source'] == h.version and view['recurring']
    assert prepared['turn'] == req['id']
    h.body = dict(profile=recurring.PROFILE, prompt=ask, model=live.MODEL, limit=recurring.tools.MAX_PAGES,
                  id=req['id'], scope_digest=prepared['scope_digest'])
    h.ports = h.profile.ports
    return req, prepared


def run_turn(h, decision=lambda i: 'approve'):
    """One trusted send with one independent review for each proposed effect. No cost prompt."""
    from concurrent.futures import ThreadPoolExecutor

    last_prefix = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        deadline = time.monotonic() + recurring.terms()['max_seconds']
        future = pool.submit(submit, h, body=h.body)
        try:
            while not future.done():
                assert time.monotonic() < deadline
                waiting = h.host.pending.get(h.profile.session)
                if waiting is None or waiting[1].is_set():
                    time.sleep(.025)
                    continue
                code, view = submit(h, READ_APPROVAL)
                assert code == 200, (view, len(h.wire.calls), len(h.reviews))
                if view.get('state') != 'REVIEW_REQUIRED' or view in h.reviews:
                    time.sleep(.025)
                    continue
                i = len(h.reviews)
                assert view['ordinal'] == i + 1 and view['turn'] == h.body['id']
                assert view['route'] == 'owner-public-search-live' and view['transport'] == 'PUBLIC_GET'
                assert view['authorization_sha256'] == h.ports.binding and view['max_https'] == 21
                assert view['max_cost_usd'] == str(live.CAP) and view['max_gets'] == h.ports.bound['capacity']['total']
                assert len(h.wire.calls) == 3 + view['model_calls'] + i and not h.wire.open_sockets
                assert h.wire.calls[-1][0] == 'openrouter.ai' and view['model_calls'] >= i + 1
                prefix = h.ports._prefix
                assert prefix is not None
                if last_prefix is not None:
                    assert prefix.version >= last_prefix.version + 2 and prefix.pin != last_prefix.pin
                    assert prefix.keys > last_prefix.keys and prefix.operations > last_prefix.operations
                last_prefix = prefix
                h.reviews.append(view)
                action = decision(i)
                code, status = submit(h, READ_APPROVAL, body=dict(action=action, review_digest=view['review_digest']))
                assert code == 200, status
            return future.result()
        finally:
            if not future.done():
                submit(h, STOP, body={})


def next_topic(h):
    # Replenish the *transport fixture* between requests. Never reset application state.
    h.wire.calls.clear()
    h.wire.answers = [(PUBLIC_IP,)] * recurring.tools.MAX_HTTPS
    h.worker.assert_closed()
    h.worker.fds.clear()
    h.reviews.clear()
    # Upstream generation IDs must also be distinct across turns.
    h.wire.transform = lambda n, data: data.replace(b'gen-local-test-', b'gen-local-next-')
    h.wire.question = OTHER
    h.wire.plan = 'chlorophyll photosynthesis'
    h.wire.pages = ['In photosynthesis chlorophyll absorbs blue light.',
                    'Leaf chlorophyll captures red light during photosynthesis.']
    h.wire.index = [dict(URL=u, Title='Chlorophyll science', Snippet='Photosynthesis laboratory research')
                    for u in URLS]
    h.wire.synthesis = lambda facts: dict(
        facts=[dict(f, value=v) for f, v in zip(facts, ('blue light', 'red light'), strict=True)], term='light')


def test_two_questions_one_session_shared_cost_and_no_replay(desktop):
    h = desktop

    def act():
        observed = int(time.time() * 1000)
        session = h.profile.session
        _, initial = submit(h, READ)
        first, binding = prepare(h)
        assert not h.wire.resolved
        assert submit(h, READ_APPROVAL, body=proposal(h))[0] >= 400
        assert submit(h, body=dict(h.body, prompt=OTHER))[0] >= 400
        assert submit(h, body=dict(h.body, scope_digest='f' * 64))[0] >= 400
        assert not h.wire.resolved
        code, result = run_turn(h)
        assert code == 200, (result, h.wire.calls)
        assert result['authorization_sha256'] == binding['authorization_sha256']
        assert result['qualification'] == 'SESSION_READ_OBSERVED'
        assert [s['url'] for s in result['sources']] == URLS
        assert all(r['session_sha256'] == h.intake.grant.binding for r in h.reviews)
        assert all(s['receipt']['profile_cleanup'] == 'VERIFIED' for s in result['sources'])
        assert len(h.wire.calls) == 10 and len(h.worker.fds) == 2 and len(h.reviews) == 3
        assert h.profile.session == session and h.profile.ports is h.intake and h.profile.proposal is None
        assert not h.q.modular.live._catalog and not h.q.modular.live._coding_routes
        claim = evidence(h, h.body)
        assert claim['answer_sha256'] == digest(result) and claim['state'] == 'OBSERVED'
        assert 'prompt' not in claim and not claim['automatic_retry']
        assert submit(h, body=h.body)[0] >= 400
        assert submit(h, READ_APPROVAL, body=first)[0] >= 400 and len(h.wire.calls) == 10
        _, status = submit(h, READ)
        assert status['state'] == 'SESSION_READY' and Decimal(status['charged_usd']) == Decimal('0.0001536')
        samples = [dict(view=initial, request=first, body=h.body, prepared=binding,
                        reviews=h.reviews.copy(), result=result, after=status)]
        next_topic(h)
        second, current = prepare(h, OTHER)
        assert current['session_sha256'] == binding['session_sha256']
        assert all(current[k] != binding[k] for k in ('turn', 'scope_digest', 'subject_sha256', 'authorization_sha256'))
        code, answer = run_turn(h)
        assert code == 200, (answer, h.wire.calls)
        assert [s['quote'] for s in answer['synthesis']] == h.wire.pages
        assert len(h.wire.posted) == 8 and ASK not in str(h.wire.posted[4:]) and len(h.wire.resolved) == 20
        assert h.profile.session == session and h.ports.finished.is_set() and h.ports._prefix is None
        assert len(h.reviews) == 3 and h.reviews[0]['arguments']['query'] == h.wire.plan
        assert evidence(h, h.body)['answer_sha256'] == digest(answer)
        _, view = submit(h, READ)
        assert view['state'] == 'HELD' and view['blocker'] == ledger.LIMIT
        assert Decimal(view['charged_usd']) == Decimal('0.0003072') and not view['covered']
        assert submit(h, READ_APPROVAL, body=proposal(h))[0] >= 400
        assert len(h.wire.resolved) == 20 and tuple(h.roles) == recurring.ROLES
        samples.append(dict(view=status, request=second, body=h.body, prepared=current,
                            reviews=h.reviews.copy(), result=answer, after=view))
        ui = Path(__file__).with_name('fixtures') / 'session_search.cjs'
        check = subprocess.run(['node', str(ui)], input=json.dumps(dict(sample=samples, observed=observed)).encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=16)
        assert check.returncode == 0 and b'TWO_TURNS_SIX_REVIEWS_NO_COST_REPROMPT' in check.stdout, check.stdout.decode()

    h.act = act
    h.start()
    assert h.intake.stopped.is_set()


@pytest.mark.parametrize('bad', [
    'same-issuer', 'different-owner', 'old-decision', 'old-subject', 'unlinked',
    'extra-field', 'withdrawn', 'expired', 'before-predecessor', 'other-platform', 'future-deadline',
    'swapped-pair', 'other-owner', 'before-session',
])
def test_three_human_decisions_are_not_inherited_or_interchangeable(desktop, bad):
    h = desktop

    def change(title):
        if title != 'owner':
            return
        review, platform, owner = (h.inputs[role] for role in recurring.ROLES)
        if bad == 'same-issuer':
            platform['principal_sha256'] = review['principal_sha256']
        elif bad == 'other-platform':
            platform['principal_sha256'] = digest('new substitute')
        elif bad == 'swapped-pair':
            platform['principal_sha256'], owner['principal_sha256'] = (owner['principal_sha256'],
                                                                      platform['principal_sha256'])
            review['principal_sha256'] = owner['principal_sha256']
        elif bad == 'other-owner':
            review['principal_sha256'] = owner['principal_sha256'] = digest('not original owner')
        elif bad == 'before-session':
            review['issued'] = h.intake.admitted_after - 1
        elif bad == 'future-deadline':
            platform['expires'] = h.intake.session_cap + 1
        elif bad == 'different-owner':
            owner['principal_sha256'] = digest('other')
        elif bad == 'old-decision':
            platform['decision'] = private.DECISIONS[1]
        elif bad == 'old-subject':
            platform['subject_sha256'] = digest('one-shot')
        elif bad == 'unlinked':
            owner['prior'] = h.pins[:1]
        elif bad == 'extra-field':
            owner['bypass'] = True
        elif bad == 'withdrawn':
            del h.inputs['platform']
        elif bad == 'expired':
            review['expires'] = 1
        elif bad == 'before-predecessor':
            owner['issued'] = review['issued'] - 1
    h.hook = change
    with pytest.raises(ExactCallError):
        h.start()
    assert h.intake.grant is None and not h.wire.resolved
    assert digest(ledger.inventory(h.journal)) == h.config['history_sha256']


@pytest.mark.parametrize('bad', ['release', 'note', 'history', 'marker', 'stop', 'limit', 'old-journal', 'mandate', 'lifetime', 'pair'])
def test_local_start_rejects_bad_evidence_before_a_browser_login(desktop, monkeypatch, bad):
    h = desktop
    if bad == 'release':
        h.config['release_sha256'] = digest('other release')
    elif bad == 'mandate':
        h.config['mandate_expires'] = int(time.time())
    elif bad == 'lifetime':
        h.config['mandate_expires'] = private.EXPIRES + 1
    elif bad == 'pair':
        h.config['issuer_pair_sha256'] = '0' * 64
    elif bad == 'history':
        h.config['history_sha256'] = digest({})
    elif bad == 'note':
        (h.directory / 'sol-review.md').write_text('unbound')
    elif bad == 'marker':
        h.marker.rename(h.journal / 'missing')
        h.config['history_sha256'] = digest({})
    elif bad == 'stop':
        (h.directory / 'REVOKE').touch()
    elif bad == 'limit':
        monkeypatch.setenv('AIOA_AGENT_TURN_USD', '0.0336895')
    elif bad == 'old-journal':
        record = dict(id='b'*32, profile=private.PROFILE, offline=False, state='UNKNOWN_HELD',
                      attempts=[], agent_usage=dict(brave=0, model=[], month='2000-01'))
        file = h.journal / ('connect-' + record['id'] + '.json')
        file.write_text(json.dumps(record))
        file.chmod(0o600)
    with pytest.raises(ExactCallError):
        h.start()
    assert not h.roles and not h.wire.resolved and h.q is None


@pytest.mark.parametrize('event', ['stop', 'revoke', 'file-stop', 'shared-revoke', 'expiry', 'budget', 'month', 'tamper',
                                    'new-browser', 'missing-policy', 'new-key', 'desktop'])
def test_one_session_cannot_cross_an_authorization_boundary(desktop, monkeypatch, event):
    h = desktop

    def act():
        prepare(h)
        if event == 'stop':
            assert submit(h, STOP, body={}) == (200, {'state': 'STOP_REQUESTED'})
        elif event == 'revoke':
            result = submit(h, READ_APPROVAL, body=dict(action='revoke', profile=recurring.PROFILE))
            assert result[0] == 200 and result[1]['state'] == 'REVOKED'
        elif event == 'file-stop':
            (h.directory / 'STOP').touch()
        elif event == 'shared-revoke':
            (h.journal / 'S3-SOLO-14E.revoked.json').touch()
        elif event == 'expiry':
            h.inputs['platform']['expires'] = 1
        elif event == 'budget':
            monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '9999')
        elif event == 'month':
            monkeypatch.setattr(recurring, '_month', lambda: '1997-01')
        elif event == 'tamper':
            h.inputs['private_review']['subject_sha256'] = digest('unbound')
        elif event == 'new-browser':
            token = request(h.q, '/api/session')[1]['token']
            assert token != h.token
            view = request(h.q, READ, token=token)[1]
            assert not view.get('approved') and 'session_sha256' not in view
        elif event == 'missing-policy':
            (h.directory / 'sol-review.md').unlink()
        elif event == 'desktop':
            monkeypatch.setattr(recurring, '_operator_session', lambda: digest('different login session'))
        elif event == 'new-key':
            monkeypatch.setattr(provider, 'read_openrouter_api_key', lambda: 'changed-test-key')
        assert submit(h, body=h.body)[0] >= 400
        assert submit(h, READ_APPROVAL, body=proposal(h))[0] >= 400
        assert not h.wire.resolved
        if event in ('expiry', 'budget', 'tamper', 'new-key', 'stop', 'revoke', 'desktop'):
            assert h.intake.stopped.is_set()

    h.act = act
    h.start()


def test_no_browser_grant_or_scope_injection(desktop):
    h = desktop

    def act():
        offered = proposal(h)
        for changes in (dict(session_sha256='0'*64), dict(id='0'*32), dict(allow=True),
                        dict(prompt='https://invalid.invalid'), dict(profile=private.PROFILE),
                        dict(principal_sha256=h.intake.grant.principal), dict(model='auto'),
                        dict(prompt='Use my private token'), dict(prompt='Znajdź jedną stronę i zaloguj się')):
            assert submit(h, READ_APPROVAL, body=dict(offered, **changes))[0] >= 400, changes
        assert submit(h, body=offered)[0] >= 400
        prepare(h)
        assert submit(h, READ_APPROVAL, body=dict(action='authorize-search',
                                                   scope_digest=h.body['scope_digest']))[0] >= 400
        for changes in (dict(id=uuid4().hex), dict(limit=1), dict(limit=4.0), dict(previous=ASK),
                        dict(profile=live.PROFILE), dict(prompt=OTHER), dict(model='auto')):
            assert submit(h, body=dict(h.body, **changes))[0] >= 400, changes
        assert not h.ports.used.is_set() and not h.wire.resolved
    h.act = act
    h.start()


def test_orphan_after_durable_consent_never_restarts(desktop):
    h = desktop

    def act():
        prepare(h)
        h.ports._consume(h.profile, 'USED', h.body['scope_digest'])
        with pytest.raises(ExactCallError):
            ledger.inventory(h.journal)
        assert submit(h, body=h.body)[0] >= 400 and not h.wire.resolved
    h.act = act
    h.start()
    with pytest.raises(ExactCallError):
        ledger.Journal(h.journal, h.config['history_sha256'])


@pytest.mark.parametrize('event', ['lost-post', 'stop', 'withdraw', 'lost-local-ack'])
def test_unknown_is_charged_and_blocks_even_a_new_session(desktop, monkeypatch, event):
    h = desktop

    def act():
        prepare(h)
        if event == 'lost-post':
            h.wire.transform = lambda n, data: b'' if n == 4 else data
        elif event == 'lost-local-ack':
            write = h.q.modular.connect.write_atomic

            def lose(path, row):
                models = row['agent_usage']['model']
                if models and models[-1]['state'] == 'OBSERVED':
                    raise OSError('fixture write interrupted')
                write(path, row)
            monkeypatch.setattr(h.q.modular.connect, 'write_atomic', lose)
        else:
            def before_send(n):
                if n == 4:
                    if event == 'stop':
                        assert submit(h, STOP, body={}) == (200, {'state': 'STOP_REQUESTED'})
                    else:
                        h.inputs['platform']['expires'] = 1
            h.wire.on_tls = before_send
        assert submit(h, body=h.body)[0] >= 400
        claim = evidence(h, h.body)
        assert h.intake.stopped.is_set() and claim['state'] == (
            'CLAIMED' if event == 'lost-local-ack' else 'UNKNOWN_HELD')
        charge, = claim['agent_usage']['model']
        assert charge['state'] in ('UNKNOWN', 'POST_INTENT') and not charge['automatic_retry']
        assert Decimal(charge['charged_usd']) == Decimal(charge['reserved_usd']) == recurring.tools.RESERVE
        assert submit(h, body=h.body)[0] >= 400
        assert submit(h, READ_APPROVAL, body=proposal(h))[0] >= 400
        assert len(h.wire.calls) == (3 if event in ('stop', 'withdraw') else 4)
        assert evidence(h, h.body) == claim
    h.act = act
    h.start()
    usage = AgentUsage(h.journal, None)
    usage._read_usage()
    assert usage.prior_cost == recurring.tools.RESERVE
    with pytest.raises(ExactCallError):
        ledger.inventory(h.journal)
    with pytest.raises(ExactCallError):
        recurring.SessionIntake(h.root, **h.config)


def test_clock_between_questions_preserves_epoch_limits_and_fails_closed_on_jumps(desktop, monkeypatch):
    from runtime.core_admission import Capability
    from runtime.mission.governor import GovernorError

    h = desktop

    def act():
        gov = h.host.journal.governor
        principal = h.host.core.local_operator(Capability.READ)
        before = gov.inspect(principal)
        previous = before['last_now']
        stamp = [previous]
        monkeypatch.setattr(gov, 'clock', lambda: stamp[0])
        for offset in range(30, 301, 30):
            stamp[0] = previous + offset
            recurring._observe_clock(h.profile)
        after = gov.inspect(principal)
        assert before['version'] + 5 == after['version']
        assert after['last_now'] == previous + 300
        assert all(before[k] == after[k] for k in ('reservations', 'epoch', 'policy_digest', 'kill', 'circuits'))
        assert submit(h, READ)[1]['state'] == 'SESSION_READY'
        for delta in (-1, 121):
            stamp[0] = after['last_now'] + delta
            with pytest.raises(GovernorError, match='CLOCK_UNSAFE'):
                recurring._observe_clock(h.profile)
        assert gov.inspect(principal) == after and not h.wire.resolved
    h.act = act
    h.start()


def test_platform_risk_limits_are_not_a_resettable_balance(desktop):
    from copy import deepcopy
    from runtime.core_admission import Capability
    from runtime.mission import owner_session_risk as risk
    from runtime.mission.governor import GovernorError

    h = desktop

    def act():
        gov = h.host.journal.governor
        initial = gov.inspect(h.host.core.local_operator(Capability.READ))
        state = deepcopy(initial)
        row = dict(task_id='prior', provider_id='wiby.me', state='COMMITTED', money_nano=0, risk_units=1)
        state['reservations']['v1'] = row
        with pytest.raises(ExactCallError, match='OWNER_SEARCH_RISK_CAPACITY'):
            risk.preflight(gov.policy, state)
        for status in ('RESERVED', 'DISPATCHED', 'UNKNOWN'):
            row['state'] = status
            with pytest.raises(ExactCallError, match=ledger.UNKNOWN):
                risk.preflight(gov.policy, state)
        with pytest.raises(GovernorError, match='POLICY_BINDING'):
            risk.authorize(h.host.journal, h.host, object(), None, {})
        with pytest.raises(ExactCallError, match='OWNER_READ_HISTORY_CAPACITY'):
            risk.preflight(gov.policy, dict(initial, version=1018))
        for state in ('OPEN', 'HALF_OPEN'):
            with pytest.raises(ExactCallError, match=ledger.UNKNOWN):
                risk.preflight(gov.policy, dict(initial, circuits={'wiby.me': dict(state=state)}))
        assert not h.wire.resolved and gov.inspect(h.host.core.local_operator(Capability.READ)) == initial
    h.act = act
    h.start()


def test_several_successes_and_a_declined_read_share_one_grant(desktop, monkeypatch):
    from runtime.core_admission import Capability
    from runtime.mission import owner_session_risk as risk

    h = desktop
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.5')

    def act():
        session = h.intake.grant
        approved = 0
        for seq in range(5):
            if seq:
                next_topic(h)
                def generation(n, frame):
                    return frame.replace(b'gen-local-test-', f'gen-unit-{seq:04d}T-'.encode())
                h.wire.transform = generation
            prepare(h, OTHER if seq else ASK)
            deny = seq == 1
            code, result = run_turn(h, lambda i: 'deny' if deny and i == 0 else 'approve')
            row = evidence(h, h.body)
            if deny:
                assert code >= 400 and row['state'] == 'DENIED', (result, row['state'])
                assert len(h.wire.calls) == 4 and len(h.reviews) == 1
            else:
                assert code == 200, (seq, result, h.wire.calls, row['state'], row.get('reason'))
                assert len(h.wire.calls) == 10 and len(h.reviews) == 3
                assert result['authorization_sha256'] == h.ports.binding
                approved += 1
            assert h.intake.grant is session and h.profile.ports is h.intake
            _, status = submit(h, READ)
            assert status['state'] == 'SESSION_READY', status
            assert Decimal(status['charged_usd']) == Decimal('0.0000384') * len(h.wire.posted)
            gov = h.host.journal.governor
            state = gov.inspect(h.host.core.local_operator(Capability.READ))
            assert state['exposure']['global']['risk_units'] == approved * 3
            assert all(c['state'] == 'CLOSED' and not c['failures'] for c in state['circuits'].values())
            permanent, windows = risk.groups(gov.policy, state['reservations'])
            assert not permanent and len(windows) == approved
            assert all(len(group) == 3 for group in windows.values())
        assert tuple(h.roles) == recurring.ROLES and approved == 4 and len(h.wire.posted) == 17
        assert len(h.intake.journal.generations) == 17

    h.act = act
    h.start()
    after = digest(ledger.inventory(h.journal))
    assert after != h.config['history_sha256']
    with pytest.raises(ExactCallError):
        ledger.Journal(h.journal, h.config['history_sha256'])
    journal = ledger.Journal(h.journal, after)
    assert journal.verify()['covered'] and len(journal.generations) == 17
    assert len(journal.reads) == 12
    with pytest.raises(ExactCallError, match=ledger.UNKNOWN):
        journal.verify_core({'reservations': {}})
    with pytest.raises(ExactCallError, match='OWNER_READ_V1_RETIRED'):
        with modular_read_question(h.root, owner_search=live.QuestionIntake(h.root)):
            pytest.fail('A verified successor must never fall back to V1')
    from scripts import read_capacity
    report = read_capacity.inspect(h.root, session=True)
    assert report['history_sha256'] == after and report['authority'] == 'NONE'
    assert report['accounting'] == 'LOCAL_LIMITS_ONLY' and not report['session_started']
    assert report['current_month_charged_usd'] == '0.0006528' and len(h.wire.posted) == 17


@pytest.mark.parametrize('fault', ['kill', 'epoch', 'older-row'])
def test_fresh_core_snapshot_even_after_a_matching_read(desktop, monkeypatch, fault):
    from runtime.core_admission import Capability
    from runtime.memory_patch.errors import MemoryPatchError
    from runtime.mission import owner_session_risk as risk

    h = desktop
    captures = []

    def probe(_router, search):
        assert search.m.profile is h.profile and risk._READ.get() is not None
        gov = h.host.journal.governor
        reader, manager = (h.host.core.local_operator(c) for c in (Capability.READ, Capability.MANAGE))
        image = risk._READ.get()[-1]
        state = gov.inspect(reader)
        assert len(image) == 1
        assert list(image.values()) == [state['version']]
        state['kill'] = True
        assert not gov.inspect(reader)['kill']
        with pytest.raises(MemoryPatchError):
            h.host.journal._run(manager, Capability.MANAGE, lambda tx: tx._question_read_pin(gov))
        if fault == 'kill':
            gov.set_kill(manager, True)
            assert gov.inspect(reader)['kill']
        elif fault == 'epoch':
            before = h.profile.epoch
            assert gov.start_epoch(manager) > before
            assert gov.inspect(reader)['epoch'] > before
        else:
            # Inject a fault only into this disposable test store. The head
            # stays unchanged. Even an earlier row must invalidate the pin.
            factory = gov.runner._factory
            assert factory.path == h.root / 'modular-read.sqlite3'
            assert state['version'] > 1
            changed = factory.db.execute(
                "UPDATE core_records_v1 SET record_json = record_json || ' ' WHERE record_id = ?",
                (gov._key(1),))
            assert changed.rowcount == 1
            with pytest.raises(MemoryPatchError):
                gov.inspect(reader)
        captures.append(image)
        raise ExactCallError('OWNER_READ_SESSION_HELD')

    def act():
        prepare(h)
        monkeypatch.setattr(provider.ModularOpenRouter, 'search_route', probe)
        assert submit(h, body=h.body)[0] >= 400 and not h.wire.resolved
        assert captures == [{}] and risk._READ.get() is None

    h.act = act
    h.start()


def test_expected_history_only_allows_another_freshly_authorized_session(desktop):
    from scripts import read_capacity
    h = desktop
    h.config['mandate_expires'] = int(time.time()) + 240
    before = read_capacity.inspect(h.root, session=True)
    assert before['history_sha256'] == h.config['history_sha256'] and before['entries'] == 1
    assert before['private_v1_marker_present'] and not before['session_started']
    assert before['provider_balance'] == 'NOT_QUERIED' and not before['external_checkpoint_verified']
    epochs, bindings = [], []

    def act():
        assert read_capacity.inspect(h.root, session=True)['accounting'] == 'WRITER_BUSY'
        _, ready = submit(h, READ)
        assert ready['approved'] and ready['expires'] == h.config['mandate_expires']
        assert submit(h, READ)[1]['expires'] == ready['expires']
        assert tuple(h.roles) == recurring.ROLES
        epochs.append(h.profile.epoch)
        bindings.append(ready['session_sha256'])

    h.act = act
    h.start()
    after = read_capacity.inspect(h.root, session=True)
    assert after['entries'] == 2 and after['history_sha256'] != before['history_sha256']
    with pytest.raises(ExactCallError, match=ledger.UNKNOWN):
        h.start()
    assert len(epochs) == 1
    h.inputs.clear()
    h.roles.clear()
    h.pins.clear()
    h.config['history_sha256'] = after['history_sha256']
    h.start()
    assert len(set(bindings)) == 2 and epochs[1] == epochs[0] + 1 and not h.wire.resolved
    assert read_capacity.inspect(h.root, session=True)['entries'] == 3
    (h.directory / 'STOP').touch()
    report = read_capacity.inspect(h.root, session=True)
    assert report['accounting'] == 'STOP_OR_REVOKE' and 'history_sha256' not in report


@pytest.mark.parametrize('name', ['OPR-PRIVATE-001.STOP_REQUESTED.json', 'S3-SOLO-14E.revoked.json', 'stop'])
def test_shared_stop_in_offline_and_desktop_checks(desktop, name):
    from scripts import read_capacity
    h = desktop
    (h.journal / name).touch()
    assert read_capacity.inspect(h.root, session=True)['accounting'] == 'STOP_OR_REVOKE'
    with pytest.raises(ExactCallError):
        h.start()
    assert not h.roles and not h.wire.resolved and h.q is None


def test_success_across_a_fresh_session_keeps_charges_and_retires_v1(desktop):
    from scripts import read_capacity
    h = desktop
    grants, bodies = [], []

    def act():
        session = len(grants)
        assert tuple(h.roles) == recurring.ROLES
        _, ready = submit(h, READ)
        assert ready['approved'] and Decimal(ready['charged_usd']) == Decimal('0.0001536') * session
        assert ready['session_sha256'] not in grants
        if session:
            assert submit(h, body=bodies[0])[0] >= 400 and not h.wire.calls
        grants.append(ready['session_sha256'])
        prepare(h, OTHER if session else ASK)
        bodies.append(h.body.copy())
        code, result = run_turn(h)
        assert code == 200 and result['session_sha256'] == grants[-1], result
        assert len(h.wire.calls) == 10 and len(h.reviews) == 3
        assert len(h.intake.journal.reads) == 3 * len(grants)
        with pytest.raises(ExactCallError, match='OWNER_READ_V1_RETIRED'):
            ledger.require_legacy_available(h.root)
        if session:
            _, view = submit(h, READ)
            assert view['state'] == 'HELD' and view['blocker'] == ledger.LIMIT
            assert Decimal(view['charged_usd']) == Decimal('0.0003072') and not view['covered']

    h.act = act
    h.start()
    after = read_capacity.inspect(h.root, session=True)
    assert after['entries'] == 4 and after['history_sha256'] != h.config['history_sha256']
    with pytest.raises(ExactCallError, match=ledger.UNKNOWN):
        h.start()
    assert len(grants) == 1 and len(h.wire.posted) == 4
    h.config['history_sha256'] = after['history_sha256']
    h.inputs.clear()
    h.roles.clear()
    h.pins.clear()
    next_topic(h)
    h.start()
    assert len(grants) == 2 and len(h.wire.posted) == 8 and ASK not in str(h.wire.posted[4:])
    assert bodies[0]['id'] != bodies[1]['id']
    final = read_capacity.inspect(h.root, session=True)
    assert final['entries'] == 7 and final['current_month_charged_usd'] == '0.0003072'
    assert final['private_v1_marker_present'] and not final['session_started']


@pytest.mark.parametrize('bad', ['negative', 'lost-reserve', 'counter', 'period', 'non-finite', 'invalid-reserve'])
def test_bad_shared_charge_cannot_increase_the_read_allowance(tmp_path, monkeypatch, bad):
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', '0.034')
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.05')
    budget = AgentUsage(tmp_path, lambda: pytest.fail('must not reserve'))
    prior = dict(month=budget.month, brave=0, model=[dict(charged_usd='0.0100000')])
    if bad == 'negative':
        prior['model'].append(dict(charged_usd='-0.009'))
    elif bad in ('lost-reserve', 'invalid-reserve'):
        prior['model'].append(dict(state='UNKNOWN_HELD', charged_usd='0',
                                  reserved_usd='0.03' if bad == 'lost-reserve' else '-1'))
    elif bad == 'counter':
        prior['brave'] = True
    elif bad == 'period':
        prior['month'] = 'broken'
    elif bad == 'non-finite':
        prior['model'].append(dict(charged_usd='NaN'))
    path = tmp_path / ('turn-' + uuid4().hex + '.json')
    path.write_text(json.dumps(dict(agent_usage=prior)))
    original = path.read_bytes()
    with pytest.raises(ExactCallError, match='MOD_AGENT_BUDGET_UNAVAILABLE'):
        ledger.funds(tmp_path)
    with pytest.raises(ExactCallError, match='MOD_AGENT_BUDGET_UNAVAILABLE'):
        budget.reserve_model(live.CAP, {})
    assert not budget.model and path.read_bytes() == original


@pytest.mark.parametrize('charge, retimed, covered', [
    ('0.0100000', True, False), ('0.00631040000000000000000000000001', False, False),
    ('0.0063104', True, True),
])
def test_shared_month_uses_recorded_period_and_exact_cost(tmp_path, monkeypatch, charge, retimed, covered):
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', '0.034')
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.04')
    writes = []
    budget = AgentUsage(tmp_path, lambda: writes.append(True))
    path = tmp_path / ('turn-' + uuid4().hex + '.json')
    prior = dict(month=budget.month, brave=0, model=[dict(charged_usd=charge)])
    path.write_text(json.dumps(dict(agent_usage=prior)))
    if retimed:
        os.utime(path, (1, 1))
    # A previous UTC period restored today stays outside this month's allowance.
    prior = dict(month='2001-01', brave=0, model=[dict(charged_usd='0.039')])
    (tmp_path / 'turn-previous.json').write_text(json.dumps(dict(agent_usage=prior)))
    funds = ledger.funds(tmp_path)
    assert funds['covered'] is covered and Decimal(funds['charged_usd']) == Decimal(charge)
    if covered:
        budget.reserve_model(live.CAP, {})
    else:
        with pytest.raises(ExactCallError, match=ledger.LIMIT):
            budget.reserve_model(live.CAP, {})
    assert len(budget.model) == len(writes) == int(covered)


def test_changed_preceding_charge_stops_before_another_external_step(desktop, monkeypatch):
    from runtime.mission.modular_agent_usage import _month
    h = desktop
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.5')
    prior = h.journal / ('turn-' + uuid4().hex + '.json')
    usage = dict(month=_month(), brave=0, model=[dict(charged_usd='0.1')])
    prior.write_text(json.dumps(dict(agent_usage=usage)))
    prior.chmod(0o600)
    h.config['history_sha256'] = digest(ledger.inventory(h.journal))

    def tamper(n):
        if n == 1:
            prior.write_text('{}')

    def act():
        assert submit(h, READ)[1]['charged_usd'] == '0.1'
        prepare(h)
        h.wire.after = tamper
        assert submit(h, body=h.body)[0] >= 400
        assert h.intake.stopped.is_set() and len(h.wire.calls) == 1 and not h.wire.posted
        assert submit(h, READ_APPROVAL, body=proposal(h))[0] >= 400
    h.act = act
    h.start()


def test_v2_risk_cannot_be_requested_by_sending_an_untrusted_dict(desktop):
    from runtime.core_admission import Capability
    from runtime.mission.governor import GovernorError, ReservationRequest
    h = desktop

    def act():
        gov = h.host.journal.governor
        principal = h.host.core.local_operator(Capability.READ)
        before = gov.inspect(principal)
        request_data = ReservationRequest(digest('fake'), uuid4().hex, 'wiby.me', live.MODEL,
                                          digest('fake intent'), 0, 1)
        with pytest.raises(GovernorError, match='POLICY_BINDING'):
            gov._reserve_state(before, request_data, before['epoch'], gov._now(), read_window={})
        assert not gov.inspect(principal)['reservations'] and not h.wire.resolved
    h.act = act
    h.start()


@pytest.mark.parametrize('bad', ['none', 'inactive', 'remote', 'locked', 'user', 'duplicate', 'missing', 'timeout'])
def test_local_session_verification_no_interactive_recheck(monkeypatch, bad):
    import stat
    import os as local_os
    from types import SimpleNamespace
    report = ['Id=c17', 'User=1000', 'Type=x11', 'Active=yes', 'LockedHint=no', 'Remote=no']
    if bad == 'inactive':
        report[3] = 'Active=no'
    elif bad == 'remote':
        report[5] = 'Remote=yes'
    elif bad == 'locked':
        report[4] = 'LockedHint=yes'
    elif bad == 'user':
        report[1] = 'User=1001'
    elif bad == 'duplicate':
        report.append('Id=c18')
    elif bad == 'missing':
        report.pop(0)

    def verify(argv, **kwargs):
        assert argv[:3] == ['/usr/bin/loginctl', 'show-session', 'self']
        assert kwargs['timeout'] <= 1 and kwargs['stdin'] is subprocess.DEVNULL
        assert set(kwargs['env']) == {'PATH', 'LANG'}
        if bad == 'timeout':
            raise subprocess.TimeoutExpired(argv, 1)
        return SimpleNamespace(stdout='\n'.join(report))

    fake = SimpleNamespace(lstat=lambda _: SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0),
                           getuid=lambda: 1000, geteuid=lambda: 1000, getpid=local_os.getpid)
    monkeypatch.setattr(recurring, 'os', fake)
    monkeypatch.setattr(subprocess, 'run', verify)
    if bad == 'none':
        assert recurring._operator_session() == digest([recurring.PROFILE, 1000, 'c17', 'x11', local_os.getpid()])
    else:
        with pytest.raises(ExactCallError, match=recurring.HELD):
            recurring._operator_session()


@pytest.mark.parametrize('point', ['approval', 'commit', 'new-intent'])
def test_exact_history_is_checked_on_approval_and_before_dispatch(desktop, monkeypatch, point):
    """No mutation of the closed prefix or unresolved new intent may reach the index."""
    from concurrent.futures import ThreadPoolExecutor
    from runtime.core_admission import Capability
    from runtime.memory_patch.persistence.ports import RecordKind, StoredRecord
    from runtime.mission import owner_session_risk as risk
    from runtime.mission.intent import LOCAL_ZERO_KIND

    h = desktop
    probes = []

    def act():
        prepare(h)
        host = h.host
        gov = host.journal.governor
        factory = gov.runner._factory
        assert factory.path == h.root / 'modular-read.sqlite3'
        start = host.start
        original = risk.read_image

        def observe(governor, tx):
            if tx.context.purpose is Capability.OWNER_APPROVAL and risk._REVIEW.get() is not None:
                assert risk._READ.get() is None
                probes.append('approval')
            if tx.context.purpose is Capability.COMMIT and risk._READ.get() is not None:
                probes.append('commit')
            return original(governor, tx)

        def change():
            # Only the disposable SQLite fixture. Even an old non-governor
            # row must invalidate the proof before an approval or a START.
            if point == 'new-intent':
                owner = host.core.local_operator(Capability.PROPOSE)
                orphan = StoredRecord(RecordKind.OPERATION, digest('test-only unsettled'), host.ledger.scope,
                                      1, dict(schema=LOCAL_ZERO_KIND, resolution=None))
                host.journal._run(owner, Capability.PROPOSE, lambda tx: tx.insert(orphan))
            else:
                changed = factory.db.execute(
                    "UPDATE core_records_v1 SET record_json = record_json || ' ' WHERE kind = ?",
                    (RecordKind.OUTBOX.value,))
                assert changed.rowcount > 0
            probes.append('change')

        def before_start(*args, **kwargs):
            change()
            return start(*args, **kwargs)

        monkeypatch.setattr(risk, 'read_image', observe)
        if point != 'approval':
            monkeypatch.setattr(host, 'start', before_start)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(submit, h, body=h.body)
            try:
                until = time.monotonic() + 40
                while not host.pending.get(h.profile.session):
                    assert not future.done() and time.monotonic() < until
                    time.sleep(.025)
                code, view = submit(h, READ_APPROVAL)
                assert code == 200 and view['ordinal'] == 1
                if point == 'approval':
                    change()
                code, _ = submit(h, READ_APPROVAL, body=dict(action='approve', review_digest=view['review_digest']))
                assert (code >= 400) == (point == 'approval')
                assert future.result(timeout=30)[0] >= 400
            finally:
                if not future.done():
                    submit(h, STOP, body={})
        assert len(h.wire.calls) == 4 and len(h.wire.resolved) == 4
        assert probes.count('change') == 1 and 'approval' in probes
        if point == 'commit':
            assert 'commit' in probes[probes.index('change'):]
        assert risk._READ.get() is risk._REVIEW.get() is None and h.ports._prefix is None

    h.act = act
    h.start()
