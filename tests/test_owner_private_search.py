"""One private host in an isolated test directory. Issuer and desktop inputs are memory doubles only."""
from contextlib import contextmanager
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace

import pytest

from providers.exact import ExactCallError
from runtime import webapp
from runtime.mission import owner_private_search as private
from runtime.mission.modular_agent_usage import AgentUsage
from scripts import private_owner_acceptance as policy
from test_owner_search_scoped import (
    ASK, QUERY, READ, READ_APPROVAL, URLS, commander, digest, evidence, forbidden, live, offline_inputs,
    request, run, runtime_adapter, scoped, submit,
)


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    wire, worker, checks = offline_inputs(tmp_path, monkeypatch)
    directory = tmp_path / 'decisions' / 'private-v1'
    directory.parent.mkdir(mode=0o700)
    directory.mkdir(mode=0o700)
    version = private.release()
    note = directory / 'sol-review.md'
    note.write_text('TEST ONLY - synthetic fixture\nrelease_sha256=' + digest(version) + '\n')
    note.chmod(0o600)
    note_hash = sha256(note.read_bytes()).hexdigest()
    config = dict(release_sha256=digest(version), sol_note_sha256=note_hash)
    h = SimpleNamespace(root=tmp_path, directory=directory, note=note, config=config, version=version,
                        wire=wire, worker=worker, credential_checks=checks, reviews=[], target=None,
                        roles=[], q=None, inputs={}, pins=[], pumps=0, after=forbidden, fault=lambda title: None,
                        now=private.NOT_BEFORE + 900)
    clock = SimpleNamespace(time=lambda: h.now, monotonic=time.monotonic)
    monkeypatch.setattr(live, 'time', clock)
    monkeypatch.setattr(private, 'time', clock)
    read_packet = live._packet

    def packet(path, pin):
        if path.parent != directory:
            return read_packet(path, pin)
        assert path.suffix == '.json' and path.stem in private.ROLES
        if pin != h.pins[private.ROLES.index(path.stem)]:
            raise ExactCallError(live.REVIEW)
        return h.inputs[path.stem]

    def step():
        h.pumps += 1
        assert h.pumps < 60
        profile = h.q.owner_public_read
        if h.target is None:
            assert h.roles == ['private_review']
            assert submit(h, READ_APPROVAL, auth=False)[0] == 401
            status, initial = submit(h, READ)
            assert status == 200 and initial['state'] == 'QUESTION_REQUIRED'
            assert initial['profile'] == private.PROFILE and initial['terms_sha256'] == digest(private.terms())
            assert initial['schema'] == private.SCHEMA and initial['assistance'] == private.ASSISTANCE
            assert initial['transport_scope'] == 'LOCAL' and not initial['approved']
            assert submit(h, body=dict(model=live.MODEL, prompt=ASK, profile=live.PROFILE))[0] >= 400
            code, view = submit(h, body=dict(model=live.MODEL, prompt=ASK))
            assert code == 202 and view['state'] == 'AWAITING_AUTHORIZATION', (code, view.get('error'))
            h.target = profile.proposed_subject()
            assert view['subject_sha256'] == digest(h.target) and h.target['release'] == version
            assert h.target['profile'] == private.PROFILE and h.target['schema'] == private.SCHEMA
            assert h.target['question'] == ASK and h.target['formal_live44'] == 'HELD'
            h.body = dict(profile=private.PROFILE, prompt=ASK, model=live.MODEL, limit=2, id=h.target['turn'])
            assert submit(h, body=h.body)[0] >= 400
        if not profile.live_search:
            assert not wire.resolved and not checks
            return
        h.ports = profile.ports
        h.after()

    @contextmanager
    def server(host, port, service):
        assert (host, port) == ('127.0.0.1', 0)
        h.q = service.question
        h.host = h.q.modular.read_host
        h.token = request(h.q, '/api/session')[1]['token']
        assert service.runtime is h.q.runtime and h.q.modular.writer is not None
        try:
            yield SimpleNamespace(server_address=(host, 54321), handle_request=step)
        finally:
            assert h.q._closed and not h.q._sessions and h.q.modular.writer is not None

    def dialog(title, text, poll):
        if title == 'Pytanie':
            assert 'http://127.0.0.1:54321/' in text
            poll()
            return b''
        i = private.ROLES.index(title)
        if text is not None:
            assert tuple(h.roles) == private.ROLES[:i]
            bound = h.target if i else h.q.owner_public_read.intake.review_subject(version)
            assert digest(bound) in text and private.ASSISTANCE in text and note_hash in text
            assert private.DECISIONS[i] in text and all(pin in text for pin in h.pins)
            # Synthetic observations at the native input seam. Never write these rows.
            h.inputs[title] = dict(role=title, decision=private.DECISIONS[i], subject_sha256=digest(bound),
                                   principal_sha256=digest(['TEST ONLY', i == 1]), prior=h.pins.copy(),
                                   issued=h.now - 4 + i, expires=h.now + 400)
            return b''
        h.roles.append(title)
        h.pins.append(digest(['TEST ONLY', title]))
        reply = h.fault(title)
        if reply is not None:
            return reply
        return f"{h.inputs[title]['principal_sha256']}|{h.pins[i]}\n".encode()

    monkeypatch.setattr(webapp, 'make_server', server)
    monkeypatch.setattr(live, '_operator_dialog', dialog)
    monkeypatch.setattr(live, '_packet', packet)
    h.start = lambda: private.serve_private_search(tmp_path, **config)
    h.journal = tmp_path / 'modular-chat'
    h.start_record = h.journal / f'connect-{private.ATTEMPT}.json'
    h.consent = h.journal / f'connect-{private.CONSENT}.json'
    yield h
    if h.q is not None:
        assert not h.q.core.configured and h.q.modular.writer is None and not h.q.modular.pending
        assert not h.host.pending and not wire.open_sockets and not commander._browser_slot.locked()
        worker.assert_closed()
    assert not list(directory.glob('*.json'))


def test_private_question_to_two_sources_then_read_only_observation(desktop):
    h = desktop
    assert policy.PRIVATE_TERMS == digest(private.terms()) != policy.TERMS == digest(scoped.terms())
    assert private.CONSENT == policy.decision_id({'profile': private.PROFILE})

    def turn():
        code, view = submit(h, READ)
        assert code == 200 and view['state'] == 'REVIEW_REQUIRED' and view['transport_scope'] == 'LIVE'
        assert view['subject_sha256'] == digest(h.target)
        other = request(h.q, '/api/session')[1]['token']
        assert 'scope_digest' not in request(h.q, READ, token=other)[1]
        assert submit(h, READ_APPROVAL, body=dict(action='approve', verified_pins=h.pins))[0] >= 400
        assert submit(h, body=dict(h.body, profile=live.PROFILE))[0] >= 400
        assert not h.wire.resolved and not h.credential_checks
        code, answer = run(h)
        assert code == 200, (code, answer.get('error'), len(h.wire.calls))
        assert answer['schema'] == private.SCHEMA and answer['subject_sha256'] == digest(h.target)
        assert answer['qualification'] == 'PENDING_PERSONAL_ACCEPTANCE' and answer['formal_live44'] == 'HELD'
        assert answer['assistance'] == private.ASSISTANCE and Decimal(answer['cost_usd']) <= live.CAP
        assert len(h.wire.calls) == 9 and len(h.wire.posted) == 3 and len(h.worker.fds) == 2
        assert [r['arguments'] for r in h.reviews] == [dict(query=QUERY), *(dict(url=u) for u in URLS)]
        assert all(r['subject_sha256'] == digest(h.target) and r['question_schema'] == private.SCHEMA
                   and r['lane'] == private.PROFILE and r['sol_note_sha256'] == h.config['sol_note_sha256']
                   for r in h.reviews)
        assert [s['url'] for s in answer['sources']] == URLS
        assert all(s['context'] in line and line.endswith(s['url'])
                   for line, s in zip(answer['lines'], answer['sources'], strict=True))
        assert submit(h, body=h.body)[0] >= 400 and len(h.wire.calls) == 9
        fixture = dict(view=view, result=answer, body=h.body, reviews=h.reviews)
        ui = Path(__file__).with_name('fixtures') / 'owner_observation.cjs'
        h.data = subprocess.run(['node', str(ui)], input=json.dumps(fixture).encode(), stdout=subprocess.PIPE,
                                check=True, timeout=16).stdout
        h.cfg = dict(read_root=h.root, release_sha256=digest(h.version),
                     subject_sha256=digest(h.target), sol_note=h.note)
        assert policy.compare(h.data, **h.cfg)['status'] == 'HELD'

    h.after = turn
    h.start()
    assert tuple(h.roles) == private.ROLES and h.ports.finished.is_set() and h.ports.used.is_set()
    assert h.ports.decision_id() == private.CONSENT and json.loads(h.consent.read_bytes())['state'] == 'USED'
    original = {p: p.read_bytes() for p in (h.consent, h.start_record, h.journal / f'connect-{h.ports.turn}.json')}
    item = json.loads(h.data)
    assert item['authority'] == 'NONE' and item['sol_note_sha256'] == h.config['sol_note_sha256']
    result = policy.compare(h.data, **h.cfg)
    assert result['status'] == 'CONSISTENCY_ONLY', result
    assert not result['authenticated'] and not result['golden_savepoint'] and result['formal_live44'] == 'HELD'
    assert result['authority'] == 'NONE' and result['technical_note_sha256'] == item['sol_note_sha256']
    assert policy.compare(h.data, **dict(h.cfg, sol_note=None))['status'] == 'HELD'
    for k in (*policy.EXTRA, 'authority', 'qualification', 'assistance', 'profile', 'subject_sha256', 'cost_usd'):
        changed = dict(item, **{k: digest(k)})
        assert policy.compare(json.dumps(changed).encode(), **h.cfg)['status'] == 'HELD'
    h.note.write_text('TEST ONLY - changed\nrelease_sha256=' + digest(h.version))
    assert policy.compare(h.data, **h.cfg)['status'] == 'HELD'
    assert all(p.read_bytes() == raw for p, raw in original.items())


@pytest.mark.parametrize('fault', [
    'no-platform', 'same-issuer', 'different-owner', 'old-review', 'prior', 'release', 'old-question',
    'extra-field', 'future', 'expiry', 'reverse-time', 'changed-role', 'bad-pin', 'stop', 'polkit',
])
def test_private_admission_is_fail_closed_and_single_use(desktop, monkeypatch, fault):
    h = desktop

    def change(role):
        row = h.inputs[role]
        if role == 'private_review':
            if fault == 'old-review':
                row['decision'] = 'ACCEPT_SECURITY_REVIEW'
            if fault == 'release':
                row['subject_sha256'] = digest(live.release(natural=True))
            if fault == 'extra-field':
                row['unrecognized'] = True
        if role == 'platform':
            if fault == 'no-platform':
                return b''
            if fault == 'same-issuer':
                row['principal_sha256'] = h.inputs['private_review']['principal_sha256']
            if fault == 'prior':
                row['prior'] = []
            if fault == 'old-question':
                row['subject_sha256'] = digest(dict(h.target, turn='a'*32))
            if fault == 'future':
                row['issued'] = h.now + 1
            if fault == 'expiry':
                row['expires'] = private.EXPIRES + 1
            if fault == 'reverse-time':
                row['issued'] = h.now - 6
            if fault == 'changed-role':
                row['role'] = 'owner'
            if fault == 'bad-pin':
                return (row['principal_sha256'] + '|' + digest('TEST OTHER')).encode()
            if fault == 'stop':
                (h.directory / 'OPR-PRIVATE-001.STOP').touch()
        if role == 'owner':
            if fault == 'different-owner':
                row['principal_sha256'] = digest('TEST OTHER')
            if fault == 'polkit':
                monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', lambda: (-1, {'uid': -1}))

    h.fault = change
    with pytest.raises(ExactCallError):
        h.start()
    assert h.start_record.exists() and not h.consent.exists()
    assert not h.wire.resolved and not h.credential_checks and not h.worker.fds
    first = h.start_record.read_bytes()
    assert json.loads(first)['automatic_retry'] is False
    monkeypatch.setattr(webapp, 'make_server', forbidden)
    with pytest.raises(ExactCallError):
        h.start()
    assert h.start_record.read_bytes() == first and not h.wire.resolved


@pytest.mark.parametrize('fault', [
    'early', 'expired', 'v1', 'no-note', 'stale-note', 'shared-note', 'aliased-note', 'withdrawal', 'prior-use',
])
def test_private_release_denied_before_ui_or_core(desktop, monkeypatch, fault):
    h = desktop
    monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', forbidden)
    if fault == 'early':
        h.now = private.NOT_BEFORE - 1
    if fault == 'expired':
        h.now = private.EXPIRES
    if fault == 'v1':
        h.config['release_sha256'] = digest(live.release(natural=True))
    if fault == 'no-note':
        h.note.rename(h.directory / 'unused')
    if fault == 'stale-note':
        h.note.write_text('TEST ONLY\nrelease_sha256=' + digest(live.release(natural=True)))
        h.config['sol_note_sha256'] = sha256(h.note.read_bytes()).hexdigest()
    if fault == 'shared-note':
        h.note.chmod(0o640)
    if fault == 'aliased-note':
        (h.directory / 'other').hardlink_to(h.note)
    if fault == 'withdrawal':
        (h.directory.parent / 'REVOKE').touch()
    if fault == 'prior-use':
        h.journal.mkdir(mode=0o700)
        h.consent.touch(mode=0o600)
    with pytest.raises(ExactCallError):
        h.start()
    assert not h.q and not h.wire.resolved and not h.credential_checks and not h.start_record.exists()
    assert not (h.root / 'modular-read.sqlite3').exists()


def test_v1_and_private_release_are_not_interchangeable(desktop, monkeypatch):
    h = desktop
    monkeypatch.setattr(webapp, 'make_server', forbidden)
    with pytest.raises(ExactCallError):
        live.serve_reviewed_search(h.root, release_sha256=digest(h.version))
    intake = private.PrivateIntake(h.root, **h.config)
    with pytest.raises(ExactCallError):
        intake.web_host(port=40917)
    with pytest.raises(ExactCallError):
        intake.web_host(port=False)
    assert private.terms().items() >= {k: v for k, v in scoped.terms().items()
                                      if k not in ('profile', 'schema')}.items()
    assert h.q is None and not h.wire.resolved


@pytest.mark.parametrize('change', ['note', 'expiry', 'session', 'withdrawn', 'receipt', 'owner', 'version'])
def test_private_attachment_loses_its_binding_without_sending(desktop, change):
    h = desktop

    def withdraw():
        if change == 'note':
            h.note.write_text('TEST ONLY - replaced')
        if change == 'expiry':
            h.now += 400
        if change == 'session':
            h.q._sessions.clear()
        if change == 'withdrawn':
            (h.journal / 'STOP').touch()
        if change == 'receipt':
            h.start_record.write_text('{}')
        if change == 'owner':
            h.inputs['owner']['principal_sha256'] = digest('TEST OTHER')
        if change == 'version':
            h.ports.bound['release']['tree'] = 'a' * 40

    h.after = withdraw
    with pytest.raises(ExactCallError):
        h.start()
    assert h.ports.stopped.is_set() and not h.wire.resolved and not h.consent.exists()


def test_private_stop_after_index_prevents_follow_on_dns_or_retry(desktop):
    h = desktop

    def stop(n):
        if n == 5:
            (h.directory / 'OPR-PRIVATE-001.REVOKE').touch()

    def turn():
        h.wire.after = stop
        code, _ = run(h)
        assert code >= 400 and len(h.wire.calls) == len(h.wire.resolved) == 5 and not h.worker.fds
        assert evidence(h, h.body)['state'] in ('UNKNOWN_HELD', 'HELD')
        assert len(h.reviews) == 1 and submit(h, body=h.body)[0] >= 400

    h.after = turn
    h.start()
    assert json.loads(h.consent.read_bytes())['state'] == 'USED'
    assert len(h.wire.calls) == 5 and h.ports.finished.is_set()


@pytest.mark.parametrize('previous', [live.PROFILE, private.PROFILE])
def test_shared_model_charge_finalization_and_unknown_hold(tmp_path, monkeypatch, previous):
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', str(live.CAP))
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', str(live.CAP))
    old = digest(['TEST ONLY', previous])[:32]
    path = tmp_path / ('connect-' + old + '.json')
    usage = AgentUsage(tmp_path, forbidden)
    check = SimpleNamespace(risk_units=3)
    policy_limits = SimpleNamespace(global_limit=check, task_limit=check, owner_provider_limit=check)
    host = SimpleNamespace(journal=SimpleNamespace(governor=SimpleNamespace(policy=policy_limits)))
    connect = SimpleNamespace(_claim_path=lambda key: tmp_path / f'connect-{key}.json')
    chat = SimpleNamespace(state=tmp_path, connect=connect)
    current = private.PROFILE if previous == live.PROFILE else live.PROFILE
    m = SimpleNamespace(path=tmp_path / 'unused', profile=SimpleNamespace(host=host, chat=chat, name=current),
                        agent=SimpleNamespace(task=SimpleNamespace(task_id='TEST')))
    state = {'exposure': {'global': {}, 'tasks': {}, 'owner_providers': {}}}

    def prior(phase, charged):
        row = dict(state=phase, charged_usd=charged, reserved_usd=str(live.CAP))
        path.write_text(json.dumps(dict(profile=previous, id=old, state='HELD', attempts=[], offline=False,
                                        agent_usage=dict(brave=0, model=[row], month=usage.month))))

    prior('OBSERVED', '0.003')
    usage._read_usage()
    assert usage.prior_cost == Decimal('0.003')
    live.preflight(m, state)
    connect._claim_path(live._FINALIZING).touch(mode=0o600)
    with pytest.raises(ExactCallError, match='RECONCILIATION_REQUIRED'):
        live.preflight(m, state)
    connect._claim_path(live._FINALIZING).rename(tmp_path / 'fixture-finalized')
    for phase in ('POST_INTENT', 'UNKNOWN', 'UNKNOWN_HELD'):
        prior(phase, str(live.CAP))
        record = path.read_bytes()
        with pytest.raises(ExactCallError, match='RECONCILIATION_REQUIRED'):
            live.preflight(m, state)
        with pytest.raises(ExactCallError, match='MOD_AGENT_COST_LIMIT'):
            usage.reserve_model(Decimal('0.00001'), {})
        assert usage.prior_cost == live.CAP and not usage.model and record == path.read_bytes()
        prior(phase, '0')
        with pytest.raises(ExactCallError, match='MOD_AGENT_BUDGET_UNAVAILABLE'):
            usage._read_usage()


@pytest.mark.parametrize('previous', [live.PROFILE, private.PROFILE])
def test_unresolved_or_orphaned_read_blocks_before_consuming_new_attempt(desktop, previous):
    h = desktop
    h.journal.mkdir(mode=0o700)
    key = digest('TEST INCOMPLETE STATE')[:32]
    old = h.journal / f'connect-{key}.json'
    record = dict(id=key, profile=previous, offline=False, attempts=[], agent_usage=dict(brave=0, model=[]),
                  state='UNKNOWN_HELD' if previous == live.PROFILE else 'OBSERVED')
    old.write_text(json.dumps(record))
    old.chmod(0o600)
    with pytest.raises(ExactCallError, match='RECONCILIATION_REQUIRED|NO_REPLAY'):
        h.start()
    assert not h.roles and not h.start_record.exists() and not h.consent.exists()
    assert not h.wire.resolved and not h.credential_checks and json.loads(old.read_bytes()) == record


def test_private_revoke_is_profile_specific_and_consumes_consent(desktop):
    h = desktop

    def stop():
        assert submit(h, READ_APPROVAL, body=dict(action='revoke', profile=live.PROFILE))[0] >= 400
        assert not h.ports.stopped.is_set()
        assert submit(h, READ_APPROVAL, body=dict(action='revoke', profile=private.PROFILE))[0] == 200
        assert h.ports.stopped.is_set()

    h.after = stop
    with pytest.raises(ExactCallError):
        h.start()
    assert json.loads(h.consent.read_bytes())['state'] == 'STOPPED'
    assert not h.wire.resolved and not h.credential_checks
