"""A private observation is local evidence only. Use V1's existing in-memory transports and no external identities."""
import json
import subprocess
import sys
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest
from test_owner_search_scoped import (
    READ,
    attach,
    digest,
    local,
    local_proposal,
    run,
    submit,
)

from scripts import private_owner_acceptance as policy


def test_private_observation_follows_the_original_consent_and_finalized_answer(tmp_path, monkeypatch):
    (tmp_path / 'decisions').mkdir(mode=0o700)
    with local(tmp_path, monkeypatch) as h:
        target = local_proposal(h)
        attach(h, target)
        view = submit(h, READ)[1]
        code, result = run(h)
        assert code == 200 and result['qualification'] == 'PENDING_INDEPENDENT_ACCEPTANCE'
        fixture = dict(view=view, result=result, body=h.body, reviews=h.reviews)
        ui = Path(__file__).with_name('fixtures') / 'owner_observation.cjs'
        data = subprocess.run(['node', str(ui)], input=json.dumps(fixture).encode(), stdout=subprocess.PIPE,
                              check=True, timeout=12).stdout
        cfg = dict(read_root=tmp_path, release_sha256=digest(target['release']), subject_sha256=digest(target))
        assert policy.compare(data, **cfg)['status'] == 'HELD'  # The host still has the writer.
        assert len(h.wire.calls) == 9
        journal = h.q.modular.state
        turn = journal / f'connect-{h.ports.turn}.json'
        decision = journal / f'connect-{h.ports.decision_id()}.json'
    assert h.q.modular.writer is None
    original = {p: p.read_bytes() for p in (turn, decision)}
    item = json.loads(data)
    assert item['request_sha256'] == digest(h.body) and item['answer_sha256'] == digest(result)
    assert item['observation'] == 'SATISFIED' and item['own_question'] is True
    compared = policy.compare(data, **cfg)
    assert compared['status'] == 'CONSISTENCY_ONLY', compared
    assert compared['authority'] == 'NONE' and not compared['authenticated'] and not compared['golden_savepoint']
    assert compared['formal_live44'] == 'HELD' and compared['technical_review'] == 'NOT_LINKED'
    assert compared['technical_note_sha256'] is None and compared['cost_usd'] == result['cost_usd']

    def compare(**changes):
        return policy.compare(json.dumps({**item, **changes}).encode(), **cfg)

    assert compare(observation='CONCERNS', own_question=False)['status'] == 'CONCERNS'
    for field in ('answer_sha256', 'subject_sha256', 'authorization_sha256', 'scope_digest',
                  'request_sha256', 'route_sha256'):
        assert compare(**{field: digest(field)})['status'] == 'HELD'
    for change in (dict(own_question=False), dict(observation='PASS'), dict(formal_live44='PASS'), dict(version=True),
                   dict(release=dict(item['release'], head='a'*40)), dict(qualification='ACCEPTED'),
                   dict(receipts=item['receipts'][::-1]), dict(reviews=item['reviews'][:2]), dict(prompt='text'),
                   dict(document_proofs=item['document_proofs'][::-1]),
                   dict(profile=policy.POLICY), dict(authority='owner'), dict(cost_usd='0'), dict(turn='../test')):
        assert compare(**change)['status'] == 'HELD'
    for bad in [b'', b'['*2000, b' ' * 8193, b'{"a":NaN}', b'{"a":1,"a":2}', b'\xff']:
        assert policy.compare(bad, **cfg)['status'] == 'HELD'

    note = tmp_path / 'local-note.md'
    note.write_text('Test material only\nrelease_sha256=' + cfg['release_sha256'] + '\n')
    note.chmod(0o600)
    reference = policy.compare(data, sol_note=note, **cfg)
    assert reference['technical_note_sha256'] == sha256(note.read_bytes()).hexdigest()
    assert reference['technical_review'] == 'REFERENCE_ONLY' and reference['authority'] == 'NONE'
    command = [sys.executable, '-IBS', policy.__file__, '--read-root', str(tmp_path),
               '--release-sha256', cfg['release_sha256'], '--subject-sha256', cfg['subject_sha256'],
               '--sol-note', str(note)]
    output = subprocess.run(command, input=data, capture_output=True, timeout=5, check=True)
    assert json.loads(output.stdout) == reference and not output.stderr
    note.write_text('Old material\nrelease_sha256=' + digest('earlier'))
    assert policy.compare(data, sol_note=note, **cfg)['reason'] == 'TECHNICAL_NOTE_SCOPE'
    assert all(p.read_bytes() == raw for p, raw in original.items())
    assert not list((tmp_path / 'decisions').iterdir())

    # Negative controls change copies only. Never repair, overwrite or retry a claim.
    consent, claim = (json.loads(original[p]) for p in (decision, turn))
    for edit in [
        lambda c, r: c.update(state='REVOKED'),
        lambda c, r: c.update(scope_sha256=digest('other')),
        lambda c, r: r.update(state='UNKNOWN_HELD'),
        lambda c, r: r.update(automatic_retry=True),
        lambda c, r: r['attempts'][1].update(ordinal=True),
        lambda c, r: r['attempts'][2].update(proof_sha256=digest('other')),
        lambda c, r: r['agent_usage']['model'][1].update(state='POST_INTENT'),
        lambda c, r: r['agent_usage']['model'][2].update(charged_usd='0.1', cost_usd='0.1'),
        lambda c, r: r['agent_usage']['model'][0].update(reserved_usd='0'),
        lambda c, r: r['agent_usage']['model'][0].update(session_sha256=digest('other')),
    ]:
        copies = deepcopy((consent, claim))
        edit(*copies)
        with pytest.raises(policy.Held):
            policy.reconcile(item, *copies)
    (tmp_path / 'decisions' / 'REVOKE').touch()
    assert policy.compare(data, **cfg)['reason'] == 'STOP_OR_REVOKE'
    (tmp_path / 'decisions' / 'REVOKE').unlink()
    (journal / ('connect-' + digest([policy.PROFILE, 'finalizing'])[:32] + '.json')).touch()
    assert policy.compare(data, **cfg)['reason'] == 'UNKNOWN_HELD'
    (tmp_path / 'STOP').touch()
    assert policy.compare(data, **cfg)['reason'] == 'STOP_OR_REVOKE'
    assert all(p.read_bytes() == raw for p, raw in original.items())


def test_preexisting_state_and_private_inputs_only(tmp_path):
    missing = tmp_path / 'unknown'
    with pytest.raises(OSError):
        policy.check_state(missing, {})
    assert not missing.exists()
    file = tmp_path / 'file'
    file.write_bytes(b'{}')
    file.chmod(0o644)
    with pytest.raises(policy.Held):
        policy.read_limited(file, 8)
    file.chmod(0o600)
    link = tmp_path / 'alias'
    link.symlink_to(file)
    with pytest.raises(policy.Held):
        policy.read_limited(link, 8)
    with pytest.raises(policy.Held):
        policy.read_limited(file, 1)
