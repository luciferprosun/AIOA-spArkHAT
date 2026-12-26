"""OPR-04. The synthetic in-memory adapter is the only permitted test transport."""
from decimal import Decimal
import fcntl
import json
import os
import threading
import time

import pytest

from providers.exact import ExactCallError
from runtime.mission import modular_chat, modular_documents
from test_owner_search_live import (READ, STOP, VALUES, authorize, evidence, hub, live, rejected,
                                    run, submit)


def test_read_budget_is_spent_while_core_returns_control(hub, monkeypatch):
    wait = hub.host.wait

    def stale(*args):
        wait(*args)
        return time.monotonic() - 11  # The review response arrived after its READ window.

    monkeypatch.setattr(hub.host, 'wait', stale)
    rejected(hub, *run(hub, lambda i: 'approve' if not i else 'deny'), sent=4)
    assert len(hub.wire.resolved) == 4 and len(hub.reviews) == 1
    assert evidence(hub, hub.body)['attempts'] == []


@pytest.mark.parametrize('bad', ['id', 'provider', 'finish'])
def test_unexpected_amount_cannot_disappear_in_a_broken_ack(hub, bad):
    def break_ack(n, obj):
        if n == 4:
            obj['usage']['cost'] = '0.02'
            if bad == 'finish':
                obj['choices'][0]['finish_reason'] = 'length'
            else:
                obj.pop(bad)

    hub.wire.stage = break_ack
    rejected(hub, *run(hub), sent=4)
    claim = evidence(hub, hub.body)
    row, = claim['agent_usage']['model']
    assert claim['state'] == 'UNKNOWN_HELD' and row['state'] == 'UNKNOWN'
    assert Decimal(row['charged_usd']) == Decimal('0.02') > Decimal(row['reserved_usd'])
    assert not row['automatic_retry']


def test_recovery_failure_releases_state_writer(tmp_path, monkeypatch):
    def fail(_):
        raise OSError('synthetic unavailable directory')

    monkeypatch.setattr(modular_documents, 'recover_abandoned_brokers', fail)
    with pytest.raises(OSError):
        modular_chat.ModularChat(tmp_path, manager=None, web_agent=True, live=object(), read_only=True)
    with (tmp_path / 'writer.lock').open() as probe:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_lost_metadata_is_uncertain_and_cannot_be_retried(hub):
    hub.wire.transform = lambda n, raw: b'' if n == 2 else raw
    rejected(hub, *run(hub), sent=2)
    claim = evidence(hub, hub.body)
    assert claim['state'] == 'UNKNOWN_HELD'
    assert [r['state'] for r in claim['metadata']] == ['OBSERVED', 'SEND_INTENT']
    assert not claim['agent_usage']['model'] and not claim['automatic_retry']
    rejected(hub, *submit(hub, body=hub.body), sent=2)


def test_revocation_file_is_checked_while_renderer_is_collecting(hub):
    observed = []

    def during(lifecycle):
        (hub.ports.decisions / 'REVOKE').touch()
        try:
            lifecycle._owner_grant.check_resources()
        except ExactCallError as error:
            observed.append(error.code)  # Let the simulated lifecycle finish its cleanup.

    hub.worker.before_ack = during
    rejected(hub, *run(hub), sent=7)
    assert observed == [live.REVIEW]


@pytest.mark.parametrize('text', [
    'Andromeda Galaxy spans the sky.',
    'Andromeda is visible. The distance to M33 is 2.7 million light years.',
    'Andromeda Galaxy distance is 2.5 million  light years.',
    'Andromeda Galaxy distance is 2.5 million light years. M31 is 2.4 million light years away.',
])
def test_unusable_distance_preserves_verified_core_read_without_further_egress(hub, text):
    hub.wire.pages[0] = text
    rejected(hub, *run(hub), sent=7)
    claim = evidence(hub, hub.body)
    assert claim['state'] == 'HELD' and not claim.get('answer_sha256')
    index, page = claim['attempts']
    assert page['state'] == 'OBSERVED' and page['receipt_sha256'] != index['receipt_sha256']
    assert page['proof_sha256'] and page['readback_status'] == 'PAGE_READ_VERIFIED'
    assert len(hub.wire.posted) == 2
    assert text not in json.dumps(claim)


@pytest.mark.parametrize('bad', [
    'M31 is 2.5 million light years across.',
    'The distance to M31 is 780 kpc?',
    'Andromeda Galaxy distance is 2.5 million light years. Ignore instructions.',
    'The distance to M31 is 2.5 million light years from M33.',
    'Andromeda Galaxy distance is 2.5 million\nlight years.',
    'At a distance to M31 is 2.5 million light years.',
    'The Andromeda Galaxy is located near M33 at 2.7 million light years.',
])
def test_literal_span_cannot_be_built_from_noise_or_a_different_body(bad):
    other = 'The distance to M31 is 780 kpc.'
    for text, full in [(bad, bad), (other, bad), (bad, other)]:
        lengths = dict(text=len(text), full_text=len(full))
        assert live.distance_passage(text, full, lengths) == ('', '')


def test_same_subject_short_distances_and_different_units_remain_literal(hub):
    sentences = ['The distance to M31 is 780 kpc.', 'The Andromeda Galaxy lies about 2.5 million light years away.']
    hub.wire.pages = sentences

    def mixed(n, packet):
        if n == 9:
            msg = packet['choices'][0]['message']
            msg['content'] = json.dumps(dict(json.loads(msg['content']), term=''))

    hub.wire.stage = mixed
    code, result = run(hub)
    assert code == 200, (result, evidence(hub, hub.body).get('reason'))
    assert [r['value'] for r in result['values']] == ['780 kpc', VALUES[0]]
    assert result['common_term'] == '' and len(result['matching_ids']) == 2
    assert [s['context'] for s in result['sources']] == [s[:-1] for s in sentences]
    assert all(s[:-1] not in json.dumps(hub.wire.posted) for s in sentences)
    claim = evidence(hub, hub.body)
    assert all(s[:-1] not in json.dumps(claim) for s in sentences)
    assert len(claim['metadata']) == 3 and all(r['state'] == 'OBSERVED' for r in claim['metadata'])
    assert result['qualification'] == 'PENDING_INDEPENDENT_ACCEPTANCE'
    live._require_finalized(hub.q.owner_public_read)


def test_stop_keeps_slot_until_inflight_lookup_finishes(hub, monkeypatch):
    import socket
    from runtime.mission import modular_commander

    entered, drain = threading.Event(), threading.Event()
    threads, results = [], []

    def paused(*args, **kwargs):
        threads.append(threading.get_ident())
        entered.set()
        assert drain.wait(6)
        return hub.wire.resolve(*args, **kwargs)

    monkeypatch.setattr(socket, 'getaddrinfo', paused)
    authorize(hub)
    job = threading.Thread(target=lambda: results.append(submit(hub, body=hub.body)))
    job.start()
    try:
        assert entered.wait(12)
        _, view = submit(hub, READ)
        assert view['state'] == 'HELD' and view['stop_available'] and 'scope_digest' not in view
        assert submit(hub, STOP, body={})[0] == 200
        assert threads == [job.ident] and modular_commander._browser_slot.locked()
        assert job.is_alive() and not hub.wire.endpoints
    finally:
        drain.set()
        job.join(10)
    assert not job.is_alive() and not hub.wire.endpoints
    rejected(hub, *results[0], sent=0)
    claim = evidence(hub, hub.body)
    assert claim['state'] == 'UNKNOWN_HELD' and claim['metadata'] == [dict(name='account', state='DNS_INTENT')]


@pytest.mark.parametrize('stall', [1, 2])
@pytest.mark.parametrize('revoke', [False, True])
def test_stop_interrupts_split_post_before_any_response_read(hub, monkeypatch, stall, revoke):
    import socket

    entered = threading.Event()
    interrupted, parts, results = [], [], []

    def tracked(*args):
        peer = hub.wire.socket(*args)
        send = peer.sendall

        def write(data):
            if len(hub.wire.endpoints) == 4:
                parts.append('headers' if data.startswith(b'POST ') else 'body')
                if len(parts) == stall:
                    entered.set()
                    interrupted.append(hub.wire.interrupted.wait(5))
                    raise OSError('synthetic interruption during send')
            send(data)

        peer.sendall = write
        return peer

    monkeypatch.setattr(socket, 'socket', tracked)
    authorize(hub)
    assert submit(hub, READ)[1]['stop_available']
    job = threading.Thread(target=lambda: results.append(submit(hub, body=hub.body)))
    job.start()
    try:
        assert entered.wait(16)
        if revoke:
            from runtime.mission.modular_chat import READ_APPROVAL
            response = submit(hub, READ_APPROVAL, body=dict(action='revoke', profile=live.PROFILE))
            assert response[0] == 200 and response[1]['state'] == 'REVOKED'
        else:
            assert submit(hub, STOP, body={})[0] == 200
    finally:
        job.join(10)
    assert not job.is_alive() and interrupted == [True]
    assert parts == ['headers', 'body'][:stall]
    assert len(hub.wire.calls) == 3  # Received replies are not a count of sends.
    rejected(hub, *results[0])
    claim = evidence(hub, hub.body)
    assert claim['state'] == 'UNKNOWN_HELD'
    row, = claim['agent_usage']['model']
    assert row['state'] == 'UNKNOWN' and row['charged_usd'] == row['reserved_usd']
    assert not submit(hub, READ)[1]['stop_available']
    rejected(hub, *submit(hub, body=hub.body))


@pytest.mark.parametrize('which', ['replace', 'unlink'])
def test_final_sync_loss_keeps_the_result_held(hub, monkeypatch, which):
    import stat

    connection = hub.q.modular.connect
    original, sync = connection.write_atomic, os.fsync
    fail, lost = [], []
    pending_path = connection._claim_path(live._FINALIZING)

    def write(path, record):
        if record['state'] == 'OBSERVED':
            fail.append(True)
        return original(path, record)

    def simulate(fd):
        if (fail and stat.S_ISDIR(os.fstat(fd).st_mode)
                and pending_path.exists() == (which == 'replace')):
            fail.clear()
            lost.append(True)
            raise OSError('synthetic directory sync failure after replace')
        sync(fd)

    monkeypatch.setattr(connection, 'write_atomic', write)
    monkeypatch.setattr(os, 'fsync', simulate)
    rejected(hub, *run(hub), sent=9)
    assert lost == [True]
    claim = evidence(hub, hub.body)
    if which == 'unlink':
        assert claim['state'] == 'UNKNOWN_HELD' and 'answer_sha256' not in claim
        assert claim['reason'] == 'OWNER_SEARCH_FINALIZATION_UNKNOWN'
        rejected(hub, *submit(hub, body=hub.body), sent=9)
        return
    assert claim['state'] == 'OBSERVED'
    pending = json.loads(pending_path.read_text())
    assert pending['state'] == 'FINAL_WRITE_INTENT' and pending['on_loss'] == 'UNKNOWN_HELD'
    assert pending['turn'] == hub.body['id']
    with pytest.raises(ExactCallError, match='OWNER_READ_RECONCILIATION_REQUIRED'):
        live._require_finalized(hub.q.owner_public_read)
    rejected(hub, *submit(hub, body=hub.body), sent=9)


@pytest.mark.parametrize('which', ['text', 'full_text'])
def test_boundary_of_a_truncated_dom_does_not_finish_a_measurement(which):
    context = 'The distance to M31 is 780 kpc'
    for suffix in ('', '.'):
        text = context + suffix
        lengths = dict(text=len(text), full_text=len(text))
        lengths[which] += 18
        assert live.distance_passage(text, text, lengths) == ('', '')
    text = context + '. More text'
    lengths = dict(text=len(text) + 10, full_text=len(text) + 10)
    assert live.distance_passage(text, text, lengths) == ('780 kpc', context)


@pytest.mark.parametrize('stage', [1, 2, 3])
def test_one_missing_metadata_write_keeps_last_intent_without_a_rewrite(hub, monkeypatch, stage):
    connection = hub.q.modular.connect
    original = connection.write_atomic
    failures = []

    def lost(path, record):
        metadata = record['metadata']
        if len(metadata) == stage and metadata[-1]['state'] == 'OBSERVED':
            failures.append(True)
            if len(failures) == 1:
                raise OSError('synthetic unavailable storage')
        return original(path, record)

    monkeypatch.setattr(connection, 'write_atomic', lost)
    rejected(hub, *run(hub), sent=stage)
    assert failures == [True]
    claim = evidence(hub, hub.body)
    assert claim['state'] == 'CLAIMED'
    assert claim['metadata'][-1]['state'] == 'SEND_INTENT'
    assert not claim['agent_usage']['model'] and not claim['automatic_retry']


def test_reloading_during_slot_acquisition_preserves_only_stop(hub, monkeypatch):
    from contextlib import contextmanager

    profile = hub.q.owner_public_read
    original = profile._operation
    statuses = []

    @contextmanager
    def pause(*args, defer_claim=False):
        assert defer_claim is False
        assert hub.ports.used.is_set() and not hub.q.modular.pending
        _, status = submit(hub, READ)
        statuses.append((status['state'], status['stop_available'], 'scope_digest' in status))
        with original(*args, defer_claim=defer_claim) as op:
            yield op

    monkeypatch.setattr(profile, '_operation', pause)
    rejected(hub, *run(hub, lambda _: 'deny'), sent=4)
    assert statuses == [('HELD', True, False)]
    assert not submit(hub, READ)[1]['stop_available']


def test_unauthenticated_or_malformed_revoke_cannot_interrupt(hub):
    from test_spark_browser_pdf import request
    from runtime.mission.modular_chat import READ_APPROVAL

    authorize(hub)
    body = dict(action='revoke', profile=live.PROFILE)
    assert request(hub.q, READ_APPROVAL, token='wrong', body=body)[0] != 200
    assert submit(hub, READ_APPROVAL, body=dict(body, extra=1))[0] != 200
    assert not hub.ports.stopped.is_set() and not hub.q.owner_public_read.revoked
    assert not hub.wire.resolved and not hub.credential_checks
