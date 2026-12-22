"""Owner-reviewed public READ. Synthetic transports, real local Core and journal."""
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
import json
import os
import socket
import sys
import time
from types import SimpleNamespace

import pytest

from providers.exact import CancellationToken, ExactCallError
from runtime import webapp
from runtime.core_admission import AdmissionError, Capability, CoreAdmission, OwnerScope
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, LocalCoreTransaction, TransactionRunner
from runtime.meta_hackathon import runtime_adapter
from runtime.mission.intent import CoreIntentJournal
from runtime.mission.modular_chat import CHAT
from runtime.mission.modular_commander import CommanderTurn, LICENSE, MCP, inventory
from runtime.mission.modular_read import PATH, ReadTurn
from runtime.mission.modular_web_agent import WebAgentTurn
from runtime.mission.question import QuestionMission
from runtime.red_hat.native_stop_gate import NativeStopCasGate
from d9_support import commander_turn, offline_dom
from test_live40_native_auto import hub, bound, tool, PAGE
from test_spark_browser_pdf import MODEL, SECRET, request


def test_private_read_webapp_entrypoint(tmp_path, monkeypatch):
    root = tmp_path
    root.chmod(0o700)
    for name, content in (
        ('operator.env', f'AIOA_QUESTION_TOKEN={SECRET}\n'),
        ('read-host.env', f'MODEL_ID={MODEL}\nTASK_RISK_UNITS=2\nPROVIDER_RISK_UNITS=3\nGLOBAL_RISK_UNITS=4\n'),
    ):
        path = root / name
        path.write_text(content)
        path.chmod(0o600)
    monkeypatch.setenv('AIOA_AGENT_LOOP', '1')
    monkeypatch.setenv('AIOA_MODULAR_CODING', '1')

    def forbidden(*args, **kwargs):
        pytest.fail('Socket or provider access in READ host startup test')

    def deny_operator():
        raise AdmissionError()

    monkeypatch.setattr(socket, 'socket', forbidden)
    monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', deny_operator)
    monkeypatch.setattr(webapp, 'make_server', forbidden)
    argv = ['webapp', '--modular-question', 'LIVE', '--modular-web-agent',
            '--state-dir', str(root), '--host', '127.0.0.1', '--port', '0']
    opted_in = [*argv, '--modular-read-host']
    original_umask = os.umask(0o077)
    questions = []

    @contextmanager
    def server(host, port, service):
        assert (host, port) == ('127.0.0.1', 0)
        question = service.question
        questions.append(question)

        def verify():
            token = request(question, '/api/session')[1]['token']
            if not question.modular.read_only:
                assert question.modular.read_host is None
                assert request(question, PATH, token=token)[1]['error'] == 'READ_HOST_REQUIRED'
                return
            read = question.modular.read_host
            journal, runner, core = read.journal, read.ledger.runner, question.core
            assert type(journal) is CoreIntentJournal and journal._read_producer is read
            assert core is read.core is journal.governor.core is question.runtime._memory_patch_admission
            assert type(runner) is TransactionRunner and runner is journal.governor.runner
            assert type(runner._factory) is LocalCoreRecordFactory and runner._factory.core is core
            assert runner._factory.path == root / 'modular-read.sqlite3'
            assert type(read.gate) is NativeStopCasGate and read.gate is runner.execution_gate is core.execution_gate
            assert read.ledger.scope == question.scope == OwnerScope('local', 'operator', 'question', 'assistant')
            assert not core.has_deployment_store and not question.modular.coding and not question.modular.nosana
            assert question.modular.swarm is question.modular.connect.github_app is question.modular_native_host is None
            reader = core.local_operator(Capability.READ)
            assert reader.model_binding_ids == {MODEL}
            assert journal.governor.inspect(reader)['epoch'] == 1
            read.current()
            assert request(question, PATH, token=token) == (200, {'state': 'IDLE'})
            assert request(question, PATH, token='foreign')[0] == 403
            assert request(question, PATH, token=token, auth=False)[0] == 401
            assert request(question, PATH, token=token, body={'action': 'approve', 'review_digest': '0' * 64})[0] != 200
            chat = {'id': '0' * 32, 'prompt': 'Hello', 'model': MODEL, 'mode': 'AUTO'}
            assert request(question, CHAT, token=token, body={**chat, 'model': 'wrong/model'})[1]['error'] == 'READ_MODEL_DENIED'
            assert request(question, CHAT, token=token, body={**chat, 'mode': 'AGENT'})[1]['error'] == 'READ_PROFILE_DENIED'
            assert request(question, '/api/mod/coding', token=token)[1]['error'] == 'READ_PROFILE_DENIED'

            for bound_object, attr, wrong in (
                (read.ledger, 'scope', OwnerScope('local', 'operator', 'other', 'assistant')),
                (runner, '_admission', None),
                (runner, 'execution_gate', object()),
                (CoreAdmission, 'has_deployment_store', property(lambda _: True)),
            ):
                with monkeypatch.context() as broken:
                    broken.setattr(journal, '_read_producer', None)
                    broken.setattr(bound_object, attr, wrong)
                    with pytest.raises(ExactCallError, match='READ_(HOST_REQUIRED|PROFILE_DENIED)'):
                        QuestionMission(root, modular='LIVE', modular_web_agent=True, modular_read_journal=journal)
        yield SimpleNamespace(server_port=0, serve_forever=verify)

    try:
        monkeypatch.setattr(sys, 'argv', opted_in)
        with pytest.raises(SystemExit, match='READ_OWNER_ADMISSION_REQUIRED'):
            webapp.main()
        assert {file.name for file in root.iterdir()} == {'operator.env', 'read-host.env'}
        monkeypatch.setattr(sys, 'argv', [*opted_in, '--coding-workspace', str(root)])
        with pytest.raises(SystemExit, match='MOD_PRIVATE_LOOPBACK_REQUIRED'):
            webapp.main()
        monkeypatch.setattr(webapp, 'make_server', server)
        monkeypatch.setattr(sys, 'argv', argv)
        webapp.main()
        monkeypatch.setattr(runtime_adapter, '_desktop_operator_uid', lambda: (os.getuid(), {'uid': os.getuid()}))
        monkeypatch.setattr(sys, 'argv', opted_in)
        webapp.main()
    finally:
        os.umask(original_umask)
    baseline, question = questions
    read = question.modular.read_host
    assert baseline.modular.writer is question.modular.writer is None
    assert not question.core.configured and read.gate._closed and read.ledger.runner._factory.closed
    assert not (root / 'STARTED.json').exists()


def dispatch(turn):
    return turn.dispatch(LICENSE, {}, lambda _: False, CancellationToken(), time.monotonic() + 10)


def search(hub, fetch=False):
    goal = 'Find an article about forest restoration.'
    hub.responses = [bound('web_search', {'query': 'forest'}, goal, evidence='READ' if fetch else 'SEARCH')]
    if fetch:
        hub.responses.append(tool('web_fetch', {'url': PAGE}, 'two'))
    else:
        hub.responses.append(hub.search_result)
    code, response = hub.ask(goal)
    assert code == 200
    return response


def inspect(hub, review):
    host = hub.question.modular.read_host
    reader = host.core.local_operator(Capability.READ)
    consumption = host.ledger.inspect(reader, review.warrant)
    assert not consumption['effect_verified'] and not consumption['grants_replay']
    return host.journal.inspect(reader, review.warrant)['outcome']['contract_type']


def test_review_resume_and_cross_lane_restart(hub):
    result = search(hub)
    (review, view, posts), = hub.reviews
    assert posts == 1 and len(hub.posts) == 2 and len(hub.searches) == 1
    assert view['arguments'] == {'query': 'forest'} and view['lane'] == 'native_auto'
    assert view['route'] == 'openrouter' and view['brave_requests'] == 1
    assert 'forest' not in review.operation.decode()
    assert inspect(hub, review) == 'Applied'
    attempt, = result['execution']['attempts']
    assert attempt['warrant_sha256'] == review.warrant.digest() and attempt['readback_sha256']
    assert request(hub.question, PATH, token=hub.tokens[0], body={
        'action': 'approve', 'review_digest': view['review_digest']})[0] != 200
    hub.question.close()
    hub.question = hub.start()
    hub.login()
    with pytest.raises(ExactCallError):
        dispatch(commander_turn(hub, view['turn']))
    assert len(hub.reviews) == 1


def test_foreign_session_wrong_digest_then_deny(hub):
    foreign = hub.login()

    def decide(view):
        for token, key in [(foreign, view['review_digest']), (hub.tokens[0], '0' * 64)]:
            assert request(hub.question, PATH, token=token, body={
                'action': 'approve', 'review_digest': key})[0] != 200
        assert request(hub.question, PATH, token=hub.tokens[0], auth=False)[0] != 200
        return 'deny'
    hub.decide = decide
    reply = search(hub)
    assert reply['state'] == 'HELD' and len(hub.posts) == 1 and not hub.searches
    assert reply['execution']['attempts'][0]['dispatch_state'] == 'NOT_SENT'
    assert not hub.claim()['agent_usage']['brave']


def test_delta_denial_retains_verified_base(hub):
    hub.decide = lambda view: 'deny' if view['base'] else 'approve'
    reply = search(hub, fetch=True)
    (base, _, _), (delta, view, _) = hub.reviews
    assert delta.base == base.warrant and delta.warrant.nonce != base.warrant.nonce
    assert base.reservation.provider_id == 'api.search.brave.com'
    assert delta.reservation.provider_id == 'public-navigation'
    assert view['base'] == base.warrant.digest() and inspect(hub, base) == 'Applied'
    assert reply['state'] == 'HELD' and len(hub.searches) == 1 and not hub.wire.requests


def test_missing_host_and_unsupported_target(hub):
    with pytest.raises(ExactCallError, match='READ_HOST_REQUIRED'):
        dispatch(CommanderTurn([LICENSE], 'Read LICENSE', '0' * 32))
    read = commander_turn(hub).read_turn
    if inventory()[MCP]['selectable']:
        turn = CommanderTurn([MCP], 'Read status', '0' * 32, read_turn=read)
        with pytest.raises(ExactCallError, match='READ_HOST_REQUIRED'):
            turn.dispatch(MCP, {}, lambda _: False, CancellationToken(), time.monotonic() + 10)
    else:
        with pytest.raises(ExactCallError, match='MOD_COMMANDER_SCOPE_DENIED'):
            CommanderTurn([MCP], 'Read status', '0' * 32, read_turn=read)
    assert not hub.reviews
    hub.question.modular.read_host = None
    try:
        assert search(hub)['state'] == 'HELD' and not hub.searches
    finally:
        hub.question.modular.read_host = read.host


@pytest.mark.parametrize('field', ['arguments', 'task', 'turn', 'session', 'route', 'adapter', 'source', 'revision'])
def test_frozen_mutation_denied(hub, monkeypatch, field):
    host = hub.question.modular.read_host
    start = host.start

    def change(review):
        view = json.loads(review.view)
        view[field] = 'foreign'
        return start(replace(review, view=json.dumps(view).encode()))
    monkeypatch.setattr(host, 'start', change)
    turn = commander_turn(hub)
    with pytest.raises(ExactCallError):
        dispatch(turn)
    assert not turn.results and not turn.read_turn.base
    assert host.journal.governor.inspect(host.core.local_operator(Capability.READ))['reservations'] == {}


@pytest.mark.parametrize('cause', ['revoked', 'expired', 'rollback', 'lost_ack'])
def test_start_faults_no_release(hub, monkeypatch, cause):
    host = hub.question.modular.read_host
    start = host.start
    commit = LocalCoreTransaction.commit

    def fail(tx):
        if tx.context.purpose is Capability.COMMIT:
            if cause == 'lost_ack':
                commit(tx)
            raise OSError('synthetic transaction boundary')
        return commit(tx)

    def intercept(review):
        if cause == 'revoked':
            host.ledger.revoke(host.core.local_operator(Capability.OWNER_APPROVAL), review.warrant)
        elif cause == 'expired':
            monkeypatch.setattr(host.ledger, 'clock', lambda: review.warrant.expires_at + timedelta(seconds=1))
        else:
            monkeypatch.setattr(LocalCoreTransaction, 'commit', fail)
        return start(review)
    monkeypatch.setattr(host, 'start', intercept)
    response = search(hub)
    assert not hub.searches and not hub.claim()['agent_usage']['brave'] and len(hub.posts) == 1
    assert response['execution']['tool_dispatches'] == 0
    if cause == 'lost_ack':
        assert response['state'] == 'UNKNOWN' and inspect(hub, hub.reviews[0][0]) == 'Unknown'
    else:
        assert not host.journal.governor.inspect(host.core.local_operator(Capability.READ))['reservations']


def test_foreign_observation_retains_unknown(hub, monkeypatch):
    execute = WebAgentTurn._native_read

    def corrupt(*args):
        return {**execute(*args), 'status': 'foreign'}
    monkeypatch.setattr(WebAgentTurn, '_native_read', corrupt)
    assert search(hub)['state'] == 'UNKNOWN'
    assert len(hub.searches) == len(hub.posts) == 1 and inspect(hub, hub.reviews[0][0]) == 'Unknown'


def test_budget_fence_before_start(hub):
    (hub.question.modular.state / ('turn-' + 'e' * 32 + '.json')).write_text(json.dumps({
        'agent_usage': {'month': time.strftime('%Y-%m', time.gmtime()), 'model': [], 'brave': 8}}))
    assert search(hub)['state'] == 'HELD'
    assert not hub.searches and not hub.claim()['agent_usage']['brave']


def test_revoking_base_stops_delta(hub, monkeypatch):
    host = hub.question.modular.read_host
    start = host.start

    def before_commit(review):
        if review.base:
            host.ledger.revoke(host.core.local_operator(Capability.OWNER_APPROVAL), review.base)
        return start(review)
    monkeypatch.setattr(host, 'start', before_commit)
    response = search(hub, fetch=True)
    assert len(hub.reviews) == 2 and len(hub.searches) == 1 and not hub.wire.requests
    assert response['execution']['attempts'][-1]['dispatch_state'] == 'NOT_SENT'


def test_stopped_before_release(hub):
    def stop(view):
        assert request(hub.question, '/api/mod/stop', token=hub.tokens[0], body={})[0] == 200
        return 'deny'
    hub.decide = stop
    goal = 'Find an article about forest restoration.'
    hub.responses = [bound('web_search', {'query': 'forest'}, goal)]
    hub.ask(goal)
    assert len(hub.reviews) == 1 and len(hub.posts) == 1 and not hub.searches
    assert not hub.claim()['agent_usage']['brave']


def test_commander_positive_and_duplicates(hub):
    turn = commander_turn(hub)
    result = dispatch(turn)
    (review, view, posts), = hub.reviews
    assert not posts and view['target'] == 'LICENSE'
    assert result['receipt']['operation_sha256'] == review.warrant.operation_hash
    assert inspect(hub, review) == 'Applied'
    with pytest.raises(ExactCallError):
        dispatch(commander_turn(hub))
    assert len(hub.reviews) == 1


def test_same_provider_circuit_still_blocks_fourth_start(hub):
    for char in 'abc':
        assert dispatch(commander_turn(hub, char * 32))['receipt']['state'] == 'OBSERVED'
    turn = commander_turn(hub, 'd' * 32)
    with pytest.raises(ExactCallError, match='READ_CIRCUIT_OPEN'):
        dispatch(turn)
    assert not turn.results and not turn.receipts
    host = hub.question.modular.read_host
    state = host.journal.governor.inspect(host.core.local_operator(Capability.READ))
    assert len(state['reservations']) == 3 and state['circuits']['mcp-public-file']['state'] == 'OPEN'


@pytest.fixture
def spark_read_hub(hub, monkeypatch):
    broker = hub.question.modular.connect.browser_broker
    monkeypatch.setattr(type(broker), 'spark_enabled', property(lambda instance: instance is broker))
    monkeypatch.setattr(broker, '_spark', SimpleNamespace(private_site_sha256='b' * 64))
    hub.wire.responses = [hub.wire.ok(b'<title>Fixture page</title>Visible evidence')]
    return hub


@pytest.mark.parametrize(('fault', 'state', 'reason', 'dispatch'), [
    ('foreign_session', 'HELD', 'READ_OWNER_DENIED', 'NOT_SENT'),
    ('changed_url', 'UNKNOWN', 'READ_START_REQUIRED', 'POSSIBLY_SENT'),
])
def test_spark_read_requires_own_review_and_exact_url(spark_read_hub, monkeypatch, fault, state, reason, dispatch):
    from runtime.mission import spark_tool_contract as spark
    from test_live40_native_auto import task

    hub = spark_read_hub
    if fault == 'foreign_session':
        foreign = hub.login()

        def deny(view):
            assert request(hub.question, PATH, token=foreign) == (200, {'state': 'IDLE'})
            code, payload = request(hub.question, PATH, token=foreign, body={
                'action': 'approve', 'review_digest': view['review_digest']})
            assert code != 200 and payload['error'] == 'READ_REVIEW_REQUIRED'
            return 'deny'

        hub.decide = deny
    else:
        begin_io = ReadTurn.begin_io

        def changed_url(turn, name, args):
            assert name == spark.READ and args == {'url': PAGE}
            return begin_io(turn, name, {'url': PAGE + '?view=other'})

        monkeypatch.setattr(ReadTurn, 'begin_io', changed_url)

    goal = f'Read {PAGE} and report the evidence'
    hub.responses = [tool(spark.transport_name(spark.READ), {
        'url': PAGE, 'task': task(goal, [(goal, spark.READ, 'READ')]),
    })]
    code, response = hub.ask(goal)
    assert code == 200 and len(hub.posts) == 1
    (_, view, _), = hub.reviews
    assert view['tool'] == spark.READ and view['arguments'] == {'url': PAGE}
    attempt, = response['execution']['attempts']
    assert (attempt['state'], attempt['reason'], attempt['dispatch_state']) == (state, reason, dispatch)
    assert 'receipt_sha256' not in attempt and not hub.claim().get('page_reads')
    assert not hub.wire.resolved and not hub.wire.requests


@pytest.mark.parametrize('proof', [True, False])
def test_spark_document_uses_core_review_and_same_task_observation(spark_read_hub, monkeypatch, proof):
    from runtime.browser_agent.sparkhat_browser import document
    from runtime.mission import spark_tool_contract as spark
    from test_live40_native_auto import task

    hub = spark_read_hub
    dom = offline_dom(hub, monkeypatch) if proof else None
    calls = []

    def fixture_render(body, mime, url, binding, source, site, *, cancel, deadline):
        cancel.check(deadline)
        assert mime == 'text/html' and url == PAGE and len(hub.reviews) == 1
        assert hub.claim()['execution']['attempts'][-1]['state'] == 'DISPATCH_INTENT'
        calls.append(url)
        return {'title': 'Fixture page', 'text': 'Visible evidence', 'full_text': 'Visible evidence',
                'truncated': False, 'dom': dom}

    monkeypatch.setattr(document, 'render', fixture_render)
    goal = f'Read {PAGE} and report the evidence'
    name = spark.transport_name(spark.READ)
    proposal = tool(name, {'url': PAGE, 'task': task(goal, [(goal, spark.READ, 'READ')])})
    hub.responses = [proposal, hub.facts((1, 'main', 'excerpt', 'Visible evidence'))]
    code, response = hub.ask(goal)
    assert calls == [PAGE] and len(hub.wire.requests) == 1
    if not proof:
        assert code == 200 and 'SPARK_READBACK_UNVERIFIED' in response['reply']
        assert len(hub.posts) == 1 and not hub.claim().get('page_reads')
        return
    assert code == 200 and 'Visible evidence' in response['reply']
    (review, view, _), = hub.reviews
    attempt, = response['execution']['attempts']
    assert view['tool'] == attempt['tool'] == spark.READ
    assert view['provider'] == 'spark-brokered-dom'
    assert view['task'] == attempt['task_id'] and inspect(hub, review) == 'Applied'
    assert name in {row['function']['name'] for row in hub.posts[0]['tools']}
    logical = json.loads(hub.posts[1]['messages'][-1]['content'])['untrusted_web_data']
    assert logical['content_is_untrusted'] is True and logical['elements'] == []
    assert logical['scope_sha256'] and logical['text'] == 'Visible evidence'
    page, = hub.claim()['page_reads']
    assert page['receipt']['transport_scope_sha256']
    receipt = page['spark_receipt']
    assert receipt['readback_sha256'] == page['receipt']['receipt_sha256']
    assert receipt['arguments_sha256'] == canonical_sha256({'url': PAGE})
    assert receipt['receipt_sha256'] == canonical_sha256({
        'state': 'OBSERVED', 'reason': None, **{k: v for k, v in receipt.items() if k != 'receipt_sha256'},
    })
    assert attempt['warrant_sha256'] == review.warrant.digest()
    assert attempt['receipt_sha256'] == page['receipt_sha256'] == canonical_sha256(
        {k: v for k, v in attempt.items() if k != 'receipt_sha256'})
    assert view['session'] == page['session_id'] == attempt['session_id']
    assert view['task'] == page['task_id'] and view['turn'] == page['source_turn_id']


def test_spark_document_unqualified_is_absent_and_never_uses_http(hub):
    from runtime.mission import spark_tool_contract as spark
    from test_live40_native_auto import task

    goal = f'Read {PAGE}'
    name = spark.transport_name(spark.READ)
    hub.responses = [tool(name, {'url': PAGE, 'task': task(goal, [(goal, spark.READ, 'READ')])})]
    code, response = hub.ask(goal)
    assert name not in {row['function']['name'] for row in hub.posts[0]['tools']}
    assert code == 200 and response['state'] in {'HELD', 'MODEL_ERROR'}
    assert not hub.reviews and not hub.wire.requests
