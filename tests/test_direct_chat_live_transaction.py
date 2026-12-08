"""One-Core transaction and byte transport tests below the real host proof boundary."""

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
from io import BytesIO
import json
from threading import Event
from unittest.mock import Mock, patch

import pytest
import test_paid_openrouter_port as paid_fixture

from critical_loop.paid_budget import PaidBillingReview, PaidChatBinding, REQUIRED_ENFORCEMENT
from critical_loop.review import canonical_json, canonical_sha256
from nv03_support import DurableFactory, DurableTransaction
from providers.exact import ExactCallError
from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment, OwnerScope
from runtime.host_authority_platform import PlatformHeld, status
from runtime.host_authority_platform.console import ACTION
from runtime.host_authority_platform.core import CoreReadAdapter, require_direct_chat_authority
from runtime.host_authority_platform.direct import DirectReviewMaterials, _DirectExecution, _prepare_consumption
from runtime.host_authority_platform.linux import boottime_ns
from runtime.host_authority_platform.review import Offer, ReviewPlan, SEC
from runtime.host_authority_platform.supervisor import _CoreHostBinding, _SupervisorEndpoint, _display_details
from runtime.host_authority_platform.wire import canonical_bytes, digest
from runtime.memory_patch.persistence.ports import TransactionRunner
from runtime.mission.direct_chat import DirectChatTurn
from runtime.mission.governor import CoreDualGovernor, GovernorError, GovernorPolicy, Limits
from runtime.mission.question import QuestionMission
from runtime.red_hat.native_stop_gate import NativeStopCasGate, bind_transaction_runner
from test_direct_chat import CATALOG_ROUTE, MODEL, propose


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class _LoopbackScript:
    """HTTPSConnection API on bytes and Events only."""

    def __init__(self, history, events, key):
        self.history, self.events, self.key = history, events, key
        completion, generation = paid_fixture.PaidOpenRouterPortTests.replies()
        generation['workspace_id'] = 'fixture-workspace'
        self.responses = {'POST': completion, 'GET': {'data': generation}}
        self.before_connect = lambda: None
        self.before_response = lambda: None
        self.framing = None
        self.calls = []

    def connection(self, host, **kwargs):
        assert host == 'openrouter.ai' and 'context' in kwargs
        script = self
        pending = None
        self.events.append('tls_factory')

        class FakeHTTPS:
            sock = Mock()

            def connect(self):
                script.events.append('connect')
                script.before_connect()

            def request(self, method, path, body, headers):
                nonlocal pending
                pending = method
                assert headers['Authorization'] == 'Bearer ' + script.key.decode('ascii')
                assert 'X-AIOA-Fixture-Profile' not in headers
                current = script.history()['direct_chat_v1']
                if method == 'GET':
                    assert body is None and path == '/api/v1/generation?id=gen-synthetic-0'
                    assert current['accepted']['generation_id'] == 'gen-synthetic-0'
                    script.events.append('original_ack')
                else:
                    assert path == '/api/v1/chat/completions' and current['accepted'] is None
                script.calls.append((method, body))
                script.events.append(method)

            def getresponse(self):
                script.before_response()
                raw = json.dumps(script.responses[pending]).encode('utf-8')
                length = b'Content-Length: ' + str(len(raw)).encode() + b'\r\n'
                if script.framing == 'duplicate-length':
                    length += length
                if script.framing == 'short':
                    raw = raw[:-1]
                head = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n' + length + b'\r\n'
                if script.framing == 'redirect':
                    head = head.replace(b'200 OK', b'307 Temporary Redirect')
                response = self.response_class(Mock(makefile=lambda *_: BytesIO(head + raw)))
                response.begin()
                return response

            def close(self):
                pass

        return FakeHTTPS()


@pytest.fixture
def graph(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc)
    snapshot = {
        'status': 'CATALOG_AVAILABLE', 'retrieved_at': now.isoformat(),
        'models': [{'id': MODEL, 'kind': 'EXACT', 'proposal_selectable': True, 'price_class': 'PAID',
                    'context_length': 65536, 'input_modalities': ['text'], 'output_modalities': ['text']}],
        'paid_question_route': deepcopy(CATALOG_ROUTE),
    }
    key = b'sk-or-v1-' + b'8' * 64
    workspace = 'fixture-workspace'
    scope = OwnerScope('local', 'owner', 'private-question', 'test-slot')
    assignment = LocalOwnerAssignment(scope, frozenset(Capability), frozenset({'research'}),
                                      frozenset({MODEL, 'openrouter/' + MODEL}), operator_approved=True)
    core = CoreAdmission(assignment)
    store = tmp_path / 'ledger.json'
    factory = DurableFactory(store)
    runner = TransactionRunner(core, factory)
    gate = bind_transaction_runner(runner, NativeStopCasGate(str(tmp_path)))
    caps = Limits(5_000_000, 10)
    governor = CoreDualGovernor(core, runner, GovernorPolicy(scope, 'fixture-deployment', caps, caps, caps))
    manager = core.local_operator(Capability.MANAGE)
    governor.start_epoch(manager)
    reader = core.local_operator(Capability.READ)
    events = []
    secret = Mock(side_effect=lambda *_: [events.append('credential'), key][1])
    script = _LoopbackScript(lambda: governor.inspect(reader), events, key)
    connection = Mock(side_effect=script.connection)
    monkeypatch.setattr('providers.exact.http.client.HTTPSConnection', connection)
    monkeypatch.setattr('providers.exact.ssl.create_default_context', Mock(return_value=object()))
    monkeypatch.setattr('providers.config.read_openrouter_api_key', Mock(side_effect=AssertionError('legacy key')))
    monkeypatch.setattr('socket.socket', Mock(side_effect=AssertionError('system socket')))
    monkeypatch.setattr('subprocess.run', Mock(side_effect=AssertionError('host command')))
    # Below the production entrance. No bootstrap, OS claim, auth or test grant is accepted.
    endpoint = object.__new__(_SupervisorEndpoint)
    endpoint._role, endpoint._launch, endpoint._channels = 'core', {'expires_ns': boottime_ns() + 90 * SEC}, {}
    endpoint._require_current = Mock()
    endpoint._catalog = lambda: snapshot
    monkeypatch.setattr(_CoreHostBinding, '_check_store', lambda _self: sha('inert store'))
    host = _CoreHostBinding(endpoint, governor)
    monkeypatch.setattr(host, '_read_credential', secret)
    operator = tmp_path / 'operator.env'
    operator.write_text('AIOA_QUESTION_TOKEN=' + '1' * 64 + '\n')
    operator.chmod(0o600)
    with ExitStack() as stack:
        stack.callback(gate.close)
        stack.callback(core.close)
        stack.callback(runner.close)
        question = QuestionMission(tmp_path, protected_direct=host)
        stack.callback(question.close)
        token = question.create_session()['token']
        view = propose((question, token, snapshot, None), 'Say hello in one sentence.', scope='LIVE')['direct_chat']
        plan = view['plan']
        turn = DirectChatTurn.from_plan(plan)
        reader_adapter = CoreReadAdapter(question, governor, reader, view['run_id'], view['plan_hash'])
        observation = reader_adapter._capture(7)
        launch = dict(core_instance=sha('core'), broker_instance=sha('broker'), console_instance=sha('console'))
        readback = {'observation': observation, 'binding': {'core_instance': launch['core_instance'],
                    'broker_instance': launch['broker_instance'], 'core_session': reader.actor_session_id,
                    'expires_ns': boottime_ns() + 5 * SEC, 'run_id': view['run_id'], 'plan_sha256': view['plan_hash'],
                    'read_challenge': sha('read challenge')}, 'effect_authority': False}
        binding = PaidChatBinding(source_sha256=sha('source'), session_sha256=turn.session_sha256,
                                  plan_sha256=view['plan_hash'], credential_sha256=hashlib.sha256(key).hexdigest())
        billing = PaidBillingReview(binding=binding, route_sha256=turn.binding.route_sha256,
                                    owner_evidence_sha256=sha('owner'), budget_evidence_sha256=sha('billing'),
                                    reviewed_utc=datetime.now(timezone.utc).isoformat(),
                                    expires_utc=(now + timedelta(minutes=5)).isoformat(),
                                    budget_expires_utc=(now + timedelta(hours=1)).isoformat(),
                                    available_nano_usd=caps.money_nano, request_nano_usd=10000, extra_nano_usd=7000,
                                    tax_bps=500, rounding_nano_usd=100, enforced=REQUIRED_ENFORCEMENT)
        material = DirectReviewMaterials(billing, canonical_sha256(snapshot), workspace, sha('effective workspace'),
                                         sha('token meter'), sha('settlement'), 'global', 2_585_500)
        history = governor.inspect(reader)
        _, quote, _ = material.quote(plan, snapshot, history)
        enrollment = {**launch, 'scope': list(scope.binding()), 'deployment': governor.policy.deployment_id,
                      'revision': 3, 'source_head': '1' * 40, 'source_tree': '2' * 40,
                      'source_sha256': binding.source_sha256, 'readiness_sha256': material.sha256,
                      'governor_policy_sha256': governor.policy.digest, 'trace_sha256': observation['trace_sha256'],
                      'assignment_revision': reader.assignment_revision, 'core_launch_generation': 7,
                      'store_mode': 'NEW_ONLY', 'store_sha256': sha('inert store'),
                      'boot': '00000000-0000-0000-0000-000000000001', 'console_session_sha256': sha('console session'),
                      'account_sha256': sha('enrolled account'), 'policy_sha256': sha('policy'),
                      'loaded_dependency_sha256': sha('dependencies'), 'full_patch_sha256': sha('patch'),
                      'index_sha256': sha('index'), 'core_session': reader.actor_session_id}
        review = ReviewPlan(canonical_json(plan), view['plan_hash'], enrollment['source_head'], enrollment['source_tree'],
                            scope.binding(), enrollment['deployment'], enrollment['revision'], enrollment['source_sha256'],
                            material.sha256, enrollment['policy_sha256'], material.catalog_sha256, quote.digest,
                            digest(readback), quote.reserved_nano_usd,
                            canonical_bytes(_display_details(enrollment, material, quote)).decode('ascii'))
        now_ns = boottime_ns()
        offer = Offer(review, sha('one challenge'), launch['broker_instance'], launch['core_instance'],
                      launch['console_instance'], now_ns - SEC, now_ns + 50 * SEC)
        authentication = {k: enrollment[k] for k in ('boot', 'account_sha256', 'policy_sha256')}
        authentication.update(action=ACTION, choice='GO', authentication='fresh_auth_self', offer_sha256=offer.sha256,
                              challenge=offer.challenge, console_instance=offer.console_instance,
                              session_sha256=enrollment['console_session_sha256'], go_ns=now_ns,
                              authenticated_ns=now_ns)
        data = dict(offer=offer, authentication=authentication, enrollment=enrollment, readback=readback, plan=plan,
                    material=material, snapshot=snapshot, history=history)
        host._selected_adapter = reader_adapter
        host._selected_review = ({'plan': plan}, material)
        endpoint._review = lambda: host._selected_review
        endpoint._authentication = lambda _offer: authentication
        yield dict(data=data, host=host, governor=governor, manager=manager, reader=reader, events=events, secret=secret,
                   connection=connection, script=script, question=question, token=token, view=view, store=store,
                   assignment=assignment, factory=factory)


def arm(graph, *, start=True):
    question, view, host = graph['question'], graph['view'], graph['host']
    call, admission = _prepare_consumption(**graph['data'])
    execution = _DirectExecution(host, host._selected_adapter, graph['data']['offer'], graph['data']['material'], call,
                                 admission, question._protected_direct_session(view['plan']))
    host._execution = execution
    execution._consume()
    graph['events'].append('handoff_ack')
    if start:
        question.loop._start_direct_live(execution, view['run_id'], view['plan_hash'])
    return execution


def wait(graph):
    return graph['question'].loop.wait(graph['view']['run_id'], timeout=5)


def retained(graph):
    return graph['governor'].inspect(graph['reader'])


def test_one_exact_call_with_durable_ack_order(graph):
    governor = graph['governor']
    with ExitStack() as stack:
        manager = graph['question'].loop.manager
        for owner, operation, event in ((governor, 'reserve', 'reserve_ack'),
                                        (manager, '_paid_direct_provider', 'provider_factory'),
                                        (governor, 'dispatch_commit', 'marker_ack'),
                                        (governor, 'settle', 'settle_ack')):
            def wrap(*args, original=getattr(owner, operation), label=event):
                value = original(*args)
                graph['events'].append(label)
                return value
            stack.enter_context(patch.object(owner, operation, side_effect=wrap))
        execution = arm(graph)
        view = wait(graph)
    assert view['execution_status'] == 'COMPLETED', view['error']
    assert view['approval']['source'] == 'PROTECTED_HOST_GO'
    assert graph['events'] == ['handoff_ack', 'reserve_ack', 'credential', 'provider_factory', 'marker_ack', 'tls_factory', 'connect',
                               'POST', 'tls_factory', 'connect', 'original_ack', 'GET', 'settle_ack']
    assert graph['secret'].call_count == 1 and graph['connection'].call_count == 2
    assert graph['script'].calls == [('POST', execution.call.post.body), ('GET', None)]
    assert execution.call.request.trace_id == execution.admission.authorization_sha256
    assert replace(execution.call, authorization_sha256=None).reservation.request_digest != execution.admission.request.request_digest
    receipt, = view['provider_results']
    entry, = retained(graph)['reservations'].values()
    assert receipt['request_id'] == 'gen-synthetic-0' and receipt['reported_model'] == MODEL
    assert receipt['billing'] == 'VERIFIED' and receipt['settlement_sha256'] == entry['evidence_digest']
    assert entry['state'] == 'COMMITTED' and entry['money_nano'] == 2_585_500
    assert retained(graph)['direct_chat_v1']['settlement']['readback']['record_sha256'] == receipt['readback_sha256']
    assert status()['effect_authority'] is False


def test_browser_and_forged_principal_are_denied_before_effect(graph):
    view, question, governor = graph['view'], graph['question'], graph['governor']
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        question.request(graph['token'], 'POST', '/api/cpl/start',
                         {'run_id': view['run_id'], 'plan_hash': view['plan_hash'], 'nonce': ''})
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        require_direct_chat_authority(True, question.loop.manager, 'credential')
    provider = question.loop.manager
    assert provider.strict_status()['configured'] is False
    assert provider.available_models() == ['openrouter/' + MODEL]
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        provider.switch_model('openrouter/other')
    with pytest.raises(PlatformHeld, match='PROTECTED_CORE_HANDOFF_HELD'):
        graph['host']._selected_adapter.accept_handoff(graph['data']['authentication'])
    _, admission = _prepare_consumption(**graph['data'])
    owner = governor.core.local_operator(Capability.OWNER_APPROVAL)
    with pytest.raises(ValueError):
        governor._consume_direct_chat(replace(owner, _seal=b'forged'), admission)
    assert retained(graph) == graph['data']['history']
    graph['secret'].assert_not_called()
    graph['connection'].assert_not_called()


def test_stop_after_handoff_prevents_authorized_trace_and_secret(graph):
    execution = arm(graph, start=False)
    view, governor = graph['view'], graph['governor']
    governor.set_kill(graph['manager'], True)
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_DISPATCH_FENCED'):
        graph['question'].loop._start_direct_live(execution, view['run_id'], view['plan_hash'])
    assert graph['question'].loop.get(view['run_id'])['approval'] is None
    assert retained(graph)['reservations'] == {}
    graph['secret'].assert_not_called()
    graph['connection'].assert_not_called()


def test_commit_without_handoff_ack_never_starts_a_worker(graph, monkeypatch):
    original = DurableTransaction.commit
    failed = Event()

    def commit(transaction):
        original(transaction)
        if transaction.context.purpose is Capability.OWNER_APPROVAL and not failed.is_set():
            failed.set()
            raise OSError('synthetic lost handoff acknowledgment')

    monkeypatch.setattr(DurableTransaction, 'commit', commit)
    from runtime.memory_patch.errors import CommitOutcomeUnknown

    with pytest.raises(CommitOutcomeUnknown):
        arm(graph)
    assert failed.is_set() and retained(graph)['direct_chat_v1']['accepted'] is None
    assert retained(graph)['reservations'] == {} and graph['question'].loop.get(graph['view']['run_id'])['approval'] is None
    graph['secret'].assert_not_called()
    graph['connection'].assert_not_called()


@pytest.mark.parametrize('changed', ('process', 'owner', 'plan', 'quote', 'store', 'epoch', 'state', 'region', 'expired',
                                      'session', 'token-meter', 'cost-ceiling', 'catalog'))
def test_exact_handoff_invalidations_before_secret(graph, changed):
    data = deepcopy(graph['data'])
    if changed in ('process', 'owner', 'store', 'session'):
        key, value = {'process': ('broker_instance', sha('other process')), 'owner': ('account_sha256', sha('other')),
                      'store': ('store_sha256', sha('wrong store')), 'session': ('core_session', sha('other session'))}[changed]
        data['enrollment'][key] = value
    elif changed == 'plan':
        data['plan']['prompt'] += ' changed'
    elif changed == 'quote':
        data['material'] = replace(data['material'], billing=replace(data['material'].billing, request_nano_usd=0))
    elif changed in ('epoch', 'state'):
        data['history'][{'epoch': 'epoch', 'state': 'version'}[changed]] += 1
    elif changed == 'expired':
        billing = data['material'].billing
        data['material'] = replace(data['material'], billing=replace(billing, expires_utc=billing.reviewed_utc))
    elif changed == 'catalog':
        data['snapshot']['paid_question_route']['max_completion_tokens'] = 1
    else:
        key, value = {'region': ('data_region', 'unqualified'), 'token-meter': ('token_meter_sha256', '0' * 64),
                      'cost-ceiling': ('owner_limit_nano_usd', 1)}[changed]
        with pytest.raises((ExactCallError, PlatformHeld)):
            _prepare_consumption(**{**data, 'material': replace(data['material'], **{key: value})})
        graph['secret'].assert_not_called()
        graph['connection'].assert_not_called()
        return
    with pytest.raises((ExactCallError, PlatformHeld)):
        _prepare_consumption(**data)
    graph['secret'].assert_not_called()
    graph['connection'].assert_not_called()


def test_consumed_without_reservation_and_restart_denies_replay(graph):
    execution = arm(graph, start=False)
    initial = retained(graph)
    assert initial['reservations'] == {} and initial['direct_chat_v1']['accepted'] is None
    with pytest.raises(ExactCallError, match='ATTEMPT_CONSUMED'):
        execution._consume()
    governor = graph['governor']
    # End the old graph's transaction access before reopening the same disposable records.
    governor.runner.close()
    core = CoreAdmission(graph['assignment'])
    runner = TransactionRunner(core, DurableFactory(graph['store']))
    try:
        reopened = CoreDualGovernor(core, runner, governor.policy)
        with pytest.raises(GovernorError, match='DIRECT_CHAT_HANDOFF_DENIED'):
            reopened._consume_direct_chat(core.local_operator(Capability.OWNER_APPROVAL), execution.admission)
        assert reopened.inspect(core.local_operator(Capability.READ)) == initial
    finally:
        runner.close()
        core.close()
    graph['secret'].assert_not_called()
    graph['connection'].assert_not_called()


@pytest.mark.parametrize('boundary', ('reserve', 'marker', 'original', 'settle'))
def test_lost_durable_ack_does_not_authorize_next_step(graph, boundary, monkeypatch):
    original = DurableTransaction.commit
    failed = Event()

    def commit(transaction):
        original(transaction)
        events = graph['events']
        keys = {'reserve': 'RESERVED', 'marker': 'DISPATCHED', 'original': 'DISPATCHED', 'settle': 'COMMITTED'}
        for item in transaction.snapshot.values():
            state = item.payload.get('outcome', {}).get('state', {})
            reservations = state.get('reservations', {})
            row = state.get('direct_chat_v1')
            if (not failed.is_set() and state.get('version') == graph['data']['history']['version'] +
                    {'reserve': 2, 'marker': 3, 'original': 4, 'settle': 5}[boundary]
                    and row and any(entry['state'] == keys[boundary] for entry in reservations.values())):
                assert transaction.context.purpose is Capability.COMMIT and 'handoff_ack' in events
                failed.set()
                raise OSError('synthetic lost commit acknowledgment')

    monkeypatch.setattr(DurableTransaction, 'commit', commit)
    arm(graph)
    result = wait(graph)
    assert failed.is_set() and result['execution_status'] == 'FAILED' and result['final_answer'] is None
    expected = {'reserve': [], 'marker': [], 'original': ['POST'], 'settle': ['POST', 'GET']}[boundary]
    assert [method for method, _ in graph['script'].calls] == expected
    assert graph['secret'].call_count == int(boundary != 'reserve')
    history = retained(graph)
    reservation, = history['reservations'].values()
    assert reservation['state'] == {'reserve': 'RELEASED', 'marker': 'UNKNOWN', 'original': 'UNKNOWN', 'settle': 'COMMITTED'}[boundary]
    assert history['exposure']['global']['money_nano'] == (0 if boundary == 'reserve' else 2_585_500)
    if boundary == 'original':
        assert history['direct_chat_v1']['accepted']['generation_id'] == 'gen-synthetic-0'


@pytest.mark.parametrize('boundary', ('before_marker', 'before_post', 'after_post'))
def test_stop_interleavings_preserve_no_send_or_unknown(graph, boundary):
    entered, continue_worker = Event(), Event()

    def pause():
        entered.set()
        assert continue_worker.wait(3)

    if boundary == 'before_marker':
        # Stop between secret lookup and the dispatch transaction.
        original = graph['question'].loop.manager._paid_direct_key
        def get_key(execution):
            key = original(execution)
            pause()
            return key
        patch_point = patch.object(graph['question'].loop.manager, '_paid_direct_key', side_effect=get_key)
    else:
        patch_point = ExitStack()
        if boundary == 'before_post':
            graph['script'].before_connect = pause
        else:
            graph['script'].before_response = pause
    with patch_point:
        try:
            arm(graph)
            assert entered.wait(3)
            graph['governor'].set_kill(graph['manager'], True)
            graph['question'].loop.cancel(graph['view']['run_id'])
        finally:
            continue_worker.set()
        result = wait(graph)
    assert result['execution_status'] == 'CANCELLED' and result['final_answer'] is None
    assert [method for method, _ in graph['script'].calls] == (['POST'] if boundary == 'after_post' else [])
    entry, = retained(graph)['reservations'].values()
    assert entry['state'] == ('RELEASED' if boundary == 'before_marker' else 'UNKNOWN')
    assert graph['secret'].call_count == 1
    assert graph['connection'].call_count == int(boundary != 'before_marker')


@pytest.mark.parametrize('fault', ('model', 'provider', 'wrong-id', 'workspace', 'cost', 'malformed', 'duplicate-length',
                                    'redirect', 'short'))
def test_ambiguous_provider_or_wire_reply_stays_held(graph, fault):
    script = graph['script']
    if fault in ('model', 'provider'):
        script.responses['POST'][fault] = 'substitute'
    elif fault in ('duplicate-length', 'redirect', 'short'):
        script.framing = fault
    elif fault == 'malformed':
        del script.responses['GET']['data']['total_cost']
    else:
        key, value = {'wrong-id': ('id', 'gen-other'), 'workspace': ('workspace_id', 'other'),
                      'cost': ('total_cost', 1)}[fault]
        script.responses['GET']['data'][key] = value
    arm(graph)
    view = wait(graph)
    assert view['execution_status'] == 'FAILED' and view['provider_results'] == []
    assert view['live_provider_status'] == 'HELD_ORIGINAL_PROVIDER_OUTCOME' and view['final_answer'] is None
    history = retained(graph)
    entry, = history['reservations'].values()
    assert entry['state'] == 'UNKNOWN' and history['exposure']['global']['money_nano'] == entry['money_nano']
    expected = ['POST', 'GET'] if fault in ('wrong-id', 'workspace', 'cost', 'malformed') else ['POST']
    assert [method for method, _ in script.calls] == expected


def test_guarded_generation_id_cannot_be_replaced_or_acknowledged_twice(graph):
    graph['script'].responses['GET']['data']['id'] = 'gen-wrong'
    execution = arm(graph)
    wait(graph)
    governor = graph['governor']
    for generation_id in ('gen-synthetic-0', 'gen-duplicate'):
        with pytest.raises(GovernorError, match='DIRECT_CHAT_HANDOFF_DENIED'):
            governor._retain_direct_generation(execution.writer, execution.admission, generation_id, sha('reply'))
    assert retained(graph)['direct_chat_v1']['accepted']['generation_id'] == 'gen-synthetic-0'
