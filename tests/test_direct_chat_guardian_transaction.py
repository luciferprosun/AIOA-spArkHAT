"""Offline Core handoff through real Guardian, with scripted OS and HTTPS edges."""

from collections import deque
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from critical_loop.paid_budget import PaidBillingReview, PaidChatBinding, REQUIRED_ENFORCEMENT
from critical_loop.review import canonical_json, canonical_sha256
from providers.exact import ExactCallError
from runtime.core_admission import Capability, CoreAdmission, DeploymentStoreBinding, DeploymentStoreMode, LocalOwnerAssignment, OwnerScope
from runtime.host_authority_platform import PlatformHeld, status
from runtime.host_authority_platform import supervisor
from runtime.host_authority_platform.console import ACTION
from runtime.host_authority_platform.core import CoreReadAdapter, require_direct_chat_authority
from runtime.host_authority_platform.direct import DirectReviewMaterials, _prepare_consumption
from runtime.host_authority_platform.linux import FileIdentity, PeerCredentials, ProcessPin, boottime_ns
from runtime.host_authority_platform.review import Offer, ReviewPlan, SEC
from runtime.host_authority_platform.transport import PacketChannel
from runtime.host_authority_platform.wire import canonical_bytes, decode_packet, digest, encode_packet
from runtime.memory_patch.audit import domain_chain
from runtime.memory_patch.errors import ErrorCode, MemoryPatchError
from runtime.memory_patch.persistence._guardian_store import GuardianSQLite
from runtime.memory_patch.persistence.ports import LocalCoreRecordFactory, LocalCoreTransaction, RecordKind, TransactionContext
from runtime.mission.direct_chat import DirectChatTurn
from runtime.mission.governor import GovernorError, GovernorPolicy, Limits
from runtime.mission.model_entrypoint import ModelEntrypoint, release_identity
from runtime.mission.question import QuestionMission
from runtime.red_hat.native_stop_gate import NativeStopCasGate
from test_direct_chat import CATALOG_ROUTE, MODEL, propose
from test_direct_chat_live_transaction import _LoopbackScript, sha


BOOT = '00000000-0000-0000-0000-000000000001'
STORE_GENERATION = 23


class ScriptedFrames:
    def __init__(self):
        self.pending = deque()
        self.sent = []

    def offer(self, kind, value):
        self.pending.append(encode_packet(kind, value))

    def transfer(self, _deadline, packet=None, *, fence=False):
        assert not fence
        if packet is None:
            return decode_packet(self.pending.popleft(), self.channel._allowed(self.channel.roles[::-1]))
        self.sent.append(decode_packet(packet, {'core-readback', 'handoff-receipt'}))


def _process_pin(pid):
    file = FileIdentity(1, pid)
    return ProcessPin(PeerCredentials(pid, os.getuid(), os.getgid()), BOOT, 100 + pid, 7,
                      (file,) * 3, file, sha('fixture image'), 'fixture', '/fixture')


def _review_material(graph, snapshot, now, credential_sha256):
    plan = graph.view['plan']
    turn = DirectChatTurn.from_plan(plan)
    binding = PaidChatBinding(source_sha256=graph.endpoint._enrollment['source_sha256'], session_sha256=turn.session_sha256,
                              plan_sha256=graph.view['plan_hash'], credential_sha256=credential_sha256)
    billing = PaidBillingReview(binding=binding, route_sha256=turn.binding.route_sha256,
                                owner_evidence_sha256=sha('owner'), budget_evidence_sha256=sha('billing'),
                                reviewed_utc=now.isoformat(), expires_utc=(now + timedelta(minutes=5)).isoformat(),
                                budget_expires_utc=(now + timedelta(hours=1)).isoformat(),
                                available_nano_usd=5_000_000, request_nano_usd=10000, extra_nano_usd=7000,
                                tax_bps=500, rounding_nano_usd=100, enforced=REQUIRED_ENFORCEMENT)
    material = DirectReviewMaterials(billing, canonical_sha256(snapshot), 'fixture-workspace', sha('workspace'),
                                     sha('meter'), sha('settlement'), 'global', 2_585_500)
    evidence = {name: {'observed': facts, 'independent_evidence_sha256': sha(name)}
                for name, facts in supervisor._evidence_facts(material).items()}
    graph.root_records.update({supervisor._RUN / name: record for name, record in evidence.items()})
    billing = replace(billing, owner_evidence_sha256=digest(evidence['owner-readiness.json']),
                      budget_evidence_sha256=digest(evidence['billing-evidence.json']))
    return replace(material, billing=billing, effective_workspace_sha256=digest(evidence['effective-workspace.json']),
                   token_meter_sha256=digest(evidence['token-meter.json']),
                   settlement_contract_sha256=digest(evidence['settlement-contract.json']))


def _readback_and_offer(graph, snapshot, now, credential_sha256):
    host, endpoint = graph.host, graph.endpoint
    plan, plan_hash = graph.view['plan'], graph.view['plan_hash']
    reader = graph.reader
    expires_ns = boottime_ns() + 40 * SEC
    query = {'read_challenge': sha('read'), 'run_id': plan['run_id'], 'plan_sha256': plan_hash,
             'core_session': reader.actor_session_id, 'core_instance': graph.channel.local_pin.instance_sha256,
             'broker_instance': graph.channel.peer_pin.instance_sha256, 'expires_ns': boottime_ns() + 4 * SEC}
    graph.adapter = CoreReadAdapter(graph.question, graph.governor, reader, plan['run_id'], plan_hash)
    graph.adapter._protected_host = host
    host._selected_adapter = graph.adapter
    graph.frames.offer('read-request', query)
    graph.adapter._readback = readback = graph.adapter.serve_read(graph.channel, expires_ns)
    assert graph.frames.sent == [('core-readback', readback)]
    material = _review_material(graph, snapshot, now, credential_sha256)
    history = _state(graph)
    record = {'plan': plan, 'materials': asdict(material), 'trace_sha256': readback['observation']['trace_sha256'],
              'core_session': reader.actor_session_id, 'expires_ns': expires_ns, 'readback_history': history}
    graph.root_records[supervisor._RUN / 'review.json'] = record
    host._selected_review = endpoint._review()
    store = host._check_store()
    enrollment = supervisor._decision_enrollment(endpoint, record, material, readback['observation'], store)
    _, quote, _ = material.quote(plan, snapshot, history)
    review = ReviewPlan(canonical_json(plan), plan_hash, enrollment['source_head'], enrollment['source_tree'],
                        graph.question.scope.binding(), enrollment['deployment'], enrollment['revision'],
                        enrollment['source_sha256'], material.sha256, enrollment['policy_sha256'],
                        material.catalog_sha256, quote.digest, digest(readback), quote.reserved_nano_usd,
                        canonical_bytes(supervisor._display_details(enrollment, material, quote)).decode('ascii'))
    go_ns = boottime_ns()
    offer = Offer(review, sha('one challenge'), enrollment['broker_instance'], enrollment['core_instance'],
                  enrollment['console_instance'], go_ns - SEC, expires_ns - SEC)
    authentication = {k: enrollment[k] for k in ('boot', 'account_sha256', 'policy_sha256')}
    authentication.update(action=ACTION, choice='GO', authentication='fresh_auth_self', offer_sha256=offer.sha256,
                          challenge=offer.challenge, console_instance=offer.console_instance,
                          session_sha256=enrollment['console_session_sha256'], go_ns=go_ns, authenticated_ns=go_ns)
    graph.root_records[supervisor._RUN / 'auth-result.json'] = authentication
    graph.decision = dict(offer=offer, authentication=authentication, enrollment=enrollment, readback=readback,
                          plan=plan, material=material, snapshot=snapshot, history=history)


@pytest.fixture
def protected(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc)
    snapshot = {'status': 'CATALOG_AVAILABLE', 'retrieved_at': now.isoformat(), 'paid_question_route': deepcopy(CATALOG_ROUTE),
                'models': [{'id': MODEL, 'kind': 'EXACT', 'proposal_selectable': True, 'price_class': 'PAID',
                            'context_length': 65536, 'input_modalities': ['text'], 'output_modalities': ['text']}]}
    store = tmp_path / 'guardian'
    store.mkdir(mode=0o700)
    info = store.stat()
    scope = OwnerScope('local', 'fixture-owner', 'question', 'fixture-slot')
    deployment = DeploymentStoreBinding(scope, 'direct-chat-fixture', f'{STORE_GENERATION:032x}', str(store),
                                        (info.st_dev, info.st_ino), DeploymentStoreMode.NEW_ONLY)
    assignment = LocalOwnerAssignment(scope, frozenset(Capability), frozenset({'research'}),
                                      frozenset({MODEL, 'openrouter/' + MODEL}), operator_approved=True,
                                      revision=3, deployment_store=deployment)
    limit = Limits(5_000_000, 10)
    policy = GovernorPolicy(scope, deployment.deployment, limit, limit, limit)
    core = CoreAdmission(assignment)
    untouched = Mock(side_effect=AssertionError('unexpected OS or provider access'))
    monkeypatch.setattr('socket.socket', untouched)
    monkeypatch.setattr('socket.getaddrinfo', untouched)
    release_identity.cache_clear()  # A previous test must not hide an unexpected git child.
    monkeypatch.setattr('subprocess.Popen', untouched)
    monkeypatch.setattr('providers.config.read_openrouter_api_key', untouched)
    tls = Mock(return_value=object())
    monkeypatch.setattr('providers.exact.ssl.create_default_context', tls)
    with ExitStack() as stack:
        gate = NativeStopCasGate(str(tmp_path))
        stack.callback(gate.close)
        stack.callback(core.close)
        governor = stack.enter_context(supervisor._compose_direct_chat_guardian(core, policy, gate))
        runner, manager, reader = governor.runner, core.local_operator(Capability.MANAGE), core.local_operator(Capability.READ)
        assert governor.start_epoch(manager) == 1
        factory = runner._factory
        assert type(factory) is LocalCoreRecordFactory and type(factory._guardian_store) is GuardianSQLite
        metadata = {}
        for name, path in (('directory', store), ('records', factory.path), ('provisioning', store / '.guardian-provisioned')):
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            fd_info = os.fstat(fd)
            metadata[name] = {'fd': fd, 'identity': asdict(FileIdentity.from_stat(fd_info)), 'owner_uid': fd_info.st_uid}
        expires_ns = boottime_ns() + 60 * SEC
        core_pin, broker_pin = _process_pin(51), _process_pin(52)
        frames = ScriptedFrames()
        channel = PacketChannel(SimpleNamespace(local_role='core', peer_role='broker', expires_ns=expires_ns),
                                Mock(), SimpleNamespace(pin=core_pin), SimpleNamespace(pin=broker_pin), ())
        frames.channel = channel
        monkeypatch.setattr(channel, '_transfer', frames.transfer)
        stack.callback(channel.stop)
        enrollment = {name: sha(name) for name in supervisor._QUALIFICATION}
        enrollment.update(scope=list(scope.binding()), deployment=policy.deployment_id, revision=2,
                          source_head='1' * 40, source_tree='2' * 40, source_sha256=sha('fixture source'),
                          full_patch_sha256=sha('fixture patch'), index_sha256=sha('fixture index'),
                          governor_policy_sha256=policy.digest, assignment_revision=assignment.revision,
                          catalog_sha256=canonical_sha256(snapshot))
        launch = {'boot': BOOT, 'expires_ns': expires_ns, 'instances': {'core': core_pin.instance_sha256,
                  'broker': broker_pin.instance_sha256, 'console': sha('inert console')}, 'stores': {'core': {
                      'bindings': {'store_mode': 'NEW_ONLY', 'generation': STORE_GENERATION, 'deployment': policy.deployment_id,
                                   'scope': enrollment['scope'], 'format': deployment.format_version}, 'metadata': metadata}}}
        endpoint = object.__new__(supervisor._SupervisorEndpoint)
        endpoint._role, endpoint._enrollment, endpoint._launch, endpoint._channels = 'core', enrollment, launch, {'broker': channel}
        channel._supervisor = endpoint
        # Only the OS observations and packet I/O are scripted. Store pinning,
        # packet encoding, READ, authentication correlation and consumption use source.
        monkeypatch.setattr(endpoint, '_require_current', Mock())
        root_records = {supervisor._ETC / 'catalog.json': snapshot}
        monkeypatch.setattr(supervisor, '_root_json',
                            lambda path, limit=0: json.loads(canonical_bytes(root_records[path])))
        host = supervisor._CoreHostBinding(endpoint, governor)
        operator = tmp_path / 'operator.env'
        operator.write_text('AIOA_QUESTION_TOKEN=' + '1' * 64 + '\n')
        operator.chmod(0o600)
        question = QuestionMission(tmp_path, protected_direct=host)
        stack.callback(question.close)
        token = question.create_session()['token']
        view = propose((question, token, snapshot, None), 'Say hello in one sentence.', scope='LIVE')['direct_chat']
        graph = SimpleNamespace(assignment=assignment, policy=policy, core=core, manager=manager, reader=reader,
                                governor=governor, gate=gate, runner=runner, factory=factory, endpoint=endpoint,
                                host=host, channel=channel, frames=frames, root_records=root_records, stack=stack,
                                question=question, token=token, view=view, temp=tmp_path, tls=tls)
        # The dummy byte string is generated in-process, with no credential file or resolver.
        key = b'sk-or-v1-' + b'8' * 64
        graph.supplier = Mock(return_value=key)
        monkeypatch.setattr(host, '_read_credential', graph.supplier)
        graph.script = _LoopbackScript(lambda: _state(graph), [], key)
        monkeypatch.setattr('providers.exact.http.client.HTTPSConnection', graph.script.connection)
        _readback_and_offer(graph, snapshot, now, hashlib.sha256(key).hexdigest())
        yield graph
    untouched.assert_not_called()


def _state(graph):
    return graph.governor.inspect(graph.reader)


def _handoff(graph):
    decision = graph.decision
    offer = decision['offer']
    graph.frames.offer('handoff', {'offer': decode_packet(offer.packet, {'offer'})[1],
                                   'authentication_sha256': digest(decision['authentication']),
                                   'store_sha256': decision['enrollment']['store_sha256']})
    return graph.adapter.accept_handoff()


def _wait(graph):
    return graph.question.loop.wait(graph.view['run_id'], timeout=5)


def _assert_bundles(runner, reader, expected):
    def read(tx):
        chain = domain_chain(tx)
        operations, audit, outbox = (tx.scan(kind, limit=1024) for kind in (RecordKind.OPERATION, RecordKind.AUDIT, RecordKind.OUTBOX))
        assert len(chain) == len(operations) == len(audit) == len(outbox) == expected
        assert not tx.scan(RecordKind.APPROVAL, limit=1024)
        for op in operations:
            event = tx.get(RecordKind.AUDIT, 'governor-' + op.record_id)
            proof = tx.get(RecordKind.OUTBOX, 'governor-outbox-' + op.record_id)
            assert (op.revision, event.revision, proof.revision) == (1, 1, 1)
            assert proof.payload['event_digest'] == event.payload['event_hash']
    runner.run(TransactionContext(reader, Capability.READ), read)


def _restart(graph, expected):
    original = graph.factory._identity
    graph.stack.close()
    deployment = replace(graph.assignment.deployment_store, mode=DeploymentStoreMode.EXISTING_ONLY)
    core = CoreAdmission(replace(graph.assignment, deployment_store=deployment))
    gate = NativeStopCasGate(str(graph.temp))
    try:
        with supervisor._compose_direct_chat_guardian(core, graph.policy, gate) as governor:
            reader = core.local_operator(Capability.READ)
            factory = governor.runner._factory
            assert factory._identity == original
            retained = governor.inspect(reader)
            _assert_bundles(governor.runner, reader, retained['version'])
            assert retained == expected
            with pytest.raises(PlatformHeld, match='DIRECT_CHAT_GUARDIAN_STORE_CHANGED'):
                supervisor._CoreHostBinding(graph.endpoint, governor)
            return retained
    finally:
        core.close()
        gate.close()


def test_one_turn_and_original_id_survive_existing_only_restart(protected):
    graph = protected
    guardian = graph.factory._guardian_binding
    assert guardian.route is None and guardian.governor is graph.governor
    assert graph.question.core is graph.question.runtime._memory_patch_admission is graph.core
    assert guardian.ledger.core is graph.core and guardian.ledger.runner is graph.runner
    assert graph.runner.execution_gate is graph.core.execution_gate is graph.gate
    assert guardian.connection is graph.factory.db and guardian.store is graph.factory._guardian_store

    def at_credential(execution):
        assert not graph.script.calls and [kind for kind, _ in graph.frames.sent] == ['core-readback', 'handoff-receipt']
        current = _state(graph)
        entry, = current['reservations'].values()
        assert current['version'] == 3 and execution._marker is None and entry['state'] == 'RESERVED'
        return graph.script.key

    def before_response():
        assert graph.question.loop.get(graph.view['run_id'])['final_answer'] is None
        entry, = _state(graph)['reservations'].values()
        assert entry['state'] == 'DISPATCHED' and graph.host._execution._marker == entry

    graph.supplier.side_effect = at_credential
    graph.script.before_response = before_response
    receipt = _handoff(graph)
    reply = _wait(graph)
    assert receipt['state'] == 'CONSUMED' and receipt['effect_authority'] is False
    assert reply['execution_status'] == 'COMPLETED', reply['error']
    assert reply['generation_requests'] == 1 and reply['final_answer']
    execution = graph.host._execution
    assert execution._owner.actor_session_id == graph.reader.actor_session_id == execution.writer.actor_session_id
    assert receipt['authorization_sha256'] == execution.call.request.trace_id
    invocation, = reply['invocations']
    assert invocation['release_identity'] == execution.offer.plan.source_head == '1' * 40
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HANDOFF_BINDING_CHANGED'):
        ModelEntrypoint.wire(execution.call.exact, execution.call.post.body, direct_execution=object())
    assert graph.script.calls == [('POST', execution.call.post.body), ('GET', None)]
    assert graph.tls.call_count == 2 and all(call.kwargs == {'cafile': '/etc/ssl/certs/ca-certificates.crt'}
                                              for call in graph.tls.call_args_list)
    graph.supplier.assert_called_once_with(execution)
    terminal = _state(graph)
    entry, = terminal['reservations'].values()
    assert entry['state'] == 'COMMITTED' and entry['money_nano'] == 2_585_500 and terminal['version'] == 6
    retained = terminal['direct_chat_v1']
    result, = reply['provider_results']
    assert retained['accepted']['generation_id'] == retained['settlement']['generation_id'] == result['request_id']
    assert retained['settlement']['readback']['record_sha256'] == result['readback_sha256']
    assert entry['evidence_digest'] == result['settlement_sha256']
    assert status()['effect_authority'] is False
    with pytest.raises(PlatformHeld, match='PROTECTED_CORE_HANDOFF_HELD'):
        graph.adapter.accept_handoff()
    with pytest.raises(GovernorError, match='DIRECT_CHAT_HANDOFF_DENIED'):
        graph.governor._consume_direct_chat(execution._owner, execution.admission)
    with pytest.raises(GovernorError, match='DIRECT_CHAT_HANDOFF_DENIED'):
        graph.governor.dispatch_commit(execution.writer, execution.admission.request.request_id, execution.admission.epoch)
    assert _restart(graph, terminal)['direct_chat_v1']['accepted']['generation_id'] == 'gen-synthetic-0'
    assert len(graph.script.calls) == 2


def test_unbound_browser_and_producers_deny_before_provider(protected):
    graph = protected
    governor = graph.governor
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        graph.question.request(graph.token, 'POST', '/api/cpl/start',
                               {'run_id': graph.view['run_id'], 'plan_hash': graph.view['plan_hash'], 'nonce': 'forged'})
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        require_direct_chat_authority(graph.decision['authentication'], graph.question.loop.manager, 'credential')
    _, admission = _prepare_consumption(**graph.decision)
    owner = graph.core.local_operator(Capability.OWNER_APPROVAL)
    writer = graph.core.local_operator(Capability.COMMIT)
    with pytest.raises(GovernorError, match='DIRECT_CHAT_HANDOFF_DENIED'):
        governor._consume_direct_chat(owner, admission)
    with pytest.raises(GovernorError, match='DIRECT_CHAT_HANDOFF_DENIED'):
        governor._retain_direct_generation(writer, admission, 'gen-synthetic-0', sha('inert reply'))
    def wrong_callback(state):
        state['kill'] = True
        return None, True
    with pytest.raises(MemoryPatchError):
        governor._change(writer, Capability.COMMIT, wrong_callback)
    assert _state(graph) == graph.decision['history']
    graph.supplier.assert_not_called()
    assert not graph.script.calls


def test_original_consume_callback_cannot_be_substituted(protected, monkeypatch):
    graph = protected
    original = graph.governor._change

    def substitute(principal, purpose, callback, **kwargs):
        def unexpected(state):
            return callback(state)
        return original(principal, purpose, unexpected, **kwargs)

    monkeypatch.setattr(graph.governor, '_change', substitute)
    with pytest.raises(PlatformHeld, match='PROTECTED_CORE_HANDOFF_HELD'):
        _handoff(graph)
    assert _state(graph) == graph.decision['history']
    graph.supplier.assert_not_called()
    assert not graph.script.calls


@pytest.mark.parametrize('changed', ('plan', 'model', 'quote', 'epoch', 'store-generation', 'launch-generation', 'boot'))
def test_changed_handoff_is_held_before_consumption(protected, changed):
    graph = protected
    if changed in ('plan', 'model'):
        plan = graph.root_records[supervisor._RUN / 'review.json']['plan'] = deepcopy(graph.view['plan'])
        if changed == 'plan':
            plan['expected_generation_requests'] = 2
        else:
            plan['models'][0] = 'other/model'
    elif changed == 'quote':
        old = graph.decision['offer']
        offer = graph.decision['offer'] = replace(old, plan=replace(old.plan, quote_sha256=sha('changed cost')))
        graph.decision['authentication']['offer_sha256'] = offer.sha256
    elif changed == 'epoch':
        graph.governor.start_epoch(graph.manager)
    elif changed == 'store-generation':
        graph.endpoint._launch['stores']['core']['bindings']['generation'] += 1
    elif changed == 'launch-generation':
        graph.channel._local.pin = replace(graph.channel.local_pin, launch_generation=8)
    else:
        graph.endpoint._launch['boot'] = '00000000-0000-0000-0000-000000000002'
    with pytest.raises(PlatformHeld):
        _handoff(graph)
    assert 'direct_chat_v1' not in _state(graph)
    graph.supplier.assert_not_called()
    assert not graph.script.calls


@pytest.mark.parametrize('fault', ('rollback', 'consume-ack', 'marker-ack', 'original-ack', 'settlement-ack'))
def test_rollback_and_lost_ack_reopen_held_without_redispatch(protected, monkeypatch, fault):
    graph = protected
    if fault == 'rollback':
        original = GuardianSQLite.write

        def write(store, adapter, record, **kwargs):
            if adapter._guardian.request.action == '_consume_direct_chat' and record.kind is RecordKind.OUTBOX:
                raise MemoryPatchError(ErrorCode.TRANSACTION_FAILED)
            return original(store, adapter, record, **kwargs)

        monkeypatch.setattr(GuardianSQLite, 'write', write)
    else:
        original = LocalCoreTransaction.commit
        action = {'consume-ack': '_consume_direct_chat', 'marker-ack': 'dispatch_commit',
                  'original-ack': '_retain_direct_generation', 'settlement-ack': 'settle'}[fault]

        def commit(tx):
            request = tx._guardian.request
            original(tx)
            if request is not None and request.action == action:
                raise OSError('fixture lost commit acknowledgment')

        monkeypatch.setattr(LocalCoreTransaction, 'commit', commit)
    if fault in ('rollback', 'consume-ack'):
        with pytest.raises(PlatformHeld, match='PROTECTED_CORE_HANDOFF_HELD'):
            _handoff(graph)
        assert graph.question.loop.get(graph.view['run_id'])['approval'] is None
        graph.supplier.assert_not_called()
    else:
        _handoff(graph)
        assert _wait(graph)['final_answer'] is None
    state = _state(graph)
    expected = {'rollback': (1, None, []), 'consume-ack': (2, None, []), 'marker-ack': (5, 'UNKNOWN', []),
                'original-ack': (6, 'UNKNOWN', ['POST']), 'settlement-ack': (6, 'COMMITTED', ['POST', 'GET'])}
    version, outcome, requests = expected[fault]
    assert state['version'] == version
    assert ('direct_chat_v1' in state) == (fault != 'rollback')
    if outcome:
        entry, = state['reservations'].values()
        assert entry['state'] == outcome
        assert state['exposure']['global']['money_nano'] == entry['money_nano']
    if fault in ('original-ack', 'settlement-ack'):
        assert state['direct_chat_v1']['accepted']['generation_id'] == 'gen-synthetic-0'
    _restart(graph, state)
    assert [method for method, _ in graph.script.calls] == requests


@pytest.mark.parametrize('boundary', ('before-marker', 'before-send', 'post-in-flight'))
def test_stop_races_are_ordered_and_never_replay(protected, monkeypatch, boundary):
    graph = protected
    entered, release = Barrier(2, timeout=4), Barrier(2, timeout=4)

    def pause():
        entered.wait()
        release.wait()

    if boundary == 'before-marker':
        manager = graph.question.loop.manager
        original = manager._paid_direct_provider

        def provider(execution):
            result = original(execution)
            pause()
            return result

        monkeypatch.setattr(manager, '_paid_direct_provider', provider)
    elif boundary == 'before-send':
        graph.script.before_connect = pause
    else:
        graph.script.before_response = pause
    _handoff(graph)
    entered.wait()
    try:
        assert _state(graph)['version'] == (3 if boundary == 'before-marker' else 4)
        graph.governor.set_kill(graph.manager, True)
    finally:
        release.wait()
    assert _wait(graph)['final_answer'] is None
    state = _state(graph)
    entry, = state['reservations'].values()
    assert entry['state'] == ('RELEASED' if boundary == 'before-marker' else 'UNKNOWN')
    accepted = state['direct_chat_v1']['accepted']
    assert (accepted is not None) == (boundary == 'post-in-flight')
    assert [method for method, _ in graph.script.calls] == (['POST'] if boundary == 'post-in-flight' else [])
    _restart(graph, state)


@pytest.mark.parametrize('substitution', ('wal', 'inode', 'provisioning'))
def test_guarded_handoff_denies_physical_substitution(protected, substitution):
    graph = protected
    records = graph.factory.path
    if substitution == 'wal':
        records.with_name(records.name + '-wal').touch(mode=0o600)
    else:
        path = records if substitution == 'inode' else records.parent / '.guardian-provisioned'
        old = path.with_suffix('.retained')
        path.rename(old)
        path.write_bytes(old.read_bytes())
        path.chmod(old.stat().st_mode & 0o777)
    with pytest.raises(PlatformHeld):
        _handoff(graph)
    graph.supplier.assert_not_called()
    assert not graph.script.calls
