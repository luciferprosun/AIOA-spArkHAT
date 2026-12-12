"""The direct paid wire contract uses the existing reservation and review seams."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import time
from unittest.mock import Mock, patch

import pytest
import test_paid_openrouter_port

from critical_loop import paid_budget
from critical_loop.policy import DIRECT_CHAT_STAGE
from critical_loop.review import canonical_json, canonical_sha256
from nv03_support import DurableFactory
from providers.exact import CancellationToken, ExactCallError, generate_http_exact
from providers.messages import ChatMessage
from providers.config import ProviderManager
from runtime.core_admission import Capability, CoreAdmission, LocalOwnerAssignment
from runtime.host_authority_platform import PlatformHeld, core, review
from runtime.memory_patch.persistence.ports import TransactionRunner
from runtime.mission.direct_chat import DirectChatTurn
from runtime.mission.governor import CoreDualGovernor, GovernorPolicy, Limits
from test_direct_chat import MODEL, owner, propose


@pytest.fixture
def candidate(owner, tmp_path):
    question, _, catalog, _ = owner
    plan = propose(owner, 'Plain chat exact paid reservation proposal.', scope='LIVE')['direct_chat']['plan']
    turn = DirectChatTurn.from_plan(plan)
    route = {**catalog['paid_question_route'], 'retrieved_at': catalog['retrieved_at']}
    binding = paid_budget.PaidChatBinding(
        source_sha256='1' * 64, session_sha256=turn.session_sha256, plan_sha256=canonical_sha256(plan),
        credential_sha256='2' * 64,
    )
    now = datetime.now(timezone.utc)
    terms = paid_budget.PaidBillingReview(
        binding=binding, route_sha256=turn.binding.route_sha256, owner_evidence_sha256='3' * 64,
        budget_evidence_sha256='4' * 64, reviewed_utc=now.isoformat(),
        expires_utc=(now + timedelta(minutes=5)).isoformat(),
        budget_expires_utc=(now + timedelta(hours=1)).isoformat(),
        available_nano_usd=5_000_000, request_nano_usd=10_000, extra_nano_usd=7_000,
        tax_bps=500, rounding_nano_usd=100, enforced=paid_budget.REQUIRED_ENFORCEMENT,
    )
    # Disposable governor for the codec contract. The private UI Core never gets these permissions.
    admission = CoreAdmission(LocalOwnerAssignment(question.scope, frozenset(Capability),
                                                    frozenset({'test-only'}), frozenset({MODEL}),
                                                    operator_approved=True))
    limit = Limits(5_000_000, 10)
    policy = GovernorPolicy(question.scope, 'offline-test-sink', limit, limit, limit)
    factory = DurableFactory(tmp_path / 'direct-inert-governor.json')
    runner = TransactionRunner(admission, factory)
    governor = CoreDualGovernor(admission, runner, policy)
    governor.start_epoch(admission.local_operator(Capability.MANAGE))
    reader = admission.local_operator(Capability.READ)
    args = {'plan': plan, 'route': route, 'review': terms, 'binding': binding,
            'history': governor.inspect(reader), 'now': now}
    try:
        yield args, turn.request(), governor, admission
    finally:
        runner.close()
        admission.close()


def test_one_exact_paid_post_and_original_id_settlement(candidate):
    args, exact, governor, admission = candidate
    quote = paid_budget.quote_paid_turn(**args)
    assert quote.sequence == (DIRECT_CHAT_STAGE,)
    assert quote.request_nano_usd_by_stage == (2_585_500,)
    call = paid_budget.prepare_paid_stage(quote, DIRECT_CHAT_STAGE, exact.messages, **args)
    assert call.exact == exact and exact.transport_scope == 'LIVE'
    assert call.post.method == 'POST' and call.post.url == args['plan']['endpoint']
    assert call.post.timeout_seconds == 20 and call.post.max_response_bytes == 65536
    body = json.loads(call.post.body)
    assert body['model'] == MODEL
    assert [row['role'] for row in body['messages']] == ['system', 'user']
    assert body['provider'] == {
        'only': ['alibaba'], 'allow_fallbacks': False, 'require_parameters': True,
        'max_price': {'prompt': '0.06', 'completion': '0.36', 'request': '0.00001'},
    }
    assert set(body) == {'model', 'messages', 'temperature', 'stream', 'n', 'max_tokens', 'provider'}
    assert (body['max_tokens'], body['n'], body['stream']) == (512, 1, False)
    writer = admission.local_operator(Capability.COMMIT)
    governor.reserve(writer, call.reservation, quote.epoch)
    marker = governor.dispatch_commit(writer, call.reservation.request_id, quote.epoch)
    assert marker['dispatch_now'] is True
    record = marker['reservation']
    cancel, deadline = CancellationToken(), time.monotonic() + 30
    raw_completion, raw_generation = test_paid_openrouter_port.PaidOpenRouterPortTests.replies(reasoning=4)
    completion = call.decode_completion(record, json.dumps(raw_completion).encode(), cancel, deadline)
    lookup = call.readback(completion)
    assert lookup.method == 'GET' and lookup.url.endswith('/generation?id=' + completion.generation_id)
    assert (lookup.timeout_seconds, lookup.max_response_bytes) == (8, 16384)
    settled = call.verify_settlement(record, completion, json.dumps({'data': raw_generation}).encode(), cancel, deadline)
    assert (settled.cost_usd, settled.reasoning_tokens) == ('0.000005', 4)
    governor.settle(writer, call.reservation.request_id, quote.epoch, settled.digest)
    retained = governor.inspect(admission.local_operator(Capability.READ))
    assert retained['reservations'][call.reservation.request_id]['state'] == 'COMMITTED'
    assert retained['exposure']['global']['money_nano'] == call.reservation.money_nano
    assert governor.dispatch_commit(writer, call.reservation.request_id, quote.epoch)['dispatch_now'] is False
    with pytest.raises(ExactCallError, match='PAID_PLAN_BINDING_CHANGED'):
        paid_budget.prepare_paid_stage(quote, DIRECT_CHAT_STAGE, exact.messages, prior=(settled,),
                                       **{**args, 'history': retained})
    raw_generation['native_tokens_reasoning'] = 512
    with pytest.raises(ExactCallError, match='PAID_SETTLEMENT_HELD'):
        call.verify_settlement(record, completion, json.dumps({'data': raw_generation}).encode(), cancel, deadline)


def test_paid_direct_invalidations_and_pessimistic_accounting(candidate, tmp_path):
    args, exact, governor, admission = candidate
    quote = paid_budget.quote_paid_turn(**args)
    for changed in (
            {'route': {**args['route'], 'pricing_usd': {'prompt': '0.1'}}},
            {'binding': replace(args['binding'], session_sha256='e' * 64)},
            {'now': args['now'] + timedelta(minutes=10)},
    ):
        with pytest.raises(ExactCallError):
            paid_budget.prepare_paid_stage(quote, DIRECT_CHAT_STAGE, exact.messages, **{**args, **changed})
    with pytest.raises(ExactCallError, match='PAID_REQUEST_BINDING_CHANGED'):
        paid_budget.prepare_paid_stage(quote, DIRECT_CHAT_STAGE,
                                       (exact.messages[0], ChatMessage('user', 'Substituted.')), **args)
    low_budget = replace(args['review'], available_nano_usd=quote.reserved_nano_usd - 1)
    with pytest.raises(ExactCallError, match='PAID_BUDGET_HELD'):
        paid_budget.quote_paid_turn(**{**args, 'review': low_budget})
    call = paid_budget.prepare_paid_stage(quote, DIRECT_CHAT_STAGE, exact.messages, **args)
    writer = admission.local_operator(Capability.COMMIT)
    governor.reserve(writer, call.reservation, quote.epoch)
    marker = governor.dispatch_commit(writer, call.reservation.request_id, quote.epoch)
    cancel, deadline = CancellationToken(), time.monotonic() + 30
    cancel.cancel()
    completion, _ = test_paid_openrouter_port.PaidOpenRouterPortTests.replies()
    with pytest.raises(ExactCallError, match='PAID_SETTLEMENT_HELD') as held:
        call.decode_completion(marker['reservation'], json.dumps(completion).encode(), cancel, deadline)
    assert held.value.safe_metadata['request_id'] == completion['id']
    governor.mark_unknown(writer, call.reservation.request_id, quote.epoch, canonical_sha256('uncertain TEST outcome'))
    governor.runner.close()
    runner = TransactionRunner(admission, DurableFactory(tmp_path / 'direct-inert-governor.json'))
    try:
        restored = CoreDualGovernor(admission, runner, governor.policy)
        history = restored.inspect(admission.local_operator(Capability.READ))
        assert history['exposure']['global']['money_nano'] == quote.reserved_nano_usd
        assert restored.dispatch_commit(writer, call.reservation.request_id, quote.epoch)['dispatch_now'] is False
        epoch = restored.start_epoch(admission.local_operator(Capability.MANAGE))
        assert restored.dispatch_commit(writer, call.reservation.request_id, epoch)['dispatch_now'] is False
        with pytest.raises(ExactCallError, match='PAID_PROVIDER_HISTORY_HELD'):
            paid_budget.quote_paid_turn(**{**args, 'history': history})
    finally:
        runner.close()


def test_browser_plan_and_test_hooks_do_not_create_live_authority(owner):
    question, token, _, transport = owner
    preview = propose(owner, 'Only a held proposal.', scope='LIVE')['direct_chat']
    exact = DirectChatTurn.from_plan(preview['plan']).request()
    attempt = {'run_id': preview['run_id'], 'plan_hash': preview['plan_hash'], 'nonce': ''}
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        question.request(token, 'POST', '/api/cpl/start', attempt)
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        question.loop.start(**attempt)
    callback = Mock(side_effect=AssertionError('TEST callback on LIVE'))
    manager = object.__new__(ProviderManager)
    cancel, deadline = CancellationToken(), time.monotonic() + 20
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        manager.generate_exact(exact, cancel, deadline, fixture_dispatch=(callback, callback),
                               expected_fixture_base_url=question._fixture.base_url)
    with pytest.raises(ExactCallError, match='DIRECT_CHAT_HOST_AUTHORITY_REQUIRED'):
        generate_http_exact(None, exact, cancel, deadline)
    callback.assert_not_called()
    transport.assert_not_called()
    assert question.loop.get(preview['run_id'])['approval'] is None


def test_host_review_and_readback_borrow_one_core_and_keep_handoff_closed(owner, tmp_path):
    question, _, _, _ = owner
    view = propose(owner, 'Dokładna treść proponowanej rozmowy.', scope='LIVE')['direct_chat']
    reader = question.core.local_operator(Capability.READ)
    runner = TransactionRunner(question.core, DurableFactory(tmp_path / 'direct-read-governor.json'))
    try:
        limit = Limits(5_000_000, 10)
        governor = CoreDualGovernor(question.core, runner, GovernorPolicy(question.scope, 'offline', limit, limit, limit))
        adapter = core.CoreReadAdapter(question, governor, reader, view['run_id'], view['plan_hash'])
        observation = adapter._capture(1)
        assert observation['readiness'] == 'PROPOSAL_ONLY' and observation['generation_requests'] == 0
        bound = review.ReviewPlan(
            canonical_json(view['plan']), view['plan_hash'], '1' * 40, '2' * 40,
            ('local', 'operator', 'question', 'assistant'), 'fixture', 1,
            '3' * 64, '4' * 64, '5' * 64, '6' * 64, '7' * 64, '8' * 64, 2_585_500,
        )
        with patch.object(review, 'boottime_ns', return_value=review.SEC), patch.object(
                review, 'challenge', return_value='c' * 64):
            window = review.ReviewWindow(bound, broker_instance='a' * 64, core_instance='b' * 64,
                                         console_instance='d' * 64, bound_until_ns=2 * review.SEC)
            parsed = review.decode_offer(window.packet)
            assert parsed.plan == bound
            result = window.match(review.encode_decision(parsed, 'GO'), observed_console_instance='d' * 64)
            assert result.effect_authority is False
        with pytest.raises(PlatformHeld, match='PROTECTED_CORE_HANDOFF_HELD'):
            adapter.accept_handoff(result)
        changed = {**view['plan'], 'models': [MODEL] * 4}
        with pytest.raises(PlatformHeld, match='REVIEW_PLAN_DENIED'):
            replace(bound, plan_json=canonical_json(changed), plan_sha256=canonical_sha256(changed))
    finally:
        runner.close()
