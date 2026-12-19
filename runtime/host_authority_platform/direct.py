"""One protected Direct Chat decision and its same-Core execution."""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import json
import re
import time

from critical_loop.paid_budget import (PaidBillingReview, PaidChatBinding, prepare_paid_stage, quote_paid_turn)
from critical_loop.policy import DIRECT_CHAT_STAGE
from critical_loop.review import canonical_sha256
from providers.exact import ExactCallError, ProviderResult
from providers.openrouter_catalog import PAID_QUESTION_MODEL
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256 as record_sha256
from runtime.mission.direct_chat import DirectChatTurn, select_model
from runtime.mission.governor_contracts import DirectChatAdmission

from . import PlatformHeld
from .linux import boottime_ns
from .wire import digest, fields, hex_id, require, uint


@dataclass(frozen=True, slots=True, repr=False)
class DirectReviewMaterials:
    billing: PaidBillingReview
    catalog_sha256: str
    workspace_id: str
    effective_workspace_sha256: str
    token_meter_sha256: str
    settlement_contract_sha256: str
    data_region: str
    owner_limit_nano_usd: int

    def __post_init__(self):
        require(type(self.billing) is PaidBillingReview and all(hex_id(item) and item != '0' * 64 for item in (
            self.catalog_sha256, self.effective_workspace_sha256, self.token_meter_sha256,
            self.settlement_contract_sha256)) and uint(self.owner_limit_nano_usd, 1)
            and self.data_region == 'global' and type(self.workspace_id) is str
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', self.workspace_id), 'DIRECT_CHAT_ROUTE_UNQUALIFIED')

    @classmethod
    def from_record(cls, record):
        values = {**record}
        terms = {**values.pop('billing')}
        binding = PaidChatBinding(**terms.pop('binding'))
        terms['enforced'] = tuple(terms['enforced'])
        return cls(billing=PaidBillingReview(binding=binding, **terms), **values)

    @property
    def sha256(self):
        return digest(['direct-chat-review-materials-v1', asdict(self)])

    def quote(self, plan, snapshot, history):
        turn = DirectChatTurn.from_plan(plan)
        require(type(snapshot) is dict and canonical_sha256(snapshot) == self.catalog_sha256
                and turn.binding.model == PAID_QUESTION_MODEL
                and select_model(snapshot, PAID_QUESTION_MODEL, turn.binding.catalog_retrieved_at, 'LIVE')
                == turn.binding, 'DIRECT_CHAT_CATALOG_CHANGED')
        route = {**snapshot['paid_question_route'], 'retrieved_at': snapshot['retrieved_at']}
        args = {'plan': plan, 'route': route, 'review': self.billing, 'binding': self.billing.binding,
                'history': history}
        quote = quote_paid_turn(**args)
        require(quote.reserved_nano_usd == self.owner_limit_nano_usd, 'DIRECT_CHAT_APPROVED_LIMIT_CHANGED')
        return turn, quote, args


_AUTH_FIELDS = ('action', 'authentication', 'choice', 'offer_sha256', 'challenge', 'console_instance',
                'session_sha256', 'account_sha256', 'policy_sha256', 'boot', 'go_ns', 'authenticated_ns')


def _check_authentication(auth, offer, enrollment):
    """Correlate the result of the separately qualified protected auth path."""
    from .console import ACTION

    binding = enrollment.get('host_binding')
    if binding is None:
        fields(auth, _AUTH_FIELDS)
    else:
        from .authentication import display_hash
        from .wire import canonical_bytes

        fields(auth, (*_AUTH_FIELDS, 'display_sha256', 'deadline_ns', 'launch_sha256', 'enrollment_revision',
                      'subject', 'pending_sha256', 'issuer_proof_sha256'))
        require(canonical_bytes({key: auth[key] for key in binding}) == canonical_bytes(binding)
                and auth['display_sha256'] == display_hash(offer) and auth['deadline_ns'] == offer.expires_ns
                and all(hex_id(auth[key]) and auth[key] != '0' * 64 for key in ('pending_sha256', 'issuer_proof_sha256'))
                and uint(auth['go_ns'], 1) and uint(auth['authenticated_ns'], 1)
                and auth['go_ns'] < auth['authenticated_ns'], 'DIRECT_CHAT_FRESH_AUTH_REQUIRED')
    require((auth['action'], auth['authentication'], auth['choice']) == (ACTION, 'fresh_auth_self', 'GO')
            and auth['offer_sha256'] == offer.sha256 and auth['challenge'] == offer.challenge
            and auth['console_instance'] == offer.console_instance and auth['boot'] == enrollment['boot']
            and auth['session_sha256'] == enrollment['console_session_sha256']
            and auth['account_sha256'] == enrollment['account_sha256']
            and auth['policy_sha256'] == enrollment['policy_sha256'] == offer.plan.policy_sha256
            and uint(auth['go_ns']) and uint(auth['authenticated_ns'])
            and offer.issued_ns <= auth['go_ns'] <= auth['authenticated_ns'] <= boottime_ns()
            < offer.expires_ns, 'DIRECT_CHAT_FRESH_AUTH_REQUIRED')


def _prepare_consumption(*, offer, authentication, enrollment, readback, plan, material, snapshot, history):
    """Compare data here. Only the authenticated ingress may consume it in Core."""
    from .supervisor import _display_details
    from .wire import canonical_bytes

    _check_authentication(authentication, offer, enrollment)
    turn, quote, args = material.quote(plan, snapshot, history)
    review = offer.plan
    observation = readback['observation']
    query = readback['binding']
    require((offer.core_instance, offer.broker_instance, offer.console_instance) == (
                enrollment['core_instance'], enrollment['broker_instance'], enrollment['console_instance'])
            and (query['core_instance'], query['broker_instance'], query['core_session']) == (
                offer.core_instance, offer.broker_instance, enrollment['core_session'])
            and review.scope == tuple(enrollment['scope']) and review.deployment == enrollment['deployment']
            and review.enrollment_revision == enrollment['revision']
            and (review.source_head, review.source_tree, review.source_manifest_sha256) == (
                enrollment['source_head'], enrollment['source_tree'], enrollment['source_sha256'])
            and material.billing.binding.source_sha256 == review.source_manifest_sha256
            and review.catalog_sha256 == material.catalog_sha256 and review.quote_sha256 == quote.digest
            and review.turn_ceiling_nano_usd == quote.reserved_nano_usd
            and review.direct_review_json == canonical_bytes(_display_details(enrollment, material, quote)).decode('ascii')
            and review.readiness_sha256 == material.sha256 == enrollment['readiness_sha256']
            and json.loads(review.plan_json) == plan and review.plan_sha256 == query['plan_sha256']
            == canonical_sha256(plan) and plan['run_id'] == query['run_id']
            and review.core_readback_sha256 == digest(readback)
            and observation['scope'] == 'LIVE' and observation['phase'] == 'PLANNED'
            and observation['trace_sha256'] == enrollment['trace_sha256']
            and observation['core_assignment_revision'] == enrollment['assignment_revision']
            and observation['core_launch_generation'] == enrollment['core_launch_generation']
            and observation['state_version'] == history['version'] and observation['epoch'] == history['epoch']
            and observation['governor_policy_sha256'] == history['policy_digest'] == enrollment['governor_policy_sha256']
            and observation['global_exposure'] == history['exposure']['global']
            and observation['reservations_sha256'] == digest(history['reservations'])
            and not observation['held_history'] and not observation['kill']
            and not history['reservations'] and history.get('direct_chat_v1') is None
            and enrollment['store_mode'] == 'NEW_ONLY' and hex_id(enrollment['store_sha256']),
            'DIRECT_CHAT_HANDOFF_BINDING_CHANGED')
    auth_sha = digest(authentication)
    authorization = digest(['direct-chat-owner-go-v1', enrollment, review.plan_sha256, offer.sha256, auth_sha,
                            review.core_readback_sha256, quote.digest, turn.session_sha256])
    call = prepare_paid_stage(quote, DIRECT_CHAT_STAGE, turn.request().messages,
                              authorization_sha256=authorization, **args)
    admission = DirectChatAdmission(call.reservation, quote.epoch, history['version'], record_sha256(history),
                                    authorization, review.plan_sha256, quote.digest, enrollment['store_sha256'],
                                    review.core_readback_sha256, offer.sha256, auth_sha)
    return call, admission


class _DirectExecution:
    """Program order and acknowledgments for one private Core worker."""

    def __init__(self, host, adapter, offer, material, call, admission, session_deadline):
        self.host, self.adapter = host, adapter
        self.governor, self.reader = adapter._governor, adapter._reader
        self.manager = adapter._loop.manager
        self.gate = self.governor.runner.execution_gate
        self.offer, self.material, self.call, self.admission = offer, material, call, admission
        self.session_deadline = session_deadline
        self._owner = None
        self.writer = None
        self._stop = False
        self._consumed = False
        self._credential_claimed = False
        self._credential_read = False
        self._started = False
        self._executing = False
        self._marker = None
        self._lookup = None
        self._connected = set()
        self._sent = set()

    @property
    def credential_sha256(self):
        return self.material.billing.binding.credential_sha256

    def _require(self):
        from .supervisor import _CoreHostBinding

        if (type(self.host) is not _CoreHostBinding or self.host._execution is not self
                or self._stop or time.monotonic() >= self.session_deadline
                or datetime.now(timezone.utc) >= datetime.fromisoformat(self.call.quote.expires_utc)
                or self.call.authorization_sha256 != self.admission.authorization_sha256
                or self.call.reservation != self.admission.request):
            raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
        try:
            self.offer.check_time()
            self.host._require_current(self.adapter, self.offer.expires_ns)
            self.adapter._require_read()
            self.adapter._question._require_running()
        except (PlatformHeld, ValueError):
            raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED') from None

    def _consume(self):
        with self.gate.hold():
            self._require()
            if self._consumed:
                raise ExactCallError('DIRECT_CHAT_ATTEMPT_CONSUMED')
            core = self.governor.core
            self._owner = core.local_operator(Capability.OWNER_APPROVAL)
            self.writer = core.local_operator(Capability.COMMIT)
            with self.governor._direct_producer(self, self._owner, '_consume_direct_chat'):
                self.governor._consume_direct_chat(self._owner, self.admission)
            self._require()
            self._consumed = True

    def _require_guardian_producer(self, principal, operation):
        from runtime.core_admission import DeploymentStoreMode

        from .core import CoreReadAdapter
        from .supervisor import _CoreHostBinding

        host, adapter = self.host, self.adapter
        if (type(host) is not _CoreHostBinding or type(adapter) is not CoreReadAdapter
                or host._selected_adapter is not adapter or adapter._protected_host is not host
                or host._execution is not self or host.governor is not self.governor
                or host.question is not adapter._question or adapter._question._direct_host is not host
                or host._runner is not self.governor.runner or self.gate is not host._gate
                or self.governor.runner._factory._guardian_binding is not host._guardian_binding
                or host._guardian_binding.store.identity.mode is not DeploymentStoreMode.NEW_ONLY):
            raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
        if operation == '_consume_direct_chat':
            allowed = principal is self._owner and not self._consumed and not self._started
        else:
            allowed = principal is self.writer and self._consumed and self._started and self._executing and (
                operation in ('reserve', 'dispatch_commit', 'release_not_dispatched', 'mark_unknown')
                or operation == '_retain_direct_generation' and self._sent == {'POST'}
                or operation == 'settle' and self._sent == {'POST', 'GET'})
        if not allowed:
            raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')

    def _arm_worker(self, loop, plan_hash):
        with self.gate.hold():
            self._require()
            if (not self._consumed or self._started or loop is not self.adapter._loop
                    or plan_hash != self.admission.plan_sha256):
                raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
            self._current(None, 1)
            self._started = True

    def stop(self):
        with self.gate.hold():
            self._stop = True

    def _current(self, state, offset):
        self._require()
        if not self._consumed:
            raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
        history = self.governor.inspect(self.reader)
        row = history.get('direct_chat_v1')
        entry = history['reservations'].get(self.call.reservation.request_id)
        if (history['kill'] or history['epoch'] != self.admission.epoch
                or history['version'] != self.admission.state_version + offset
                or row is None or row['admission'] != asdict(self.admission)
                or (entry is None if state is not None else entry is not None)
                or (entry is not None and (entry['state'] != state
                    or entry['binding_digest'] != record_sha256(self.call.reservation)))):
            raise ExactCallError('DIRECT_CHAT_DISPATCH_FENCED')
        return entry

    def _require_io(self, manager, purpose, call=None):
        with self.gate.hold():
            if manager is not self.manager or not manager._direct_proposals_only or not self._started:
                raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
            if purpose == 'credential' and call is None and not self._credential_claimed:
                self._current('RESERVED', 2)
                self._credential_claimed = True
                return
            if (purpose not in ('connect', 'send') or self._marker is None or call is None
                    or (call is not self.call.post and call is not self._lookup)):
                raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
            self._current('DISPATCHED', 3 if call is self.call.post else 4)
            if purpose == 'connect' and call.method not in self._connected:
                self._connected.add(call.method)
                return
            if purpose == 'send' and call.method in self._connected and call.method not in self._sent:
                # Last local start check. No transaction or fence is held during I/O.
                self._sent.add(call.method)
                return
            raise ExactCallError('DIRECT_CHAT_ATTEMPT_CONSUMED')

    def _read_credential(self):
        with self.gate.hold():
            self._current('RESERVED', 2)
            if not self._credential_claimed or self._credential_read:
                raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
            self._credential_read = True
            return self.host._read_credential(self)

    def _change(self, operation, *args, settlement=None):
        with self.governor._direct_producer(self, self.writer, operation, evidence=settlement):
            return getattr(self.governor, operation)(self.writer, *args)

    def _execute(self, cancel, deadline, mark_attempt):
        """The hook writes the existing service receipt and carries no authority."""
        request, epoch = self.call.reservation, self.admission.epoch
        with self.gate.hold():
            self._require()
            if self._executing or not self._started:
                raise ExactCallError('DIRECT_CHAT_ATTEMPT_CONSUMED')
            self._executing = True
        try:
            with self.gate.hold():
                cancel.check(deadline)
                self._current(None, 1)
                self._change('reserve', request, epoch)
                self._current('RESERVED', 2)
            provider = self.manager._paid_direct_provider(self)
            with self.gate.hold():
                cancel.check(deadline)
                self._current('RESERVED', 2)
                marker = self._change('dispatch_commit', request.request_id, epoch)
                if marker['dispatch_now'] is not True or self._current('DISPATCHED', 3) != marker['reservation']:
                    raise ExactCallError('DIRECT_CHAT_DISPATCH_FENCED')
                self._marker = marker['reservation']
            mark_attempt()
            raw = self.manager._paid_direct_exchange(self, self.call.post, provider, cancel, deadline)
            completion = self.call._parse_completion(self._marker, raw)
            # Retain a completely validated original reply even if STOP raced its receipt.
            receipt = completion.generation_id, completion.response_sha256
            with self.governor._direct_producer(self, self.writer, '_retain_direct_generation', evidence=receipt):
                retained = self.governor._retain_direct_generation(self.writer, self.admission, *receipt)
            if retained != {'generation_id': completion.generation_id,
                            'completion_sha256': completion.response_sha256}:
                raise ExactCallError('DIRECT_CHAT_ORIGINAL_RECEIPT_HELD')
            self._lookup = self.call.readback(completion)
            raw = self.manager._paid_direct_exchange(self, self._lookup, provider, cancel, deadline)
            result = self.call.verify_settlement(self._marker, completion, raw, cancel, deadline,
                                                 workspace_id=self.material.workspace_id)
            if provider.credential in completion.content:
                raise ExactCallError('SECRET_SHAPED_OUTPUT_REJECTED')
            with self.gate.hold():
                cancel.check(deadline)
                self._current('DISPATCHED', 4)
                settled = self._change('settle', request.request_id, epoch, result.digest, settlement=asdict(result))
                if self._current('COMMITTED', 5) != settled or settled['evidence_digest'] != result.digest:
                    raise ExactCallError('DIRECT_CHAT_SETTLEMENT_HELD')
            usage = {'prompt_tokens': completion.prompt_tokens, 'completion_tokens': completion.completion_tokens,
                     'total_tokens': completion.prompt_tokens + completion.completion_tokens}
            reply = ProviderResult(completion.content, 'openrouter', request.model_id, request.model_id,
                                   'EXACT_MATCH', completion.generation_id, usage, 'stop', 'LIVE',
                                   cost_usd=result.cost_usd)
            return reply, result
        except Exception as error:
            self._hold_outcome()
            if type(error) is ExactCallError:
                raise
            raise ExactCallError('DIRECT_CHAT_DURABLE_OUTCOME_HELD') from None

    def _hold_outcome(self):
        request = self.call.reservation
        try:
            with self.gate.hold():
                state = self.governor.inspect(self.reader)
                record = state['reservations'].get(request.request_id)
                if record is None or record['binding_digest'] != record_sha256(request):
                    return
                if record['state'] == 'RESERVED':
                    self._change('release_not_dispatched', request.request_id, self.admission.epoch)
                if record['state'] == 'DISPATCHED':
                    evidence = record_sha256(['direct-chat-held-v1', self.admission.authorization_sha256,
                                              state['direct_chat_v1']['accepted']])
                    self._change('mark_unknown', request.request_id, self.admission.epoch, evidence)
        except Exception:
            # Late/lost acknowledgments or failed readback retain the durable liability.
            pass
