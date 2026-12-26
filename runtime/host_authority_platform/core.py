"""Fixed READ of the existing Core and a closed paid handoff boundary."""

from datetime import datetime, timezone
import re

from . import PlatformHeld
from .linux import boottime_ns
from .review import MODEL, SEC, challenge, is_paid_direct_plan
from .transport import PacketChannel
from .wire import digest, fields, hex_id, require, uint


def require_direct_chat_authority(execution=None, manager=None, purpose=None, call=None):
    """Closed legacy/HTTP entry, or a specific I/O edge of the selected worker."""
    from providers.exact import ExactCallError

    if execution is None:
        raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
    from .direct import _DirectExecution

    if type(execution) is not _DirectExecution:
        raise ExactCallError('DIRECT_CHAT_HOST_AUTHORITY_REQUIRED')
    execution._require_io(manager, purpose, call)


_RUN_ID = re.compile(r'cpl-[a-f0-9]{32}')
_READ_NS = 5 * SEC
_QUERY = ('read_challenge', 'run_id', 'plan_sha256', 'core_session', 'core_instance', 'broker_instance', 'expires_ns')
_OBSERVATION = (
    'phase', 'scope', 'trace_sha256', 'generation_requests', 'epoch', 'state_version', 'kill',
    'global_exposure', 'reservations_sha256', 'held_history', 'governor_policy_sha256', 'readiness',
    'core_assignment_revision', 'core_launch_generation',
)


def _check_query(query, *, core, broker, deadline_ns):
    fields(query, _QUERY)
    now = boottime_ns()
    require(type(query['run_id']) is str and _RUN_ID.fullmatch(query['run_id'])
            and all(hex_id(query[key]) for key in ('read_challenge', 'plan_sha256', 'core_session'))
            and query['core_instance'] == core and query['broker_instance'] == broker
            and uint(query['expires_ns'], 1) and now < query['expires_ns'] <= min(deadline_ns, now + _READ_NS),
            'CORE_READ_QUERY_DENIED')


def _check_observation(observation, launch_generation):
    fields(observation, _OBSERVATION)
    fields(observation['global_exposure'], ('money_nano', 'risk_units'))
    require(observation['phase'] == 'PLANNED' and observation['scope'] in ('TEST', 'LIVE')
            and uint(observation['generation_requests'], 0, 0) and observation['readiness'] == 'PROPOSAL_ONLY'
            and all(hex_id(observation[key]) for key in ('trace_sha256', 'reservations_sha256', 'governor_policy_sha256'))
            and all(uint(observation[key]) for key in ('epoch', 'state_version'))
            and uint(observation['core_assignment_revision'], 1) and uint(observation['core_launch_generation'], 1)
            and observation['core_launch_generation'] == launch_generation
            and all(uint(value) for value in observation['global_exposure'].values())
            and type(observation['kill']) is bool and type(observation['held_history']) is bool,
            'CORE_READ_OBSERVATION_DENIED')


def request_readback(channel, *, run_id, plan_sha256, core_session, deadline_ns):
    """One fixed READ on the candidate broker/Core channel."""
    require(type(channel) is PacketChannel and channel.roles == ('broker', 'core') and uint(deadline_ns, 1),
            'CORE_READ_CHANNEL_DENIED')
    deadline = min(deadline_ns, channel.expires_ns, boottime_ns() + _READ_NS)
    query = {'read_challenge': challenge(), 'run_id': run_id, 'plan_sha256': plan_sha256,
             'core_session': core_session, 'core_instance': channel.peer_pin.instance_sha256,
             'broker_instance': channel.local_pin.instance_sha256, 'expires_ns': deadline}
    _check_query(query, core=channel.peer_pin.instance_sha256, broker=channel.local_pin.instance_sha256,
                 deadline_ns=deadline)
    try:
        channel.send('read-request', query, deadline)
        kind, payload = channel.receive(deadline)
        require(kind == 'core-readback', 'CORE_READ_REPLY_DENIED')
        fields(payload, ('binding', 'observation', 'effect_authority'))
        require(payload['binding'] == query and payload['effect_authority'] is False, 'CORE_READ_REPLY_CHANGED')
        _check_observation(payload['observation'], channel.peer_pin.launch_generation)
        channel.assert_current(deadline)
        return payload
    except PlatformHeld:
        channel.stop()
        raise


class CoreReadAdapter:
    """Borrow the selected QuestionMission and Governor for a fixed private channel."""

    def __init__(self, question, governor, reader, run_id, plan_sha256):
        from critical_loop.service import CriticalPromptLoopService

        from runtime.core_admission import Capability, CoreActor, CoreAdmission, CorePrincipal
        from runtime.mission.governor import CoreDualGovernor
        from runtime.mission.question import QuestionMission

        require(type(question) is QuestionMission and type(question.core) is CoreAdmission
                and type(question.loop) is CriticalPromptLoopService and type(governor) is CoreDualGovernor
                and governor.core is question.core and governor.policy.scope == question.scope
                and type(reader) is CorePrincipal and reader.actor is not CoreActor.TEST_GUEST
                and type(run_id) is str and _RUN_ID.fullmatch(run_id) and hex_id(plan_sha256),
                'SAME_CORE_READ_REQUIRED')
        self._question, self._loop, self._governor, self._reader = question, question.loop, governor, reader
        self._core, self._run_id, self._plan_sha256 = question.core, run_id, plan_sha256
        self._capability = Capability.READ
        self._protected_host = None
        self._readback = None
        self._require_read()

    def _require_read(self):
        require(self._question.core is self._governor.core is self._core and self._question.loop is self._loop
                and self._question.scope == self._governor.policy.scope, 'SAME_CORE_READ_REQUIRED')
        self._core.require(self._reader, self._capability, scope=self._question.scope)

    def _plan(self):
        from critical_loop.review import canonical_sha256

        view = self._loop.get(self._run_id)
        plan = view['plan']
        require(view['run_id'] == plan['run_id'] == self._run_id
                and view['plan_hash'] == canonical_sha256(plan) == self._plan_sha256
                and view['execution_status'] == 'PLANNED' and view['approval'] is None
                and uint(view['generation_requests'], 0, 0)
                and (is_paid_direct_plan(plan) if 'direct_chat' in plan else (
                    plan['provider_connection_id'] == 'openrouter' and plan['models'] == [MODEL] * 4
                    and uint(plan['expected_generation_requests'], 5, 5))), 'CORE_PLAN_CHANGED')
        expiry = datetime.fromisoformat(plan['expires_utc'])
        require(expiry.tzinfo is not None and datetime.now(timezone.utc) < expiry, 'CORE_PLAN_EXPIRED')
        proof = self._loop.verify(self._run_id, view['evidence_chain'])
        require(proof['ok'] is True and proof['external_reference_checked'] is True
                and hex_id(proof['terminal_hash']), 'CORE_PLAN_TRACE_HELD')
        return plan['scope'], proof['terminal_hash'], plan.get('prior_provider_outcome')

    def _capture(self, launch_generation):
        self._require_read()
        plan = self._plan()
        first = self._governor.inspect(self._reader)
        require(self._plan() == plan, 'CORE_PLAN_CHANGED')
        require(self._governor.inspect(self._reader) == first, 'GOVERNOR_READ_CHANGED')
        self._require_read()
        scope, trace, prior_outcome = plan
        reservations = first['reservations']
        observation = {
            'phase': 'PLANNED', 'scope': scope, 'trace_sha256': trace, 'generation_requests': 0,
            'epoch': first['epoch'], 'state_version': first['version'], 'kill': first['kill'],
            'global_exposure': first['exposure']['global'], 'reservations_sha256': digest(reservations),
            'held_history': prior_outcome is not None or any(
                item['state'] in ('RESERVED', 'DISPATCHED', 'UNKNOWN') for item in reservations.values()),
            'governor_policy_sha256': first['policy_digest'], 'readiness': 'PROPOSAL_ONLY',
            'core_assignment_revision': self._reader.assignment_revision, 'core_launch_generation': launch_generation,
        }
        _check_observation(observation, launch_generation)
        return observation

    def serve_read(self, channel, deadline_ns):
        require(type(channel) is PacketChannel and channel.roles == ('core', 'broker') and uint(deadline_ns, 1),
                'CORE_READ_CHANNEL_DENIED')
        try:
            deadline = min(deadline_ns, channel.expires_ns, boottime_ns() + _READ_NS)
            kind, query = channel.receive(deadline)
            require(kind == 'read-request', 'CORE_READ_QUERY_DENIED')
            _check_query(query, core=channel.local_pin.instance_sha256, broker=channel.peer_pin.instance_sha256,
                         deadline_ns=min(deadline_ns, channel.expires_ns))
            require(query['core_session'] == self._reader.actor_session_id and query['run_id'] == self._run_id
                    and query['plan_sha256'] == self._plan_sha256, 'CORE_READ_BINDING_CHANGED')
            observation = self._capture(channel.local_pin.launch_generation)
            reply = {'binding': query, 'observation': observation, 'effect_authority': False}
            channel.send('core-readback', reply, min(deadline, query['expires_ns']))
            return reply
        except Exception as error:
            channel.stop()
            if type(error) is PlatformHeld:
                raise
            raise PlatformHeld('CORE_READ_UNAVAILABLE') from None

    def accept_handoff(self, *args, **kwargs):
        """Only the adapter selected by the protected Core reads and consumes GO."""
        from .supervisor import _CoreHostBinding, _decision_enrollment

        host = self._protected_host
        require(not args and not kwargs and type(host) is _CoreHostBinding and self._readback is not None
                and host._selected_adapter is self and host._execution is None, 'PROTECTED_CORE_HANDOFF_HELD')
        from .direct import _DirectExecution, _prepare_consumption
        from .review import decode_offer
        from .wire import encode_packet

        endpoint = host.endpoint
        channel = endpoint._channels['broker']
        readback, self._readback = self._readback, None
        try:
            record, material = endpoint._review()
            host._require_current(self, record['expires_ns'])
            kind, body = channel.receive(record['expires_ns'])
            require(kind == 'handoff', 'PROTECTED_CORE_HANDOFF_HELD')
            fields(body, ('offer', 'authentication_sha256', 'store_sha256'))
            offer = decode_offer(encode_packet('offer', body['offer']))
            store_sha256 = host._check_store()
            require(store_sha256 == body['store_sha256'] and offer.expires_ns <= record['expires_ns'],
                    'PROTECTED_CORE_STORE_CHANGED')
            authentication = endpoint._authentication(offer)
            require(digest(authentication) == body['authentication_sha256'], 'PROTECTED_CORE_AUTH_CHANGED')
            require(self._capture(channel.local_pin.launch_generation) == readback['observation'],
                    'PROTECTED_CORE_READBACK_CHANGED')
            enrollment = _decision_enrollment(endpoint, record, material, readback['observation'], store_sha256)
            view = self._loop.get(self._run_id)
            require(view['plan'] == record['plan'], 'CORE_PLAN_CHANGED')
            session_deadline = self._question._protected_direct_session(view['plan'])
            call, admission = _prepare_consumption(
                offer=offer, authentication=authentication, enrollment=enrollment, readback=readback,
                plan=view['plan'], material=material, snapshot=self._loop.manager.openrouter_catalog(),
                history=self._governor.inspect(self._reader),
            )
            execution = _DirectExecution(host, self, offer, material, call, admission, session_deadline)
            host._execution = execution
            execution._consume()
            receipt = {'id': self._run_id, 'state': 'CONSUMED', 'effect_authority': False,
                       'authorization_sha256': admission.authorization_sha256}
            channel.send('handoff-receipt', receipt, offer.expires_ns)
            self._loop._start_direct_live(execution, self._run_id, self._plan_sha256)
            return receipt
        except Exception as error:
            channel.stop()
            if type(error) is PlatformHeld:
                raise
            raise PlatformHeld('PROTECTED_CORE_HANDOFF_HELD') from None
