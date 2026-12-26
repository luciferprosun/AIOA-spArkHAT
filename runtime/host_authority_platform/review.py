"""Lossless review frames and one response per volatile offer."""

from dataclasses import asdict, dataclass, fields as data_fields
import hashlib
import json
import os
import re
from threading import Lock

from . import PlatformHeld
from .linux import boottime_ns
from .transport import PacketChannel
from .wire import (MAX_PACKET_BYTES, canonical_bytes, decode_packet, encode_packet, fields, hex_id, reject_number,
                   require, uint, unique_object)


MODEL = 'qwen/qwen4-35b-a3b'
SEC = 1_000_000_000
MAX_OFFER_NS = 60 * SEC
_ROUTE = ('openrouter', MODEL, 'alibaba', 'https://openrouter.ai/api/v1/chat/completions')
_RUN_ID = re.compile(r'cpl-[a-f0-9]{32}')


def is_paid_direct_plan(plan):
    """Recognize the typed one-request proposal without issuing any authority."""
    from providers.exact import ExactCallError
    from runtime.mission.direct_chat import DirectChatTurn

    try:
        return DirectChatTurn.from_plan(plan).binding.model == MODEL
    except ExactCallError:
        return False


def challenge():
    try:
        raw = os.getrandom(32, os.GRND_NONBLOCK)
    except (AttributeError, OSError):
        raise PlatformHeld('CHALLENGE_RANDOM_UNAVAILABLE') from None
    require(len(raw) == 32, 'CHALLENGE_RANDOM_UNAVAILABLE')
    return raw.hex()


@dataclass(frozen=True, slots=True, repr=False)
class ReviewPlan:
    plan_json: str
    plan_sha256: str
    source_head: str
    source_tree: str
    scope: tuple[str, str, str, str]
    deployment: str
    enrollment_revision: int
    source_manifest_sha256: str
    readiness_sha256: str
    policy_sha256: str
    catalog_sha256: str
    quote_sha256: str
    core_readback_sha256: str
    turn_ceiling_nano_usd: int
    direct_review_json: str | None = None

    def __post_init__(self):
        require(type(self.plan_json) is str and 0 < len(self.plan_json) <= MAX_PACKET_BYTES
                and hex_id(self.source_head, 40) and hex_id(self.source_tree, 40)
                and type(self.scope) is tuple and len(self.scope) == 4
                and all(type(value) is str and 0 < len(value) <= 256 and value.isprintable()
                        for value in (*self.scope, self.deployment))
                and uint(self.enrollment_revision, 1) and uint(self.turn_ceiling_nano_usd, 1)
                and all(hex_id(value) for value in (self.plan_sha256, self.source_manifest_sha256,
                        self.readiness_sha256, self.policy_sha256, self.catalog_sha256, self.quote_sha256,
                        self.core_readback_sha256)), 'REVIEW_BINDING_DENIED')
        try:
            raw = self.plan_json.encode('utf-8')
            plan = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_number)
            canonical = json.dumps(plan, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
        except (ValueError, RecursionError):
            raise PlatformHeld('REVIEW_PLAN_DENIED') from None
        require(len(raw) <= MAX_PACKET_BYTES and hashlib.sha256(raw).hexdigest() == self.plan_sha256
                and canonical == self.plan_json and type(plan) is dict
                and type(plan.get('run_id')) is str and _RUN_ID.fullmatch(plan['run_id'])
                and plan.get('scope') in ('TEST', 'LIVE') and type(plan.get('prompt')) is str
                and (is_paid_direct_plan(plan) if 'direct_chat' in plan else (
                    plan.get('provider_connection_id') == _ROUTE[0] and plan.get('models') == [MODEL] * 4
                    and type(plan.get('expected_generation_requests')) is int
                    and plan['expected_generation_requests'] == 5
                    and ('upstream' not in plan or plan['upstream'] == _ROUTE[2])
                    and ('endpoint' not in plan or plan['endpoint'] == _ROUTE[3]))), 'REVIEW_PLAN_DENIED')
        if self.direct_review_json is not None:
            try:
                details = json.loads(self.direct_review_json, object_pairs_hook=unique_object)
                require('direct_chat' in plan and plan['scope'] == 'LIVE' and type(details) is dict
                        and canonical_bytes(details).decode('ascii') == self.direct_review_json,
                        'DIRECT_REVIEW_DETAILS_DENIED')
            except (TypeError, ValueError, RecursionError):
                raise PlatformHeld('DIRECT_REVIEW_DETAILS_DENIED') from None


@dataclass(frozen=True, slots=True, repr=False)
class Offer:
    plan: ReviewPlan
    challenge: str
    broker_instance: str
    core_instance: str
    console_instance: str
    issued_ns: int
    expires_ns: int

    def __post_init__(self):
        require(type(self.plan) is ReviewPlan and all(hex_id(value) for value in (
            self.challenge, self.broker_instance, self.core_instance, self.console_instance))
            and len({self.broker_instance, self.core_instance, self.console_instance}) == 3
            and uint(self.issued_ns) and uint(self.expires_ns, 1)
            and 0 < self.expires_ns - self.issued_ns <= MAX_OFFER_NS, 'OFFER_BINDING_DENIED')

    def check_time(self):
        require(self.issued_ns <= boottime_ns() < self.expires_ns, 'REVIEW_DEADLINE')

    @property
    def packet(self):
        return encode_packet('offer', {**asdict(self), 'route': _ROUTE, 'effect_authority': False})

    @property
    def sha256(self):
        return hashlib.sha256(self.packet).hexdigest()


def decode_offer(packet):
    _, payload = decode_packet(packet, {'offer'})
    fields(payload, (*[item.name for item in data_fields(Offer)], 'route', 'effect_authority'))
    require(payload.pop('effect_authority') is False and payload.pop('route') == list(_ROUTE), 'OFFER_ROUTE_DENIED')
    plan = payload.pop('plan')
    # Older retained proposal frames have no direct review details.
    require(type(plan) is dict, 'REVIEW_BINDING_DENIED')
    plan.setdefault('direct_review_json', None)
    fields(plan, [item.name for item in data_fields(ReviewPlan)])
    require(type(plan['scope']) is list, 'REVIEW_BINDING_DENIED')
    return Offer(ReviewPlan(**{**plan, 'scope': tuple(plan['scope'])}), **payload)


def render_review(offer):
    """The complete immutable frame, with control and bidi characters escaped."""
    return (b'\r\nAIOA candidate review\r\n' + offer.packet
            + b'\r\nEnter GO followed by the displayed challenge, or CANCEL.\r\n')


def _decision_body(offer, choice):
    require(choice in ('GO', 'CANCEL'), 'DECISION_DENIED')
    return {'choice': choice, 'offer_sha256': offer.sha256, 'plan_sha256': offer.plan.plan_sha256,
            'challenge': offer.challenge, 'broker_instance': offer.broker_instance,
            'core_instance': offer.core_instance, 'console_instance': offer.console_instance,
            'effect_authority': False}


def encode_decision(offer, choice):
    return encode_packet('decision', _decision_body(offer, choice))


@dataclass(frozen=True, slots=True, repr=False)
class DecisionObservation:
    choice: str
    offer_sha256: str
    packet_sha256: str

    @property
    def effect_authority(self):
        return False


class ReviewWindow:
    """Correlate one reply. The existing Core owns durable handoff consumption."""

    def __init__(self, plan, *, broker_instance, core_instance, console_instance, bound_until_ns):
        issued = boottime_ns()
        require(uint(bound_until_ns, 1) and issued < bound_until_ns, 'REVIEW_DEADLINE')
        self._offer = Offer(plan, challenge(), broker_instance, core_instance, console_instance,
                            issued, min(issued + MAX_OFFER_NS, bound_until_ns))
        self.packet = self._offer.packet
        self._lock = Lock()
        self._attempted = False
        self._stopped = False

    @classmethod
    def for_channels(cls, plan, console, core, bound_until_ns):
        require(type(console) is PacketChannel and type(core) is PacketChannel
                and console.roles == ('broker', 'console') and core.roles == ('broker', 'core')
                and console.local_pin == core.local_pin and uint(bound_until_ns, 1), 'REVIEW_CHANNEL_DENIED')
        deadline = min(console.expires_ns, core.expires_ns, bound_until_ns)
        console.assert_current(deadline)
        core.assert_current(deadline)
        return cls(plan, broker_instance=console.local_pin.instance_sha256, core_instance=core.peer_pin.instance_sha256,
                   console_instance=console.peer_pin.instance_sha256, bound_until_ns=deadline)

    def stop(self):
        with self._lock:
            self._stopped = True

    def match(self, packet, *, observed_console_instance):
        with self._lock:
            require(not self._attempted and not self._stopped, 'REVIEW_WINDOW_CLOSED')
            self._attempted = True
        self._offer.check_time()
        require(observed_console_instance == self._offer.console_instance, 'CONSOLE_INSTANCE_CHANGED')
        _, payload = decode_packet(packet, {'decision'})
        expected = _decision_body(self._offer, payload.get('choice'))
        # Compare exact bytes so an integer zero cannot stand in for false.
        require(packet == encode_packet('decision', expected), 'DECISION_BINDING_CHANGED')
        with self._lock:
            require(not self._stopped, 'REVIEW_WINDOW_CLOSED')
            self._offer.check_time()
            return DecisionObservation(payload['choice'], self._offer.sha256, hashlib.sha256(packet).hexdigest())

    def read_decision(self, channel):
        deadline = self._offer.expires_ns
        try:
            require(type(channel) is PacketChannel and channel.roles == ('broker', 'console')
                    and channel.local_pin.instance_sha256 == self._offer.broker_instance
                    and channel.peer_pin.instance_sha256 == self._offer.console_instance, 'REVIEW_CHANNEL_DENIED')
            kind, payload = channel.receive(deadline)
            result = self.match(encode_packet(kind, payload), observed_console_instance=channel.peer_pin.instance_sha256)
            channel.assert_current(deadline)
            return result
        except (PlatformHeld, OSError):
            self.stop()
            raise
