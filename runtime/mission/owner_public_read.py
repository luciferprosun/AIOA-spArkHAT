"""Host-only OWNER_PUBLIC_READ_V1. One local READ warrant, one GET, one passive DOM."""
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import json
import re
import threading
import time

from providers.exact import ExactCallError
from runtime.browser_agent import public_navigation as navigation
from runtime.browser_agent.chrome_process_read import agent_preview_blocker, owner_document_blocker
from runtime.browser_agent.sparkhat_browser.owner_interval import _writer
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256 as digest
from runtime.mission.modular_commander import _browser_slot
from runtime.mission.modular_connect import GuardedCancellation
from runtime.mission.modular_hsce import TaskFrame
from runtime.mission.modular_read import ReadHost, ReadTurn, Review, check
from runtime.mission.modular_web_agent import WebAgentTurn
from runtime.secret_redaction import contains_sensitive_material
from runtime.tools import public_web

REVIEW_SECONDS = 60
READ_SECONDS = 10


def _checked_swap(initial=None):
    """Reuse the host resource signal without starting a P1 trial or proxy."""
    from runtime.browser_agent.sparkhat_browser.p1_broker import memory_readback

    try:
        available, swap = memory_readback()
    except (OSError, KeyError, ValueError, IndexError):
        raise ExactCallError('OWNER_READ_RESOURCE_STOP') from None
    check(available >= 400 * 1024 and (initial is None or swap - initial <= 300 * 1024),
          'OWNER_READ_RESOURCE_STOP')
    return swap


@dataclass(frozen=True, repr=False)
class OwnerGrant:
    """A live invocation on the issuing READ thread. Never serialized or accepted from a client."""
    profile: 'OwnerReadProfile'
    turn: ReadTurn
    review: Review
    request: navigation.NavigationRequest
    cancel: GuardedCancellation
    deadline: float
    initial_swap: int
    _claimed: threading.Event = field(default_factory=threading.Event, init=False, compare=False)

    @property
    def fence(self):
        return self.profile.chat.lock

    @property
    def tool(self):
        return public_web.OWNER_READ if self.turn.owner_search is None else 'web_fetch'

    def begin(self):
        self.turn.begin_io(self.tool, {'url': self.request.url})
        self.check()

    def check_resources(self):
        _checked_swap(self.initial_swap)
        if self.turn.owner_search is not None and self.turn.owner_search.live is not None:
            # The collection loop also runs between browser launch and readback.
            self.cancel.check(self.deadline)

    def check(self):
        self.cancel.check(self.deadline)
        self.check_resources()
        blocker = self.profile.blocker()
        check(not blocker, blocker)
        host = self.profile.host
        check(self.turn.host is host and self.turn.session == self.request.owner_session_sha256
              and self.turn.turn == self.request.request_id
              and self.profile.chat.pending.get(self.turn.session) is self.cancel,
              'OWNER_READ_SCOPE_DENIED')
        view = json.loads(self.review.view)
        if self.turn.owner_search is None:
            check(self.turn.goal == self.request.url and self.profile.name == public_web.OWNER_PROFILE,
                  'OWNER_READ_SCOPE_DENIED')
        else:
            self.turn.owner_search.check_document(self, view)
        check(view['lane'] == self.profile.name and view['tool'] == self.tool
              and view['arguments'] == {'url': self.request.url} and view['epoch'] == self.profile.epoch
              and host.ledger.clock() < self.review.warrant.expires_at, 'OWNER_READ_SCOPE_DENIED')

        self.turn.verify_started(self.review)
        self.cancel.check(self.deadline)

    def claim_transport(self):
        with self.fence:
            self.check()
            check(not self._claimed.is_set(), 'CONNECT_NO_REPLAY')
            self._claimed.set()

    def admit(self, method, url):
        check(method == 'GET' and url == self.request.url and self._claimed.is_set(), 'OWNER_READ_SCOPE_DENIED')
        self.check()

    def binding(self, kind, body_sha256, source, mode):
        return digest([self.profile.name, self.review.binding(), self.request.digest,
                       kind, body_sha256, source, mode])


class OwnerReadProfile:
    name = public_web.OWNER_PROFILE

    def __init__(self, question):
        self.question = question
        self.chat = question.modular
        self.host = self.chat.read_host
        self.epoch = question._read_epoch
        self.broker = self.chat.connect.browser_broker
        check(type(self.broker) is navigation.PublicNavigationBroker and type(self.host) is ReadHost,
              'OWNER_READ_PROFILE_DENIED')
        self.wire, self.fixture = self.broker._wire, self.broker._offline_fixture
        self.writer = _writer(self.chat)
        self.model, = self.host.core.local_operator(Capability.READ).model_binding_ids
        self.revoked = False
        self.current()

    def current(self):
        chat, broker = self.chat, self.broker
        check(not self.revoked, 'OWNER_READ_REVOKED')
        check(self.question.modular is chat and not chat.closed and chat.read_only and chat.agent_loop
              and not chat.private_lab and not chat.coding and chat.swarm is None
              and chat.spark_p1 is None and chat.connect.program is None
              and chat.writer is not None and _writer(chat) == self.writer
              and type(self.host) is ReadHost and chat.read_host is self.host and self.host.core is self.question.core
              and self.epoch is not None and self.epoch == self.question._read_epoch
              and type(broker) is navigation.PublicNavigationBroker and chat.connect.browser_broker is broker
              and broker._source == (self.host.source['head'], self.host.source['seal'])
              and broker._wire is self.wire and broker._offline_fixture is self.fixture
              and broker._spark is None and broker._egress is None
              and (not broker.chromium_enabled or broker.offline_chromium),
              'OWNER_READ_PROFILE_DENIED')
        chat.connect.interlock.guard()

    def blocker(self):
        return owner_document_blocker() or (None if self.broker.offline_chromium else agent_preview_blocker())

    def status(self):
        blocker = self.blocker()
        state = 'REVOKED' if self.revoked else 'HELD' if blocker else 'REVIEW_REQUIRED'
        return {'profile': self.name, 'state': state, 'blocker': blocker,
                'formal_live44': 'HELD', 'model': self.model, 'model_calls': 0, 'busy': bool(self.chat.pending),
                'automatic_retry': False, 'methods': ['GET'], 'redirects': 0}

    def revoke(self):
        with self.chat.lock:
            self.revoked = True
            for cancel in self.chat.pending.values():
                cancel.cancel()
            return self.status()

    @contextmanager
    def _operation(self, identity, request_id, claim, cancel, expires, *, defer_claim=False):
        chat = self.chat
        with chat.lock:
            cancel.check(expires)
            if chat.connect._claim_path(request_id).exists():
                raise ExactCallError('CONNECT_NO_REPLAY')
            check(not chat.pending, 'MOD_BROWSER_BUSY')
            state = self.host.journal.governor.inspect(self.host.core.local_operator(Capability.READ))
            check(not state['kill'] and state['epoch'] == self.epoch, 'READ_EPOCH_CHANGED')
            check(not any(item['state'] == 'UNKNOWN' for item in state['reservations'].values()),
                  'OWNER_READ_RECONCILIATION_REQUIRED')
            blocker = self.blocker()
            check(not blocker, blocker)
            initial_swap = _checked_swap()
            check(_browser_slot.acquire(blocking=False), 'MOD_BROWSER_BUSY')
            try:
                if defer_claim:
                    from runtime.mission.owner_public_search import OwnerSearchProfile
                    check(type(self) is OwnerSearchProfile and self.session_search
                          and self.ports.used.is_set() and not self.ports.issued.is_set(), 'CONNECT_NO_REPLAY')
                    path = chat.connect._claim_path(request_id)
                else:
                    path = chat.connect._claim(request_id, claim)
            except BaseException:
                _browser_slot.release()
                raise
            chat.pending[identity] = cancel
            events = []
            chat.agent_progress[identity] = request_id, events

        def progress(stage, tool, detail=None):
            with chat.lock:
                events.append({'state': stage, 'tool': tool, 'detail': detail})

        try:
            yield path, initial_swap, progress
        finally:
            with chat.lock:
                if chat.pending.get(identity) is cancel:
                    del chat.pending[identity]
                _browser_slot.release()
                chat._release_writer()

    def read(self, token, session, body, guard):
        check(type(body) is dict and set(body) == {'profile', 'id', 'model', 'url'}
              and body['profile'] == self.name and body['model'] == self.model and type(body['id']) is str
              and re.fullmatch('[a-f0-9]{32}', body['id']) and body['id'] != '0' * 32,
              'OWNER_READ_SCOPE_DENIED')

        def protected(value):
            return (contains_sensitive_material(value)
                    or any(v and v in value for v in (token, self.chat.operator_secret)))

        url = body['url']
        parsed = public_web.owner_page_url(url)
        check(not protected(url), 'WEB_PROTECTED_VALUE')
        identity = session.identity_sha256
        scope = navigation.NavigationRequest(identity, body['id'], f'{parsed.scheme}://{parsed.hostname}', url)
        frame = TaskFrame.start(hashlib.sha256(identity.encode()).hexdigest(), scope.request_id,
                                url, frozenset({'no_download', 'no_files', 'no_github_write', 'no_model'}))
        turn = ReadTurn(self.host, identity, scope.request_id, url, body['model'], guard)
        expires = min(session.expires, time.monotonic() + REVIEW_SECONDS)
        cancel = GuardedCancellation(guard)
        claim = dict(profile=self.name, id=scope.request_id, request_sha256=scope.digest,
                     state='CLAIMED', automatic_retry=False)
        chat = self.chat
        with self._operation(identity, scope.request_id, claim, cancel, expires) as (path, initial_swap, progress):
            try:
                progress('REVIEW_REQUIRED', public_web.OWNER_READ)
                with turn.release(frame, public_web.OWNER_READ, {'url': url}, 'READ', None, cancel, expires) as review:
                    grant = OwnerGrant(self, turn, review, scope, cancel,
                                       min(expires, time.monotonic() + READ_SECONDS), initial_swap)

                    def document(control, deadline, protect):
                        check(control is cancel and deadline == grant.deadline, 'OWNER_READ_SCOPE_DENIED')
                        return self.broker.render_owner(grant, protected=protect)

                    agent = WebAgentTurn(bound_document=(scope, document))
                    readback = agent.run_owner_read(grant, protected, progress)
                    self.broker.verify_owner(grant, readback, protected=protected)
                    with chat.lock:
                        grant.check()
                        result = {'profile': self.name, 'observation': readback.observation(),
                                  'receipt': readback.receipt, 'model_calls': 0, 'automatic_retry': False}
                        turn.observe(result, readback.receipt)
                        proof = turn.settle(result)
                        evidence = {'receipt': result['receipt'], 'read': proof,
                                    'observation_sha256': digest(result['observation'])}
                        try:
                            chat.connect.write_atomic(path, evidence)
                        except OSError:
                            raise ExactCallError('BROWSER_RECEIPT_WRITE_UNKNOWN') from None
                        return 200, {**result, 'read': proof}
            except ExactCallError as error:
                if error.code != 'BROWSER_RECEIPT_WRITE_UNKNOWN':
                    if error.code == 'READ_OWNER_DENIED':
                        state = 'DENIED'
                    elif cancel.cancelled:
                        state = 'STOPPED'
                    else:
                        state = 'UNKNOWN_HELD' if turn.ordinal else 'HELD'
                    chat.connect._settle_lab_claim(path, dict(claim, state=state, reason=error.code))
                raise
