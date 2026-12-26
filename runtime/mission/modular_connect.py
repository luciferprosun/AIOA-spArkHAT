"""Session-scoped connections on the private Question owner boundary."""
from dataclasses import dataclass, field, replace
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from functools import partial
import hashlib
import json
import os
import re
import time
from uuid import uuid4

from providers.exact import CancellationToken, ExactCallError
from runtime.browser_agent import public_navigation
from runtime.browser_agent.sparkhat_browser.core import OWNER_TOOL_BINDING_UNVERIFIED
from runtime.browser_agent.sparkhat_browser.egress import (
    DOWNLOAD_STAGING_UNVERIFIED, SYSTEM_EGRESS_UNVERIFIED, PublicHttpsScope,
)
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.core_admission import AdmissionError
from runtime.mcp_bridge.github_collaboration import _positive, _validate_repository
from runtime.mission import modular_github, spark_tool_contract as spark
from runtime.tools.public_web import DocumentLinkStep, page_url

PATH = '/api/mod/connections'
REQUEST_ID = re.compile('[a-f0-9]{32}')
GRANT_SECONDS = 300
ZENODO_INDEX = 'https://zenodo.org/api/records'
APP_BRANCH = re.compile(r'[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*){0,3}')


class Service(StrEnum):
    SYNTHETIC = 'synthetic'
    GITHUB = 'github_public'
    OPENROUTER = 'openrouter'
    GITHUB_PRIVATE = 'github_private'
    GMAIL = 'gmail'
    DRIVE = 'drive'
    CALENDAR = 'calendar'
    BROWSER = 'browser_login'
    BROWSER_DOCUMENT = 'browser_document'
    NOSANA = 'nosana'


class State(StrEnum):
    HELD = 'HELD'
    READY = 'READY'
    DISCONNECTED = 'DISCONNECTED'
    AUTHORIZED = 'AUTHORIZED'
    CONNECTED = 'CONNECTED'
    VERIFIED = 'VERIFIED'


@dataclass(frozen=True)
class Operation:
    id: str
    label: str
    fields: tuple[str, ...] = ()

    def schema(self, target=None, *, account=False):
        types = {
            'repository': {'type': 'string', 'enum': list(modular_github.REPOSITORIES)},
            'branch': {'type': 'string', 'const': modular_github.BRANCH},
            'path': {'type': 'string', 'maxLength': 160, 'pattern': '^' + modular_github.PATH.pattern + '$'},
            'origin': {'type': 'string', 'maxLength': 254},
            'url': {'type': 'string', 'maxLength': 1024},
        }
        if account:
            scope = dict(zip(('repository', 'branch', 'path'), target or ('', '', '')))
            types = {name: {'type': 'string', 'const': value} if value else {'type': 'string'}
                     for name, value in scope.items()}
        return {'type': 'object', 'properties': {key: types[key] for key in self.fields},
                'required': list(self.fields), 'additionalProperties': False}

@dataclass(frozen=True)
class Descriptor:
    label: str
    transport: str | None
    operations: tuple[Operation, ...] = ()


SAMPLE = Operation('sample_read', 'Read synthetic sample')
SPARK_LINK = Operation(spark.CLICK, 'Follow one approved public HTTPS link', ('url',))
GITHUB_OPERATIONS = {
    'github_repository': Operation('github_repository', 'Read repository metadata', ('repository', 'branch')),
    'github_source': Operation('github_source', 'Read source file', ('repository', 'branch', 'path')),
}
DESCRIPTORS = {
    Service.SYNTHETIC: Descriptor('Synthetic test connector', 'LOCAL_SYNTHETIC_FIXTURE', (SAMPLE,)),
    Service.GITHUB: Descriptor('Public GitHub', 'LIVE_GITHUB_PUBLIC_GET', tuple(GITHUB_OPERATIONS.values())),
    Service.OPENROUTER: Descriptor('OpenRouter', 'LIVE_OPENROUTER_CATALOG_GET',
                                   (Operation('catalog_read', 'Verify model catalog'),)),
    Service.GITHUB_PRIVATE: Descriptor('GitHub App · Enrolled repository', 'GITHUB_APP_READ_ONLY',
                                       tuple(GITHUB_OPERATIONS.values())),
    Service.GMAIL: Descriptor('Gmail', None),
    Service.DRIVE: Descriptor('Drive', None),
    Service.CALENDAR: Descriptor('Calendar', None),
    Service.BROWSER: Descriptor('Spark Browser · Owner login', None),
    Service.BROWSER_DOCUMENT: Descriptor('Public HTTPS document broker', public_navigation.TRANSPORT,
        (Operation(public_navigation.OPERATION, 'Read one public HTTPS document', ('origin', 'url')),
         Operation(public_navigation.CHROMIUM_OPERATION, 'Render one broker-fed document', ('origin', 'url')))),
    Service.NOSANA: Descriptor('Nosana / AGENT-10B', None),
}


@dataclass(frozen=True)
class Grant:
    id: str
    expires: float
    operation: Operation
    scope: tuple[str, ...] = ()

    def view(self):
        remaining = max(0, self.expires - time.monotonic())
        return {'id': self.id, 'operation': self.operation.id,
                'scope': dict(zip(self.operation.fields, self.scope, strict=True)),
                'expires_at': (datetime.now(timezone.utc) + timedelta(seconds=remaining)).isoformat()}


@dataclass(frozen=True)
class Enrollment:
    installation_id: int
    repository_id: int
    target: tuple[str, str, str]
    expires: float
    evidence: dict

    def view(self):
        repository, branch, path = self.target
        remaining = max(0, self.expires - time.monotonic())
        return {'repository': repository, 'repository_id': self.repository_id, 'branch': branch, 'path': path,
                'installation_id': self.installation_id,
                'expires_at': (datetime.now(timezone.utc) + timedelta(seconds=remaining)).isoformat()}


@dataclass(frozen=True)
class BrowserPage:
    receipt_sha256: str
    origin: str
    transport: str
    broker: object
    expires: float
    links: tuple[str, ...]
    pins: frozenset
    spark_references: spark.SparkDocumentReferences | None = field(default=None, repr=False)
    dom_sha256: str | None = None
    egress_sha256: str | None = None
    responses: tuple = field(default=(), repr=False, compare=False)


@dataclass(frozen=True)
class SearchClarification:
    grant: Grant
    owner_session: str
    model: str
    turn: str
    message: str = field(repr=False)


@dataclass
class Connection:
    grant: Grant | None = None
    proposal: Grant | None = None
    result: dict | None = None
    verified: bool = False
    cancel: CancellationToken | None = field(default=None, repr=False)
    enrollment: Enrollment | None = None
    page: BrowserPage | None = None
    review: object | None = field(default=None, repr=False)
    revision: int = field(default=0, repr=False)
    observed: object | None = field(default=None, repr=False)
    controller: object | None = field(default=None, repr=False)
    last_pair: dict | None = field(default=None, repr=False)

    def disconnect(self, *, private=False):
        self.grant = self.proposal = None
        self.verified = False
        self.enrollment = None
        self.revision += 1
        self.page = self.review = self.observed = self.controller = self.last_pair = None
        if private:
            self.result = None
        if self.cancel:
            self.cancel.cancel()


class GuardedCancellation(CancellationToken):
    def __init__(self, guard):
        super().__init__()
        self.guard = guard

    def check(self, deadline):
        super().check(deadline)
        self.guard()


def require(condition, reason='CONNECT_INVALID_REQUEST'):
    if not condition:
        raise ExactCallError(reason)


class ConnectRegistry:
    def __init__(self, chat, write_atomic, github_app=None, *, browser_broker=None):
        self.chat = chat
        self.write_atomic = write_atomic
        self.github_app = github_app
        self.browser_broker = browser_broker
        self.sessions: dict[str, dict[Service, Connection]] = {}
        self._pair_turns = {}
        self._capture = None
        self.program = None
        from runtime.browser_agent.sparkhat_browser.owner_interval import Interlock
        self.interlock = Interlock(self)
        self.search_clarifications: dict[str, SearchClarification] = {}

    @contextmanager
    def arm_program(self, program):
        """One inherited host attachment. Never provision a channel in response to an HTTP field."""
        from runtime.mission.spark_journey import Program
        with self.chat.lock:
            self.interlock.guard()
            require(type(program) is Program and not program.running and not program.consumed
                    and not program.stop.is_set() and self.program is None and not self.chat.closed
                    and self.chat.read_only and self.chat.read_host is not None and self.chat.spark_p1
                    and not self._pair_turns and self._capture is None and not self.chat.pending
                    and self.chat._spark_ready() and time.monotonic_ns() < program.until, 'SPARK_PROGRAM_UNBOUND')
            self.browser_broker.qualified_egress(program.session)
            self.program = program
        try:
            yield
        finally:
            with self.chat.lock:
                if self.program is program:
                    self.program = None
                    program.stop.set()
                    if program.running:
                        self.stop(program.session)
                    else:
                        program.close()

    @contextmanager
    def capture_for_turn(self, session, capture):
        """An additional veto for exactly one existing download. Never accepted from HTTP or a tool call."""
        from runtime.browser_agent.sparkhat_browser.e4_capture import Capture
        with self.chat.lock:
            self.interlock.guard()
            require(type(capture) is Capture and self._capture is None and not self._pair_turns and self.program is None
                    and not self.chat.closed and not self.chat.pending and not self.chat.read_only
                    and capture.lane == 'broker' and capture.scope.owner_session == session
                    and capture.fence is None and not capture._used, 'E4_UNBOUND')
            capture.current()
            capture.fence = self.chat.lock
            self._capture = capture
        try:
            yield
        except BaseException:
            capture.abort()
            raise
        finally:
            with self.chat.lock:
                if self._capture is capture:
                    self._capture = None
                else:
                    capture.abort()
                if session in self.chat.pending or self.chat.closed:
                    capture.stop.set()
                capture.finish_turn()

    def capture_target(self, session, turn, target, zenodo):
        capture = self._capture
        if capture is not None:
            require(capture.scope.owner_session == session and turn == capture.operation and not zenodo
                    and target == (capture.scope.urls[0],capture.plan.name) and not capture._used, 'E4_EXACT_ONLY')
            capture.current()
        return capture

    @contextmanager
    def pair_for_turn(self, session, turn_id, channels):
        """One private host call around the ordinary owner turn. Never take channels from body fields."""
        from runtime.browser_agent.sparkhat_browser.p2_route import ReviewChannel
        with self.chat.lock:
            self.interlock.guard()
            require(not self.chat.closed and not self.chat.pending and not self._pair_turns and self._capture is None
                    and type(turn_id) is str and REQUEST_ID.fullmatch(turn_id) and turn_id != '0'*32
                    and type(channels) is tuple and len(channels) == 2
                    and all(type(ch) is ReviewChannel and not ch.used for ch in channels)
                    and len({ch.link.identity for ch in channels}) == 2, 'SPARK_PRIVATE_LINK_REQUIRED')
            self.browser_broker.qualified_egress(session)
            conn = self._connection(session, Service.BROWSER_DOCUMENT)
            require(conn.page is None and conn.review is None and conn.observed is None
                    and not conn.cancel and not conn.grant, 'SPARK_PAIR_BUSY')
            self._pair_turns[session] = (turn_id, channels, conn.revision)
        try:
            yield
        except BaseException:
            with self.chat.lock:
                if conn.revision == self._pair_turns[session][2]:
                    conn.disconnect()
            raise
        finally:
            with self.chat.lock:
                self._pair_turns.pop(session, None)
                if conn.observed is None:
                    conn.page = None
                for ch in channels:
                    if not ch.used:
                        ch.used = True
                        ch.link.close()

    def bind_pair_turn(self, session, turn_id, read_turn, protected, guard, expires):
        from runtime.mission.spark_journey import Journey
        target, channels, revision = self._pair_turns[session]
        require(target == turn_id and self._connection(session, Service.BROWSER_DOCUMENT).revision == revision
                and read_turn is not None and read_turn.spark_path is None, 'SPARK_PAIR_TURN_CHANGED')
        read_turn.spark_path = Journey(self, read_turn, channels, guard, protected, expires)

    def stop(self, session):
        self.interlock.stop()
        if self.program and self.program.session == session:
            self.program.stop.set()
        if self._capture is not None and self._capture.scope.owner_session == session:
            self._capture.stop.set()
        self.search_clarifications.pop(session, None)
        for service, connection in self.sessions.get(session, {}).items():
            connection.disconnect(private=service is Service.GITHUB_PRIVATE)

    def prune(self, sessions):
        if self.program and self.program.session not in sessions:
            self.program.stop.set()
        if self.interlock.active and self.interlock.active.session not in sessions:
            self.interlock.stop()
        for owner_session, item in tuple(self.search_clarifications.items()):
            if owner_session not in sessions or item.grant.expires <= time.monotonic():
                self.search_clarifications.pop(owner_session, None)
        for session in self.sessions.keys() - sessions:
            self.stop(session)
            del self.sessions[session]
        for connections in self.sessions.values():
            browser = connections.get(Service.BROWSER_DOCUMENT)
            if browser and browser.review and browser.review.deadline_ns <= time.monotonic_ns():
                browser.review = None
            if browser and browser.page and browser.page.expires <= time.monotonic():
                browser.page = browser.observed = None

    def remember_search(self, session, model, turn, message, expires, previous=None):
        deadline = min(expires, previous.grant.expires if previous else time.monotonic() + 120)
        if deadline <= time.monotonic():
            return None
        grant = Grant(uuid4().hex, deadline,
                      Operation('web_search', 'Read public Zenodo index', ('url',)), (ZENODO_INDEX,))
        self.search_clarifications[session] = SearchClarification(grant, session, model, turn, message)
        return grant.id

    def search_clarification(self, session, model, key):
        item = self.search_clarifications.get(session)
        if (item and item.owner_session == session and item.model == model and item.grant.id == key
                and item.grant.scope == (ZENODO_INDEX,) and item.grant.expires > time.monotonic()):
            return item
        return None

    def public_spark_status(self, session, operation, urls, expires, guard):
        """Report the exact named native lane at the established owner boundary."""
        proof_scope = None
        if guard and expires is not None:
            guard()
            deadline = min(expires, time.monotonic() + 60)
            if 1 <= len(urls) <= 10 and deadline > time.monotonic():
                proof_scope = PublicHttpsScope(session, operation, deadline, tuple(sorted(urls))).digest
        return {'adapter': 'SparkhatBrowser', 'invoked': False, 'status': 'HELD',
                'reason': SYSTEM_EGRESS_UNVERIFIED, 'scope_sha256': proof_scope}

    def _connection(self, session, service):
        return self.sessions.setdefault(session, {}).setdefault(service, Connection())

    def _available(self, service):
        return (service is Service.SYNTHETIC or service is Service.GITHUB and self.chat.web_agent
                or service is Service.OPENROUTER and self.chat.live is not None
                or service is Service.BROWSER_DOCUMENT
                and type(self.browser_broker) is public_navigation.PublicNavigationBroker)

    def _app_configured(self):
        return self.github_app is not None and self.github_app.configured()

    @property
    def chromium_available(self):
        return self._available(Service.BROWSER_DOCUMENT) and self.browser_broker.chromium_enabled

    def document_readers(self, transport):
        require(self._available(Service.BROWSER_DOCUMENT), 'BROWSER_DOCUMENT_BROKER_UNBOUND')
        broker = self.browser_broker
        if transport == public_navigation.CHROMIUM_TRANSPORT:
            require(self.chromium_available, public_navigation.LIVE_BLOCKER)
            return broker.render, broker.verify_render
        require(transport == public_navigation.TRANSPORT, 'BROWSER_DOCUMENT_TRANSPORT_DENIED')
        return broker.read, broker.verify

    def agent_document(self, session, request_id, urls, protected, guard, *, transport=public_navigation.TRANSPORT,
                       exact_query=False, require_spark=False):
        self.interlock.guard()
        require(guard is not None, 'CONNECT_OWNER_REQUIRED')
        guard()
        read, verify = self.document_readers(transport)
        if require_spark:
            require(transport == public_navigation.CHROMIUM_TRANSPORT and self.browser_broker.spark_enabled,
                    SYSTEM_EGRESS_UNVERIFIED)
            read, verify = partial(read, require_spark=True), partial(verify, require_spark=True)
        require(len(urls) == 1, 'MOD_EXACT_SOURCE_REQUIRED')
        url, = urls
        require(not exact_query or transport == public_navigation.TRANSPORT, 'BROWSER_DOCUMENT_TRANSPORT_DENIED')
        origin = 'https://' + page_url(url, exact_query=exact_query).hostname
        request = public_navigation.NavigationRequest.from_owner(
            session, request_id, {'url': url, 'origin': origin}, protected, exact_query=exact_query)
        if exact_query:
            read, verify = partial(read, exact_query=True), partial(verify, exact_query=True)
        return request, partial(self._read_agent_document, request, read, verify, guard)

    @staticmethod
    def _read_agent_document(request, read, verify, guard, cancel, deadline, protected):
        guard()
        readback = read(request, cancel, deadline, protected=protected)
        cancel.check(deadline)
        verify(request, readback, protected=protected)
        guard()
        cancel.check(deadline)
        return readback

    def _enrollment(self, connection):
        enrollment = connection.enrollment
        if enrollment and enrollment.expires <= time.monotonic():
            connection.disconnect(private=True)
            return None
        return enrollment

    def view(self, session):
        services = []
        for service, descriptor in DESCRIPTORS.items():
            connection = self.sessions.get(session, {}).get(service, Connection())
            grant = connection.grant
            active = bool(grant and grant.expires > time.monotonic())
            available = self._available(service)
            account = service is Service.GITHUB_PRIVATE
            state = (State.HELD if not available else State.VERIFIED
                     if connection.verified and (active or service is Service.GITHUB)
                     else State.AUTHORIZED if active and service is Service.GITHUB
                     else State.CONNECTED if active else State.DISCONNECTED)
            evidence = None
            enrollment = None
            reason = 'BLOCKED_ENVIRONMENT' if service is Service.NOSANA else 'INTEGRATION_HELD' if not available else None
            if service is Service.BROWSER:
                reason = 'SPARK_BROWSER_OWNER_SESSION_REQUIRED'
            if service is Service.BROWSER_DOCUMENT:
                reason = None if available else 'BROWSER_DOCUMENT_BROKER_UNBOUND'
                state = State.READY if available else State.HELD
            if account:
                available = self._app_configured()
                enrollment = self._enrollment(connection)
                if not available and enrollment:
                    connection.disconnect(private=True)
                    enrollment = None
                active = bool(enrollment)
                state = (State.HELD if not available else State.DISCONNECTED if not enrollment
                         else State.VERIFIED if connection.verified else State.CONNECTED)
                evidence = enrollment.evidence if enrollment else None
                reason = None if enrollment else 'NEEDS_OWNER_CONNECTION'
            if service is Service.OPENROUTER and available:
                evidence = getattr(self.chat.live, 'catalog_evidence', None)
                state = (State.VERIFIED if evidence and not evidence['reason']
                         else State.CONNECTED if evidence and evidence['authentication_status'] == 'AUTHENTICATION_VERIFIED'
                         else State.HELD)
                reason = evidence['reason'] if evidence else None
            operations = [
                {'id': operation.id, 'label': operation.label,
                 'available': bool(enrollment and ('path' not in operation.fields or enrollment.target[2]))
                 if account else available and (operation.id != public_navigation.CHROMIUM_OPERATION
                                                or self.chromium_available),
                 'arguments': operation.schema(enrollment.target if enrollment else None, account=account)}
                for operation in descriptor.operations
            ]
            services.append({'id': service, 'label': descriptor.label, 'state': state,
                             'implemented': bool(operations), 'available': available, 'authorized': active,
                             'connected': service is not Service.GITHUB and state in (State.CONNECTED, State.VERIFIED),
                             'verified': state is State.VERIFIED, 'transport': descriptor.transport,
                             'reason': reason, 'operations': operations,
                             'grant': grant.view() if grant and grant.expires > time.monotonic() else None,
                             'readback': connection.result if not account or active else None,
                             'binding_evidence': evidence,
                             **({'readiness': {
                                 'system_egress': SYSTEM_EGRESS_UNVERIFIED,
                                 'download_capture': DOWNLOAD_STAGING_UNVERIFIED,
                                 'agent_actions': OWNER_TOOL_BINDING_UNVERIFIED,
                             }} if service is Service.BROWSER else {}),
                             **({'enrollment': enrollment.view() if enrollment else None} if account else {})})
        result = {'services': services}
        pair = self.pair_status(session)
        if pair:
            result['c5'] = pair
        return result

    def pair_status(self, session):
        """Under chat.lock. Polling a decision does not probe other services or change grants."""
        current = self.sessions.get(session, {}).get(Service.BROWSER_DOCUMENT)
        if not current:
            return None
        if not current.observed:
            return dict(current.last_pair) if current.last_pair else None
        if current.controller and current.cancel and self.chat.pending.get(session) is current.cancel:
            ready = current.controller.view(session)
            if ready:
                return ready
        return dict(state='HELD', turn=current.observed.frame.turn_id, automatic_retry=False)

    def preview(self, session, target, expires, protected):
        repo, branch, path = target
        if path and (len(path) > 160 or not modular_github.PATH.fullmatch(path)):
            return None
        service = Service.GITHUB
        deadline = expires
        account = self.sessions.get(session, {}).get(Service.GITHUB_PRIVATE)
        enrollment = self._enrollment(account) if account else None
        if enrollment and repo.casefold() == enrollment.target[0].casefold():
            expected_repo, expected_branch, expected_path = enrollment.target
            require(repo == expected_repo and branch == expected_branch and (not path or path == expected_path),
                    'CONNECT_SCOPE_DENIED')
            service = Service.GITHUB_PRIVATE
            deadline = min(expires, enrollment.expires) if expires is not None else None
        elif not (self._available(service) and repo in modular_github.REPOSITORIES
                  and branch == modular_github.BRANCH):
            return None
        require(deadline is not None and deadline > time.monotonic(), 'CONNECT_EXPIRED')
        operation = GITHUB_OPERATIONS['github_source' if path else 'github_repository']
        if service is Service.GITHUB:
            modular_github.selection(dict(repository=repo, branch=branch, path=path), {operation.id})
        require(not protected(path), 'MOD_PROTECTED_VALUE')
        proposal = Grant(uuid4().hex, min(deadline, time.monotonic() + GRANT_SECONDS), operation,
                         target if path else target[:2])
        self._connection(session, service).proposal = proposal
        return {**proposal.view(), 'label': operation.label, 'service': service,
                **({'binding': enrollment.view()} if service is Service.GITHUB_PRIVATE else {})}

    def _claim_path(self, id_):
        return self.chat.state / ('connect-' + id_ + '.json')

    def _claim(self, id_, receipt):
        path = self._claim_path(id_)
        try:
            with path.open('x') as handle:
                json.dump(receipt, handle)
                handle.flush()
                os.fsync(handle.fileno())
        except FileExistsError:
            raise ExactCallError('CONNECT_NO_REPLAY') from None
        fd = os.open(self.chat.state, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return path

    def request(self, session, body, expires, protected, guard):
        with self.interlock.traffic('POST',PATH):
            return self._dispatch(session,body,expires,protected,guard)

    def _dispatch(self, session, body, expires, protected, guard):
        if type(body) is dict and body.get('service') == Service.BROWSER_DOCUMENT:
            if body.get('action') in ('show_second','return_first','owner_stop'):
                return self._owner_step(session, body, expires, guard)
            return self._browser_document(session, body, expires, protected, guard)
        with self.chat.lock:
            require(not self.chat.closed, 'QUESTION_SESSION_REQUIRED')
            if body is None:
                return 200, self.view(session)
            require(type(body) is dict and type(body.get('service')) is str
                    and body['service'] in DESCRIPTORS and type(body.get('action')) is str)
            service = Service(body['service'])
            action = body['action']
            account = service is Service.GITHUB_PRIVATE
            fields = {
                'connect': {'id'}, 'disconnect': set(), 'approve': {'id', 'operation', 'arguments'},
                'read': {'id', 'grant', 'operation', 'arguments'},
                'enroll': {'id', 'installation_id', 'repository_id', 'repository', 'branch', 'path'},
            }
            require(action in fields, 'CONNECT_UNKNOWN_OPERATION')
            require(set(body) == fields[action] | {'service', 'action'})
            require(expires is not None and expires > time.monotonic(), 'CONNECT_EXPIRED')
            require(guard is not None, 'CONNECT_OWNER_REQUIRED')
            guard()
            if account and action != 'disconnect' and not self._app_configured():
                bound = self.sessions.get(session, {}).get(service)
                if bound:
                    bound.disconnect(private=True)
                raise ExactCallError('NEEDS_OWNER_CONNECTION')
            require(account or self._available(service) and service is not Service.OPENROUTER, 'CONNECT_HELD')
            connection = self._connection(session, service)
            if action == 'disconnect':
                connection.disconnect(private=account)
                return 200, self.view(session)
            id_ = body['id']
            require(type(id_) is str and REQUEST_ID.fullmatch(id_))
            require(not self._claim_path(id_).exists(), 'CONNECT_NO_REPLAY')
            require(session not in self.chat.pending and not (self.chat.swarm and self.chat.swarm.busy), 'MOD_BUSY')
            deadline = min(expires, time.monotonic() + GRANT_SECONDS)
            if action == 'connect':
                require(service is Service.SYNTHETIC, 'CONNECT_EXACT_APPROVAL_REQUIRED')
                require(not connection.grant or connection.grant.expires <= time.monotonic(),
                        'CONNECT_ALREADY_CONNECTED')
                self._claim(id_, {'service': service, 'action': action, 'state': State.CONNECTED})
                connection.grant = Grant(id_, deadline, SAMPLE)
                connection.verified = False
                return 200, self.view(session)

            previous = connection.enrollment
            enrollment = self._enrollment(connection) if account else None
            if action == 'enroll':
                require(account, 'CONNECT_UNKNOWN_OPERATION')
                require(not enrollment, 'CONNECT_ALREADY_CONNECTED')
                enrollment = self._new_enrollment(body, deadline, protected)
                grant = None
                operation = 'enroll'
                scope = enrollment.view()
            else:
                if action == 'approve':
                    require(service in (Service.GITHUB, Service.GITHUB_PRIVATE), 'CONNECT_UNKNOWN_OPERATION')
                    grant = connection.proposal
                    expected = id_
                else:
                    require(service is Service.SYNTHETIC, 'CONNECT_UNKNOWN_OPERATION')
                    grant = connection.grant
                    expected = body['grant']
                if account:
                    require(enrollment, 'CONNECT_EXPIRED' if previous else 'CONNECT_SCOPE_DENIED')
                operation = body['operation']
                known = {item.id for item in DESCRIPTORS[service].operations}
                require(type(operation) is str and operation in known, 'CONNECT_UNKNOWN_OPERATION')
                require(grant and grant.id == expected, 'CONNECT_SCOPE_DENIED')
                require(grant.expires > time.monotonic(), 'CONNECT_EXPIRED')
                scope = grant.view()['scope']
                require(operation == grant.operation.id and type(body['arguments']) is dict
                        and body['arguments'] == scope, 'CONNECT_ARGUMENTS_DENIED')
                deadline = min(deadline, grant.expires)
            cancel = GuardedCancellation(guard)
            receipt = {'id': id_, 'service': service.value, 'operation': operation, 'scope': scope, 'state': 'CLAIMED',
                       'transport': DESCRIPTORS[service].transport, 'automatic_retry': False}
            if account:
                receipt.update(transport='LIVE_GITHUB_APP_GET' if self.github_app.mode == 'LIVE'
                               else 'OFFLINE_GITHUB_APP_FIXTURE',
                               enrollment=enrollment.view())
            path = self._claim(id_, receipt)
            if action == 'approve':
                connection.proposal = None
                connection.grant = grant
            connection.cancel = self.chat.pending[session] = cancel
            connection.verified = False

        deadline = min(deadline, time.monotonic() + 15)
        try:
            cancel.check(deadline)
            if service is Service.GITHUB:
                from runtime.mission.modular_commander import CommanderTurn

                scope = {'path': '', **receipt['scope']}
                commander = CommanderTurn([grant.operation.id], '', id_, deadline, github=scope)
                try:
                    observation = commander.dispatch(grant.operation.id, {}, protected, cancel, deadline)
                    data = observation['observation']['metadata']['data']
                finally:
                    if commander.receipts:
                        receipt['adapter'] = commander.receipts[0]
            elif account:
                data = self._read_account(enrollment, operation, receipt, protected, cancel, deadline)
            else:
                data = {'name': 'Sample sensor', 'value': 42, 'source': 'AIOA Connect synthetic fixture'}
            with self.chat.lock:
                cancel.check(deadline)
                receipt.update(state='ENROLLED' if action == 'enroll' else 'OBSERVED',
                               observed_at=datetime.now(timezone.utc).isoformat(),
                               data_sha256=hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest())
                result = {'receipt': receipt, 'data': data}
                retained = {'receipt': receipt} if account else result
                self.write_atomic(path, retained)
                if action == 'enroll':
                    connection.enrollment = enrollment
                connection.verified = action != 'enroll'
                connection.result = retained
                return 200, result
        except (ExactCallError, AdmissionError) as error:
            with self.chat.lock:
                receipt.update(state='STOPPED' if cancel.cancelled else 'UNAVAILABLE',
                               reason=error.code if isinstance(error, ExactCallError) else 'CORE_ADMISSION_DENIED')
                if account and receipt['reason'] in {
                    'GITHUB_APP_ACCESS_LOST', 'GITHUB_APP_REPOSITORY_NOT_VISIBLE',
                    'GITHUB_APP_SCOPED_TOKEN_REJECTED', 'GITHUB_INSTALLATION_BINDING', 'GITHUB_CREDENTIAL_SCOPE_DENIED',
                    'GITHUB_PRIVATE_CREDENTIAL_REQUIRED', 'MOD_GITHUB_PRIVATE_REPOSITORY_REQUIRED',
                }:
                    connection.disconnect(private=True)
                failure = {'receipt': receipt}
                if not account or connection.enrollment and not cancel.cancelled:
                    connection.result = failure
                self.write_atomic(path, failure)
            raise
        finally:
            with self.chat.lock:
                if action == 'approve':
                    connection.grant = None
                connection.cancel = None
                self.chat.pending.pop(session)
                self.chat._release_writer()

    def _spark_link(self, session, body, protected, broker):
        """Resolve the same opaque reference at preparation and again just before use."""
        require(set(body) == {'action', 'id', 'service', 'operation', 'arguments', 'scope'}
                and type(body['arguments']) is dict, 'SPARK_ARGUMENTS_DENIED')
        call = spark.SparkToolCall(spark.CLICK, tuple(body['arguments'].items()))
        require(call.valid(), 'SPARK_ARGUMENTS_DENIED')
        connection = self._connection(session, Service.BROWSER_DOCUMENT)
        page = connection.page
        require(page and page.broker is broker and page.transport == public_navigation.CHROMIUM_TRANSPORT
                and time.monotonic() < page.expires
                and page.spark_references is not None, 'SPARK_REFERENCE_DENIED')
        references = page.spark_references
        live = not broker.offline_chromium
        if live:
            require(page.dom_sha256 and references.generation == 1 and len(page.responses) <= 1
                    and page.egress_sha256 == canonical_sha256(broker.qualified_egress(session)),
                    'SPARK_REFERENCE_DENIED')
        target = references.resolve_link(call, session=session, origin=page.origin,
                                         dom_sha256=page.dom_sha256, egress_sha256=page.egress_sha256)
        require(target is not None, 'SPARK_REFERENCE_DENIED')
        require(body['scope'] == {'method': 'GET', 'url': target}, 'SPARK_LINK_SCOPE_DENIED')
        require(not self.chat.pending and not (self.chat.swarm and self.chat.swarm.busy)
                and self.chat.coding_thread is None, 'MOD_BUSY')
        request = public_navigation.NavigationRequest.from_owner(
            session, body['id'], {'url': target, 'origin': page.origin}, protected)
        return connection, page, references, call, target, request, live

    def controlled_disclosure(self, session, admission, expires, protected, guard):
        """E2 private host entry. Requires the original active Core, one sealed read and a separate warrant."""
        from runtime.browser_agent.sparkhat_browser import e2_control as e2
        require(type(admission) is e2.Interaction and callable(guard) and callable(protected)
                and expires is not None, 'E2_NATIVE_REQUIRED')
        with self.chat.lock:
            self.interlock.guard()
            guard()
            conn = self._connection(session,Service.BROWSER_DOCUMENT)
            page = conn.page
            require(not self.chat.closed and not self.chat.pending and not self._pair_turns and not self.program
                    and self._capture is None and not (self.chat.swarm and self.chat.swarm.busy)
                    and self.chat.coding_thread is None and not conn.review and not conn.cancel and not conn.controller
                    and not conn.observed and not conn.grant and page is not None and page.broker is self.browser_broker
                    and not admission.spent and time.monotonic() < expires,'E2_BUSY')
            approved = admission.verify(page,session,protected)
            admission.spent = True
            limit = min(expires,page.expires,approved['expires_ns']/1e9,time.monotonic()+12)
            claim = dict(id=approved['id'],operation=e2.SCOPE,subject_sha256=canonical_sha256(approved),
                         signature_chain=admission.claim,automatic_retry=False,state='CLAIMED')
            def active():
                with self.chat.lock:
                    self.interlock.guard()
                    guard()
                    require(not self.chat.closed and self.browser_broker is page.broker and conn.cancel is token
                            and self.chat.pending.get(session) is token and not conn.page,'E2_REVOKED')

            class Token(GuardedCancellation):
                @property
                def cancelled(self):
                    if super().cancelled:
                        return True
                    try:
                        active()
                        admission.current()
                    except Exception:
                        self._signal()
                        return True
                    return False

            token = Token(active)
            path = self._claim(approved['id'],claim)
            conn.page = None
            self.chat.pending[session] = conn.cancel = token
        try:
            result = e2._run(admission,approved,page.responses[0][3],token,limit,self.chat.lock)
            with self.chat.lock:
                token.check(limit)
                self._settle_lab_claim(path,{**claim,'state':'HELD','measurement':result})
                return dict(state='HELD',live_verified=False,automatic_retry=False,
                            measurement_sha256=canonical_sha256(result),cleanup=result['cleanup'])
        except Exception as error:
            if isinstance(error,ExactCallError) and error.code == 'BROWSER_RECEIPT_WRITE_UNKNOWN':
                raise
            with self.chat.lock:
                self._settle_lab_claim(path,{**claim,'state':'UNKNOWN'})
            raise ExactCallError('E2_UNKNOWN') from None
        finally:
            with self.chat.lock:
                if conn.cancel is token:
                    conn.cancel = None
                if self.chat.pending.get(session) is token:
                    self.chat.pending.pop(session)
                self.chat._release_writer()
            admission.close()

    def retained_pair(self, session, body, expires, protected, guard, channel, *, witness, observer_pin, decisions):
        """One private controller attached to an already settled task. The web API cannot bind peers."""
        from runtime.browser_agent.sparkhat_browser.c5_return import Retained
        from runtime.browser_agent.sparkhat_browser.p2_route import PAIR, ReviewChannel
        with self.chat.lock:
            require(not self.chat.closed and callable(guard) and not self.chat.pending and not self._pair_turns
                    and type(channel) is ReviewChannel and not channel.used
                    and type(body) is dict and body.get('operation') == PAIR and 'retained' not in body,
                    'C5_PRIVATE_CHANNEL')
            guard()
            conn = self._connection(session, Service.BROWSER_DOCUMENT)
            _, tasks = self.chat.public_context.get(session, (None, ()))
            require(tasks and conn.observed is not None and conn.observed.page is conn.page
                    and conn.controller is None and conn.review is None, 'C5_SETTLED_PAIR_REQUIRED')
            pair = conn.observed
            task = pair.current(session, self.browser_broker)
            control = Retained(observed=pair, binding=body['binding'], owner_session=session, settled=tasks[-1],
                               witness=witness, observer_pin=observer_pin, decisions=decisions, lock=self.chat.lock,
                               protected=protected)
            from runtime.browser_agent.sparkhat_browser.c5_return import commitments
            question = dict(body, retained=commitments(pair,tasks[-1],task))
            conn.controller = control
            conn.last_pair = None
        try:
            status, measurement = self.review_and_dispatch(session, question, expires, protected, guard, channel)
            with self.chat.lock:
                guard()
                require(conn.controller is control and conn.observed is pair and control.done and status == 200
                        and measurement['cleanup'] == 'VERIFIED' and measurement['state'] == 'HELD'
                        and measurement['live_verified'] is False, 'C5_RELEASE_UNVERIFIED')
                conn.last_pair = dict(state='MEASURED_HELD',turn=pair.frame.turn_id,automatic_retry=False,
                                      cleanup=measurement['cleanup'],measurement_sha256=measurement['measurement_sha256'])
                return status, measurement
        finally:
            with self.chat.lock:
                if conn.controller is control:
                    conn.controller = conn.observed = conn.page = None
                control.close()

    def _owner_step(self, session, body, expires, guard):
        from runtime.browser_agent.sparkhat_browser.c5_return import Retained
        from runtime.host_authority_platform import PlatformHeld
        with self.chat.lock:
            require(not self.chat.closed and callable(guard) and expires is not None and expires > time.monotonic()
                    and type(body.get('id')) is str and REQUEST_ID.fullmatch(body['id']), 'C5_OWNER_REQUIRED')
            guard()
            conn = self._connection(session, Service.BROWSER_DOCUMENT)
            control = conn.controller
            require(type(control) is Retained and conn.cancel is not None and control.view(session)
                    and self.chat.pending.get(session) is conn.cancel
                    and type(body['id']) is str and REQUEST_ID.fullmatch(body['id'])
                    and not os.path.lexists(self._claim_path(body['id']))
                    and not os.path.lexists(self.chat.state / ('turn-' + body['id'] + '.json')),
                    'C5_NOT_WAITING')
            try:
                return 202, control.offer(session, body)
            except (TypeError, ValueError, KeyError, OSError, PlatformHeld):
                raise ExactCallError('C5_CONTINUATION_DENIED') from None

    @staticmethod
    def _observed_pair(conn, body):
        if conn.controller is None:
            require('retained' not in body and conn.observed is None, 'C5_PRIVATE_CHANNEL')
            return None
        from runtime.browser_agent.sparkhat_browser.c5_return import commitments
        ctrl = conn.controller
        pair = conn.observed
        require(pair is not None and pair is ctrl.observed and pair.page is conn.page
                and ctrl.binding == body['binding'] and body.get('retained') ==
                commitments(pair,ctrl.settled,ctrl.binding['task']),
                'C5_PAIR_CHANGED')
        return pair

    def review_and_dispatch(self, session, body, expires, protected, guard, channel):
        """For the protected Core only. One attempt, no fallback on channel loss or STOP."""
        from runtime.browser_agent.sparkhat_browser import p2_route
        from runtime.host_authority_platform import PlatformHeld
        require(type(channel) is p2_route.ReviewChannel, 'SPARK_PRIVATE_LINK_REQUIRED')
        try:
            # Freeze input before calling external owner/session guards.
            frozen = json.loads(p2_route.canonical_bytes(body))
            pending = self.prepare_spark(session, frozen, expires, protected, guard, _private=True)
        except (ValueError, TypeError, RecursionError):
            raise ExactCallError('SPARK_P2_PREPARATION_DENIED') from None
        started = False

        def current():
            with self.chat.lock:
                guard()
                conn = self.sessions.get(session, {}).get(Service.BROWSER_DOCUMENT)
                require(not self.chat.closed and conn is not None and conn.review is pending
                        and conn.page is pending.page and self.browser_broker is pending.broker
                        and not self.chat.pending and not conn.grant and not conn.cancel
                        and time.monotonic_ns() < pending.deadline_ns, 'SPARK_P2_REVOKED')

        try:
            # Never keep the chat lock while waiting for a private role or a cleanup acknowledgement.
            with channel.publication(pending, frozen, current) as seal:
                current()
                started = True
                result = self._browser_document(session, frozen, expires, protected, guard,
                                                ticket=(pending, seal, channel))
            return result
        except (PlatformHeld, OSError, TypeError, KeyError, ValueError, RecursionError):
            raise ExactCallError('SPARK_P2_RECONCILE_REQUIRED' if started else 'SPARK_P2_REVOKED') from None
        finally:
            with self.chat.lock:
                conn = self.sessions.get(session, {}).get(Service.BROWSER_DOCUMENT)
                if conn is not None and conn.review is pending:
                    conn.review = None

    def prepare_spark(self, session, body, expires, protected, guard, *, _private=False):
        """Private Core handoff. No request path, signer, reservation or browser operation here."""
        from runtime.browser_agent.sparkhat_browser import document_pair, p2_route
        from runtime.browser_agent.sparkhat_browser._h2_http import _Held
        with self.chat.lock:
            self.interlock.guard()
            require(not self.chat.closed and callable(guard) and callable(protected)
                    and expires is not None and expires > time.monotonic(), 'CONNECT_OWNER_REQUIRED')
            conn = self._connection(session, Service.BROWSER_DOCUMENT)
            revision = conn.revision
            guard()
            broker = self.browser_broker
            require(type(body) is dict and body.get('service') == Service.BROWSER_DOCUMENT
                    and type(broker) is public_navigation.PublicNavigationBroker
                    and broker.spark_enabled and not broker.offline_chromium,
                    public_navigation.LINK_QUALIFICATION_REQUIRED)
            page = conn.page
            require(not self.chat.pending and not (self.chat.swarm and self.chat.swarm.busy)
                    and self.chat.coding_thread is None and not conn.grant and not conn.cancel,
                    'MOD_BUSY')
            require(conn.review is None, 'SPARK_P2_REVIEW_PENDING')
            key = body.get('action'), body.get('operation')
            try:
                if key == ('read', public_navigation.CHROMIUM_OPERATION):
                    require(set(body) == {'service','action','operation','id','arguments','navigation'}
                            and body['navigation'] in ('spark_p2', 'spark_p2_pair'), 'SPARK_ARGUMENTS_DENIED')
                    request = public_navigation.NavigationRequest.from_owner(
                        session, body['id'], body['arguments'], protected)
                    op, parent, effect = spark.READ, None, request.digest
                elif key == ('approve', spark.CLICK):
                    _, _, refs, call, _, request, _ = self._spark_link(session, body, protected, broker)
                    op, parent = spark.CLICK, refs.snapshot_sha256
                    effect = p2_route.link_effect(request, call, page)
                    expires = min(expires, page.expires)
                elif key == ('approve', p2_route.PAIR):
                    require(set(body) - {'retained'} == {'service','action','operation','id','arguments','binding'}
                            and page and page.expires > time.monotonic() and type(body['binding']) is dict,
                            'C5_PAIR_REQUIRED')
                    request = public_navigation.NavigationRequest.from_owner(
                        session, body['id'], body['arguments'], protected)
                    observed = self._observed_pair(conn, body)
                    _, _, effect = document_pair._plan(page, broker, session, protected, request,
                                                       body['binding'], observed=observed)
                    op, parent = p2_route.PAIR, page.spark_references.snapshot_sha256
                    expires = min(expires, page.expires)
                else:
                    raise ExactCallError('SPARK_ARGUMENTS_DENIED')
                require(not os.path.lexists(self._claim_path(request.request_id)), 'CONNECT_NO_REPLAY')
                review = p2_route.prepare(broker, page, body, request, op, parent, effect, expires)
            except (TypeError, ValueError, KeyError, OSError, _Held, RecursionError):
                raise ExactCallError('SPARK_P2_PREPARATION_DENIED') from None
            guard()
            require(not self.chat.closed and self.browser_broker is broker and conn.page is page
                    and self.sessions.get(session, {}).get(Service.BROWSER_DOCUMENT) is conn
                    and conn.revision == revision and not conn.grant and not conn.cancel
                    and conn.review is None and not self.chat.pending and time.monotonic_ns() < review.deadline_ns,
                    'SPARK_P2_PREPARATION_CHANGED')
            conn.review = review
            return review if _private else review.subject_bytes

    @staticmethod
    def _take_review(conn, body, broker, request, operation, parent, effect, ticket):
        from runtime.browser_agent.sparkhat_browser.p2_route import Prepared
        review, conn.review = conn.review, None
        require(type(review) is Prepared, 'SPARK_P2_PREPARATION_REQUIRED')
        require(ticket is None or ticket[0] is review, 'SPARK_P2_PREPARATION_CHANGED')
        return review.consume(body, conn.page, broker, request, operation, parent, effect, ticket)

    def _browser_document(self, session, body, expires, protected, guard, *, ticket=None):
        if body.get('action') == 'approve' and body.get('operation') == 'spark_browser.render_pair':
            return self._approve_pair(session, body, expires, protected, guard, ticket=ticket)
        if body.get('action') == 'approve' and body.get('operation') == spark.CLICK:
            return self._approve_spark_link(session, body, expires, protected, guard, ticket=ticket)
        with self.chat.lock:
            require(not self.chat.closed, 'QUESTION_SESSION_REQUIRED')
            require(guard is not None, 'CONNECT_OWNER_REQUIRED')
            require(expires is not None and expires > time.monotonic(), 'CONNECT_EXPIRED')
            guard()
            connection = self._connection(session, Service.BROWSER_DOCUMENT)
            if body.get('action') == 'disconnect' and set(body) == {'service', 'action'}:
                connection.disconnect()
                return 200, {'state': 'DISCONNECTED'}
            require(set(body) - {'navigation'} == {'service', 'id', 'action', 'operation', 'arguments'}
                    and body['action'] == 'read'
                    and body['operation'] in (public_navigation.OPERATION, public_navigation.CHROMIUM_OPERATION))
            transport = (public_navigation.CHROMIUM_TRANSPORT if body['operation'] == public_navigation.CHROMIUM_OPERATION
                         else public_navigation.TRANSPORT)
            read, verify = self.document_readers(transport)
            request = public_navigation.NavigationRequest.from_owner(
                session, body['id'], body['arguments'], protected)
            step = None
            previous = body.get('navigation')
            broker = self.browser_broker
            page = connection.page
            route = None
            if 'navigation' in body:
                semantic = transport == public_navigation.CHROMIUM_TRANSPORT and broker.offline_chromium
                if previous in ('spark_p2', 'spark_p2_pair'):
                    require(transport == public_navigation.CHROMIUM_TRANSPORT and broker.spark_enabled
                            and not broker.offline_chromium, public_navigation.LINK_QUALIFICATION_REQUIRED)
                    route = self._take_review(connection, body, broker, request, spark.READ, None, request.digest,
                                              ticket)
                    read, verify = partial(read, require_spark=True), partial(verify, require_spark=True)
                    expires = min(expires, time.monotonic() + GRANT_SECONDS)
                    step = DocumentLinkStep(request.url, request.origin, semantic=True, send_fence=self.chat.lock)
                    step._keep_for_pair = previous == 'spark_p2_pair'
                elif previous == 'open':
                    expires = min(expires, time.monotonic() + GRANT_SECONDS)
                    step = DocumentLinkStep(request.url, request.origin, semantic=semantic)
                else:
                    require(page is not None and page.dom_sha256 is None and time.monotonic() < page.expires
                            and previous == page.receipt_sha256 and page.broker is broker
                            and (request.origin, transport) == (page.origin, page.transport)
                            and request.url in page.links, 'BROWSER_LINK_SCOPE_DENIED')
                    expires = min(expires, page.expires)
                    step = DocumentLinkStep(request.url, request.origin, page.pins, semantic=semantic)
            require(not self.chat.pending and not (self.chat.swarm and self.chat.swarm.busy)
                    and self.chat.coding_thread is None, 'MOD_BUSY')
            def active():
                if route is None:
                    guard()
                    return
                with self.chat.lock:
                    guard()
                    require(not self.chat.closed and connection.cancel is cancel
                            and self.chat.pending.get(session) is cancel and self.browser_broker is broker,
                            'SPARK_P2_REVOKED')
                    route.check()

            cancel = GuardedCancellation(active)
            receipt = {'id': request.request_id, 'service': Service.BROWSER_DOCUMENT.value,
                       'operation': body['operation'], 'request_sha256': request.digest,
                       'transport': transport,
                       'state': 'CLAIMED',
                       'automatic_retry': False}
            if step is not None:
                receipt['navigation_parent_sha256'] = None if previous in ('open', 'spark_p2', 'spark_p2_pair') else previous
            if route is not None:
                route.check()
                receipt['native_route_sha256'] = route.seal
            path = self._claim(request.request_id, receipt)
            if step is not None:
                connection.page = None
                connection.cancel = cancel
            elif page and page.spark_references is not None:
                connection.page = replace(page, spark_references=None)
            self.chat.pending[session] = cancel

        deadline = min(expires, time.monotonic() + 10)
        try:
            with step.capture() if step is not None else nullcontext():
                readback = read(request, cancel, deadline, protected=protected)
            with self.chat.lock:
                cancel.check(deadline)
                verify(request, readback, protected=protected)
                cancel.check(deadline)
                result = {'receipt': readback.receipt, 'observation': readback.observation()}
                evidence = {'receipt': readback.receipt}
                references = None
                if step is not None:
                    require(self.browser_broker is broker and step.used and step.pins
                            and step.final_url == readback.document.final_url
                            and step.body_sha256 == readback.document.document_sha256, 'BROWSER_LINK_READBACK_DENIED')
                    link_receipt = {'schema': 'aioa.browser.document-links.v1',
                                    'parent_sha256': receipt['navigation_parent_sha256'],
                                    'document_receipt_sha256': readback.receipt['receipt_sha256'],
                                    'links_sha256': canonical_sha256(step.links), 'transport': transport}
                    if route is not None:
                        require(readback.dom is not None, 'SPARK_DOM_PROOF_INVALID')
                        link_receipt.update(native_route_sha256=route.seal, dom_sha256=canonical_sha256(readback.dom),
                                            egress_sha256=canonical_sha256(route.binding))
                    link_receipt['receipt_sha256'] = canonical_sha256(link_receipt)
                    evidence['navigation'] = link_receipt
                    result['navigation'] = {**link_receipt, 'links': [] if route else list(step.links)}
                    if step.semantic:
                        prior = page.spark_references if previous not in ('open', 'spark_p2', 'spark_p2_pair') else None
                        snapshot, references = spark.document_snapshot(
                            request, readback.document, step, mission=prior.mission if prior else request.request_id,
                            protected=protected, previous=prior, rendered=readback if route else None)
                        result['spark_snapshot'] = snapshot
                        if route is not None:
                            evidence['snapshot_sha256'] = references.snapshot_sha256
                            cancel.check(deadline)
                try:
                    self.write_atomic(path, evidence)
                except OSError:
                    # The durable claim still fences this ID if settlement failed.
                    raise ExactCallError('BROWSER_RECEIPT_WRITE_UNKNOWN') from None
                if step is not None:
                    connection.page = BrowserPage(link_receipt['receipt_sha256'], request.origin, transport, broker,
                                                  expires, () if route else step.links, frozenset(step.pins), references,
                                                  link_receipt.get('dom_sha256'), link_receipt.get('egress_sha256'),
                                                  ((request, readback, references, step._pair_body),)
                                                  if route and step._pair_body else ())
                return 200, result
        except (ExactCallError, AdmissionError, OSError) as error:
            if isinstance(error, ExactCallError) and error.code == 'BROWSER_RECEIPT_WRITE_UNKNOWN':
                raise
            with self.chat.lock:
                if route is not None:
                    reason = error.code if isinstance(error, ExactCallError) else 'SPARK_P2_EXECUTION_UNKNOWN'
                    self._settle_lab_claim(path, {**receipt, 'state': 'UNKNOWN', 'reason': reason})
                    raise ExactCallError(reason) from None
                if isinstance(error, OSError):
                    raise
                receipt.update(state='STOPPED' if cancel.cancelled else 'UNAVAILABLE',
                               reason=error.code if isinstance(error, ExactCallError) else 'CORE_ADMISSION_DENIED')
                self.write_atomic(path, {'receipt': receipt})
            raise
        finally:
            with self.chat.lock:
                if connection.cancel is cancel:
                    connection.cancel = None
                if self.chat.pending.get(session) is cancel:
                    self.chat.pending.pop(session)
                self.chat._release_writer()

    def _approve_spark_link(self, session, body, expires, protected, guard, *, ticket=None):
        """One approved GET. A live click requires a new native decision for the current snapshot."""
        with self.chat.lock:
            require(not self.chat.closed, 'QUESTION_SESSION_REQUIRED')
            require(callable(guard), 'CONNECT_OWNER_REQUIRED')
            guard()
            require(expires is not None and expires > time.monotonic(), 'CONNECT_EXPIRED')
            broker = self.browser_broker
            require(type(broker) is public_navigation.PublicNavigationBroker
                    and (broker.offline_chromium or broker.spark_enabled),
                    public_navigation.LINK_QUALIFICATION_REQUIRED)
            connection, page, references, call, target, request, live = self._spark_link(
                session, body, protected, broker)
            deadline = min(expires, page.expires, time.monotonic() + 10)
            grant = Grant(request.request_id, deadline, SPARK_LINK, (target,))
            mode = 'SPARK_BROKERED_DOM' if live else 'OFFLINE_FIXTURE'
            claim = {'id': grant.id, 'operation': grant.operation.id, 'state': 'CLAIMED',
                     'mode': mode, 'automatic_retry': False,
                     'effect_sha256': references.effect_digest(grant, call, target)}
            route = None
            if live:
                from runtime.browser_agent.sparkhat_browser.p2_route import link_effect
                intent = link_effect(request, call, page)
                route = self._take_review(connection, body, broker, request, spark.CLICK,
                                          references.snapshot_sha256, intent, ticket)
                claim.update(native_route_sha256=route.seal, intent_sha256=intent,
                             parent_snapshot_sha256=references.snapshot_sha256, egress_sha256=page.egress_sha256)
            path = self._claim(grant.id, claim)

            def active():
                with self.chat.lock:
                    guard()
                    require(not self.chat.closed and connection.grant is grant and connection.cancel is cancel
                            and self.chat.pending.get(session) is cancel and self.browser_broker is broker
                            and (broker.spark_enabled if live else broker.offline_chromium),
                            'SPARK_LINK_GRANT_REVOKED')
                    if route is not None:
                        route.check()

            cancel = GuardedCancellation(active)
            connection.page = None
            connection.grant, connection.cancel = grant, cancel
            self.chat.pending[session] = cancel

        def admit(proposed):
            cancel.check(deadline)
            return proposed == call

        def follow_link(_):
            nonlocal readback, next_references
            with step.capture():
                readback = broker.render(request, cancel, deadline, protected=protected,
                                         require_spark=live, exact_fixture=not live)
            broker.verify_render(request, readback, protected=protected, require_spark=live, exact_fixture=not live)
            cancel.check(deadline)
            observation, next_references = spark.document_snapshot(
                request, readback.document, step, mission=references.mission, protected=protected,
                previous=None if step._keep_for_pair else references, rendered=readback if live else None)
            return spark.SparkObservation(observation, mode, readback.receipt['receipt_sha256'])

        step = DocumentLinkStep(target, page.origin, page.pins, semantic=True, send_fence=self.chat.lock)
        step._keep_for_pair = live and len(page.responses) == 1
        readback = next_references = None
        try:
            outcome = spark.dispatch_spark_tool(call, pep=admit, executor=follow_link)
            require(outcome['state'] == 'OBSERVED', outcome['reason'])
            with self.chat.lock:
                cancel.check(deadline)
                receipt = {**claim, 'state': 'OBSERVED', 'spark_receipt_sha256': outcome['receipt']['receipt_sha256'],
                           'readback_sha256': readback.receipt['receipt_sha256']}
                if route is not None:
                    expected_slot = (request.request_id, 1) if step._keep_for_pair else (references.tab, 2)
                    require((next_references.tab, next_references.generation) == expected_slot
                            and next_references.dom_sha256 != page.dom_sha256
                            and next_references.egress_sha256 == page.egress_sha256, 'SPARK_DOM_PROOF_INVALID')
                    receipt.update(snapshot_sha256=next_references.snapshot_sha256,
                                   dom_sha256=next_references.dom_sha256)
                    cancel.check(deadline)
                self._settle_lab_claim(path, receipt)
                connection.page = BrowserPage(readback.receipt['receipt_sha256'], page.origin, page.transport,
                                              broker, page.expires, (), frozenset(step.pins), next_references,
                                              next_references.dom_sha256, next_references.egress_sha256,
                                              page.responses + ((request, readback, next_references, step._pair_body),)
                                              if live and step._pair_body else ())
                return 200, {**outcome, 'readback': readback.receipt, 'effect_sha256': claim['effect_sha256']}
        except (ExactCallError, AdmissionError, OSError) as error:
            if isinstance(error, ExactCallError) and error.code == 'BROWSER_RECEIPT_WRITE_UNKNOWN':
                raise
            reason = error.code if isinstance(error, ExactCallError) else 'SPARK_LINK_EXECUTION_UNKNOWN'
            with self.chat.lock:
                self._settle_lab_claim(path, {**claim, 'state': 'UNKNOWN', 'reason': reason})
            raise ExactCallError(reason) from None
        finally:
            with self.chat.lock:
                if connection.grant is grant:
                    connection.grant = None
                if connection.cancel is cancel:
                    connection.cancel = None
                if self.chat.pending.get(session) is cancel:
                    self.chat.pending.pop(session)
                self.chat._release_writer()

    def _approve_pair(self, session, body, expires, protected, guard, *, ticket=None):
        """One networkless C5 observation. Never grants another read or settles C5."""
        from runtime.browser_agent.sparkhat_browser import document_pair
        from runtime.browser_agent.sparkhat_browser.p2_route import PAIR

        with self.chat.lock:
            require(callable(guard) and not self.chat.closed and expires is not None
                    and expires > time.monotonic(), 'CONNECT_OWNER_REQUIRED')
            guard()
            require(set(body) - {'retained'} == {'action', 'id', 'service', 'operation', 'arguments', 'binding'}
                    and type(body['binding']) is dict, 'SPARK_ARGUMENTS_DENIED')
            binding = dict(body['binding'])
            request = public_navigation.NavigationRequest.from_owner(session, body['id'], body['arguments'], protected)
            connection = self._connection(session, Service.BROWSER_DOCUMENT)
            page, broker = connection.page, self.browser_broker
            require(page and page.expires > time.monotonic() and len(page.responses) == 2,
                    'C5_PAIR_REQUIRED')
            require(not self.chat.pending and not (self.chat.swarm and self.chat.swarm.busy)
                    and self.chat.coding_thread is None and not connection.grant, 'MOD_BUSY')
            try:
                observed = self._observed_pair(connection, body)
                control = connection.controller
                _, _, effect = document_pair._plan(page, broker, session, protected, request, binding,
                                                   observed=observed)
            except (TypeError, ValueError, KeyError):
                raise ExactCallError('C5_PAIR_DENIED') from None
            route = self._take_review(connection, body, broker, request, PAIR,
                                      page.spark_references.snapshot_sha256, effect, ticket)
            deadline = min(page.expires, expires, route.expected['expires_ns'] / 1e9, time.monotonic() + 20)
            claim = dict(id=request.request_id, operation=PAIR, native_route_sha256=route.seal,
                         state='CLAIMED', automatic_retry=False, effect_sha256=effect)

            def active():
                with self.chat.lock:
                    guard()
                    require(not self.chat.closed and self.browser_broker is broker and connection.cancel is cancel
                            and self.chat.pending.get(session) is cancel, 'SPARK_P2_REVOKED')
                    route.check()

            class PairCancellation(GuardedCancellation):
                @property
                def cancelled(self):
                    if super().cancelled:
                        return True
                    try:
                        active()
                    except Exception:
                        self._signal()
                        return True
                    return False

            cancel = PairCancellation(active)
            path = self._claim(request.request_id, claim)
            connection.page = None
            self.chat.pending[session] = connection.cancel = cancel
        try:
            result = document_pair.render_pair(route, page, session, protected, binding, cancel, deadline,
                                               control=control)
            with self.chat.lock:
                cancel.check(deadline)
                self._settle_lab_claim(path, {**claim, 'state': 'HELD', 'measurement': result})
                if control is not None:
                    return 200, dict(state='HELD', live_verified=False, automatic_retry=False,
                                     measurement_sha256=canonical_sha256(result), cleanup=result['worker_cleanup'])
                return 200, result
        except Exception as error:
            if isinstance(error, ExactCallError) and error.code == 'BROWSER_RECEIPT_WRITE_UNKNOWN':
                raise
            with self.chat.lock:
                self._settle_lab_claim(path, {**claim, 'state': 'UNKNOWN'})
            raise ExactCallError('C5_ATTEMPT_UNKNOWN') from None
        finally:
            with self.chat.lock:
                route.closed = True
                if connection.cancel is cancel:
                    connection.cancel = None
                if self.chat.pending.get(session) is cancel:
                    self.chat.pending.pop(session)
                self.chat._release_writer()

    def _run_browser_lab(self, session, request_id, arguments, expires, protected, guard,
                         choose, *, fixture_runner=None, turn_cancel=None):
        """Internal owner fixture boundary. The owner/Core guard comes from the host."""
        from runtime.mission import modular_commander as commander

        with self.chat.lock:
            self.interlock.guard()
            require(not self.chat.closed, 'QUESTION_SESSION_REQUIRED')
            require(callable(guard), 'CONNECT_OWNER_REQUIRED')
            require(expires is not None and expires > time.monotonic(), 'CONNECT_EXPIRED')
            guard()
            if turn_cancel is None:
                require(not self.chat.pending, 'MOD_BUSY')
            else:
                require(self.chat.private_lab and fixture_runner is None
                        and type(turn_cancel) is GuardedCancellation
                        and self.chat.pending == {session: turn_cancel}, 'LAB_COMPOSITION_DENIED')
                turn_cancel.check(expires)
            require(not (self.chat.swarm and self.chat.swarm.busy) and self.chat.coding_thread is None, 'MOD_BUSY')
            require(callable(choose) and (fixture_runner is None or callable(fixture_runner)),
                    'LAB_COMPOSITION_DENIED')
            request = commander.LabRequest.from_owner(session, request_id, arguments, protected)
            deadline = min(expires, time.monotonic() + 10)
            cancel = turn_cancel if turn_cancel is not None else GuardedCancellation(guard)
            receipt = {'id': request_id, 'operation': commander.LAB_INTERACTION,
                       'request_sha256': request.digest, 'origin': request.origin,
                       'state': 'CLAIMED', 'automatic_retry': False}
            require(commander._browser_slot.acquire(blocking=False), 'MOD_BROWSER_BUSY')
            try:
                path = self._claim(request_id, receipt)
            except BaseException:
                commander._browser_slot.release()
                raise
            self.chat.pending[session] = cancel

        try:
            try:
                result = commander.run_lab_interaction(
                    request, choose, cancel=cancel, deadline=deadline, protected=protected,
                    fence=self.chat.lock, fixture_runner=fixture_runner)
                with self.chat.lock:
                    cancel.check(deadline)
                    commander.verify_lab_interaction(request, result, simulated=fixture_runner is not None)
                    cancel.check(deadline)
                    self._settle_lab_claim(path, result['receipt'])
                    return result
            except ExactCallError as error:
                if error.code == 'BROWSER_RECEIPT_WRITE_UNKNOWN':
                    raise
                with self.chat.lock:
                    state = 'UNKNOWN'
                    if cancel.cancelled or error.code == 'QUESTION_STOPPED':
                        state = 'STOPPED'
                    elif error.code in {'CHROME_LOCAL_DEPENDENCY_UNAVAILABLE',
                                        'CHROME_LOCAL_NET_NAMESPACE_DENIED', 'CHROME_CLEANUP_UNKNOWN'}:
                        state = 'HELD'
                    receipt.update(state=state, reason=error.code)
                    self._settle_lab_claim(path, receipt)
                raise
        finally:
            with self.chat.lock:
                if turn_cancel is None:
                    self.chat.pending.pop(session)
                commander._browser_slot.release()
                self.chat._release_writer()

    def _settle_lab_claim(self, path, receipt):
        try:
            self.write_atomic(path, {'receipt': receipt})
        except OSError:
            raise ExactCallError('BROWSER_RECEIPT_WRITE_UNKNOWN') from None

    @staticmethod
    def _new_enrollment(body, deadline, protected):
        repository, branch, path = (body[name] for name in ('repository', 'branch', 'path'))
        installation_id, repository_id = body['installation_id'], body['repository_id']
        try:
            _validate_repository(repository_id, repository)
        except ValueError:
            raise ExactCallError('CONNECT_SCOPE_DENIED') from None
        require(_positive(installation_id)
                and type(branch) is str and len(branch) <= 120 and APP_BRANCH.fullmatch(branch)
                and '..' not in branch and not any(part.endswith(('.', '.lock')) for part in branch.split('/'))
                and type(path) is str and (not path or len(path) <= 160 and modular_github.PATH.fullmatch(path))
                and not any(protected(value) for value in (repository, branch, path)), 'CONNECT_SCOPE_DENIED')
        return Enrollment(installation_id, repository_id, (repository, branch, path), deadline, {})

    def _read_account(self, enrollment, operation, receipt, protected, cancel, deadline):
        from runtime.mission.modular_commander import admit_github_read

        repository, branch, _ = enrollment.target
        evidence = receipt['upstream'] = {}

        def project(transport, secret):
            denies = lambda text: protected(text) or secret(text)
            require(not any(denies(value) for value in enrollment.target), 'MOD_PROTECTED_VALUE')
            if operation == 'enroll':
                return enrollment.view()
            target = (repository, branch, receipt['scope'].get('path', ''))
            workspace = modular_github.PublicGitHubWorkspace(
                target, cancel, deadline, repository_id=enrollment.repository_id, scoped_transport=transport,
                scoped_visibility=evidence['identity']['visibility'])
            return workspace.read(operation, denies)

        try:
            data = self.github_app.read_repository(
                installation_id=enrollment.installation_id, repository_id=enrollment.repository_id,
                repository=repository, branch=branch, expected_identity=enrollment.evidence.get('identity'),
                cancel=cancel, deadline=deadline, evidence=evidence, project=project)
            if operation == 'enroll':
                enrollment.evidence.update(evidence)
                return data
            observation = admit_github_read(operation, receipt['id'], 'Observed an enrolled repository.',
                                            receipt, data)
        except (ExactCallError, AdmissionError):
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            cancel.check(deadline)
            reason = error.args[0] if type(error) is ValueError and error.args and error.args[0] in {
                'GITHUB_INSTALLATION_BINDING', 'GITHUB_CREDENTIAL_SCOPE_DENIED',
                'GITHUB_PRIVATE_CREDENTIAL_REQUIRED', 'GITHUB_CREDENTIAL_EXPIRED',
            } else 'MOD_GITHUB_READ_UNVERIFIED'
            if any(status in (401, 403, 404, 422)
                   for status in evidence.get('http_statuses', {}).get('repository_read', [])):
                reason = 'GITHUB_APP_ACCESS_LOST'
            raise ExactCallError(reason) from None
        receipt['provenance'] = {key: data[key] for key in ('head_sha', 'tree_sha', 'blob_sha', 'sha256') if key in data}
        return observation['metadata']['data']
