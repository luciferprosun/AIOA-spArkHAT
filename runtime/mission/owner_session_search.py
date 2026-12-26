"""Private recurring READ. Only the authenticated desktop can open a session.

The existing Unified Chat client sends questions, never enrollment material.
A grant covers one session. Each turn still consumes its own durable binding
and one Core decision per actual READ. Nothing here issues a human decision.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import os
import re
import stat
import subprocess
import threading
import time

from providers.exact import ExactCallError
from providers import modular_openrouter as provider
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256 as digest
from runtime.mission import owner_private_search as private, owner_search_live as live
from runtime.mission import owner_search_scope as scoped, owner_session_ledger as ledger
from runtime.mission.modular_agent_usage import SESSION_SEARCH as PROFILE, _limit, _month
from runtime.mission.modular_read import check
from runtime.mission.owner_session_risk import SCHEME, allowance, preflight as risk_preflight
from runtime.mission import owner_session_tools as tools
from runtime.tools import public_web

SCHEMA = 'aioa.owner.session-question.v2'
POLICY = 'OPR-PRIVATE-001 v2.0'
ACT_SHA256 = '02f37a5df7ff7fa075c434e304a00dc698dd69b826d9ce3b34a672dd874643f6'
HELD = 'OWNER_READ_SESSION_HELD'
ROLES = ('private_review', 'platform', 'owner')
DECISIONS = ('ACCEPT_SESSION_POLICY_RISK_AND_RELEASE', 'ALLOW_RECURRING_READ_AND_SANDBOX',
             'AUTHORIZE_RECURRING_READ')


def terms():
    return dict(profile=PROFILE, schema=SCHEMA, one_turn=False, default_enabled=False,
                policy=POLICY, policy_sha256=ACT_SHA256, assistance=private.ASSISTANCE,
                recurring=True, risk_scope=SCHEME, same_owner=True, separate_platform=True, budget_period='UTC_MONTH',
                consent='AUTHENTICATED_SESSION_AND_EXPLICIT_SEND', automatic_renewal=False,
                model=live.MODEL, upstream='openai', indexes=['brave OR wiby', 'zenodo'], https_only=True,
                anonymous_documents=True, method='GET', redirects=0, automatic_retry=False, parallel=1,
                read_approvals='ONE_PER_EFFECT', question_max_chars=480, query_max_bytes=160,
                tools=tools.definitions(), instructions_sha256=digest(tools.INSTRUCTION), history=False,
                max_input_tokens=tools.MAX_INPUT, output_tokens=tools.MAX_OUTPUT, max_usd=str(live.CAP),
                max_document_bytes=524288, read_seconds=10, model_seconds=8, chromium_seconds=8,
                render='PUBLIC_GET / NETWORKLESS_CHROMIUM', formal_live44='HELD', **tools.limits())


def release():
    from runtime.meta_hackathon.runtime_adapter import current_source

    version = live.release(natural=True)
    check(current_source(expected_files={'runtime/mission/OPR-PRIVATE-001-v2.md': ACT_SHA256})
          == (version['head'], version['seal']), HELD)
    return dict(version, terms_sha256=digest(terms()))


def _utc_end(month):
    year, n = map(int, month.split('-'))
    return int(datetime(year + n // 12, 1 + n % 12, 1, tzinfo=timezone.utc).timestamp())


def issuer_pair(owner, platform):
    """A reference to two independently authenticated channels. Never a decision."""
    check(private._pin(owner) and private._pin(platform) and owner != platform, HELD)
    return digest([PROFILE, 'issuers', owner, platform])


def _overview(role, scope):
    duty = {
        'private_review': 'Właściciel ocenia wydanie i ryzyko §3 po zapoznaniu się z opinią Sola.',
        'platform': 'Dysponent platformy sam decyduje o komputerze, izolacji, sieci i koncie OpenRouter.',
        'owner': 'Właściciel osobiście dopuszcza korzystanie z internetu w tej sesji.',
    }[role]
    end = datetime.fromtimestamp(scope['expires'], timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    return (f'Internet w Unified Chat · {ROLES.index(role) + 1} z 3\n{duty}\n\n'
            'Jedna sesja, wiele publicznych pytań. Każde wysłanie może kosztować do 0,0336896 USD '
            'także przy braku odpowiedzi. Kolejne pytania nie wymagają ponownej zgody na koszt.\n'
            f'Limit READ na {scope["budget_month"]} UTC wynosi {scope["monthly_usd"]} USD. '
            f'Pozostaje {scope["remaining_usd"]} USD. Sesja potrwa najpóźniej do {end}.\n'
            f'OpenRouter przekaże pytanie i dowody do OpenAI. Model dobiera zapytania do '
            f'{scope["index"]} i Zenodo oraz adresy HTTPS z wyników. Każdy odczyt wymaga decyzji Core. '
            f'Do {scope["capacity"]["total"]} odczytów, w tym do '
            f'{scope["capacity"]["providers"]["owner-public-read"]} dokumentów na pytanie. '
            f'Limit Brave na miesiąc wynosi {scope["brave_requests"]} zapytań po 0,005 USD nominalnie '
            'poza budżetem OpenRouter. Bez historii i automatycznych ponowień.\n'
            'Możesz odmówić lub wycofać zgodę przez STOP. Operator zatrzymuje sesję i potwierdza '
            'zatrzymanie. Dalej otworzy okno weryfikacji. Nie wpisuj hasła ani klucza API.\n\n')


def _operator_session():
    """Observe the previously authenticated local desktop without a second password prompt."""
    binary = '/usr/bin/loginctl'
    try:
        info = os.lstat(binary)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, HELD)
        report = subprocess.run(
            [binary, 'show-session', 'self', '--no-pager', '-p', 'Id', '-p', 'User', '-p', 'Active',
             '-p', 'Remote', '-p', 'LockedHint', '-p', 'Type'],
            env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=1, check=True)
        lines = report.stdout.splitlines()
        values = dict(line.split('=', 1) for line in lines)
        uid, sid = os.getuid(), values['Id']
        check(len(lines) == 6 and re.fullmatch(r'[A-Za-z0-9_-]{1,48}', sid) and uid == os.geteuid() != 0
              and values['Type'] in ('x11', 'wayland')
              and values == dict(Id=sid, User=str(uid), Active='yes', Remote='no',
                                 LockedHint='no', Type=values['Type']), HELD)
        return digest([PROFILE, uid, sid, values['Type'], os.getpid()])
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        raise ExactCallError(HELD) from None


def _credential(key):
    check(type(key) is str and key and key.isascii() and key.isprintable(), live.ROUTE)
    return hashlib.sha256(key.encode('ascii')).digest()


@dataclass(frozen=True, repr=False)
class _Grant:
    scope: dict
    pins: tuple
    principal: str
    valid_until: int
    deadline: float
    credential: bytes
    binding: str
    marker_pin: str


@dataclass(frozen=True, repr=False)
class SessionIntake(live.QuestionIntake):
    release_sha256: str
    sol_note_sha256: str
    history_sha256: str
    issuer_pair_sha256: str
    mandate_expires: int
    stopped: threading.Event = field(default_factory=threading.Event, init=False)
    grant: _Grant | None = field(default=None, init=False)

    def __post_init__(self):
        anchors = (self.release_sha256, self.sol_note_sha256, self.history_sha256, self.issuer_pair_sha256)
        check(all(private._pin(p) for p in anchors) and len({*anchors, ACT_SHA256}) == 5
              and type(self.mandate_expires) is int and time.time() < self.mandate_expires <= private.EXPIRES, HELD)
        try:
            backend = public_web.search_provider()
            check(backend in (public_web.WIBY, public_web.BRAVE), HELD)
            brave = backend is public_web.BRAVE
            quota = _limit('AIOA_AGENT_BRAVE_MONTHLY_REQUESTS', integer=True) if brave else 0
            check(not brave or quota > 0, HELD)
            object.__setattr__(self, 'backend', backend)
            object.__setattr__(self, 'quota', quota)
            object.__setattr__(self, '_index_pin', _credential(public_web._brave_key()) if brave else None)
            object.__setattr__(self, 'directory_ids', self._directories())
            object.__setattr__(self, 'operator_session', _operator_session())
            object.__setattr__(self, 'state_pin', live._state(self.root))
            object.__setattr__(self, 'month', _month())
            object.__setattr__(self, 'admitted_after', int(time.time()))
            object.__setattr__(self, 'session_cap', min(self.mandate_expires, _utc_end(self.month)))
            object.__setattr__(self, 'limit', _limit('AIOA_AGENT_MONTHLY_USD'))
            check(self.limit >= live.CAP and _limit('AIOA_AGENT_TURN_USD') >= live.CAP, ledger.LIMIT)
            self.validate()
            history = ledger.Journal(self.root / 'modular-chat', self.history_sha256)
            object.__setattr__(self, 'journal', history)
        except (OSError, ValueError, TypeError, RecursionError):
            raise ExactCallError(HELD) from None

    @property
    def directory(self):
        return self.root / 'decisions' / 'session-v2'

    def _directories(self):
        folders = (self.root, self.root / 'modular-chat', self.directory.parent,
                   self.directory.parent / 'private-v1', self.directory)
        check(not any(ledger.stop_present(os.listdir(p)) for p in folders), HELD)
        return tuple(tuple(live._identity(p, stat.S_ISDIR)) for p in folders)

    def web_host(self, *, port):
        check(type(port) is int and port == 0 and self.grant is None, HELD)
        return super().web_host(port=port)

    def check_operator(self):
        try:
            check(_operator_session() == self.operator_session, HELD)
        except ExactCallError:
            self.stopped.set()
            raise

    def validate(self):
        try:
            self._validate()
        except BaseException:
            if self.grant is not None:
                self.stopped.set()
            raise

    def require_index_key(self, candidate):
        check(self.backend is public_web.BRAVE
              and hmac.compare_digest(self._index_pin, _credential(candidate)), live.ROUTE)

    def _index_valid(self):
        if self.backend is public_web.WIBY:
            return super()._index_valid()
        return (os.environ.get('AIOA_SEARCH_PROVIDER') == 'brave'
                and self.backend is public_web.search_provider() is public_web.BRAVE
                and self.quota == _limit('AIOA_AGENT_BRAVE_MONTHLY_REQUESTS', integer=True)
                and hmac.compare_digest(self._index_pin, _credential(public_web._brave_key())))

    def _validate(self):
        try:
            super().validate()
            check(not self.stopped.is_set() and self._directories() == self.directory_ids
                  and live._state(self.root) == self.state_pin and self.month == _month()
                  and self.admitted_after <= time.time() < self.session_cap <= self.mandate_expires
                  and self.limit == _limit('AIOA_AGENT_MONTHLY_USD')
                  and _limit('AIOA_AGENT_TURN_USD') >= live.CAP, HELD)
            private._note(self.directory / 'sol-review.md', self.sol_note_sha256, self.release_sha256)
            grant = self.grant
            if grant is not None:
                check(time.monotonic() < grant.deadline and time.time() < grant.valid_until
                      and digest([grant.scope, grant.pins]) == grant.binding, HELD)
                check(self.chain(grant.scope, grant.pins, grant.principal) == grant.valid_until, HELD)
                record = self._marker(grant.binding, grant.valid_until, grant.scope, grant.pins)
                path = self.root / 'modular-chat' / ('connect-' + record['id'] + '.json')
                check(live._packet(path, grant.marker_pin) == record, HELD)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise ExactCallError(HELD) from None

    def _marker(self, binding, until, scope, pins):
        return dict(id=digest([PROFILE, binding])[:32], action=ledger.SESSION,
                    state='ADMITTED', session_sha256=binding, policy_sha256=ACT_SHA256,
                    subject_sha256=digest(scope), decisions_sha256=list(pins),
                    release_sha256=self.release_sha256, previous_sha256=self.history_sha256,
                    budget_month=self.month, monthly_usd=format(self.limit, 'f'),
                    expires=until, automatic_retry=False)

    def scope(self, profile, session, version):
        self.validate()
        check(self.grant is None and profile.intake is self and profile.ports is self
              and profile.session is None and profile.chat.state == self.journal.path
              and profile.host.source == {k: version[k] for k in ('head', 'seal')}
              and digest(version) == self.release_sha256, HELD)
        profile._check_intake()
        funds = self.journal.verify()
        check(funds['covered'], ledger.LIMIT)
        state = profile.host.journal.governor.inspect(profile.host.core.local_operator(Capability.READ))
        return dict(profile=PROFILE, policy_id=POLICY, policy_sha256=ACT_SHA256,
                    index=self.backend.host, brave_requests=self.quota,
                    capacity=allowance(profile.host.journal.governor.policy, state),
                    assistance=private.ASSISTANCE, sol_note_sha256=self.sol_note_sha256,
                    release=version, epoch=profile.epoch, state_sha256=self.state_pin,
                    history_sha256=self.history_sha256, session_binding=digest(session.identity_sha256),
                    issuer_pair_sha256=self.issuer_pair_sha256, valid_from=self.admitted_after,
                    operator_session_sha256=self.operator_session,
                    mandate_expires=self.mandate_expires, expires=self.session_cap,
                    terms=terms(), funding=('OPENROUTER_NO_BYOK_AND_BRAVE_QUOTA' if self.quota
                                            else 'OPENROUTER_NO_BYOK_NO_OTHER_FEES'),
                    risk_accepted='OPR-PRIVATE-001 v2.0 §3', unresolved_material_objections=False,
                    **funds)

    def chain(self, scope, pins, owner):
        """Revalidate all confirmed documents. Files alone never establish an issuer."""
        check(type(pins) is tuple and 1 <= len(pins) <= 3 and len(set(pins)) == len(pins)
              and private._pin(owner), HELD)
        check(scope.get('issuer_pair_sha256') == self.issuer_pair_sha256
              and scope.get('valid_from') == self.admitted_after and scope.get('expires') == self.session_cap
              and scope.get('mandate_expires') == self.mandate_expires, HELD)
        now, previous, expires = time.time(), self.admitted_after, self.session_cap
        subject = digest(scope)
        for i, pin in enumerate(pins):
            role = ROLES[i]
            row = live._packet(self.directory / (role + '.json'), pin)
            actor, issued, end = row['principal_sha256'], row['issued'], row['expires']
            check(private._pin(actor) and ((actor == owner) == (role != 'platform'))
                  and (i != 1 or issuer_pair(owner, actor) == self.issuer_pair_sha256)
                  and type(issued) is int and type(end) is int and previous <= issued <= now < end <= self.session_cap
                  and row == dict(role=role, decision=DECISIONS[i], principal_sha256=actor,
                                  subject_sha256=subject, prior=list(pins[:i]), issued=issued, expires=end), HELD)
            previous, expires = issued, min(expires, end)
        return expires

    def admit(self, profile, session, version, poll):
        """Desktop entry only. Same owner for review and authorization, distinct platform."""
        # Bind the wall-clock deadline once. Recomputing it after each turn can
        # round it upward or mutate the subject during a native confirmation.
        remaining = int(time.time() + (session.expires - time.monotonic()))
        object.__setattr__(self, 'session_cap', min(remaining, self.session_cap))
        scope = self.scope(profile, session, version)
        pins, owner = [], None

        def current():
            poll()
            if pins:
                self.chain(scope, tuple(pins), owner)

        for role, decision in zip(ROLES, DECISIONS, strict=True):
            current()
            actor, pin = live._verified_packet(self.directory, role, decision, scope, pins, current,
                                               overview=_overview(role, scope))
            if role == ROLES[0]:
                owner = actor
            pins.append(pin)
            current()
        from runtime.meta_hackathon.runtime_adapter import _desktop_operator_uid
        with ThreadPoolExecutor(max_workers=1) as verifier:
            challenge = verifier.submit(_desktop_operator_uid)
            while not challenge.done():
                current()
            uid, auth = challenge.result()
        check(uid == os.getuid() == os.geteuid() and auth.get('uid') == uid, HELD)
        current()
        with profile.chat.lock:
            check(self.scope(profile, session, version) == scope and release() == version, HELD)
            self.check_operator()
            verified = tuple(pins)
            end = self.chain(scope, verified, owner)
            deadline = min(session.expires, time.monotonic() + (end - time.time()))
            credential = _credential(provider.read_openrouter_api_key())
            binding = digest([scope, verified])
            record = self._marker(binding, end, scope, verified)
            self.validate()
            check(time.monotonic() < deadline and _only_session(profile) is session, HELD)
            path = profile.chat.connect._claim(record['id'], record)
            self.journal.verify(path.name)
            grant = _Grant(scope, verified, owner, end, deadline, credential, binding, self.journal.entries[path.name])
            object.__setattr__(self, 'grant', grant)
            self.validate()
            profile.session = session.identity_sha256

    def check_session(self, profile, session):
        self.validate()
        grant = self.grant
        check(grant is not None and not profile.revoked and profile.intake is self
              and session == profile.session == _only_session(profile).identity_sha256
              and grant.scope['session_binding'] == digest(session) and grant.scope['epoch'] == profile.epoch
              and profile.host.source == {k: grant.scope['release'][k] for k in ('head', 'seal')}, HELD)
        return grant

    def subject(self, request):
        self.validate()
        grant = self.grant
        check(grant is not None and digest(request.session) == grant.scope['session_binding']
              and request.broker is self.broker and request.expires <= grant.deadline, HELD)
        bound = live.subject(self.root, request.turn, question=request)
        version = dict(bound['release'], terms_sha256=digest(terms()))
        check(version == grant.scope['release'] and bound['state_sha256'] == self.state_pin, HELD)
        bound.update(tools.limits(), limit=tools.MAX_PAGES, index=self.backend.host,
                     brave_requests=self.quota, capacity=grant.scope['capacity'])
        return dict(bound, profile=PROFILE, schema=SCHEMA, release=version,
                    previous_sha256=digest(self.journal.entries), **self.evidence())

    def evidence(self):
        return dict(risk_scope=SCHEME, session_sha256=self.grant.binding, policy_id=POLICY, policy_sha256=ACT_SHA256,
                    budget_month=self.month, monthly_usd=format(self.limit, 'f'),
                    sol_note_sha256=self.sol_note_sha256, assistance=private.ASSISTANCE)

    def attachment(self, *args):
        raise ExactCallError(HELD)  # There is no per-question decision import for V2.

    def interrupt(self, profile):
        self.stopped.set()
        if profile.live_search:
            profile.ports.interrupt(profile)


@dataclass(frozen=True, repr=False)
class SessionSearch(live.LiveSearch):
    """Single-use capability for one exact turn, derived from an active session."""
    intake: SessionIntake = field(kw_only=True)
    issued: threading.Event = field(default_factory=threading.Event, init=False)

    def _subject(self):
        check(type(self.intake) is SessionIntake and type(self.question) is scoped.Question
              and self.turn == self.question.turn, HELD)
        return self.intake.subject(self.question)

    def decision_id(self):
        return ledger.decision_id(self.intake.grant.binding, self.turn)

    def consent_record(self, state, scope):
        check(state == 'USED' and private._pin(scope), HELD)
        return dict(super().consent_record(state, scope), action=ledger.TURN, turn=self.turn,
                    session_sha256=self.bound['session_sha256'], previous_sha256=self.bound['previous_sha256'])

    def authorize(self, *args):
        raise ExactCallError(HELD)

    def bind(self, profile):
        self.intake.check_session(profile, self.question.session)
        check(profile.session_search and profile.name == PROFILE, HELD)
        super().bind(profile)

    def validate(self):
        self.intake.validate()
        grant = self.intake.grant
        self.question.current()
        check(not self.stopped.is_set() and not self.finished.is_set() and grant is not None
              and self.root == self.intake.root and self.decisions == self.intake.directory
              and self.verified_pins == grant.pins and self.bound['session_sha256'] == grant.binding
              and self.broker is self.intake.broker is self.question.broker
              and self.bound['turn'] == self.turn == self.question.turn
              and self.bound['question'] == self.question.text
              and self.bound['session_binding'] == digest(self.question.session) == grant.scope['session_binding']
              and self.bound['profile'] == PROFILE and self.bound['schema'] == SCHEMA
              and self.bound['release'] == grant.scope['release']
              and self.binding == digest([self.bound, self.verified_pins])
              and time.monotonic() < getattr(self, 'until', grant.deadline), HELD)
        return grant.valid_until

    def require_key(self, candidate):
        try:
            check(hmac.compare_digest(self.intake.grant.credential, _credential(candidate)), live.ROUTE)
        except ExactCallError:
            self.intake.stopped.set()
            raise


def _only_session(profile):
    active = tuple(profile.question._sessions.values())
    check(len(active) == 1 and active[0].expires > time.monotonic() and not profile.question._closed
          and not profile.question.runtime.safeguards.kill_switch, HELD)
    return active[0]


def check_ready(profile, session):
    intake = profile.intake
    grant = intake.check_session(profile, session)
    intake.check_operator()
    check(profile.ports is intake and not profile.chat.pending and profile.proposal is None
          and profile.approver is None and not profile.host.pending and not profile.host._releasing, HELD)
    profile.current()
    profile.host.current()
    state = profile.host.journal.governor.inspect(profile.host.core.local_operator(Capability.READ))
    check(not state['kill'] and state['epoch'] == profile.epoch, 'READ_EPOCH_CHANGED')
    check(not any(r['state'] == 'UNKNOWN' for r in state['reservations'].values()), ledger.UNKNOWN)
    risk_preflight(profile.host.journal.governor.policy, state)
    intake.journal.verify_core(state)
    blocker = profile.blocker()
    check(not blocker, blocker)
    funds = intake.journal.verify()
    return grant, funds


def status(profile, session, view):
    """No proposal or authority material leaks to another browser session."""
    intake = profile.intake
    view.update(schema=SCHEMA, policy_id=POLICY, policy_sha256=ACT_SHA256, assistance=private.ASSISTANCE,
                terms_sha256=digest(terms()), recurring=True, approved=False, offline=False,
                transport_scope='LOCAL', index=intake.backend.host, **tools.limits(), max_cost_usd=str(live.CAP),
                upstream='openai', stop_available=False)
    if profile.revoked or intake.stopped.is_set():
        return dict(view, state='REVOKED')
    try:
        intake.validate()
        check(session and session == _only_session(profile).identity_sha256, HELD)
        view.update(stop_available=True)
        if intake.grant is None:
            return dict(view, state='SESSION_PENDING')
        grant = intake.check_session(profile, session)
        view.update(intake.evidence(), source=grant.scope['release'], index=intake.backend.host,
                    capacity=grant.scope['capacity'], brave_limit=intake.quota,
                    expires=grant.valid_until)
        if profile.ports is not intake:
            return dict(view, state='BUSY', busy=True)
        _, funds = check_ready(profile, session)
        view.update(funds)
        check(funds['covered'], ledger.LIMIT)
        return dict(view, state='SESSION_READY', approved=True, transport_scope='LIVE')
    except ExactCallError as error:
        return dict(view, state='HELD', blocker=error.code)


def prepare(profile, session, principal, body, guard, protected):
    """One local preflight from the trusted Send event. Does not reserve or transmit."""
    identity = session.identity_sha256
    check(set(body) == {'action', 'id', 'model', 'profile', 'prompt', 'session_sha256'}
          and body['action'] == 'prepare-turn' and body['profile'] == PROFILE and body['model'] == profile.model,
          HELD)
    try:
        tools.question(body['prompt'], protected)
    except ExactCallError as error:
        if error.code != scoped.DENIED:
            raise
        # A local rejection is a receipt, not a consumed mandate or a durable READ attempt.
        return 403, dict(error=error.code, state='DENIED', stage='BEFORE_DISPATCH',
                         cost_usd='0', tool_calls=0, https_requests=0, automatic_retry=False)
    with profile.chat.lock:
        guard()
        grant, funds = check_ready(profile, identity)
        check(funds['covered'], ledger.LIMIT)
        check(body['session_sha256'] == grant.binding, HELD)
        profile.host.core.require(principal, Capability.OWNER_APPROVAL, scope=profile.host.ledger.scope)
        intake = profile.intake
        question = scoped.Question(body['prompt'], identity, body['id'], min(session.expires, grant.deadline),
                                   intake.broker)
        question.current()
        from runtime.mission.owner_public_search import PublicReadScope, TaskFrame, owner_constraints
        frame = TaskFrame.start(digest(identity), question.turn, question.text, owner_constraints(question.text))
        check(PublicReadScope(frame, (), False, True, intake.backend, question.expires, None, True).permits_effect,
              scoped.DENIED)
        ports = SessionSearch(intake.root, question.turn, intake.directory, grant.pins,
                              question=question, intake=intake)
        for key in (ports.turn, ports.decision_id()):
            check(not os.path.lexists(profile.chat.connect._claim_path(key)), 'CONNECT_NO_REPLAY')
        profile.proposal = question
        try:
            ports.bind(profile)
            guard()
        except BaseException:
            profile.proposal = None
            raise
        profile.subject_hash = digest(ports.bound)
        profile.ports, profile.approver = ports, principal
        return 200, dict(state='PREPARED', profile=PROFILE, schema=SCHEMA, turn=ports.turn,
                         session_sha256=grant.binding, authorization_sha256=ports.binding,
                         subject_sha256=profile.subject_hash, scope_digest=ports.ticket(profile, identity))


def consume(profile, session, body, guard):
    """Caller holds chat.lock. A stale/duplicate request must never clean up the active turn."""
    ports = profile.ports
    check(type(ports) is SessionSearch and not ports.used.is_set() and not profile.chat.pending, HELD)
    guard()
    grant = profile.intake.check_session(profile, session.identity_sha256)
    profile.intake.check_operator()
    ticket = ports.ticket(profile, session.identity_sha256)
    check(body == dict(id=ports.turn, model=profile.model, prompt=ports.question.text, profile=PROFILE,
                       limit=tools.MAX_PAGES, scope_digest=ticket) and type(body['limit']) is int
          and ports.verified_pins == grant.pins, HELD)
    check(profile.intake.journal.verify()['covered'], ledger.LIMIT)
    profile.host.core.require(profile.approver, Capability.OWNER_APPROVAL, scope=profile.host.ledger.scope)
    ports.bind(profile)
    guard()
    # Take the in-memory writer now. Write the two exclusive records at the first DNS intent.
    ports.used.set()
    return ports


def finish(profile, ports):
    """Always retire the one-use capability. Only fully reconciled turns free the composer."""
    with profile.chat.lock:
        try:
            check(profile.ports is ports and not profile.chat.pending and not profile.host.pending
                  and profile.host._releasing is None, ledger.UNKNOWN)
            ports.finished.set()
            connect = profile.chat.connect
            added = (connect._claim_path(ports.turn).name, connect._claim_path(ports.decision_id()).name)
            profile.intake.journal.verify(*(added if ports.issued.is_set() else ()))
        except BaseException:
            profile.intake.interrupt(profile)
            raise
        finally:
            profile.ports = profile.intake
            profile.approver = profile.proposal = profile.subject_hash = None


def _observe_clock(profile):
    """Maintain the original 120 s guard during long human pauses.

    This runs on the authenticated desktop's own event loop, even while the
    native dialogs are up. The normal Core change path verifies the actual
    clock and records an observation only when the last one is a minute old.
    No clock adjustment, dispatch, recovery, epoch or permission change.
    """
    from runtime.mission.owner_public_search import OwnerSearchProfile

    check(type(profile) is OwnerSearchProfile and type(profile.intake) is SessionIntake
          and profile.session_search and not profile.revoked, HELD)
    intake, host = profile.intake, profile.host
    gov = host.journal.governor
    intake.validate()
    check(gov.policy.deployment_id == 'question-read' and profile.epoch == profile.question._read_epoch, HELD)
    host.current()

    def observe(state):
        intake.validate()
        check(not state['kill'] and state['epoch'] == profile.epoch and not profile.revoked, HELD)
        check(state['last_now'] is not None, HELD)
        if any(row['state'] in ('UNKNOWN', 'DISPATCHED', 'RESERVED') for row in state['reservations'].values()):
            return None, False
        return None, gov._now() - state['last_now'] >= gov.policy.max_clock_step_seconds // 2

    gov._change(host.core.local_operator(Capability.MANAGE), Capability.MANAGE, observe)


def serve_session_search(root, *, release_sha256, sol_note_sha256, history_sha256,
                         issuer_pair_sha256, mandate_expires):
    """Use one pinned desktop, one existing READ root, one operator and one private listener."""
    from runtime.mission.question import _SESSION_SECONDS

    version = release()
    check(digest(version) == release_sha256, HELD)
    intake = SessionIntake(root, release_sha256, sol_note_sha256, history_sha256,
                           issuer_pair_sha256, mandate_expires)
    with intake.web_host(port=0) as (server, profile):
        host, port = server.server_address
        check(host == '127.0.0.1' and 1024 <= port <= 65535 and port not in (40917, 40920)
              and profile.session_search and profile.intake is intake, HELD)
        server.timeout = .25
        deadline = time.monotonic() + _SESSION_SECONDS
        session = None
        next_clock = time.monotonic() + 30
        next_operator = 0

        def poll():
            nonlocal next_clock, next_operator
            check(not profile.revoked and not profile.question._closed
                  and not profile.question.runtime.safeguards.kill_switch, HELD)
            intake.validate()
            if session is None:
                check(time.monotonic() < deadline, HELD)
            else:
                check(_only_session(profile) is session, HELD)
            if intake.grant is not None and time.monotonic() >= next_operator:
                intake.check_operator()
                next_operator = time.monotonic() + 3
            if time.monotonic() >= next_clock:
                # The HTTP loop must be able to receive STOP while a READ
                # owns the gate, including while Chromium is shutting down.
                pending = profile.host.pending.get(profile.session)
                if not profile.chat.pending or (pending and not pending[1].is_set()):
                    _observe_clock(profile)
                    next_clock = time.monotonic() + 30
                else:
                    next_clock = time.monotonic() + 1
            server.handle_request()

        try:
            profile._check_intake()
            check(intake.journal.verify()['covered'], ledger.LIMIT)
            blocker = profile.blocker()
            check(not blocker, blocker)
            live._operator_dialog('Unified Chat', f'Otwórz http://{host}:{port}/ i zaloguj się osobiście.\n'
                                  'Upoważnienie obejmie wiele pytań w tej sesji. Możesz odmówić lub użyć STOP.\n'
                                  'Po zalogowaniu wybierz „Dalej”.', poll)
            while not profile.question._sessions:
                poll()
            session = _only_session(profile)
            intake.admit(profile, session, version, poll)
            while not intake.stopped.is_set() and not profile.revoked:
                poll()
        except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
            raise ExactCallError(HELD) from None
        finally:
            intake.interrupt(profile)
