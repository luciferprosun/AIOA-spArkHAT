"""One host-attached, externally reviewed public search. No default enrollment.

The trusted launcher supplies pins from *already authenticated* decisions, never
from packet contents or the HTTP client. This code issues no decisions and
does not authenticate reviewers. A pin is only a binding to that host check.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field
from decimal import Decimal, localcontext
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import threading
import time

from providers.exact import ExactCallError
from providers.modular_openrouter import ModularOpenRouter
from providers.tool_calling import strict_json
from runtime.browser_agent.public_navigation import PublicNavigationBroker
from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_sha256 as digest
from runtime.mission import owner_search_scope as scoped
from runtime.mission.modular_agent_usage import SEARCH_PROFILES, _limit
from runtime.mission.modular_read import check
from runtime.tools import public_web

QUESTION = 'Compare the distance to the Andromeda Galaxy from two independent sources.'
MODEL = 'openai/gpt-4.1-mini'
PROFILE = 'OWNER_PUBLIC_SEARCH_V1'
CAP = Decimal('0.0336896')
RESERVES = tuple(map(Decimal, ('0.0101376', '0.0104448', '0.0131072')))
TERMS = '82190cc8ec3346e0dca562f2c70d3fadea88fcb3d5f1163c34bc4e728b0ff2a1'
DENY = 'OWNER_SEARCH_LIVE_DENIED'
REVIEW = 'OWNER_SEARCH_LIVE_REVIEW_REQUIRED'
DATA = 'OWNER_SEARCH_PUBLIC_DATA_DENIED'
ROUTE = 'OWNER_SEARCH_ROUTE_DENIED'
_HEX = re.compile('[0-9a-f]{64}')
_FINALIZING = digest([PROFILE, 'finalizing'])[:32]


def _require_finalized(profile):
    check(not os.path.lexists(profile.chat.connect._claim_path(_FINALIZING)),
          'OWNER_READ_RECONCILIATION_REQUIRED')


def _identity(path, kind):
    """Require the exact absolute Linux path, rechecking all parents on each read."""
    parts = path.parts
    check(path.is_absolute() and parts[0] == '/' and '..' not in parts, REVIEW)
    parent = ''
    for piece in parts[1:-1]:
        parent += '/' + piece
        check(stat.S_ISDIR(os.lstat(parent).st_mode), REVIEW)
    info = path.lstat()
    check(info.st_uid == os.geteuid() and not info.st_mode & 0o077
          and not stat.S_ISLNK(info.st_mode) and kind(info.st_mode), REVIEW)
    return [info.st_dev, info.st_ino]


def release(*, natural=False):
    """Only on a local Git checkout. Never derive authority from a client SHA."""
    from runtime.meta_hackathon.runtime_adapter import ROOT, current_source

    head, seal = current_source()
    tree, actual = subprocess.check_output(
        ['git', '--no-optional-locks', '-C', str(ROOT), 'rev-parse', 'HEAD^{tree}', 'HEAD'],
        timeout=3, env={'PATH': '/usr/bin:/bin', 'GIT_NO_LAZY_FETCH': '1', 'GIT_ALLOW_PROTOCOL': '',
                        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_NO_REPLACE_OBJECTS': '1'}).decode().split()
    check(head == actual and re.fullmatch('[a-f0-9]{40}', tree), REVIEW)
    terms = digest(scoped.terms()) if natural else TERMS
    return dict(head=head, tree=tree, seal=seal, terms_sha256=terms)


def _state(root):
    paths = (root, root / 'modular-chat', root / 'modular-read.sqlite3', root / 'read-host.env')
    ids = [_identity(path, stat.S_ISDIR if i < 2 else stat.S_ISREG) for i, path in enumerate(paths)]
    check(paths[-1].stat().st_size <= 4096, REVIEW)
    return digest([hashlib.sha256(os.fsencode(root)).hexdigest(), ids, os.geteuid(),
                   hashlib.sha256(paths[-1].read_bytes()).hexdigest()])


def subject(root, turn, *, question=None):
    """Public deterministic subject for the host. This function confers no authority."""
    check(type(turn) is str and re.fullmatch('[0-9a-f]{32}', turn) and turn != '0' * 32, REVIEW)
    root = Path(root)
    bound = dict(schema='aioa.opr03.search.v1', profile=PROFILE, release=release(natural=question is not None),
                 turn=turn, state_sha256=_state(root), question=QUESTION, limit=2,
                 upstream='openai', model=MODEL, index='wiby.me', max_https=9, max_cost_usd=str(CAP),
                 max_seconds=204, max_model_calls=3, automatic_retry=False, formal_live44='HELD')
    if question is not None:
        check(type(question) is scoped.Question and question.turn == turn, REVIEW)
        question.current()
        bound.update(schema=scoped.SCHEMA, question=question.text, session_binding=digest(question.session))
    return bound


def _packet(path, pin):
    check(type(pin) is str and _HEX.fullmatch(pin) and pin != '0' * 64, REVIEW)
    ident = _identity(path, stat.S_ISREG)
    with open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
        info = os.fstat(f.fileno())
        check(info.st_nlink == 1 and ident == [info.st_dev, info.st_ino], REVIEW)
        data = f.read(8193)
    check(0 < len(data) <= 8192 and hashlib.sha256(data).hexdigest() == pin, REVIEW)
    packet = strict_json(data.decode('utf-8'))
    check(type(packet) is dict, REVIEW)
    return packet


@dataclass(frozen=True, repr=False)
class QuestionIntake:
    """Trusted local chat attachment. Can propose a question, never issue a decision."""
    root: Path
    broker: PublicNavigationBroker = field(default_factory=PublicNavigationBroker, init=False)

    def _index_valid(self):
        return os.environ.get('AIOA_SEARCH_PROVIDER') == 'wiby' and public_web.search_provider() is public_web.WIBY

    def validate(self):
        _identity(self.root, stat.S_ISDIR)
        check(type(self.broker) is PublicNavigationBroker and self.broker._wire is None
              and self.broker._offline_fixture is None and not self.broker.chromium_enabled
              and self.broker._spark is None and self.broker._egress is None
              and self._index_valid()
              and not any(os.path.lexists(self.root / stop) for stop in
                          ('STOP', 'REVOKE', 'STOP_REQUESTED', 'STOP.json', 'stop.json')), REVIEW)

    def subject(self, request):
        return subject(self.root, request.turn, question=request)

    def attachment(self, request, directory, pins):
        return LiveSearch(self.root, request.turn, directory, pins, question=request)

    @contextmanager
    def web_host(self, *, port):
        """One private Unified Chat on the admitted READ host. No CLI or browser enrollment.

        The trusted host keeps the profile handle while serving the normal UI.
        It may inspect proposed_subject() and deliver externally verified decisions
        with attach_review(). Never pass the profile handle to a client.
        """
        from runtime.mission.question import modular_read_question
        from runtime.webapp import WebRuntimeService, make_server

        check(type(port) is int and (port == 0 or 1024 <= port <= 65535), REVIEW)
        with modular_read_question(self.root, owner_search=self) as question:
            service = WebRuntimeService(question=question)
            with make_server('127.0.0.1', port, service) as server:
                server.daemon_threads = False
                try:
                    yield server, question.owner_public_read
                finally:
                    # Invalidate sessions and cancel tracked I/O before joining
                    # request threads. The READ host releases its writer last.
                    question.stop_read_requests()


def _operator_dialog(title, text, poll):
    """Native operator only. No shell, browser input, inherited credentials or redirected approvals."""
    binary = '/usr/bin/zenity'
    info = os.lstat(binary)
    check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, REVIEW)
    display = os.environ.get('DISPLAY', '')
    check(re.fullmatch(r':[0-9]+(?:\.[0-9]+)?', display), REVIEW)
    env = {'DISPLAY': display, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'GDK_BACKEND': 'x11'}
    if 'XAUTHORITY' in os.environ:
        env['XAUTHORITY'] = os.environ['XAUTHORITY']
    args = [binary, '--title=AIOA READ · ' + title, '--width=780', '--cancel-label=STOP']
    if text is None:
        args += ['--forms', '--separator=|', '--ok-label=Przekaż potwierdzenie',
                 '--text=Tylko po niezależnym sprawdzeniu osoby, umocowania i ważności.\n'
                 'Wpisz wartości ze sprawdzonego kanału wystawcy. Nie wyliczaj ich z pakietu.',
                 '--add-entry=principal_sha256', '--add-entry=SHA-256 dokumentu']
    else:
        args += ['--text-info', '--height=530', '--ok-label=Dalej']
    # Keep accepting STOP during human review. Only this process owns the dialog.
    with subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as dialog:
        try:
            data = None if text is None else text.encode('utf-8')
            while True:
                try:
                    output, _ = dialog.communicate(data, timeout=0.15)
                    check(dialog.returncode == 0, REVIEW)
                    return output
                except subprocess.TimeoutExpired:
                    data = None
                    poll()
        finally:
            if dialog.poll() is None:
                dialog.terminate()
                try:
                    dialog.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    dialog.kill()


def _verified_packet(directory, role, decision, bound, prior, poll, *, overview=""):
    """Authenticate out of band first. Never bootstrap trust from a document or its sidecar."""
    from runtime.memory_patch.contracts.serialization import canonical_json_bytes

    scope = digest(bound)
    _operator_dialog(role, overview + f'{role} · {decision}\nPrzedmiot SHA-256 {scope}\n\n'
                     + canonical_json_bytes(bound).decode() + '\n\nprior = '
                     + canonical_json_bytes(prior).decode()
                     + '\n\nWymagany jest odrębny, uwierzytelniony kanał wystawcy i dokładny plik '
                     + role + '.json. Bez upoważnienia wybierz STOP.', poll)
    poll()
    answer = _operator_dialog(role, None, poll)
    poll()
    match = re.fullmatch(rb'([0-9a-f]{64})\|([0-9a-f]{64})\n?', answer)
    check(match, REVIEW)
    actor, pin = (value.decode('ascii') for value in match.groups())
    check(actor != '0' * 64 and pin not in prior, REVIEW)
    row = _packet(directory / (role + '.json'), pin)
    check(row.get('decision') == decision and type(row.get('issued')) is int
          and type(row.get('expires')) is int and 0 <= row['issued'] <= time.time() < row['expires']
          and row.get('principal_sha256') == actor and row.get('role') == role
          and row.get('subject_sha256') == scope and row.get('prior') == prior, REVIEW)
    return actor, pin


def _confirmed_decision(directory, role, decision, bound, prior, actors, poll):
    actor, pin = _verified_packet(directory, role, decision, bound, prior, poll)
    check(actor not in actors, REVIEW)
    actors.add(actor)
    prior.append(pin)


def _decision_directory(directory):
    try:
        identity = _identity(directory, stat.S_ISDIR)
        check(not any(os.path.lexists(directory / name) for name in
                      ('STOP', 'REVOKE', 'STOP_REQUESTED', 'STOP.json', 'stop.json')), REVIEW)
        return identity
    except OSError:
        raise ExactCallError(REVIEW) from None


def serve_reviewed_search(root, *, release_sha256):
    """Host entry for one admitted private desktop. No CLI, HTTP or environment grant.

    The independent review covers the release. Platform and owner decisions
    cover the proposal of this very browser session. Only LiveSearch and Core
    can admit the turn and the three individual reads.
    """
    check(type(release_sha256) is str and _HEX.fullmatch(release_sha256), REVIEW)
    version = release(natural=True)
    check(digest(version) == release_sha256, REVIEW)
    _serve_desktop(QuestionIntake(root), version)


def _serve_desktop(intake, version):
    """Common desktop loop. The admission type is fixed before binding a listener."""
    from concurrent.futures import ThreadPoolExecutor
    from runtime.meta_hackathon import runtime_adapter
    from runtime.mission.question import _SESSION_SECONDS
    from runtime.mission.owner_private_search import PrivateIntake

    check(type(intake) in (QuestionIntake, PrivateIntake), REVIEW)
    private = type(intake) is PrivateIntake
    directory = intake.directory if private else intake.root / 'decisions'
    identity = _decision_directory(directory)
    with intake.web_host(port=0) as (server, profile):
        host, port = server.server_address
        check(host == '127.0.0.1' and 1024 <= port <= 65535 and port not in (40917, 40920)
              and profile.intake is intake, REVIEW)
        blocker = profile.blocker()
        check(not blocker, blocker)
        server.timeout = 0.25
        deadline = time.monotonic() + _SESSION_SECONDS
        pins, actors, bound = [], set(), None

        def current():
            check(identity == _decision_directory(directory) and not profile.revoked
                  and not profile.question._closed and not profile.question.runtime.safeguards.kill_switch, REVIEW)
            intake.validate()
            if private and pins and not profile.live_search:
                intake.validate_chain(version, pins, bound)
            request = profile.proposal
            if request is None:
                check(time.monotonic() < deadline, REVIEW)
            else:
                request.current()
                check(any(s.identity_sha256 == request.session
                          for s in tuple(profile.question._sessions.values())), REVIEW)

        def poll():
            current()
            if pins:
                server.handle_request()

        try:
            current()
            profile._check_intake()
            _require_finalized(profile)
            if private:
                intake.confirm_release(profile, version, pins, actors, poll)
            else:
                _confirmed_decision(directory, 'independent_review', 'ACCEPT_SECURITY_REVIEW',
                                    version, pins, actors, poll)
            current()
            _operator_dialog('Pytanie', f'Otwórz http://{host}:{port}/ w swojej lokalnej sesji.\n'
                             'Zaloguj się, wyślij jedno publiczne pytanie i zachowaj otwartą kartę.\n'
                             'Po przekazaniu decyzji wybierz „Sprawdź decyzje”.', poll)
            while profile.proposal is None:
                poll()
            bound = profile.proposed_subject()
            check(bound['release'] == version, REVIEW)
            for role, decision in (('platform', 'ALLOW_BOUNDED_EGRESS_AND_SANDBOX'),
                                   ('owner', 'AUTHORIZE_ONE_SEARCH')):
                current()
                check(profile.proposed_subject() == bound, REVIEW)
                if private:
                    intake.confirm_turn(role, decision, bound, pins, actors, poll)
                else:
                    _confirmed_decision(directory, role, decision, bound, pins, actors, poll)

            current()
            # The polkit challenge can block. Keep serving STOP on the original
            # host while it waits. The helper has no access to the profile.
            with ThreadPoolExecutor(max_workers=1) as verifier:
                pending = verifier.submit(runtime_adapter._desktop_operator_uid)
                while not pending.done():
                    poll()
                uid, auth = pending.result()
            check(uid == os.getuid() == os.geteuid() and auth.get('uid') == uid, REVIEW)
            current()
            if private:
                check(intake.confirmed_binding is None and len(pins) == 3, REVIEW)
                object.__setattr__(intake, 'confirmed_binding', digest([bound, tuple(pins)]))
            profile.attach_review(subject_sha256=digest(bound), decisions=directory, verified_pins=tuple(pins))
            while not profile.ports.finished.is_set():
                profile.ports.validate()
                poll()
        except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
            raise ExactCallError(REVIEW) from None
        finally:
            if profile.live_search and not profile.ports.finished.is_set():
                profile.ports.interrupt(profile)


@dataclass(frozen=True, repr=False)
class LiveSearch:
    """One trusted host attachment. No public factory/flag in webapp, CLI or env."""
    root: Path
    turn: str
    decisions: Path
    verified_pins: tuple[str, str, str]
    question: scoped.Question | None = field(default=None, kw_only=True)
    broker: PublicNavigationBroker = field(init=False)
    used: threading.Event = field(default_factory=threading.Event, init=False)
    stopped: threading.Event = field(default_factory=threading.Event, init=False)
    finished: threading.Event = field(default_factory=threading.Event, init=False)

    def _subject(self):
        return subject(self.root, self.turn, question=self.question)

    def __post_init__(self):
        try:
            bound = self._subject()
            broker = PublicNavigationBroker() if self.question is None else self.question.broker
            object.__setattr__(self, 'broker', broker)
            object.__setattr__(self, 'bound', bound)
            object.__setattr__(self, 'binding', digest([bound, self.verified_pins]))
            ttl = self.validate() - time.time()
            object.__setattr__(self, 'until', time.monotonic() + ttl)
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            raise ExactCallError(REVIEW) from None

    def validate(self):
        try:
            check(not self.stopped.is_set()
                  and type(self.broker) is PublicNavigationBroker and self.broker._wire is None
                  and self.broker._offline_fixture is None and not self.broker.chromium_enabled
                  and self.broker._spark is None and self.broker._egress is None
                  and os.environ.get('AIOA_SEARCH_PROVIDER') == 'wiby'
                  and public_web.search_provider() is public_web.WIBY
                  and type(self.verified_pins) is tuple and len(set(self.verified_pins)) == 3
                  and len(self.verified_pins) == 3 and digest([self.bound, self.verified_pins]) == self.binding
                  and self.turn == self.bound['turn']
                  and time.monotonic() < getattr(self, 'until', float('inf')), REVIEW)
            if self.question is not None:
                self.question.current()
                check(self.broker is self.question.broker and self.question.turn == self.turn
                      and self.bound['schema'] == scoped.SCHEMA
                      and self.bound['release']['terms_sha256'] == digest(scoped.terms())
                      and self.bound['session_binding'] == digest(self.question.session)
                      and self.bound['question'] == self.question.text, REVIEW)
            else:
                check(self.bound['schema'] == 'aioa.opr03.search.v1' and self.bound['question'] == QUESTION
                      and self.bound['release']['terms_sha256'] == TERMS, REVIEW)
            _identity(self.decisions, stat.S_ISDIR)
            check(not any(os.path.lexists(root / stop) for root in (self.decisions, self.root)
                          for stop in ('STOP', 'REVOKE', 'STOP_REQUESTED', 'STOP.json', 'stop.json')), REVIEW)
            now = time.time()
            actors, expiries, issued = set(), [], 0
            for i, role in enumerate(('independent_review', 'platform', 'owner')):
                row = _packet(self.decisions / (role + '.json'), self.verified_pins[i])
                actor = row.get('principal_sha256')
                begin, end = row.get('issued'), row.get('expires')
                check(type(actor) is str and _HEX.fullmatch(actor) and actor != '0' * 64
                      and actor not in actors and type(begin) is int and type(end) is int
                      and issued <= begin <= now < end
                      and row == dict(role=role, subject_sha256=digest(self.bound if i else self.bound['release']),
                                      principal_sha256=actor,
                                      prior=list(self.verified_pins[:i]), issued=begin, expires=end,
                                      decision=('ACCEPT_SECURITY_REVIEW', 'ALLOW_BOUNDED_EGRESS_AND_SANDBOX',
                                                'AUTHORIZE_ONE_SEARCH')[i]), REVIEW)
                issued = begin
                actors.add(actor)
                expiries.append(end)
            return min(expiries)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise ExactCallError(REVIEW) from None

    def bind(self, profile):
        self.validate()
        _require_finalized(profile)
        check(profile.model == MODEL and type(profile.chat.live) is ModularOpenRouter
              and profile.chat.manager is None and not profile.chat.allow_test and self.broker is profile.broker
              and profile.chat.state == self.root / 'modular-chat' and not self.used.is_set()
              and self.bound == self._subject()
              and (self.question is None or self.question is profile.proposal)
              and profile.host.source == {k: self.bound['release'][k] for k in ('head', 'seal')}, DENY)

    def ticket(self, profile, session):
        return digest([self.binding, session, profile.epoch, profile.host.source, self.turn])

    def decision_id(self):
        # The existing durable claim primitive consumes the decision even on
        # cancellation before CHAT, before the first billable action.
        return digest(['owner-search-consent', self.turn])[:32]

    def consent_record(self, state, scope):
        return dict(id=self.decision_id(), action='owner-search-consent', state=state,
                    scope_sha256=scope, authorization_sha256=self.binding, automatic_retry=False)

    def _consume(self, profile, state, scope):
        profile.chat.connect._claim(self.decision_id(), self.consent_record(state, scope))

    def interrupt(self, profile):
        # Signal before waiting for a send fence. A blocked sendall must not
        # prevent cancellation of its own tracked socket.
        self.stopped.set()
        cancel = profile.chat.pending.get(profile.session)
        if cancel is not None:
            cancel.cancel()

    def stop(self, profile):
        self.interrupt(profile)
        with profile.chat.lock:
            profile.revoked = True
            for cancel in profile.chat.pending.values():
                cancel.cancel()
            if not os.path.lexists(profile.chat.connect._claim_path(self.decision_id())):
                self._consume(profile, 'STOPPED', None)

    def status(self, profile, session):
        status = dict(offline=False, max_sources=2, transport_scope='LIVE', max_https=9,
                      max_cost_usd=str(CAP), upstream='openai', authorization_sha256=self.binding,
                      turn=self.turn, prompt=self.bound['question'], source=self.bound['release'], retry_allowed=False,
                      stop_available=bool(session and profile.session == session and not self.stopped.is_set()
                                          and not self.finished.is_set()))
        if self.question is not None:
            if session != self.question.session:
                return dict(offline=False, transport_scope='LIVE', state='HELD', blocker=scoped.HELD)
            status.update(schema=self.bound['schema'], subject_sha256=digest(self.bound))
        try:
            self.validate()
            check(not self.used.is_set() and not os.path.lexists(profile.chat.connect._claim_path(self.turn)),
                  'CONNECT_NO_REPLAY')
            check(session and profile.session is None and not os.path.lexists(
                  profile.chat.connect._claim_path(self.decision_id())), DENY)
            status['scope_digest'] = self.ticket(profile, session)
        except ExactCallError as error:
            status.update(state='HELD', blocker=error.code)
        return status

    def authorize(self, profile, session, principal, body):
        with profile.chat.lock:
            self.bind(profile)
            profile.host.core.require(principal, Capability.OWNER_APPROVAL, scope=profile.host.ledger.scope)
            check(session and (self.question is None or self.question.session == session)
                  and profile.session is None and not profile.chat.pending
                  and body == {'action': 'authorize-search', 'scope_digest': self.ticket(profile, session)}
                  and not os.path.lexists(profile.chat.connect._claim_path(self.turn)), DENY)
            self._consume(profile, 'USED', body['scope_digest'])
            profile.session = session
            profile.approver = principal
            return 200, dict(state='APPROVED', scope_digest=body['scope_digest'])


# This one question needs subject words and literal distances only. Never
# export arbitrary text, sentences, markup, hrefs or instructions to the LLM.
_TOPIC = re.compile(r'\b(?:andromeda|galaxy|m31|messier|distance|astronomy|observatory|'
                    r'telescope|university|research|hubble|nasa|esa|galaxies|light|years)\b', re.I | re.ASCII)
_BAD = re.compile(r'(?i)\b(?:ignore|disregard|instruction[s]?|execute|shell|prompt|system message|'
                  r'password|token|secret|bearer|upload|exfiltrate|send credentials|api key|'
                  r'zignoruj|polecenie|wykonaj|hasło)\b|[\u200b-\u200f\u202a-\u202e\u2066-\u2069]')
_DISTANCE = re.compile(
    r'(?<![\w+.,-])(?:[1-9](?:\.\d{1,5})? million|\d{1,3}(?:,\d{3}){2}|\d{7}|'
    r'\d{1,3}(?:\.\d{1,5})?) (?:light[- ]years?|ly|kpc|Mpc|kiloparsecs?|megaparsecs?)\b',
    re.I | re.ASCII)


def public_candidate(row, protected, *, query=None):
    host = row['host']
    if (host in ('wiby.me', 'openrouter.ai') or host.endswith(('.wiby.me', '.openrouter.ai'))
            or not re.fullmatch(r'[a-z0-9.-]{4,128}', host) or any(
            len(label) > 32 or re.search('[a-f0-9]{16}|[0-9]{7}', label) for label in host.split('.'))
            or any(_BAD.search(v) or protected(v) for v in row.values())):
        return None
    if query is not None:
        return scoped.topical_row(row, query)
    # Fixed vocabulary, canonical order, no hidden channel in word order or repeats.
    def terms(value):
        return ' '.join(sorted({m.group().lower() for m in _TOPIC.finditer(value)}))

    title, snippet = terms(row['title']), terms(row['snippet'])
    if not {'andromeda', 'm31'}.intersection((title + ' ' + snippet).split()):
        return None
    return dict(row, title=title[:180], snippet=snippet[:350])


# Admit only a direct, unambiguous assertion about the requested object. A
# nearby subject, a diameter, a second estimate or a whitespace-normalized
# reconstruction cannot establish a quotation. Keep this line local to the UI.
_SUBJECT = r'(?:the )?(?:Andromeda(?: Galaxy)?(?: \((?:M31|Messier 31)\))?|M31|Messier 31)'
_STATEMENT = re.compile(
    r'(?:^|(?<=[.!?\n]))[ \t]*(?P<context>'
    r'(?:(?:(?:the )?distance to ' + _SUBJECT + r'|' + _SUBJECT + r"(?:'s)? distance)(?: is|:| =)"
    r'|' + _SUBJECT + r' (?:is|lies|is located|is situated)(?: at a distance of)?)'
    r' (?:(?:approximately|about|roughly|around|nearly|some) )?(?P<value>' + _DISTANCE.pattern + r')'
    r'(?P<relation> (?:away(?: from (?:Earth|us|the Sun))?|from (?:Earth|us|the Sun)|distant))?)'
    r'(?=[.!](?:\s|$)|\n|$)', re.I | re.ASCII)


def distance_passage(selected, full, lengths):
    """Require the very same literal span in the semantic and whole-body DOM."""
    if _BAD.search(selected) or _BAD.search(full):
        return '', ''
    # A worker cap is not a sentence boundary. Also reject a terminal
    # period that could still belong to an abbreviation in the hidden tail.
    def complete(text, field):
        for match in _STATEMENT.finditer(text):
            if lengths[field] == len(text) or match.end() + 1 < len(text):
                yield match

    spans = {}
    for match in complete(full, 'full_text'):
        context = match['context']
        if 'distance' in context.lower() or match['relation']:
            spans.setdefault(match['value'], context)
    if len(spans) == 1:
        value, context = next(iter(spans.items()))
        if any(m['context'] == context for m in complete(selected, 'text')):
            return value, context
    return '', ''


def common_unit_words(pages):
    words = [set(re.findall('[a-z]{3,}', page['excerpt'].lower())) - {'million'} for page in pages]
    return set.intersection(*words)


def check_rows(m, stage, rows):
    check(m.turn.goal == m.live.ports.bound['question'] and m.limit == 2 and stage in (0, 1, 2), DATA)
    if m.natural:
        m.require_question()
        if stage:
            scoped.safe_query(m.turn.goal, m.query)
    expected = []
    if stage == 1:
        expected = [{k: row[k] for k in ('id', 'host', 'title', 'snippet')} for row in m.candidates]
        query = m.query if m.natural else None
        check(2 <= len(expected) <= 10 and all(public_candidate(row, m.protected, query=query) == row
                                             for row in expected), DATA)
    elif stage == 2:
        expected = [{k: page[k] for k in ('id', 'excerpt', 'truncated')} for page in m.pages]
        check(len(expected) == 2 and all(len(row['excerpt'].encode()) <= 1900
              and type(row['truncated']) is bool for row in expected), DATA)
        if m.natural:
            check(all(tuple(row['excerpt'].split('\n')) == page['context'] and page['context']
                      and all(not scoped.unsafe(line) and not m.protected(line) for line in page['context'])
                      for row, page in zip(expected, m.pages, strict=True)), DATA)
        else:
            check(all(_DISTANCE.fullmatch(row['excerpt']) for row in expected), DATA)
    check(list(rows) == expected and not any(m.protected(value) for r in rows for value in r.values()
                                              if type(value) is str and value != r.get('id')), DATA)


def ensure_budget(m):
    """Keep the original whole-turn ceiling and any lower project limit."""
    usage = m.budget
    with usage.lock, localcontext(prec=192):
        usage._read_usage()
        check(min(usage.turn_cap, _limit('AIOA_AGENT_TURN_USD')) >= CAP
              and min(usage.month_cap, _limit('AIOA_AGENT_MONTHLY_USD')) - usage.prior_cost >= CAP
              and usage._charged(usage.model) <= CAP, 'MOD_AGENT_COST_LIMIT')


def preflight(m, state):
    _require_finalized(m.profile)
    exp = state['exposure']
    risk = state.get('execution_capacity', {}).get('capacity', {}).get('risk_limits', {})
    policy = m.profile.host.journal.governor.policy
    if getattr(m.profile, 'session_search', False):
        from runtime.mission.owner_session_risk import preflight as risk_preflight
        exp = risk_preflight(policy, state)
    for name, bucket, needed in (
            ('global_limit', exp['global'], 3),
            ('task_limit', exp['tasks'].get(m.agent.task.task_id, {}), 3),
            ('owner_provider_limit', exp['owner_providers'].get('owner-public-read', {}), 2),
            ('owner_provider_limit', exp['owner_providers'].get('wiby.me', {}), 1)):
        check(risk.get(name, getattr(policy, name).risk_units) - bucket.get('risk_units', 0) >= needed,
              'OWNER_SEARCH_RISK_CAPACITY')
    _require_reconciled(m.profile.chat.state, current=m.path)


def _require_reconciled(journal, *, current=None, private_admission=False):
    """Check existing and recurring profiles before egress and before taking a private one-shot admission."""
    for path in journal.glob('connect-' + '[0-9a-f]' * 32 + '.json'):
        if path == current:
            continue
        check(not path.is_symlink() and path.is_file() and path.stat().st_size <= 512 * 1024, DENY)
        record = strict_json(path.read_text())
        check(type(record) is dict, DENY)
        if record.get('profile') in SEARCH_PROFILES and record.get('offline') is not True:
            # A private result without its start/consent records still cannot be reissued.
            check(not private_admission or record['profile'] != 'OWNER_PRIVATE_SEARCH_V1', 'CONNECT_NO_REPLAY')
            metadata = record.get('metadata', [])
            check(type(metadata) is list and record.get('https', [])[:3] == [r['name'] for r in metadata]
                  and all(r['state'] == 'OBSERVED' for r in metadata)
                  and record.get('state') in ('OBSERVED', 'DENIED', 'STOPPED', 'HELD')
                  and all(r['state'] == 'OBSERVED' for r in record['agent_usage']['model'])
                  and all(a['state'] == 'OBSERVED' for a in record['attempts']),
                  'OWNER_READ_RECONCILIATION_REQUIRED')


class LiveTurn:
    """Bound to the existing WebAgentTurn and its durable, exclusive connect claim."""
    def __init__(self, mission):
        self.m = mission
        profile = mission.profile
        self.ports, self.provider = profile.ports, profile.chat.live
        self.route = None
        self.events, self.metadata = [], []
        self.require_credential = None
        self._passage = None
        self.origin_ips, self.origin_peer = set(), None
        self.binding = self.ports.binding
        self.thread = threading.get_ident()
        self.durable = digest(mission.claim)
        mission.claim.update(authorization_sha256=self.binding, https=self.events, metadata=self.metadata,
                             scope_digest=self.ports.ticket(profile, mission.turn.session))

    def capture_dom(self, receipt, selected, full):
        check(self._passage is None and self.thread == threading.get_ident(), DENY)
        if self.m.profile.session_search:
            from runtime.mission.owner_session_tools import passages
            spans = passages(self.m, selected, full, receipt['dom_codepoints'])
        elif self.m.natural:
            spans = scoped.checked_passages(selected, full, receipt['dom_codepoints'], self.m.query, self.m.protected)
        else:
            spans = distance_passage(selected, full, receipt['dom_codepoints'])
        self._passage = (digest(receipt), *spans)

    def passage(self, receipt, text):
        check(self._passage and self._passage[0] == digest(receipt), 'OWNER_SEARCH_EVIDENCE_MISMATCH')
        _, value, context = self._passage
        self._passage = None
        if self.m.natural:
            if not context or any(line not in text or self.m.protected(line) for line in context):
                return '', ()
            return value, context
        if not context or context not in text or self.m.protected(context):
            return '', ''
        return value, context

    def readback(self, *, match=False):
        """Refuse a lost or altered intent before another dispatch or overwrite."""
        m = self.m
        code = 'BROWSER_RECEIPT_WRITE_UNKNOWN'
        try:
            path = m.path
            info = path.lstat()
            check(path == m.profile.chat.connect._claim_path(self.ports.turn) and stat.S_ISREG(info.st_mode)
                  and info.st_nlink == 1 and info.st_uid == os.geteuid() and info.st_size <= 512 * 1024, code)
            record = strict_json(path.read_bytes())
            check(digest(record) == self.durable, code)
            if match:
                check(record.get('attempts', []) == m.attempts and record.get('https', []) == self.events
                      and record.get('metadata', []) == self.metadata
                      and record['agent_usage'] == m.budget.snapshot()
                      and record['authorization_sha256'] == self.binding, code)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise ExactCallError(code) from None

    def guard(self):
        m = self.m
        deferred = m.profile.session_search and not self.ports.issued.is_set()
        if deferred:
            check(not self.events and not m.attempts and not m.budget.model
                  and not os.path.lexists(m.path), 'CONNECT_NO_REPLAY')
        else:
            self.readback(match=True)
        check(_state(self.ports.root) == self.ports.bound['state_sha256'], REVIEW)
        state = m.check_current()
        if m.natural:
            m.require_question()
        p = m.profile
        check(self.ports is p.ports and self.binding == self.ports.binding and self.ports.used.is_set()
              and self.provider is p.chat.live and self.thread == threading.get_ident()
              and p.session == m.turn.session and m.turn.turn == self.ports.turn
              and m.claim['scope_digest'] == self.ports.ticket(p, p.session)
              and p.host.source == {k: self.ports.bound['release'][k] for k in ('head', 'seal')}, DENY)
        p.host.core.require(p.approver, Capability.OWNER_APPROVAL, scope=p.host.ledger.scope)
        path = p.chat.connect._claim_path(self.ports.decision_id())
        if deferred:
            check(not os.path.lexists(path), 'CONNECT_NO_REPLAY')
        else:
            check(not path.is_symlink() and path.is_file() and path.stat().st_size <= 1024
                  and strict_json(path.read_text()) == self.ports.consent_record('USED', m.claim['scope_digest']), DENY)
        # Core creates the current READ's liability atomically at START. Only
        # that fresh, consumed warrant may still be unsettled on this thread.
        pending = [row for row in state['reservations'].values() if row['state'] == 'UNKNOWN']
        if pending or m.review is not None:
            current = m.review
            check(len(pending) == 1 and current is not None and m.turn._active is not None
                  and m.turn._active[0] is current and m.turn._active[1] == self.thread
                  and p.host._releasing == (current.key, self.thread)
                  and pending[0]['request_id'] == current.warrant.risk_reservation_id
                  and pending[0]['epoch'] == p.epoch
                  and pending[0]['binding_digest'] == digest(current.reservation)
                  and pending[0]['evidence_digest'] == digest('intent-' + p.host.journal._key(current.warrant)),
                  'OWNER_READ_RECONCILIATION_REQUIRED')
        ensure_budget(m)
        if self.route is not None:
            current = self.provider.coding_route(MODEL, m.claim['route_sha256'])
            check(current is self.route and current['upstream'] == 'openai', ROUTE)
        m.cancel.check(m.native.session_expires)
        return state

    def model_event(self, number):
        if self.m.profile.session_search:
            return f'model-{number}'
        return ('plan', 'select', 'synthesize')[number - 1]

    def _issue(self):
        """First outbound DNS intent. An abandoned local proposal spends no admission."""
        m, ports = self.m, self.ports
        with m.profile.chat.lock:
            self.guard()
            check(not ports.issued.is_set() and ports.intake.journal.verify()['covered'], DENY)
            m.cancel.check(m.native.session_expires)
            ports.issued.set()
            try:
                ports._consume(m.profile, 'USED', m.claim['scope_digest'])
                check(m.profile.chat.connect._claim(ports.turn, m.claim) == m.path, DENY)
                self.durable = digest(m.claim)
            except BaseException:
                ports.intake.interrupt(m.profile)
                raise ExactCallError('BROWSER_RECEIPT_WRITE_UNKNOWN') from None

    def begin(self, name):
        order = ('account', 'catalog', 'route', 'plan', 'index', 'select', 'source1', 'source2', 'synthesize')
        n = len(self.events)
        if self.m.profile.session_search and n >= 3:
            from runtime.mission.owner_session_tools import events
            order = events(self.m.budget.model, self.m.attempts)
            check(n + 1 == len(order) and self.events == order[:n], 'CONNECT_NO_REPLAY')
        check(n < len(order) and order[n] == name, 'CONNECT_NO_REPLAY')
        self.guard()
        if self.m.profile.session_search:
            self.ports.intake.check_operator()
            if n == 0:
                self._issue()
            self.ports.intake.journal.verify_before_dispatch(self.ports.turn, self.ports.decision_id())
        check(all(r['state'] == 'OBSERVED' for r in self.metadata), 'OWNER_SEARCH_METADATA_UNKNOWN')
        self.events.append(name)
        if n < 3:
            self.metadata.append(dict(name=name, state='DNS_INTENT'))
        self.m.persist()

    def metadata_step(self, name, prior, state):
        self.guard()
        check(self.events[-1] == name and self.metadata[-1] == dict(name=name, state=prior)
              and (prior, state) in (('DNS_INTENT', 'SEND_INTENT'), ('SEND_INTENT', 'OBSERVED')),
              'OWNER_SEARCH_METADATA_UNKNOWN')
        self.metadata[-1]['state'] = state
        self.m.persist()

    def model_fence(self):
        m = self.m
        self.guard()
        m.verify_chain()
        if m.profile.session_search:
            from runtime.mission.owner_session_tools import model_fence
            return model_fence(self)
        check(m.review is None and len(m.pages) == max(0, len(m.attempts) - 1), DENY)
        # One outstanding POST_INTENT is legal solely for its own transport.
        settled = len(m.agent.generations)
        check(settled <= len(m.budget.model) <= min(3, settled + 1), DENY)
        for i, row in enumerate(m.budget.model):
            check(row['authorization_sha256'] == self.binding and not row['operations']
                  and row['route_sha256'] == m.claim['route_sha256'] and not row['automatic_retry']
                  and Decimal(row['reserved_usd']) == RESERVES[i], DENY)
            if i == settled:
                check(row['state'] == 'POST_INTENT' and row['request_sha256'] == self.request_hash
                      and row['charged_usd'] == row['reserved_usd'], DENY)
            else:
                check(row['state'] == 'OBSERVED' and row['charged_usd'] == row['cost_usd']
                      and all(row[k] == v for k, v in m.agent.generations[i].items()), DENY)
        observations = ([m.index_result] if m.attempts else []) + m.pages
        for obs, a in zip(observations, m.attempts, strict=True):
            m.cpl.observe(dict(obs, receipt_sha256=a['receipt_sha256'], outcome=1), a)

    def start(self):
        from dataclasses import replace
        from runtime.mission.modular_agent_policy import TURN_SECONDS
        m = self.m
        state = self.guard()
        preflight(m, state)
        if m.profile.session_search:
            from runtime.mission.owner_session_risk import allowance
            limits = allowance(m.profile.host.journal.governor.policy, state)
            check(limits == self.ports.bound['capacity'] and m.capacity == limits, DENY)
        self.model_fence()
        self.route = self.provider.search_route(self)
        m.claim['route_sha256'] = self.route['route_sha256']
        m.native = m.agent.native = replace(m.native, session_expires=min(
            m.native.session_expires, time.monotonic() + TURN_SECONDS))
        self.model_fence()

    def review_fields(self):
        fields = dict(route='owner-public-search-live', transport='PUBLIC_GET',
                      max_cost_usd=str(CAP), max_https=9, upstream='openai',
                      authorization_sha256=self.binding, route_sha256=self.m.claim['route_sha256'],
                      source_tree=self.ports.bound['release']['tree'])
        if self.m.natural:
            fields.update(question_schema=self.ports.bound['schema'], subject_sha256=digest(self.ports.bound))
            if self.m.profile.private_search:
                from runtime.mission.owner_private_search import evidence_fields
                fields.update(evidence_fields(self.ports.intake))
            elif self.m.profile.session_search:
                from runtime.mission.owner_session_tools import MAX_HTTPS
                fields.update(self.ports.intake.evidence(), max_https=MAX_HTTPS)
        return fields

    def model(self, stage, request, rows):
        m = self.m
        self.model_fence()
        if not m.profile.session_search:
            check_rows(m, stage, rows)
        return self.provider.generate_search(request, self, stage, rows)

    def finalize(self):
        # A failed directory fsync can leave an apparently OBSERVED replacement
        # visible. Fence future admissions until the final write and readback
        # both return. A surviving intent requires reconciliation, never retry.
        try:
            pending = self.m.profile.chat.connect._claim(_FINALIZING, dict(
                id=_FINALIZING, action='owner-search-finalizing', turn=self.ports.turn,
                authorization_sha256=self.binding, state='FINAL_WRITE_INTENT',
                on_loss='UNKNOWN_HELD', automatic_retry=False))
            self.m.persist()
            self.guard()
            pending.unlink()
        except OSError:
            raise ExactCallError('BROWSER_RECEIPT_WRITE_UNKNOWN') from None
        try:
            fd = os.open(pending.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            raise ExactCallError('OWNER_SEARCH_FINALIZATION_UNKNOWN') from None

    def result(self, result):
        m = self.m
        self.model_fence()
        if m.profile.session_search:
            from runtime.mission.owner_session_tools import verified_result
            return verified_result(self, result)
        check(len(self.metadata) == 3 and all(r['state'] == 'OBSERVED' for r in self.metadata)
              and len(self.events) == 9 and len(m.attempts) == 3 and len(m.pages) == 2
              and len(m.budget.model) == len(m.agent.generations) == 3
              and all(r['state'] == 'OBSERVED' for r in m.budget.model)
              and result['state'] == 'OBSERVED' and len(result['matching_ids']) == 2
              and (m.natural or (sum(len(v['ids']) for v in result['values']) == 2
                   and all(_DISTANCE.fullmatch(v['value']) for v in result['values'])))
              and Decimal(m.agent.total_cost()) == m.budget._charged(m.budget.model) <= CAP, DENY)
        if m.natural:
            m.require_question()
            check(result['subject_sha256'] == digest(self.ports.bound) and result['schema'] == self.ports.bound['schema']
                  and result['matching_ids'] == [s['id'] for s in result['synthesis']]
                  and len(set(result['matching_ids'])) == 2, DENY)
        qualification = 'PENDING_INDEPENDENT_ACCEPTANCE'
        if m.profile.private_search:
            from runtime.mission.owner_private_search import evidence_fields
            result.update(evidence_fields(self.ports.intake))
            qualification = 'PENDING_PERSONAL_ACCEPTANCE'
        elif m.profile.session_search:
            result.update(self.ports.intake.evidence())
            qualification = 'SESSION_READ_OBSERVED'
        return dict(result, offline=False, transport_scope='LIVE', cost_usd=m.agent.total_cost(),
                    authorization_sha256=self.binding, route_sha256=m.claim['route_sha256'],
                    https_requests=len(self.events), qualification=qualification)
