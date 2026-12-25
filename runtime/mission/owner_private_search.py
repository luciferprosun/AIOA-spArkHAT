"""One opt-in private Owner qualification. No enrolled issuers, grants or network defaults.

Only the trusted local desktop can supply authenticated pins. The Sol note is
technical evidence, never an issuer. The platform principal must be distinct.
"""

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import stat
import time

from providers.exact import ExactCallError
from runtime.mission import owner_search_live as live, owner_search_scope as scoped
from runtime.mission.modular_read import check
from runtime.memory_patch.contracts.serialization import canonical_sha256 as digest

PROFILE = 'OWNER_PRIVATE_SEARCH_V1'
SCHEMA = 'aioa.owner.private-question.v1'
POLICY = 'OPR-PRIVATE-001 v1.0'
ACT_SHA256 = '2a9a639b2e6af8dde5e243c4b760def32776d07a550be4e54608f40f0ef1d8f8'
ADOPTION_SHA256 = '16886816bc159c65fd7f2e29df3b96f109c29ef320dd4836c5d0b13b73068a91'
# First whole second after adoption and exclusive expiry (UTC). No renewal by configuration.
NOT_BEFORE, EXPIRES = 1798175574, 1798761600
ASSISTANCE = 'AI_ASSISTED / NOT_ORGANIZATIONALLY_INDEPENDENT'
HELD = 'OWNER_PRIVATE_SEARCH_HELD'
REVIEW = 'ACCEPT_PRIVATE_TECHNICAL_REVIEW'
ROLES = ('private_review', 'platform', 'owner')
DECISIONS = (REVIEW, 'ALLOW_BOUNDED_EGRESS_AND_SANDBOX', 'AUTHORIZE_ONE_SEARCH')
# A new question, a different release or a restart must not replenish the one attempt.
CONSENT = digest(['owner-private-search-once', ACT_SHA256, ADOPTION_SHA256])[:32]
ATTEMPT = digest(['owner-private-search-start', CONSENT])[:32]


def terms():
    return dict(scoped.terms(), profile=PROFILE, schema=SCHEMA, policy=POLICY,
                policy_sha256=ACT_SHA256, adoption_sha256=ADOPTION_SHA256, assistance=ASSISTANCE,
                not_before=NOT_BEFORE, expires=EXPIRES, same_owner=True, separate_platform=True)


def release():
    return dict(live.release(natural=True), terms_sha256=digest(terms()))


def evidence_fields(intake):
    return dict(policy_id=POLICY, policy_sha256=ACT_SHA256, adoption_sha256=ADOPTION_SHA256,
                sol_note_sha256=intake.sol_note_sha256, assistance=ASSISTANCE)


def _pin(value):
    return type(value) is str and live._HEX.fullmatch(value) and value != '0' * 64


def _note(path, pin, version):
    """Match the pinned note to this exact private release. Do not export its text."""
    identity = live._identity(path, stat.S_ISREG)
    with open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
        info = os.fstat(f.fileno())
        check(info.st_nlink == 1 and identity == [info.st_dev, info.st_ino], HELD)
        raw = f.read(65537)
    check(0 < len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == pin, HELD)
    lines = raw.decode('utf-8').splitlines()
    marker = 'release_sha256=' + version
    check([s for s in lines if s.startswith('release_sha256=')] == [marker]
          and any(s.strip() and s != marker for s in lines), HELD)


@dataclass(frozen=True, repr=False)
class PrivateIntake(live.QuestionIntake):
    release_sha256: str
    sol_note_sha256: str
    directory_id: tuple = field(init=False)
    deadline: float = field(init=False)
    attempt_pin: str | None = field(default=None, init=False)
    confirmed_binding: str | None = field(default=None, init=False)

    def __post_init__(self):
        now = time.time()
        check(NOT_BEFORE <= now < EXPIRES and _pin(self.release_sha256) and _pin(self.sol_note_sha256)
              and len({self.release_sha256, self.sol_note_sha256, ACT_SHA256, ADOPTION_SHA256}) == 4, HELD)
        object.__setattr__(self, 'deadline', time.monotonic() + (EXPIRES - now))
        object.__setattr__(self, 'directory_id', self._directories())

    @property
    def directory(self):
        return self.root / 'decisions' / 'private-v1'

    def _directories(self):
        return tuple(tuple(live._decision_directory(p))
                     for p in (self.root, self.directory.parent, self.directory))

    def web_host(self, *, port):
        check(type(port) is int and port == 0 and self.attempt_pin is None, HELD)
        return super().web_host(port=port)

    def _attempt(self):
        return dict(id=ATTEMPT, action='owner-private-search-start', state='STARTED',
                    state_sha256=live._state(self.root), release_sha256=self.release_sha256,
                    automatic_retry=False, **evidence_fields(self))

    def validate(self):
        try:
            super().validate()
            check(NOT_BEFORE <= time.time() < EXPIRES and time.monotonic() < self.deadline
                  and self._directories() == self.directory_id, HELD)
            check(not any(os.path.lexists(p / name)
                          for p in (self.root, self.root / 'modular-chat', self.directory.parent, self.directory)
                          for name in ('STOP', 'REVOKE', 'STOP_REQUESTED', 'STOP.json', 'stop.json',
                                       'REVOKE.json', 'revoke.json', 'OPR-PRIVATE-001.STOP', 'OPR-PRIVATE-001.REVOKE')), HELD)
            if self.attempt_pin is None:
                check(not any(os.path.lexists(self.root / 'modular-chat' / f'connect-{key}.json')
                              for key in (ATTEMPT, CONSENT)), 'CONNECT_NO_REPLAY')
            else:
                marker = self.root / 'modular-chat' / f'connect-{ATTEMPT}.json'
                check(live._packet(marker, self.attempt_pin) == self._attempt(), HELD)
            _note(self.directory / 'sol-review.md', self.sol_note_sha256, self.release_sha256)
        except (OSError, ValueError, TypeError, RecursionError):
            raise ExactCallError(HELD) from None

    def review_subject(self, version):
        check(digest(version) == self.release_sha256, HELD)
        return dict(profile=PROFILE, release=version, risk_accepted='OPR-PRIVATE-001 v1.0 §3',
                    unresolved_material_objections=False, **evidence_fields(self))

    def subject(self, request):
        check(self.attempt_pin is not None, HELD)
        self.validate()
        item = live.subject(self.root, request.turn, question=request)
        version = dict(item['release'], terms_sha256=digest(terms()))
        item.update(self.review_subject(version), schema=SCHEMA)
        return item

    def confirm_release(self, profile, version, pins, actors, poll):
        # Burn this admission before the first dialog. Refusal, STOP or a crash cannot reset it.
        self.validate()
        check(self.attempt_pin is None and not pins and not actors and profile.intake is self
              and profile.chat.state == self.root / 'modular-chat'
              and not os.path.lexists(profile.chat.connect._claim_path(CONSENT)), 'CONNECT_NO_REPLAY')
        self.review_subject(version)
        live._require_reconciled(profile.chat.state, private_admission=True)
        record = self._attempt()
        profile.chat.connect._claim(ATTEMPT, record)
        object.__setattr__(self, 'attempt_pin', hashlib.sha256(json.dumps(record).encode()).hexdigest())
        self.validate()
        actor, pin = live._verified_packet(self.directory, ROLES[0], REVIEW, self.review_subject(version), pins, poll)
        actors.add(actor)
        pins.append(pin)

    def confirm_turn(self, role, decision, bound, pins, actors, poll):
        index = len(pins)
        check(index in (1, 2) and (role, decision) == (ROLES[index], DECISIONS[index]), HELD)
        actor, pin = live._verified_packet(self.directory, role, decision, bound, pins, poll)
        # actors holds only the first (Owner) identity throughout these two dialogs.
        check(len(actors) == 1 and (actor in actors) == (role == 'owner'), HELD)
        pins.append(pin)

    def validate_chain(self, version, pins, bound):
        """Recheck every supplied issuer while waiting for the next one and during execution."""
        first = self.review_subject(version)
        now, previous, expires = time.time(), NOT_BEFORE, EXPIRES
        owner = None
        check(1 <= len(pins) <= 3 and (len(pins) == 1 or bound is not None), HELD)
        for i, pin in enumerate(pins):
            role = ROLES[i]
            row = live._packet(self.directory / (role + '.json'), pin)
            actor, begin, end = row['principal_sha256'], row['issued'], row['expires']
            check(_pin(actor) and type(begin) is int and type(end) is int
                  and previous <= begin <= now < end <= EXPIRES
                  and row == dict(role=role, decision=DECISIONS[i], principal_sha256=actor,
                                  subject_sha256=digest(bound if i else first),
                                  prior=list(pins[:i]), issued=begin, expires=end), HELD)
            if not i:
                owner = actor
            else:
                check((actor == owner) == (role == 'owner'), HELD)
            previous, expires = begin, min(expires, end)
        return expires

    def attachment(self, request, directory, pins):
        check(self.confirmed_binding == digest([self.subject(request), pins]), HELD)
        return PrivateSearch(self.root, request.turn, directory, pins, question=request, intake=self)


@dataclass(frozen=True, repr=False)
class PrivateSearch(live.LiveSearch):
    """Reuse the exact Core turn, transport, STOP and durable consent, never V1 evidence."""
    intake: PrivateIntake = field(kw_only=True)

    def _subject(self):
        check(type(self.intake) is PrivateIntake and type(self.question) is scoped.Question
              and self.intake.root == self.root and self.turn == self.question.turn
              and self.intake.broker is self.question.broker, HELD)
        return self.intake.subject(self.question)

    def decision_id(self):
        return CONSENT

    def bind(self, profile):
        check(profile.private_search and profile.intake is self.intake and profile.name == PROFILE, HELD)
        super().bind(profile)

    def validate(self):
        try:
            self.intake.validate()
            self.question.current()
            check(not self.stopped.is_set() and self.intake.broker is self.broker is self.question.broker
                  and self.decisions == self.intake.directory and self.root == self.intake.root
                  and type(self.verified_pins) is tuple and len(self.verified_pins) == 3
                  and all(_pin(p) for p in self.verified_pins) and len(set(self.verified_pins)) == 3
                  and self.binding == self.intake.confirmed_binding == digest([self.bound, self.verified_pins])
                  and self.intake.attempt_pin is not None and self.bound['state_sha256'] == live._state(self.root)
                  and self.turn == self.bound['turn'] == self.question.turn
                  and self.bound['schema'] == SCHEMA and self.bound['profile'] == PROFILE
                  and self.bound['release']['terms_sha256'] == digest(terms())
                  and self.bound['session_binding'] == digest(self.question.session)
                  and self.bound['question'] == self.question.text
                  and time.monotonic() < getattr(self, 'until', self.intake.deadline), HELD)
            return self.intake.validate_chain(self.bound['release'], self.verified_pins, self.bound)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            raise ExactCallError(HELD) from None


def serve_private_search(root: Path, *, release_sha256: str, sol_note_sha256: str):
    """Only on the approved host and state. No CLI, client option, ambient flag or fallback."""
    version = release()
    check(_pin(release_sha256) and digest(version) == release_sha256, HELD)
    intake = PrivateIntake(root, release_sha256, sol_note_sha256)
    intake.validate()
    live._serve_desktop(intake, version)
