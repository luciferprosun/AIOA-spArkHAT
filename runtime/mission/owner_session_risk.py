"""Per-question risk for admitted V2 READ only. No refunds or policy changes.

All charges remain in the original governor. Every earlier V1 charge counts
against every window. The desktop grant covers successive V2 tasks, each with
the same operator limits, an approval per effect and no concurrent dispatch.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import json
import re
import threading

from runtime.core_admission import Capability
from runtime.memory_patch.contracts.serialization import canonical_json_bytes, canonical_sha256 as digest
from runtime.memory_patch.persistence.ports import RecordKind, TransactionView
from runtime.mission.governor_contracts import _deny, _digest

WINDOW = 'owner_session_read_v2'
INTEGRITY = 'GOVERNOR_INTEGRITY'
LEGACY = 'THREE_EXACT_READS_PER_QUESTION_V2'
SCHEME = 'NATIVE_READ_PER_QUESTION_V2'
INDEXES = ('wiby.me', 'api.search.brave.com', 'zenodo.org')
MAX_READS = 8
MAX_PAGES = 4


# A proof of immutable history lasts for one authenticated send. Only the
# dispatch thread can start a READ. Its approval handler can compare the
# closed history during OWNER_APPROVAL, never dispatch or mint a warrant.
_READ = ContextVar('owner_session_read_v2', default=None)
_REVIEW = ContextVar('owner_session_review_v2', default=None)


@dataclass(frozen=True, repr=False)
class _Prefix:
    version: int
    pin: bytes
    keys: frozenset
    operations: int


def _start_prefix(profile):
    """Run all original validators on the preceding journal at the start of every send."""
    from runtime.mission.intent import INTENT_KINDS

    journal = profile.host.journal
    gov = journal.governor

    def inspect(tx):
        pin, keys = tx._question_read_pin(gov)
        state = gov._load(tx)
        _deny(state['version'] > 0 and not state['kill'] and state['epoch'] == profile.epoch
              and not any(r['state'] in ('UNKNOWN', 'DISPATCHED', 'RESERVED')
                          for r in state['reservations'].values()), INTEGRITY)
        # Capacity or money transitions need the original, stateful replay of all
        # transition IDs. Never partition such a history.
        if set(state) != set(gov._initial()):
            return None
        rows = tx.scan(RecordKind.OPERATION, limit=1024)
        ids = frozenset(key for kind, key in keys if kind == RecordKind.OPERATION.value)
        _deny(len(ids) == len(rows) and ids == {r.record_id for r in rows} and len(rows) < 1024
              and not any(r.payload.get('schema') in INTENT_KINDS and r.payload.get('resolution') is None
                          for r in rows), INTEGRITY)
        _deny((pin, keys) == tx._question_read_pin(gov), INTEGRITY)
        return _Prefix(state['version'], pin, keys, len(rows))

    return journal._run(profile.host.core.local_operator(Capability.READ), Capability.READ, inspect)


@contextmanager
def observe_turn(profile, ports):
    """No prefix or decision can survive the end of one dispatch."""
    from runtime.mission.owner_public_search import OwnerSearchProfile
    from runtime.mission.owner_session_search import SessionSearch

    _deny(type(profile) is OwnerSearchProfile and type(ports) is SessionSearch
          and profile.ports is ports and profile.session_search and ports.used.is_set()
          and profile.intake is ports.intake and _READ.get() is _REVIEW.get() is None, 'POLICY_BINDING')
    prefix = _start_prefix(profile)
    handle = (profile, ports, threading.get_ident(), prefix, {})
    token = _READ.set(handle)
    object.__setattr__(ports, '_prefix', prefix)
    try:
        yield
    finally:
        object.__setattr__(ports, '_prefix', None)
        handle[-1].clear()
        _READ.reset(token)


def close_read(mission):
    """Seal fully settled operations before proposing a different READ.

    Verify the previous prefix and its entire suffix in one current transaction.
    Recheck all intent rows. Only the closed bytes are carried into the next
    approval. An unconfirmed, missing or incomplete receipt never qualifies.
    """
    profile = mission.profile
    current = _READ.get()
    _deny(current is not None and current[0] is profile and current[1] is profile.ports
          and current[2] == threading.get_ident() == mission.live.thread
          and mission.turn.owner_search is mission and profile.session_search and not profile.host.pending
          and profile.host._releasing is None and mission.review is None
          and 1 <= len(mission.settled) == len(mission.attempts) < MAX_READS
          and all(a['state'] == a['dispatch_state'] == 'OBSERVED' for a in mission.attempts), INTEGRITY)
    if current[3] is None:
        return
    mission.verify_chain()
    prefix = _start_prefix(profile)
    _deny(prefix is not None and prefix.version >= current[3].version + 2, INTEGRITY)
    current[-1].clear()
    object.__setattr__(profile.ports, '_prefix', prefix)
    _READ.set((*current[:3], prefix, current[-1]))


@contextmanager
def review_turn(profile, session, body):
    """The HTTP reviewer may use the proof only for its currently pending review."""
    ports = profile.ports
    pending = profile.host.pending.get(session)
    prefix = getattr(ports, '_prefix', None)
    if (prefix is None or not pending or pending[1].is_set() or not profile.live_search
            or session != profile.session or _READ.get() is not None or _REVIEW.get() is not None
            or body != dict(action='approve', review_digest=pending[0].warrant.approval_digest)):
        yield
        return
    token = _REVIEW.set((profile, ports, threading.get_ident(), prefix, None))
    try:
        yield
    finally:
        _REVIEW.reset(token)


def _head(governor, tx, version):
    """Reconstruct the live head from this transaction, never from a Python cache."""
    _deny(type(version) is int and 0 < version <= 1023, INTEGRITY)
    head = tx.get(RecordKind.OPERATION, governor._key(version))
    _deny(head is not None and head.revision == 1 and head.record_id == governor._key(version), INTEGRITY)
    row = head.payload
    _deny(row['operation_kind'] == 'aioa-dual-governor-v1'
          and digest(row['outcome']) == row['payload_digest'], INTEGRITY)
    state = json.loads(canonical_json_bytes(row['outcome']['state']))
    _deny(state['version'] == version and state['policy_digest'] == governor.policy.digest, INTEGRITY)
    governor._validate(state)
    return state


def _check_prefix(tx, governor, prefix):
    old, stamp, ids = tx._question_read_pin(governor, keys=prefix.keys)
    _deny(old == prefix.pin and prefix.operations + len(ids) < 1024, INTEGRITY)
    return stamp, ids


def _read_added(tx, ids):
    """Restore and validate all new operations, including every mutable approval and intent."""
    records = []
    for key in ids:
        record = tx.get(RecordKind.OPERATION, key)
        _deny(record is not None and record.record_id == key, INTEGRITY)
        records.append(record)
    return records


def pending_operations(governor, tx):
    """The closed, unchanged prefix has no unresolved intent. Recheck that proof before START."""
    context = _READ.get()
    if context is None or context[3] is None:
        return tx.scan(RecordKind.OPERATION, limit=1024)
    profile, ports, thread, prefix, _ = context
    _deny(profile.ports is ports and ports._prefix is prefix and profile.host.journal.governor is governor
          and tx.context.purpose is Capability.COMMIT and threading.get_ident() == thread, INTEGRITY)
    _, ids = _check_prefix(tx, governor, prefix)
    return _read_added(tx, ids)


def read_image(governor, tx):
    """Return a live head or a verified prefix and all records still to validate.

    No reused approval, kill state, clock, budget or dispatch. A change to
    any preceding byte blocks this turn. All changes in this turn, even an
    update to an already seen row, require replay from the original prefix.
    """
    if type(tx) is not TransactionView:
        return None
    purpose = tx.context.purpose
    context = _REVIEW.get() if purpose is Capability.OWNER_APPROVAL else _READ.get()
    if context is None or context[3] is None or purpose not in (
            Capability.READ, Capability.PROPOSE, Capability.COMMIT, Capability.OWNER_APPROVAL):
        return None
    profile, ports, thread, prefix, images = context
    _deny(thread == threading.get_ident() and profile.host.journal.governor is governor
          and profile.ports is ports and profile.intake is ports.intake
          and type(prefix) is _Prefix and ports._prefix is prefix, 'POLICY_BINDING')
    if ports.finished.is_set() or ports.stopped.is_set() or ports.intake.stopped.is_set():
        return None
    stamp, ids = _check_prefix(tx, governor, prefix)
    if purpose is Capability.READ and stamp in images:
        version = images[stamp]
        _deny(tx.get(RecordKind.OPERATION, governor._key(version + 1)) is None, INTEGRITY)
        return _head(governor, tx, version), (), None
    before = _head(governor, tx, prefix.version)
    added = _read_added(tx, ids)

    def verify():
        _deny((stamp, ids) == _check_prefix(tx, governor, prefix), INTEGRITY)
        return (images, stamp) if purpose is Capability.READ else (None, None)

    return before, added, verify


def binding(view):
    return dict(scheme=SCHEME, turn=view['turn'], ordinal=view['ordinal'],
                session_sha256=view['session_sha256'], authorization_sha256=view['authorization_sha256'])


def authorize(journal, producer, review, mission, operation, *, governor=None, reservation=None, epoch=None):
    """Only invoked after Core verified the human-approved READ. Never trust a lane string alone."""
    from runtime.mission.owner_public_search import OwnerSearchProfile, SearchMission
    from runtime.mission.owner_session_search import ACT_SHA256, PROFILE, SessionSearch, SCHEMA
    from runtime.mission.modular_read import ReadHost, Review

    current = _READ.get()
    _deny(type(producer) is ReadHost and type(review) is Review and type(mission) is SearchMission
          and current is not None and current[0] is mission.profile and current[1] is mission.profile.ports
          and current[2] == threading.get_ident() and producer.journal is journal and journal.governor is governor
          and journal._read_producer is producer and review.reservation is reservation
          and review.warrant.lease_epoch == epoch == mission.profile.epoch and json.loads(review.operation) == operation
          and type(mission.profile) is OwnerSearchProfile and mission.profile.session_search
          and mission.live is not None and type(mission.live.ports) is SessionSearch
          and mission.live.thread == threading.get_ident() and mission.turn.owner_search is mission
          and mission.turn.host is producer is mission.profile.host and producer.journal is journal
          and mission.profile.ports is mission.live.ports and mission.profile.ports.used.is_set()
          and mission.profile.chat.pending.get(mission.turn.session) is mission.cancel, 'POLICY_BINDING')
    view = json.loads(review.view)
    ports = mission.live.ports
    mission.cancel.check(mission.native.session_expires)
    ports.intake.check_session(mission.profile, mission.turn.session)
    _deny(view['lane'] == PROFILE and view.get('risk_scope') == SCHEME
          and view['policy_sha256'] == ACT_SHA256 and view['question_schema'] == SCHEMA
          and view['authorization_sha256'] == mission.live.binding == ports.binding
          and view['session_sha256'] == ports.intake.grant.binding
          and view['subject_sha256'] == digest(ports.bound)
          and view['turn'] == mission.turn.turn == ports.turn and view['goal'] == mission.turn.goal
          and view['task'] == mission.agent.task.task_id and view['ordinal'] == len(mission.attempts) + 1
          and operation['payload'][WINDOW] == binding(view), 'POLICY_BINDING')
    return binding(view)


def groups(policy, reservations):
    """Validate all windows separately, always including lifetime non-session exposure."""
    permanent, windows, tasks = {}, {}, {}
    for key, entry in reservations.items():
        if WINDOW not in entry:
            permanent[key] = entry
            continue
        row = entry[WINDOW]
        _deny(policy.deployment_id == 'question-read' and type(row) is dict
              and set(row) == {'scheme', 'turn', 'ordinal', 'session_sha256', 'authorization_sha256'}
              and row['scheme'] in (LEGACY, SCHEME) and type(row['turn']) is str
              and re.fullmatch('[a-f0-9]{32}', row['turn']) and row['turn'] != '0' * 32
              and type(row['ordinal']) is int and 1 <= row['ordinal'] <= (3 if row['scheme'] == LEGACY else MAX_READS)
              and entry['money_nano'] == 0 and entry['risk_units'] == 1
              and entry['model_id'] == 'openai/gpt-4.1-mini'
              and (entry['provider_id'] == ('wiby.me' if row['ordinal'] == 1 else 'owner-public-read')
                   if row['scheme'] == LEGACY else entry['provider_id'] in INDEXES or
                   row['ordinal'] > 1 and entry['provider_id'] == 'owner-public-read')
              and key == digest(['aioa.question.read.v1', digest(policy.scope), row['turn'], row['ordinal']]),
              INTEGRITY)
        _digest(row['session_sha256'])
        _digest(row['authorization_sha256'])
        group = windows.setdefault(row['turn'], {})
        identity = (entry['task_id'], entry['epoch'], row['session_sha256'],
                    row['authorization_sha256'], row['scheme'])
        _deny(tasks.setdefault(row['turn'], identity) == identity, INTEGRITY)
        group[key] = entry
    _deny(len({item[0] for item in tasks.values()}) == len(tasks), INTEGRITY)
    for group in windows.values():
        ordinals = sorted(entry[WINDOW]['ordinal'] for entry in group.values())
        _deny(ordinals == list(range(1, len(group) + 1))
              and sum(r['provider_id'] == 'owner-public-read' for r in group.values()) <= MAX_PAGES
              and len({r['provider_id'] for r in group.values() if r['provider_id'] in INDEXES[:2]}) <= 1
              and all(r['state'] == 'COMMITTED' or r[WINDOW]['ordinal'] == len(group)
                      and r['state'] in ('RESERVED', 'UNKNOWN') for r in group.values()), INTEGRITY)
    return permanent, windows


def validate_history(tx, scope, before, state):
    """Prove each addition from the original intent and consumed warrant. No relabelling."""
    from runtime.mission.intent import KIND, LOCAL_ZERO_KIND
    from runtime.mission.warrant import KIND as WARRANT

    old, new = before['reservations'], state['reservations']
    for key, row in old.items():
        later = new.get(key, {})
        _deny(later.get(WINDOW) == row.get(WINDOW), INTEGRITY)
        if WINDOW in row and later != row:
            _deny(row['state'] == 'UNKNOWN' and later['state'] == 'COMMITTED'
                  and later == dict(row, state='COMMITTED', evidence_digest=later['evidence_digest']), INTEGRITY)
    for key in new.keys() - old.keys():
        item = new[key]
        if WINDOW not in item:
            continue
        op = 'sha256:' + item['request_digest']
        intent = tx.get(RecordKind.OPERATION, digest([KIND, scope, item['task_id'], op]))
        approval = tx.get(RecordKind.OPERATION, digest([WARRANT, scope, key]))
        review = tx.get(RecordKind.OPERATION, digest(['aioa.question.read.v1', key]))
        _deny(item['state'] == 'UNKNOWN' and intent and approval and review
              and intent.payload.get('schema') == LOCAL_ZERO_KIND and approval.payload.get('schema') == WARRANT
              and approval.payload.get('consumption') == dict(
                  kind='WARRANT_CONSUMPTION_ONLY', warrant_digest=intent.payload.get('warrant_digest'),
                  grants_replay=False, effect_verified=False)
              and intent.payload.get('epoch') == item['epoch']
              and intent.payload['operation'].get('operation_class') == 'READ'
              and intent.payload['operation']['payload'].get('producer') == 'aioa.question.read.v1'
              and intent.payload['operation']['payload'].get('nonce') == key
              and intent.payload['operation']['payload'].get('task') == item['task_id']
              and review.payload.get('schema') == 'aioa.question.read.v1'
              and review.payload.get('operation') == op
              and review.payload.get('warrant') == intent.payload.get('warrant_digest')
              and review.payload.get('reservation') == item['binding_digest'] == intent.payload.get('reservation')
              and digest(intent.payload['operation']) == item['request_digest']
              and intent.payload['operation']['payload'].get(WINDOW) == item[WINDOW], INTEGRITY)


def preflight(policy, state):
    """Enforce the complete allowance before admission and before any provider I/O."""
    from runtime.mission.governor import _exposure
    from runtime.mission.modular_read import check

    permanent, _ = groups(policy, state['reservations'])
    check(not any(r['state'] in ('UNKNOWN', 'DISPATCHED', 'RESERVED') for r in state['reservations'].values()),
          'OWNER_READ_RECONCILIATION_REQUIRED')
    check(len(state['reservations']) + 3 <= 128 and state['version'] + 6 <= 1023, 'OWNER_READ_HISTORY_CAPACITY')
    for provider in (*INDEXES, 'owner-public-read'):
        circuit = state['circuits'].get(provider)
        check(not circuit or circuit['state'] == 'CLOSED' and not circuit['failures'] and not circuit['probe'],
              'OWNER_READ_RECONCILIATION_REQUIRED')
    exposure = _exposure(permanent)
    risk = state.get('execution_capacity', {}).get('capacity', {}).get('risk_limits', {})
    for name, bucket, needed in (
            ('global_limit', exposure['global'], 3), ('task_limit', {}, 3),
            ('owner_provider_limit', exposure['owner_providers'].get('owner-public-read', {}), 2),
            *(('owner_provider_limit', exposure['owner_providers'].get(name, {}), 1) for name in INDEXES)):
        check(risk.get(name, getattr(policy, name).risk_units) - bucket.get('risk_units', 0) >= needed,
              'OWNER_SEARCH_RISK_CAPACITY')
    return exposure


def allowance(policy, state):
    """Remaining capacity at admission. START still charges under the actual governor policy."""
    exp = preflight(policy, state)
    risk = state.get('execution_capacity', {}).get('capacity', {}).get('risk_limits', {})

    def remaining(name, bucket):
        return min(risk.get(name, getattr(policy, name).risk_units),
                   getattr(policy, name).risk_units) - bucket.get('risk_units', 0)

    available = min(MAX_READS, remaining('global_limit', exp['global']), remaining('task_limit', {}),
                    128 - len(state['reservations']), (1023 - state['version']) // 2)
    per_host = {name: min(available, remaining('owner_provider_limit', exp['owner_providers'].get(name, {})))
                for name in (*INDEXES, 'owner-public-read')}
    per_host['owner-public-read'] = min(MAX_PAGES, per_host['owner-public-read'])
    return dict(total=available, providers=per_host)
