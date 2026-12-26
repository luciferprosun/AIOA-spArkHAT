"""Read the same exclusive journal across V1 and successive private READ questions."""
from decimal import Decimal, localcontext
import hashlib
import os
import re
import stat

from providers.exact import ExactCallError
from providers.tool_calling import ExecutionReceipt, strict_json
from runtime.memory_patch.contracts.serialization import canonical_sha256 as digest
from runtime.mission import owner_private_search as private, owner_search_live as live
from runtime.mission.modular_agent_usage import AgentUsage, SESSION_SEARCH
from runtime.mission.modular_read import check
from runtime.mission.owner_session_risk import LEGACY, SCHEME, WINDOW

UNKNOWN = 'OWNER_READ_RECONCILIATION_REQUIRED'
LIMIT = 'MOD_AGENT_COST_LIMIT'


def stop_present(names):
    """Recognize the same STOP or revocation file in the launcher and the offline check."""
    return any(name.upper().removesuffix('.JSON').rsplit('.', 1)[-1] in
               ('STOP', 'REVOKE', 'REVOKED', 'STOP_REQUESTED') for name in names)


def _entry(path):
    identity = live._identity(path, stat.S_ISREG)
    with open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
        info = os.fstat(f.fileno())
        check(info.st_nlink == 1 and identity == [info.st_dev, info.st_ino]
              and 0 < info.st_size <= 512 * 1024, UNKNOWN)
        data = f.read(info.st_size + 1)
        check(len(data) == info.st_size and path.lstat().st_ctime_ns == info.st_ctime_ns, UNKNOWN)
    value = strict_json(data)
    check(type(value) is dict, UNKNOWN)
    return hashlib.sha256(data).hexdigest(), value


TURN = 'owner-read-turn-v2'
SESSION = 'owner-read-session-v2'


_EVENTS = ['account', 'catalog', 'route', 'plan', 'index', 'select', 'source1', 'source2', 'synthesize']
_STAGES = (('INTENT_PLANNER', 'INITIAL'), ('BROWSER_PROPOSER', 'AFTER_TOOL'), ('SYNTHESIZER', 'FINAL'))


def _check_native(row, models, attempts, events):
    from runtime.mission import owner_session_tools as tools
    from runtime.mission.model_entrypoint import ToolGrant
    from runtime.mission.owner_session_search import ACT_SHA256, SCHEMA
    from runtime.tools import public_web

    index = row['index']
    own = 'owner-public-read'
    providers = {'web_search': index, 'web_fetch': own, 'zenodo_search': public_web.ZENODO.host}
    capacity = row['capacity']
    check(type(models) is list and type(attempts) is list and type(events) is list
          and row['policy_sha256'] == ACT_SHA256 and row['question_schema'] == SCHEMA
          and row['limit'] == tools.MAX_PAGES and index in (public_web.WIBY.host, public_web.BRAVE.host)
          and type(capacity['total']) is int and len(attempts) <= capacity['total'] <= tools.MAX_READS
          and len(models) <= tools.MAX_MODEL_ROUNDS and len({m['invocation_id'] for m in models}) == len(models)
          and (not attempts or attempts[0]['tool'] in ('web_search', 'zenodo_search'))
          and len({a['proposal_sha256'] for a in attempts}) == len(attempts)
          and len({(a['tool'], a['arguments_sha256']) for a in attempts}) == len(attempts), UNKNOWN)
    check(events == tools.events(models, attempts)
          and row['metadata'] == [dict(name=name, state='OBSERVED') for name in events[:3]]
          and len(events) == 3 + len(models) + len(attempts), UNKNOWN)
    for provider in providers.values():
        limit = capacity['providers'][provider]
        check(type(limit) is int and sum(a['provider'] == provider for a in attempts) <= limit <= capacity['total']
              and (provider != own or limit <= tools.MAX_PAGES), UNKNOWN)
    brave = row['agent_usage']['brave']
    check(type(brave) is int and brave == sum(a['provider'] == public_web.BRAVE.host for a in attempts)
          and type(row['brave_limit']) is int and brave <= row['brave_limit']
          and (index == public_web.BRAVE.host) == (row['brave_limit'] > 0), UNKNOWN)
    for a in attempts:
        check(a['provider'] == providers[a['tool']] and private._pin(a['arguments_sha256'])
              and private._pin(a['proposal_sha256']), UNKNOWN)
    schema = ToolGrant.admit(tools.definitions(), 'auto').schema_sha256
    with localcontext(prec=192):
        charge = Decimal(0)
        for i, model in enumerate(models):
            final = model['tool_choice'] == 'none'
            count = model['usage']
            check(model['role'] == 'PRIMARY_AGENT' and model['grant_sha256'] == schema
                  and model['operations'] == list(tools.NAMES) and model['tool_choice'] in ('auto', 'none')
                  and model['phase'] == ('FINAL' if final else 'AFTER_TOOL' if i else 'INITIAL')
                  and (not final or i == len(models) - 1)
                  and model['finish'] in ('tool_calls', 'stop', 'length')
                  and private._pin(model['observations_sha256']) and private._pin(model['response_sha256'])
                  and type(count['prompt_tokens']) is type(count['completion_tokens']) is int
                  and 0 < count['prompt_tokens'] <= tools.MAX_INPUT and 0 < count['completion_tokens'] <= tools.MAX_OUTPUT
                  and count['total_tokens'] == count['prompt_tokens'] + count['completion_tokens']
                  and charge + tools.RESERVE <= live.CAP and Decimal(model['cost_usd']) <=
                  Decimal('0.0000004') * count['prompt_tokens'] + Decimal('0.0000016') * count['completion_tokens'],
                  UNKNOWN)
            charge += Decimal(model['cost_usd'])
    if row['state'] == 'OBSERVED':
        levels = row['source_levels']
        check(row['outcome'] in ('WEB_USED', 'PLAN_FAILED', 'DENIED', 'NO_VERIFIED_SOURCES', 'PARTIAL')
              and row['tool_calls'] == len(attempts) and row['sources'] == len(levels)
              and all(level in ('DOM_READ', 'METADATA_ONLY', 'NOT_READ') for level in levels)
              and levels.count('DOM_READ') + levels.count('NOT_READ') <= sum(a['tool'] == 'web_fetch' for a in attempts)
              and (row['outcome'] != 'WEB_USED' or attempts and models and models[-1]['finish'] == 'stop'
                   and any(level != 'NOT_READ' for level in levels))
              and private._pin(row['answer_sha256']) and Decimal(row['cost_usd']) == charge <= live.CAP, UNKNOWN)


def _check_turn(key, row, generations, reads):
    check(row['id'] == key and row['offline'] is False and row['automatic_retry'] is False
          and row['formal_live44'] == 'HELD' and row['state'] in ('OBSERVED', 'DENIED', 'STOPPED', 'HELD')
          and row.get('reason') != 'BROWSER_RECEIPT_WRITE_UNKNOWN'
          and all(private._pin(row[field]) for field in ('authorization_sha256', 'session_sha256',
                                                         'scope_digest', 'request_sha256')), UNKNOWN)
    usage = row['agent_usage']
    models = usage['model']
    attempts, events = row['attempts'], row['https']
    native = row.get('risk_scope') == SCHEME
    check(usage['month'] == row['budget_month'] and private._pin(row.get('subject_sha256')), UNKNOWN)
    if native:
        _check_native(row, models, attempts, events)
    else:
        check(row.get('risk_scope') == LEGACY and type(models) is list and len(models) <= 3
          and usage['brave'] == 0 and type(attempts) is list and len(attempts) <= 3
          and row['limit'] == 2 and private._pin(row.get('subject_sha256'))
          and type(events) is list and events == _EVENTS[:len(events)]
          and row['metadata'] == [dict(name=name, state='OBSERVED') for name in events[:3]]
          and len({m['invocation_id'] for m in models}) == len(models), UNKNOWN)
    for i, effect in enumerate(attempts):
        check(effect['ordinal'] == i + 1 and effect['outcome'] == 1
              and (native or effect['tool'] == ('web_search' if i == 0 else 'web_fetch'))
              and effect['readback_status'] == ('PAGE_READ_VERIFIED' if effect['tool'] == 'web_fetch' else 'SEARCH_OBSERVED')
              and effect['state'] == effect['dispatch_state'] == 'OBSERVED'
              and all(effect[k] == attempts[0][k] for k in ('session_id', 'task_id', 'evidence_scope_id'))
              and all(private._pin(effect[k]) for k in
                      ('effect_sha256', 'result_sha256', 'proof_sha256', 'readback_sha256'))
              and ExecutionReceipt.seal(effect) == effect['receipt_sha256'], UNKNOWN)
        reads[(key, i + 1)] = (row['session_sha256'], row['authorization_sha256'],
                               effect['task_id'], effect['operation_sha256'], row['risk_scope'],
                               effect['provider'] if native else 'wiby.me' if i == 0 else 'owner-public-read')
    for i, m in enumerate(models):
        generation = m['generation_sha256']
        from runtime.mission import owner_session_tools as tools
        check((native or (m['role'], m['phase']) == _STAGES[i] and m['operations'] == [])
              and m['model'] == live.MODEL and m['provider'] == 'openrouter' and m['transport_scope'] == 'LIVE'
              and m['route_sha256'] == row['route_sha256'] and private._pin(m['route_sha256'])
              and m['turn_id_sha256'] == hashlib.sha256(key.encode()).hexdigest()
              and (not attempts or m['session_sha256'] == attempts[0]['session_id'])
              and private._pin(m['request_sha256']) and type(m['cost_usd']) is str
              and re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,64})?(?:[eE]-?[0-9]{1,2})?', m['cost_usd']), UNKNOWN)
        check(m['state'] == 'OBSERVED' and m['charged_usd'] == m['cost_usd'] and not m['automatic_retry']
              and Decimal(0) <= Decimal(m['cost_usd']) <= Decimal(m['reserved_usd']) == (tools.RESERVE if native else live.RESERVES[i])
              and m['authorization_sha256'] == row['authorization_sha256']
              and private._pin(generation) and generation not in generations, UNKNOWN)
        generations.add(generation)
    if not native and row['state'] == 'OBSERVED':
        check(len(models) == 3 and len(row['attempts']) == 3 and len(row['https']) == 9
              and row['sources'] == 2 and private._pin(row.get('answer_sha256')), UNKNOWN)


def _chain(pins, events, turns):
    """Match both directions, including a USED consent orphaned before the turn claim.

    The first session starts from the complete V1 inventory. Every subsequent
    start or send carries the exact preceding inventory digest. The final head
    still needs to match the checkpoint retained outside this directory.
    """
    actions = {event[0] for event in events.values()}
    base = {name: pin for name, pin in pins.items() if name not in actions and name not in turns}
    grant = None
    while events:
        name, row = events.pop(digest(base))
        base[name] = pins[name]
        if row['action'] == SESSION:
            grant = row
            continue
        key = row['turn']
        path = 'connect-' + key + '.json'
        turn = turns.pop(path)
        check(grant and grant['session_sha256'] == row['session_sha256'] == turn['session_sha256']
              and grant['monthly_usd'] == turn['monthly_usd'] and grant['budget_month'] == turn['budget_month']
              and grant['policy_sha256'] == turn['policy_sha256']
              and row['authorization_sha256'] == turn['authorization_sha256']
              and row['scope_sha256'] == turn['scope_digest'], UNKNOWN)
        base[path] = pins[path]
    check(not turns and base == pins, UNKNOWN)


def _inventory(journal):
    """Fingerprint every durable charge, including older profiles and the spent V1 attempt."""
    live._identity(journal, stat.S_ISDIR)
    pins, events, turns, generations, reads = {}, {}, {}, set(), {}
    for path in journal.iterdir():
        name = path.name
        if not name.startswith(('connect-', 'turn-')) or not name.endswith('.json'):
            continue
        pin, row = _entry(path)
        pins[name] = pin
        if name.startswith('turn-'):
            continue
        check(re.fullmatch(r'connect-[a-f0-9]{32}\.json', name), UNKNOWN)
        key = name[8:-5]
        if key == private.ATTEMPT:
            check(row.get('id') == key and row.get('action') == 'owner-private-search-start'
                  and row.get('state') == 'STARTED' and row.get('automatic_retry') is False
                  and row.get('policy_sha256') == private.ACT_SHA256
                  and row.get('adoption_sha256') == private.ADOPTION_SHA256
                  and row.get('policy_id') == private.POLICY and row.get('assistance') == private.ASSISTANCE
                  and private._pin(row.get('release_sha256')) and private._pin(row.get('sol_note_sha256'))
                  and row.get('state_sha256') == live._state(journal.parent), UNKNOWN)
        if row.get('action') in (SESSION, TURN):
            previous = row['previous_sha256']
            check(private._pin(previous) and previous not in events and row['id'] == key
                  and private._pin(row['session_sha256']) and row['automatic_retry'] is False, UNKNOWN)
            events[previous] = name, row
            if row['action'] == SESSION:
                check(row['state'] == 'ADMITTED' and key == digest([SESSION_SEARCH, row['session_sha256']])[:32]
                      and private._pin(row['release_sha256']) and private._pin(row['policy_sha256'])
                      and private._pin(row['subject_sha256']) and type(row['decisions_sha256']) is list
                      and len(row['decisions_sha256']) == len(set(row['decisions_sha256'])) == 3
                      and all(private._pin(pin) for pin in row['decisions_sha256'])
                      and type(row['expires']) is int and Decimal(row['monthly_usd']) >= live.CAP
                      and re.fullmatch(r'[0-9]{4}-(0[1-9]|1[0-2])', row['budget_month']), UNKNOWN)
            else:
                check(row['state'] == 'USED' and key == decision_id(row['session_sha256'], row['turn'])
                      and re.fullmatch(r'[a-f0-9]{32}', row['turn']), UNKNOWN)
        if row.get('profile') == SESSION_SEARCH:
            _check_turn(key, row, generations, reads)
            turns[name] = row
        elif row.get('profile') in (private.PROFILE, live.PROFILE):
            for m in row['agent_usage']['model']:
                if m.get('generation_sha256'):
                    check(m['generation_sha256'] not in generations, UNKNOWN)
                    generations.add(m['generation_sha256'])
    check(f'connect-{private.ATTEMPT}.json' in pins, UNKNOWN)
    _chain(pins, events, turns)
    return pins, frozenset(generations), reads


def _snapshot(journal):
    """No root creation or replay. A missing, uncertain or corrupt entry is a hard stop."""
    try:
        check(not os.path.lexists(journal / f'connect-{live._FINALIZING}.json'), UNKNOWN)
        result = _inventory(journal)
        live._require_reconciled(journal)
        return result
    except (OSError, KeyError, ValueError, TypeError, RecursionError, ArithmeticError, AttributeError):
        raise ExactCallError(UNKNOWN) from None


def inventory(journal):
    return _snapshot(journal)[0]


def require_legacy_available(root):
    """No fallback to a one-shot profile on a host with a verified recurring result.

    Only consult this under the state writer. Never edit old evidence, even
    if the successor later becomes unavailable or credentials change.
    """
    journal = root / 'modular-chat'
    try:
        for path in journal.glob('connect-*.json'):
            _, row = _entry(path)
            if row.get('profile') == SESSION_SEARCH and row.get('offline') is not True:
                inventory(journal)  # uncertain history blocks any fallback too
                check(row['state'] != 'OBSERVED' or row.get('outcome', 'WEB_USED') != 'WEB_USED',
                      'OWNER_READ_V1_RETIRED')
    except (OSError, KeyError, ValueError, TypeError, RecursionError, ArithmeticError, AttributeError):
        raise ExactCallError(UNKNOWN) from None


def decision_id(grant, turn):
    return digest([SESSION_SEARCH, 'turn', grant, turn])[:32]


def funds(journal):
    """Use exactly the reservation engine's UTC period and existing limits."""
    usage = AgentUsage(journal, None)
    with localcontext() as context:
        context.prec = 192
        usage._read_usage()
        remaining = max(Decimal(0), usage.month_cap - usage.prior_cost)
    return dict(budget_month=usage.month, monthly_usd=format(usage.month_cap, 'f'),
                charged_usd=format(usage.prior_cost, 'f'),
                remaining_usd=format(remaining, 'f'),
                covered=remaining >= live.CAP and usage.turn_cap >= live.CAP)


class Journal:
    """The host supplies an independently retained initial checkpoint, never an HTTP parameter."""
    def __init__(self, path, expected):
        self.path = path
        self.entries, self.generations, self.reads = _snapshot(path)
        check(digest(self.entries) == expected, UNKNOWN)

    def verify(self, *added):
        now, generations, reads = _snapshot(self.path)
        extra = set(added)
        check(set(now) == self.entries.keys() | extra and self.entries.keys().isdisjoint(extra)
              and all(now[name] == value for name, value in self.entries.items()), UNKNOWN)
        self.entries, self.generations, self.reads = now, generations, reads
        return funds(self.path)

    def verify_core(self, state):
        """Neither a restored SQL file nor a lost receipt may replenish an allowance."""
        rows = [r for r in state['reservations'].values() if WINDOW in r]
        check(len(rows) == len(self.reads), UNKNOWN)
        for r in rows:
            window = r[WINDOW]
            check(r['state'] == 'COMMITTED' and self.reads.get((window['turn'], window['ordinal'])) ==
                  (window['session_sha256'], window['authorization_sha256'], r['task_id'],
                   'sha256:' + r['request_digest'], window['scheme'], r['provider_id']), UNKNOWN)

    def verify_before_dispatch(self, turn, consent):
        """Only this turn and its one-use consent may be new before an external step."""
        try:
            expected = set(self.entries) | {f'connect-{key}.json' for key in (turn, consent)}
            seen = {n for n in os.listdir(self.path) if n.startswith(('connect-', 'turn-')) and n.endswith('.json')}
            check(expected == seen and all(_entry(self.path / name)[0] == pin
                                           for name, pin in self.entries.items()), UNKNOWN)
        except (OSError, KeyError, ValueError, TypeError, RecursionError, ArithmeticError, AttributeError):
            raise ExactCallError(UNKNOWN) from None
