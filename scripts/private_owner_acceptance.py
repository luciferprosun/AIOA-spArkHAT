"""Read-only comparison for a private Owner observation after the READ host exits.

Pass the unsigned observation on stdin and the release and subject hashes from
the trusted host separately. The private profile requires a pinned note with a line of the
form release_sha256=<64 hex digits>. Its content and authorship are for the
Owner to assess. No input to this program can authorize an effect.
"""
import argparse
import fcntl
import json
import os
import re
import stat
import sys
from decimal import Decimal, localcontext
from hashlib import sha256
from pathlib import Path

POLICY = 'PRIVATE_OWNER_TECHNICAL_ACCEPTANCE'
PROFILE = 'OWNER_PUBLIC_SEARCH_V1'
TERMS = 'a98445b3fa659dedf055119e98175cc388506f6ec4bcacd6235767a91ebed7d2'
PRIVATE = 'OWNER_PRIVATE_SEARCH_V1'
PRIVATE_TERMS = '0896dac08cfcd2c550c9c8ba199e87b42c4f62b85ad15bd1b7cca0e44b18a8b9'
ACT = '2a9a639b2e6af8dde5e243c4b760def32776d07a550be4e54608f40f0ef1d8f8'
ADOPTION = '16886816bc159c65fd7f2e29df3b96f109c29ef320dd4836c5d0b13b73068a91'
EXTRA = ('policy_id', 'policy_sha256', 'adoption_sha256', 'sol_note_sha256')
STAGES = (('INTENT_PLANNER', 'INITIAL', '0.0101376'), ('BROWSER_PROPOSER', 'AFTER_TOOL', '0.0104448'),
          ('SYNTHESIZER', 'FINAL', '0.0131072'))
EVENTS = ['account', 'catalog', 'route', 'plan', 'index', 'select', 'source1', 'source2', 'synthesize']
STOP = {'STOP', 'REVOKE', 'STOP_REQUESTED', 'STOP.json', 'stop.json', 'REVOKE.json', 'revoke.json'}


class Held(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Held(reason)


def digest(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return sha256(data.encode()).hexdigest()


def parse(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'DUPLICATE_FIELD')
        return obj

    def reject(_):
        raise Held('NUMBER')

    return json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_float=reject, parse_constant=reject)


def valid(value, size=64):
    return type(value) is str and len(value) == size and value != '0' * size and re.fullmatch('[a-f0-9]+', value)


def fields(obj, reason, **expected):
    require(type(obj) is dict and all(k in obj and type(obj[k]) is type(v) and obj[k] == v
                                      for k, v in expected.items()), reason)


def check_observation(data, release_sha256, subject_sha256):
    require(0 < len(data) <= 8192, 'OBSERVATION_SIZE')
    item = parse(data)
    private = type(item) is dict and item.get('profile') == PRIVATE
    fields(item, 'POLICY', policy=POLICY, version=1, authority='NONE', profile=PRIVATE if private else PROFILE,
           formal_live44='HELD', assistance='AI_ASSISTED / NOT_ORGANIZATIONALLY_INDEPENDENT',
           qualification='PENDING_PERSONAL_ACCEPTANCE' if private else 'PENDING_INDEPENDENT_ACCEPTANCE')
    if private:
        fields(item, 'PRIVATE_POLICY', policy_id='OPR-PRIVATE-001 v1.0', policy_sha256=ACT, adoption_sha256=ADOPTION)
        require(valid(item.get('sol_note_sha256')), 'TECHNICAL_NOTE_SCOPE')
    bindings = ('authorization_sha256', 'route_sha256', 'scope_digest', 'request_sha256', 'answer_sha256')
    require(set(item) == {'policy', 'version', 'authority', 'profile', 'formal_live44', 'qualification', 'assistance',
                          'turn', 'release', 'subject_sha256', 'observation', 'own_question', 'cost_usd',
                          'reviews', 'receipts', 'document_proofs', *bindings, *(EXTRA if private else ())},
            'OBSERVATION_FIELDS')
    require(type(item['own_question']) is bool and (item['observation'] == 'CONCERNS' or
            (item['observation'] == 'SATISFIED' and item['own_question'])), 'OBSERVATION')
    require(valid(item['turn'], 32) and valid(subject_sha256) and item['subject_sha256'] == subject_sha256
            and all(valid(item[k]) for k in bindings), 'BINDING')
    version = item['release']
    fields(version, 'TERMS', terms_sha256=PRIVATE_TERMS if private else TERMS)
    require(set(version) == {'head', 'tree', 'seal', 'terms_sha256'} and valid(version['head'], 40)
            and valid(version['tree'], 40) and valid(version['seal']) and digest(version) == release_sha256, 'RELEASE')
    proofs = item['document_proofs']
    require(type(proofs) is list and len(proofs) == len(set(proofs)) == 2 and all(valid(v) for v in proofs), 'PROOFS')
    reviews, receipts = item['reviews'], item['receipts']
    require(all(type(rows) is list and len(rows) == len(set(rows)) == 3 for rows in (reviews, receipts))
            and all(valid(v) for v in receipts)
            and all(type(v) is str and v.startswith('sha256:') and valid(v[7:]) for v in reviews), 'READS')
    return item


def check_cost(item, usage, session):
    fields(usage, 'USAGE', brave=0)
    rows = usage['model']
    require(type(rows) is list and len(rows) == 3 and all(valid(r['invocation_id'], 32) for r in rows)
            and len({r['invocation_id'] for r in rows}) == 3, 'MODEL_COUNT')
    with localcontext() as ctx:
        ctx.prec = 192
        total = Decimal(0)
        for row, (role, phase, limit) in zip(rows, STAGES, strict=True):
            require(row.get('state') not in ('POST_INTENT', 'UNKNOWN', 'UNKNOWN_HELD'), 'UNKNOWN_HELD')
            fields(row, 'MODEL', role=role, phase=phase, model='openai/gpt-4.1-mini', provider='openrouter',
                   transport_scope='LIVE', operations=[], automatic_retry=False, state='OBSERVED',
                   authorization_sha256=item['authorization_sha256'], route_sha256=item['route_sha256'],
                   session_sha256=session, turn_id_sha256=sha256(item['turn'].encode()).hexdigest(),
                   release_identity=item['release']['head'], charged_usd=row['cost_usd'], reserved_usd=limit)
            cost = row['cost_usd']
            require(valid(row['request_sha256']) and type(cost) is str
                    and re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,64})?(?:[eE]-?[0-9]{1,2})?', cost)
                    and Decimal(cost) <= Decimal(limit), 'RESERVATION')
            total += Decimal(cost)
        require(type(item['cost_usd']) is str and re.fullmatch(r'0(?:\.[0-9]{1,64})?', item['cost_usd'])
                and total == Decimal(item['cost_usd']) <= Decimal('0.0336896'), 'COST')


def decision_id(item):
    if item['profile'] == PRIVATE:
        return digest(['owner-private-search-once', ACT, ADOPTION])[:32]
    return digest(['owner-search-consent', item['turn']])[:32]


def reconcile(item, consent, claim):
    turn = item['turn']
    require(claim.get('state') not in ('UNKNOWN', 'UNKNOWN_HELD'), 'UNKNOWN_HELD')
    fields(consent, 'CONSENT', id=decision_id(item), action='owner-search-consent',
           state='USED', scope_sha256=item['scope_digest'], authorization_sha256=item['authorization_sha256'],
           automatic_retry=False)
    require(len(consent) == 6, 'CONSENT')
    schema = 'aioa.owner.public-question.v1'
    if item['profile'] == PRIVATE:
        schema = 'aioa.owner.private-question.v1'
        fields(claim, 'PRIVATE_CLAIM', assistance=item['assistance'], **{k: item[k] for k in EXTRA})
    fields(claim, 'CLAIM', id=turn, profile=item['profile'], state='OBSERVED', question_schema=schema,
           subject_sha256=item['subject_sha256'], request_sha256=item['request_sha256'],
           answer_sha256=item['answer_sha256'], route_sha256=item['route_sha256'], scope_digest=item['scope_digest'],
           authorization_sha256=item['authorization_sha256'], offline=False, formal_live44='HELD',
           automatic_retry=False, sources=2, limit=2, https=EVENTS,
           metadata=[dict(name=k, state='OBSERVED') for k in EVENTS[:3]])
    require(valid(claim['query_sha256']) and valid(claim['selection_sha256']), 'SELECTION')
    attempts = claim['attempts']
    require(type(attempts) is list and len(attempts) == 3, 'COUNT')
    first = attempts[0]
    require(valid(first['task_id'], 32) and valid(first['session_id']) and valid(first['evidence_scope_id'], 32), 'TASK')
    for i, row in enumerate(attempts):
        require(all(row.get(k) not in ('DISPATCH_INTENT', 'UNKNOWN', 'UNKNOWN_HELD')
                    for k in ('state', 'dispatch_state')), 'UNKNOWN_HELD')
        if i:
            require(item['document_proofs'][i-1] == row['proof_sha256'], 'DOCUMENT')
        fields(row, 'READ', ordinal=i+1, outcome=1, state='OBSERVED', dispatch_state='OBSERVED',
               tool='web_fetch' if i else 'web_search', task_id=first['task_id'], session_id=first['session_id'],
               evidence_scope_id=first['evidence_scope_id'], review_sha256=item['reviews'][i],
               receipt_sha256=item['receipts'][i], readback_status='PAGE_READ_VERIFIED' if i else 'SEARCH_OBSERVED')
        require(all(valid(row[k]) for k in ('effect_sha256', 'result_sha256', 'proof_sha256', 'readback_sha256'))
                and digest({k: v for k, v in row.items() if k != 'receipt_sha256'}) == row['receipt_sha256'], 'RECEIPT')
    check_cost(item, claim['agent_usage'], first['session_id'])


def private_file(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'PATH')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and not info.st_mode & 0o077 and os.path.samestat(info, path.lstat()), 'PRIVATE_FILE')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def read_limited(path, limit):
    with private_file(path) as handle:
        raw = handle.read(limit + 1)
        require(0 < len(raw) <= limit, 'SIZE')
        return raw


def check_state(root, item):
    """Read only the existing lock and this turn's evidence. No repair or replay."""
    journal = root / 'modular-chat'
    decisions = root / 'decisions'
    finalizing = 'connect-' + digest([PROFILE, 'finalizing'])[:32] + '.json'

    directories, stop = (root, journal, decisions), STOP

    def fence():
        for directory in directories:
            info = directory.lstat()
            require(directory.resolve(strict=True) == directory and stat.S_ISDIR(info.st_mode)
                    and info.st_uid == os.getuid() and not info.st_mode & 0o077, 'PRIVATE_DIRECTORY')
            require(not any(os.path.lexists(directory / name) for name in stop), 'STOP_OR_REVOKE')
        require(not os.path.lexists(journal / finalizing), 'UNKNOWN_HELD')

    # Inspect the existing state before interpreting any observation fields.
    fence()
    require(type(item) is dict and item.get('profile') in (PROFILE, PRIVATE), 'POLICY')
    if item['profile'] == PRIVATE:
        directories += (decisions / 'private-v1',)
        stop = STOP | {'OPR-PRIVATE-001.STOP', 'OPR-PRIVATE-001.REVOKE'}
        fence()
    lock = journal / 'writer.lock'
    with private_file(lock) as writer:
        fcntl.flock(writer, fcntl.LOCK_SH | fcntl.LOCK_NB)
        fence()
        turn = item['turn']
        consent_id = decision_id(item)
        consent = parse(read_limited(journal / f'connect-{consent_id}.json', 1024))
        claim = parse(read_limited(journal / f'connect-{turn}.json', 512 * 1024))
        reconcile(item, consent, claim)
        if item['profile'] == PRIVATE:
            key = digest(['owner-private-search-start', consent_id])[:32]
            raw = read_limited(journal / f'connect-{key}.json', 2048)
            start = parse(raw)
            fields(start, 'ATTEMPT', id=key, action='owner-private-search-start', state='STARTED',
                   release_sha256=digest(item['release']), automatic_retry=False, assistance=item['assistance'],
                   **{k: item[k] for k in EXTRA})
            require(valid(start['state_sha256']) and sha256(raw).hexdigest() == claim['attempt_sha256'], 'ATTEMPT')
        require(os.path.samestat(os.fstat(writer.fileno()), lock.lstat()), 'WRITER_CHANGED')
        fence()


def compare(data, *, read_root, release_sha256, subject_sha256, sol_note=None):
    """Only consistency is measured. Neither a note nor a click authenticates a person."""
    result = dict(policy=POLICY, authority='NONE', authenticated=False, automatic_retry=False,
                  formal_live44='HELD', golden_savepoint=False)
    try:
        require(os.getuid() == os.geteuid() != 0, 'LOCAL_OPERATOR')
        item = check_observation(data, release_sha256, subject_sha256)
        check_state(read_root, item)
        reference = None
        if item['profile'] == PRIVATE:
            require(sol_note == read_root / 'decisions' / 'private-v1' / 'sol-review.md', 'TECHNICAL_NOTE_REQUIRED')
        if sol_note is not None:
            raw = read_limited(sol_note, 65536)
            marker = 'release_sha256=' + release_sha256
            lines = raw.decode('utf-8').splitlines()
            require([line for line in lines if line.startswith('release_sha256=')] == [marker]
                    and any(line.strip() and line != marker for line in lines), 'TECHNICAL_NOTE_SCOPE')
            reference = sha256(raw).hexdigest()
            if item['profile'] == PRIVATE:
                require(reference == item['sol_note_sha256'], 'TECHNICAL_NOTE_SCOPE')
                result.update(profile=PRIVATE, assistance=item['assistance'], qualification=item['qualification'],
                              policy_id=item['policy_id'], policy_sha256=ACT, adoption_sha256=ADOPTION)
        return dict(result, status='CONCERNS' if item['observation'] == 'CONCERNS' else 'CONSISTENCY_ONLY',
                    release_sha256=release_sha256, subject_sha256=subject_sha256, observation_sha256=digest(item),
                    answer_sha256=item['answer_sha256'], cost_usd=item['cost_usd'], technical_note_sha256=reference,
                    technical_review='REFERENCE_ONLY' if reference else 'NOT_LINKED')
    except Held as error:
        return dict(result, status='HELD', reason=str(error))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ArithmeticError, RecursionError):
        return dict(result, status='HELD', reason='EVIDENCE_UNAVAILABLE')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--read-root', type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--subject-sha256', required=True)
    parser.add_argument('--sol-note', type=Path)
    args = parser.parse_args()
    verdict = compare(sys.stdin.buffer.read(8193), **vars(args))
    print(json.dumps(verdict, sort_keys=True))
    raise SystemExit(0 if verdict['status'] == 'CONSISTENCY_ONLY' else 2)
