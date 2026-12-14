"""Check the tracked ledger and continuity against a reviewed predecessor."""
import argparse
import hashlib
import json
import re
from pathlib import Path

STATES = set('OPEN IN_PROGRESS IMPLEMENTED_OFFLINE LIVE_QUALIFIED BLOCKED HELD DEFERRED_AUTHORIZED CLOSED REOPENED_REGRESSION'.split())
FIELDS = set('description source status dependencies target_mission responsible_component acceptance_criteria requires_live evidence last_verified_checkpoint exact_blocker next_required_action owner_decision_reference'.split())


# These are the original Stage I components. A bare milestone cannot certify its children.
STAGE_I = {
    'LIVE42': ('LIVE42-00', 'LIVE42-01', 'LIVE42-02', 'LIVE42-03', 'LIVE42-04'),
    'LIVE42-00': (),
    'LIVE42-01': ('HSCE-01', 'HSCE-02', 'HSCE-05'),
    'LIVE42-02': ('HSCE-03', 'HSCE-04'),
    'LIVE42-03': ('CODING-FAIL',),
    'LIVE42-04': ('D-9', 'D-10', 'D-14'),
}


def decision_digest(rows, reference):
    """Bind a previously verified owner decision to exactly its reviewed rows."""
    selected = {key: row for key, row in rows.items() if row['owner_decision_reference'] == reference}
    if not selected or not isinstance(reference, str) or not reference.strip():
        raise ValueError('unknown decision reference')
    data = json.dumps(selected, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def validate(current, previous=None, *, verified_decisions=()):
    if current['version'] != 1:
        raise ValueError('unsupported version')
    rows = current['obligations']
    old = previous['obligations'] if previous else {}
    if 'LIVE42' not in rows:
        raise ValueError('missing Stage I milestone')
    if not old.keys() <= rows.keys():
        raise ValueError('obligation deleted')
    # The caller supplies pins obtained independently of the untrusted ledger.
    trusted = set()
    for reference, digest in verified_decisions:
        if decision_digest(rows, reference) != digest:
            raise ValueError('decision scope mismatch')
        trusted.add(reference)
    visiting, checked = set(), set()

    def visit(key):
        if key in visiting or key not in rows:
            raise ValueError(f'invalid dependency {key}')
        if key in checked:
            return
        visiting.add(key)
        row = rows[key]
        if not FIELDS <= set(row) <= FIELDS | {'roadmap_reference'} or row['status'] not in STATES:
            raise ValueError(f'invalid record {key}')
        immutable = ('source', 'requires_live', 'acceptance_criteria', 'target_mission')
        if (type(row['requires_live']) is not bool or not isinstance(row['evidence'], list)
                or not isinstance(row['dependencies'], list) or not isinstance(row['target_mission'], str)):
            raise ValueError(f'invalid evidence contract for {key}')
        if key in old and any(row[field] != old[key][field] for field in immutable):
            raise ValueError(f'acceptance provenance changed for {key}')
        if key in old and not set(old[key]['dependencies']) <= set(row['dependencies']):
            raise ValueError(f'dependency removed for {key}')
        if key in old and row['evidence'][:len(old[key]['evidence'])] != old[key]['evidence']:
            raise ValueError(f'evidence history changed for {key}')
        dependencies = set(row['dependencies']) | set(STAGE_I.get(key, ()))
        if key == 'LIVE42':
            dependencies.update(k for k, r in rows.items() if k != key and r['target_mission'].startswith('LIVE42'))
        for dependency in dependencies:
            visit(dependency)
        if row['status'] == 'DEFERRED_AUTHORIZED' and row['owner_decision_reference'] not in trusted:
            raise ValueError(f'missing owner deferral {key}')
        if row['status'] in {'LIVE_QUALIFIED', 'CLOSED'}:
            if any(rows[d]['status'] != 'CLOSED' for d in dependencies):
                raise ValueError(f'open dependency for {key}')
            expected = 'LIVE' if row['requires_live'] or row['status'] == 'LIVE_QUALIFIED' else 'OFFLINE'
            if not any(item.get('grade') == expected and isinstance(item.get('reference'), str)
                       and item['reference'].strip() and re.fullmatch('[a-f0-9]{40}', item.get('checkpoint', ''))
                       and item.get('checkpoint') == row['last_verified_checkpoint']
                       and re.fullmatch('[a-f0-9]{64}', item.get('sha256', ''))
                       for item in row['evidence']):
                raise ValueError(f'missing acceptance evidence for {key}')
            if row['owner_decision_reference'] not in trusted:
                raise ValueError(f'missing closure decision for {key}')
        checked.add(key)
        visiting.remove(key)

    for key in rows:
        visit(key)


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('duplicate JSON key')
    return result


def read_ledger(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('current', type=Path)
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--verified-decision', nargs=2, action='append', default=[], metavar=('REF', 'SHA256'),
                        help='Externally verified owner reference and approved row digest. Never trust a ledger alone.')
    args = parser.parse_args()
    validate(read_ledger(args.current), read_ledger(args.previous) if args.previous else None,
             verified_decisions=args.verified_decision)
