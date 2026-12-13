"""Check the tracked ledger and continuity against a reviewed predecessor."""
import argparse
import json
import re
from pathlib import Path

STATES = set('OPEN IN_PROGRESS IMPLEMENTED_OFFLINE LIVE_QUALIFIED BLOCKED HELD DEFERRED_AUTHORIZED CLOSED REOPENED_REGRESSION'.split())
FIELDS = set('description source status dependencies target_mission responsible_component acceptance_criteria requires_live evidence last_verified_checkpoint exact_blocker next_required_action owner_decision_reference'.split())


def validate(current, previous=None, *, verified_decisions=()):
    if current['version'] != 1:
        raise ValueError('unsupported version')
    rows = current['obligations']
    old = previous['obligations'] if previous else {}
    if not old.keys() <= rows.keys():
        raise ValueError('obligation deleted')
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
        if key in old and any(row[field] != old[key][field] for field in ('source', 'requires_live', 'acceptance_criteria')):
            raise ValueError(f'acceptance provenance changed for {key}')
        if key in old and not set(old[key]['dependencies']) <= set(row['dependencies']):
            raise ValueError(f'dependency removed for {key}')
        for dependency in row['dependencies']:
            visit(dependency)
        if row['status'] == 'DEFERRED_AUTHORIZED' and row['owner_decision_reference'] not in verified_decisions:
            raise ValueError(f'missing owner deferral {key}')
        if row['status'] in {'LIVE_QUALIFIED', 'CLOSED'}:
            if any(rows[d]['status'] != 'CLOSED' for d in row['dependencies']):
                raise ValueError(f'open dependency for {key}')
            expected = 'LIVE' if row['requires_live'] or row['status'] == 'LIVE_QUALIFIED' else 'OFFLINE'
            if not any(item.get('grade') == expected and item.get('reference')
                       and item.get('checkpoint') == row['last_verified_checkpoint']
                       and re.fullmatch('[a-f0-9]{64}', item.get('sha256', ''))
                       for item in row['evidence']):
                raise ValueError(f'missing acceptance evidence for {key}')
            if row['owner_decision_reference'] not in verified_decisions:
                raise ValueError(f'missing closure decision for {key}')
        checked.add(key)
        visiting.remove(key)

    for key in rows:
        visit(key)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('current', type=Path)
    parser.add_argument('--previous', type=Path)
    args = parser.parse_args()
    validate(json.loads(args.current.read_text()),
             json.loads(args.previous.read_text()) if args.previous else None)
