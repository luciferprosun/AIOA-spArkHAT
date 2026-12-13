"""Synthetic regressions. Historical Q1 proposal contents were not retained."""
import importlib.util
import json
from pathlib import Path

import pytest

from test_live40_hsce import hub
from test_live40_native_auto import task, tool


def test_single_task_schema_repair_dispatches_only_corrected_proposal(hub):
    prompt = 'Find public records about harbour surveys.'
    binding = task(prompt, [('harbour surveys', 'zenodo_search', 'SEARCH')])
    bad = {**binding, 'outcomes': [{'scope': 'harbour surveys', 'via': 'zenodo_search'}]}
    hub.responses = [
        tool('zenodo_search', {'query': 'harbour surveys', 'task': bad}, 'bad'),
        tool('zenodo_search', {'query': 'harbour surveys', 'task': binding}, 'fixed'),
        hub.search_result,
    ]
    reply = hub.ask(prompt)[1]
    diagnostic = reply['execution']['attempts'][0]['diagnostic']
    assert diagnostic['field_path'] == '/outcomes/0/evidence'
    assert not diagnostic['dispatch_started'] and diagnostic['remaining_repairs'] == 0
    assert reply['state'] == 'SEARCH_OBSERVED' and len(hub.searches) == 1


@pytest.mark.parametrize('changed', [False, True])
def test_repair_never_sends_second_invalid_or_changed_effect(hub, changed):
    prompt = 'Find public records about harbour surveys.'
    bad = task(prompt, [('harbour surveys', 'zenodo_search', 'SEARCH')])
    bad['language'] = 'english'
    hub.responses = [
        tool('zenodo_search', {'query': 'harbour surveys', 'task': bad}, 'bad'),
        tool('zenodo_search', {'query': 'new subject' if changed else 'harbour surveys', 'task': bad}, 'next'),
    ]
    reply = hub.ask(prompt)[1]
    assert reply['state'] == 'HELD' and not hub.searches and len(hub.posts) == 2
    assert reply['execution']['reason'] == ('HSCE_REPAIR_SCOPE_CHANGED' if changed else 'HSCE_TASK_PROPOSAL_INVALID')


@pytest.mark.parametrize('change', ['delete', 'close', 'dependency'])
def test_ledger_preserves_obligations_and_authority(change):
    source = Path('docs/live42/check_ledger.py')
    spec = importlib.util.spec_from_file_location('check_ledger', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    path = source.with_name('closure-ledger.json')
    before, after = (json.loads(path.read_text()) for _ in range(2))
    module.validate(before)
    records = after['obligations']
    if change == 'delete':
        del records['HSCE-01']
    elif change == 'close':
        records['HSCE-07'].update(status='CLOSED', dependencies=[])
    else:
        records['HSCE-01']['dependencies'] = ['HSCE-07']
    with pytest.raises(ValueError):
        module.validate(after, before)
