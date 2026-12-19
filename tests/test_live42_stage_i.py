"""Synthetic regressions. Historical Q1 proposal contents were not retained."""
import copy
import importlib.util
import json
import re
import unittest
from pathlib import Path

import pytest

from test_live40_hsce import hub
from test_live40_native_auto import task, tool


STAGE_I_ACCEPTANCE_REFERENCE = 'docs/live42/STAGE-I-ACCEPTANCE.md'


def stage_i_verified_decisions():
    path = Path(__file__).resolve().parents[1] / STAGE_I_ACCEPTANCE_REFERENCE
    digests = re.findall(r'^`decision_digest`[ \t]+`([a-f0-9]{64})`[ \t]*$',
                         path.read_text(encoding='utf-8'), flags=re.MULTILINE)
    assert len(digests) == 1, 'Expected one decision digest in the Stage I acceptance document'
    return [(STAGE_I_ACCEPTANCE_REFERENCE, digests[0])]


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


@pytest.mark.parametrize(('change', 'reason'), [
    ('delete', 'obligation deleted'),
    ('close', 'missing acceptance evidence for HSCE-06'),
    ('dependency', 'dependency removed for HSCE-07'),
])
def test_ledger_preserves_obligations_and_authority(change, reason):
    source = Path('docs/live42/check_ledger.py')
    spec = importlib.util.spec_from_file_location('check_ledger', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    path = source.with_name('closure-ledger.json')
    before, after = (json.loads(path.read_text()) for _ in range(2))
    verified_decisions = stage_i_verified_decisions()
    module.validate(before, verified_decisions=verified_decisions)
    records = after['obligations']
    if change == 'delete':
        del records['HSCE-01']
    elif change == 'close':
        records['HSCE-06']['status'] = 'CLOSED'
    else:
        records['HSCE-07']['dependencies'] = []
    with pytest.raises(ValueError, match=reason):
        module.validate(after, before, verified_decisions=verified_decisions)


def test_capability_explanation_is_rendered_by_core(hub):
    hub.responses = [tool('task_bind', {**task(relation='CHAT', language='en'),
                                       'capability_explanation': True})]
    reply = hub.ask('Can an available search tool prove it has read an article?')[1]
    assert reply['state'] == 'CAPABILITY_STATUS' and 'Execution requires its own receipt' in reply['reply']
    assert not hub.searches and reply['execution']['tool_dispatches'] == 0


@pytest.mark.parametrize(('first', 'followup', 'language'), [
    ('Znajdź publiczne dane o ruchu w porcie.', 'Explain the result in English.', 'en'),
    ('Find public records about harbour surveys.', 'Odpowiedz po polsku i wyjaśnij metodę.', 'pl'),
])
def test_multilingual_failed_task_keeps_objective(hub, first, followup, language):
    binding = task(first, [(first, 'zenodo_search', 'READ')])
    hub.responses = [tool('task_bind', binding), '{"segments":[{"kind":"NO_EVIDENCE","role":"main","outcome":1}]}']
    first_reply = hub.ask(first)[1]
    target = first_reply['task_frame']['task_id']
    hub.responses = [tool('task_bind', task(relation='CONTINUE_TASK', target=target, language=language))]
    reply = hub.ask(followup, ident='2')[1]
    assert reply['state'] == 'NO_VERIFIED_SOURCE'
    frame = reply['task_frame']
    assert frame['task_id'] == target and frame['goal_sha256'] == first_reply['task_frame']['goal_sha256']
    assert frame['response_language']['main'] == language
    assert frame['input_sha256'] != first_reply['task_frame']['input_sha256'] and not hub.searches


class LedgerAcceptanceTests(unittest.TestCase):
    """Run the acceptance guards in hosted unittest discovery as well as pytest."""

    def setUp(self):
        path = Path(__file__).resolve().parents[1] / 'docs/live42/check_ledger.py'
        spec = importlib.util.spec_from_file_location('check_ledger', path)
        self.check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.check)
        self.ledger_path = path.with_name('closure-ledger.json')
        self.before = self.check.read_ledger(self.ledger_path)
        for row in self.before['obligations'].values():
            if row['owner_decision_reference'] == STAGE_I_ACCEPTANCE_REFERENCE:
                row.update(status='IMPLEMENTED_OFFLINE', owner_decision_reference=None)
        self.current = copy.deepcopy(self.before)
        self.rows = self.current['obligations']

    def close_fixture(self, key):
        row = self.rows[key]
        row.update(status='CLOSED', owner_decision_reference='fixture', last_verified_checkpoint='a' * 40)
        row['evidence'].append(dict(grade='OFFLINE', reference='fixture', checkpoint='a' * 40, sha256='b' * 64))

    def pin(self):
        return [('fixture', self.check.decision_digest(self.rows, 'fixture'))]

    def test_closed_ledger_requires_recorded_owner_decision(self):
        ledger = self.check.read_ledger(self.ledger_path)
        self.check.validate(ledger, verified_decisions=stage_i_verified_decisions())
        with self.assertRaisesRegex(ValueError, 'missing closure decision'):
            self.check.validate(ledger)

    def test_decision_is_external_and_bound_to_scope_and_evidence(self):
        self.close_fixture('D-10')
        with self.assertRaisesRegex(ValueError, 'missing closure decision'):
            self.check.validate(self.current, self.before)
        approval = self.pin()
        self.check.validate(self.current, self.before, verified_decisions=approval)
        self.rows['D-10']['evidence'][-1]['sha256'] = 'c' * 64
        with self.assertRaisesRegex(ValueError, 'decision scope'):
            self.check.validate(self.current, self.before, verified_decisions=approval)
        self.rows['D-10']['evidence'][-1]['sha256'] = 'b' * 64
        self.close_fixture('D-9')
        with self.assertRaisesRegex(ValueError, 'decision scope'):
            self.check.validate(self.current, self.before, verified_decisions=approval)

    def test_standalone_validation_requires_the_stage_and_all_components(self):
        for key in ('LIVE42', 'LIVE42-00', 'D-9', 'D-10'):
            with self.subTest(key=key):
                data = copy.deepcopy(self.current)
                del data['obligations'][key]
                with self.assertRaises(ValueError):
                    self.check.validate(data)

    def test_approval_cannot_turn_other_checkpoints_or_grades_into_evidence(self):
        self.close_fixture('D-10')
        evidence = self.rows['D-10']['evidence'][-1]
        for field, value in (('grade', 'LIVE_FAIL'), ('checkpoint', 'f' * 40), ('sha256', 'invalid')):
            with self.subTest(field=field):
                original = evidence[field]
                evidence[field] = value
                with self.assertRaisesRegex(ValueError, 'missing acceptance evidence'):
                    self.check.validate(self.current, self.before, verified_decisions=self.pin())
                evidence[field] = original

    def test_prior_failure_cannot_disappear(self):
        row = self.rows['HSCE-01']
        row['evidence'] = [item for item in row['evidence'] if item['grade'] != 'LIVE_FAIL']
        with self.assertRaisesRegex(ValueError, 'evidence history'):
            self.check.validate(self.current, self.before)

    def test_aggregate_requires_each_component_even_without_explicit_edges(self):
        keys = {key for key, row in self.rows.items() if row['target_mission'].startswith('LIVE42')}
        self.assertEqual(len(keys), 15)
        for key in keys:
            self.close_fixture(key)
        self.check.validate(self.current, self.before, verified_decisions=self.pin())
        for key in keys - {'LIVE42'}:
            with self.subTest(key=key):
                self.rows[key]['status'] = 'HELD'
                with self.assertRaisesRegex(ValueError, 'open dependency'):
                    self.check.validate(self.current, self.before, verified_decisions=self.pin())
                self.rows[key]['status'] = 'CLOSED'

    def test_adr_requires_all_three_decisions(self):
        self.close_fixture('D-14')
        self.close_fixture('LIVE42-04')
        with self.assertRaisesRegex(ValueError, 'open dependency for LIVE42-04'):
            self.check.validate(self.current, self.before, verified_decisions=self.pin())

    def test_duplicate_keys_cannot_mask_status(self):
        with self.assertRaisesRegex(ValueError, 'duplicate JSON key'):
            json.loads('{"status":"HELD","status":"CLOSED"}', object_pairs_hook=self.check.unique_object)
