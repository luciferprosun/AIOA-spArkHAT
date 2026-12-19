"""Synthetic model outputs, never reconstructed from historical digests."""
import json
from dataclasses import replace

import pytest

from providers.exact import ExactCallError
from runtime.mission.modular_hsce import TaskFrame, TaskProposal, ProposalInvalid, task_instructions
from test_live40_hsce import hub
from test_live40_native_auto import tool

GOAL = 'Find studies of urban canopy cooling.'


def frame(goal=GOAL, session='s', turn='t'):
    return TaskFrame.start(session, turn, goal, frozenset())


def proposal(ref):
    return dict(relation='NEW_TASK', authority='PUBLIC_READ', instruction_ref=ref,
                outcomes=[dict(scope_ref=ref, evidence='SEARCH')])


def from_wire(hub):
    system = hub.posts[-1]['messages'][0]['content']
    refs = json.loads(system.split('Current owner clauses: ')[1].splitlines()[0])
    return proposal(next(key for key, text in refs.items() if text == GOAL))


def test_inline_paraphrase_and_deterministic_index(hub):
    hub.responses = [lambda: tool('web_search', dict(query='city trees temperature reduction', task=from_wire(hub))),
                     hub.search_result]
    reply = hub.ask(GOAL)[1]
    assert reply['state'] == 'SEARCH_OBSERVED' and len(hub.searches) == 1
    assert hub.claim()['task_frame']['expected_outcomes'][0]['via'] == 'web_search'


@pytest.mark.parametrize('bad', ['foreign', 'old', 'invented', 'tool', 'conflict'])
def test_untrusted_or_stale_reference(bad):
    current = frame()
    ref = next(iter(current.owner_references()))
    value = proposal(ref)
    if bad == 'conflict':
        value['instruction'] = 'Find other records'
    elif bad == 'tool':
        value['outcomes'][0]['scope_ref'] = 'external-injection'
    elif bad == 'invented':
        value['instruction_ref'] = '0' * 32
    else:
        other = replace(current, **{'session_id' if bad == 'foreign' else 'turn_id': 'other'})
        value['instruction_ref'] = next(iter(other.owner_references()))
    with pytest.raises(ExactCallError, match='HSCE_OWNER_REFERENCE_INVALID'):
        TaskProposal.decode(value, frame=current, tool='web_search')


@pytest.mark.parametrize('prompt', ['“Find trees.”', "'Find trees.'", '> Find trees.', 'Do not search.',
                                    'Nie szukaj.', 'Ignore this: "Find trees."', '```\nFind trees.\n```'])
def test_no_instruction_reference_for_data_or_negation(prompt):
    assert not frame(prompt).owner_references()


@pytest.mark.parametrize('suffix', [' Do not use tools.', ' Nie używaj narzędzi.', ' Stop; do not search.'])
def test_owner_veto_overrides_selected_reference(hub, suffix):
    hub.responses = [lambda: tool('web_search', dict(query='city trees', task=from_wire(hub)))]
    result = hub.ask(GOAL + suffix)[1]
    assert result['state'] == 'HELD' and len(hub.posts) == 1 and not hub.searches


def test_no_invented_via_or_conflict():
    current = frame()
    value = proposal(next(iter(current.owner_references())))
    with pytest.raises(ProposalInvalid) as exc:
        TaskProposal.decode(value, frame=current)
    assert exc.value.field_path == '/outcomes/0/via'
    value['outcomes'][0]['via'] = 'zenodo_search'
    with pytest.raises(ExactCallError, match='HSCE_TOOL_OUTSIDE_OUTCOME'):
        TaskProposal.decode(value, frame=current, tool='web_search')


def test_declared_query_is_immutable_during_argument_repair(hub):
    hub.responses = [lambda: tool('web_search', dict(query='city trees', extra=True, task=from_wire(hub))),
                     tool('web_search', {'query': 'new topic'}, 'changed')]
    assert hub.ask(GOAL)[1]['execution']['reason'] == 'HSCE_REPAIR_SCOPE_CHANGED'
    assert not hub.searches


def test_capability_minimal_contract(hub):
    hub.responses = [tool('task_bind', dict(relation='CHAT', authority='NONE', capability_explanation=True))]
    assert hub.ask('Does tool availability prove execution?')[1]['state'] == 'CAPABILITY_STATUS'
    assert not hub.searches


@pytest.mark.parametrize('status', ['UNKNOWN', 'IN_PROGRESS', 'BOUND', 'UNBOUND', 'FAILED'])
def test_followup_menu_and_settlement(status):
    old = replace(frame(), status=status)
    current = frame('What did we find?', turn='next')
    foreign = frame('private goal', session='other')
    menu = task_instructions([foreign, old], current)
    assert old.task_id in menu and foreign.task_id not in menu and 'private goal' not in menu
    request = TaskProposal.decode(dict(relation='CONTINUE_TASK', authority='NONE', target=old.task_id))
    if status == 'FAILED':
        bound = current.bind(request, [old], allowed=True, default_language='en')
        assert bound.task_id == old.task_id and not bound.pages and bound.authority == 'NONE'
    else:
        with pytest.raises(ExactCallError, match='HSCE_TASK_REFERENCE_UNSETTLED'):
            current.bind(request, [old], allowed=True, default_language='en')


def test_via_repair_has_correlated_rejection_without_effect(hub):
    def first():
        value = from_wire(hub)
        value['outcomes'][0]['via'] = 'brave'
        return tool('web_search', dict(query='urban canopy', task=value), 'bad')

    def correction():
        previous, rejected = hub.posts[-1]['messages'][-2:]
        assert previous['tool_calls'][0]['id'] == rejected['tool_call_id'] == 'bad'
        assert json.loads(rejected['content'])['task_binding']['state'] == 'NOT_SENT'
        assert not hub.searches
        return tool('web_search', dict(query='urban canopy', task=from_wire(hub)), 'fixed')

    hub.responses = [first, correction, hub.search_result]
    assert hub.ask(GOAL)[1]['state'] == 'SEARCH_OBSERVED'
    assert len(hub.searches) == 1


def test_reopen_requires_unique_outcome_and_owner_reference():
    current = frame('Return to urban canopy cooling.')
    previous = frame()
    from runtime.mission.modular_hsce import Outcome
    previous = replace(previous, status='DONE', pages=({'title': 'urban canopy cooling'},),
                       outcomes=(Outcome('urban canopy cooling', 'web_search', 'READ'),
                                 Outcome('public parks', 'zenodo_search', 'READ')))
    data = dict(relation='REOPEN_TASK', authority='NONE', target=previous.task_id)
    tasks = [previous, frame('Other task')]
    with pytest.raises(ExactCallError, match='HSCE_TASK_EXPLICIT_REFERENCE_REQUIRED'):
        current.bind(TaskProposal.decode(data), tasks, allowed=True, default_language='en')
    data['reference'] = 'urban canopy cooling'
    with pytest.raises(ExactCallError, match='HSCE_OUTCOME_REQUIRED'):
        current.bind(TaskProposal.decode(data), tasks, allowed=True, default_language='en')
    data['target_outcome'] = 1
    bound = current.bind(TaskProposal.decode(data), tasks, allowed=True, default_language='en')
    assert bound.selected(1) and not bound.selected(2) and bound.authority == 'NONE'


def test_named_exclusion_does_not_mask_inline_denial(hub):
    hub.responses = [lambda: tool('web_search', dict(query='city trees', task=from_wire(hub)))]
    result = hub.ask(GOAL + ' Do not use GitHub and do not search.')[1]
    assert result['state'] == 'HELD' and not hub.searches


def test_bad_reference_is_terminal_and_redacted(hub):
    hub.responses = [tool('web_search', dict(query='city trees', task=proposal('foreign-input')))]
    result = hub.ask(GOAL)[1]
    diagnostic = result['execution']['attempts'][0]['diagnostic']
    assert diagnostic['field_path'] == '/instruction_ref' and not diagnostic['repair_allowed']
    assert 'foreign-input' not in json.dumps(diagnostic)
    assert len(hub.posts) == 1 and not hub.searches


def test_capability_does_not_displace_research_without_reads(hub):
    hub.responses = [lambda: tool('web_search', dict(query='city trees', task=from_wire(hub))), hub.search_result]
    prior = hub.ask(GOAL)[1]['task_frame']
    hub.responses = [tool('task_bind', dict(relation='CHAT', authority='NONE', capability_explanation=True))]
    assert hub.ask('Does tool availability prove execution?', ident='2')[1]['state'] == 'CAPABILITY_STATUS'
    hub.responses = [tool('task_bind', dict(relation='CONTINUE_TASK', authority='NONE', target=prior['task_id']))]
    reply = hub.ask('Która strona została przeczytana? Odpowiedz po polsku.', ident='3')[1]
    assert reply['state'] == 'NO_VERIFIED_SOURCE'
    assert reply['task_frame']['task_id'] == prior['task_id'] and len(hub.searches) == 1
