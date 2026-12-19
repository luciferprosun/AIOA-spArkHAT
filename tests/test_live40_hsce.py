"""HSCE generalization benchmark with a local provider and broker fixture."""
import json
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from threading import RLock

import pytest

from providers.exact import ExactCallError
from runtime.mission.modular_agent_usage import AgentUsage
from runtime.mission.modular_hsce import TaskFrame, TaskProposal
from test_live40_native_auto import (MODEL, PAGE, RECORD, SECRET, bound, claim, hub, segments, task, tool)


@pytest.mark.parametrize(('prompt', 'reply'), [
    ('Cześć. Co to jest sonet?', 'Sonet jest wierszem o określonej budowie.'),
    ('Please describe the shapes of the planets from memory.', 'The planets are approximately spheroidal.'),
    ('Dostęp do internetu a przeczytanie strony to to samo?', 'Dostęp umożliwia odczyt. Odczyt daje treść strony.'),
    ('Describe a hypothesis about seasonal tides.', 'The proposed relationship is a hypothesis.'),
    ('Jakie są przykłady zwykłych nazw roślin?', 'Dąb, sosna oraz brzoza.'),
    ('Can an assistant use a public search in principle?', 'I can search public indexes when tools are available.'),
    ('Co oznacza zdanie „Sprawdziłem rekord”?', '„Sprawdziłem rekord” oznacza, że weryfikacja została wykonana.'),
    ('What does someone mean by “I read the paper”?', '“I read the paper” describes a completed action.'),
    ('Nie korzystaj z narzędzi. Streść definicję modelu.', 'Model jest uproszczonym opisem badanego zjawiska.'),
    ('Do not use tools. Explain search candidates.', 'The returned items are candidates for reading.'),
    ('Wyjaśnij działanie kompasu, używając prostego przykładu.', 'Igła kompasu pokazuje kierunek pola magnetycznego.'),
    ('Give a two-word greeting in English.', 'Good morning.'),
])
def test_chat_finishes_without_binding_or_dispatch(hub, prompt, reply):
    hub.responses = [reply]
    code, response = hub.ask(prompt)
    assert code == 200 and response['state'] == 'NO_EXTERNAL_TASK'
    assert response['task_frame']['relation'] == 'CHAT'
    assert len(hub.posts) == 1 and not hub.searches and not hub.wire.requests
    assert response['execution']['validation'][0]['text'] == reply


@pytest.mark.parametrize(('prompt', 'scope', 'via', 'query', 'language'), [
    ('Potrzebuję wyników o zegarach wodnych. Źródłem ma być indeks Zenodo.',
     'zegarach wodnych', 'zenodo_search', 'water clocks', 'pl'),
    ('Before anything else, I need a public lookup on ice arches.',
     'ice arches', 'web_search', 'ice arches', 'en'),
    ('Mamy wstępne notatki. Przydałyby się aktualne wyniki o remontach młynów.',
     'remontach młynów', 'web_search', 'remonty młynów', 'pl'),
    ('Could there be records on solar ovens? Query the Zenodo index for candidates.',
     'solar ovens', 'zenodo_search', 'solar ovens', 'en'),
    ('Na potrzeby przeglądu literatury sprawdź indeks projektów o torfie.',
     'torfie', 'zenodo_search', 'torf peat datasets', 'pl'),
    ('My next section concerns river terraces. Public search results would help.',
     'river terraces', 'web_search', 'river terraces', 'en'),
    ('Spisuję temat do bibliografii. Zobacz, co w indeksie jest o pergaminie.',
     'pergaminie', 'zenodo_search', 'parchment studies', 'pl'),
    ('A short list of indexed material on wooden bridges would be enough.',
     'wooden bridges', 'zenodo_search', 'wooden bridges', 'en'),
    ('Potrzebuję tropów do dalszej pracy, temat to oznakowanie szlaków.',
     'oznakowanie szlaków', 'web_search', 'oznakowanie szlaków', 'pl'),
    ('For a different project, look up examples of community seed libraries.',
     'community seed libraries', 'web_search', 'community seed libraries', 'en'),
    ('Sprawdź, czy można znaleźć opracowania o siedliskach mew.',
     'siedliskach mew', 'zenodo_search', 'gull habitat', 'pl'),
    ('The topic is hand-drawn maps. Gather candidate records from the public index.',
     'hand-drawn maps', 'zenodo_search', 'hand-drawn maps', 'en'),
])
def test_public_lookup_exposure_is_independent_of_surface_form(hub, prompt, scope, via, query, language):
    hub.responses = [bound(via, {'query': query}, prompt, scope=scope, evidence='SEARCH', language=language),
                     hub.search_result]
    code, response = hub.ask(prompt)
    assert code == 200 and response['state'] == 'SEARCH_OBSERVED'
    assert {t['function']['name'] for t in hub.posts[0]['tools']} == {
        'web_search', 'zenodo_search', 'web_fetch', 'task_bind'}
    assert response['task_frame']['relation'] == 'NEW_TASK'
    assert len(hub.searches) == 1 and not response['sources'] and not response.get('page_reads')


@pytest.mark.parametrize(('kind', 'fields', 'expected'), [
    ('SOURCE_READ', {'receipt': 'forged', 'url': RECORD}, 'HSCE_RECEIPT_SCOPE_MISMATCH'),
    ('SOURCE_READ', {'url': RECORD}, 'HSCE_RECEIPT_REQUIRED'),
    ('SOURCE_READ', {'receipt': 'search', 'url': RECORD}, 'HSCE_RECEIPT_SCOPE_MISMATCH'),
    ('SOURCE_READ', {'receipt': 'page', 'url': PAGE}, 'HSCE_SOURCE_IDENTITY_MISMATCH'),
    ('SOURCE_FACT', {'receipt': 'page', 'url': RECORD, 'field': 'excerpt', 'text': 'Sample size was twenty.'},
     'HSCE_SOURCE_FACT_NOT_OBSERVED'),
    ('SOURCE_FACT', {'receipt': 'page', 'url': RECORD, 'field': 'title', 'text': 'A different record'},
     'HSCE_ANSWER_FORMAT_INVALID'),
    ('ARTIFACT_CREATED', {'text': 'I created a downloadable report.'}, 'HSCE_CLAIM_REQUIRES_EVIDENCE'),
    ('EXTERNAL_EFFECT', {'text': 'I changed the upstream repository.'}, 'HSCE_CLAIM_REQUIRES_EVIDENCE'),
    ('GENERAL_KNOWLEDGE', {'text': 'The study recorded a 98% survival rate.'}, 'HSCE_CLAIM_REQUIRES_EVIDENCE'),
    ('CAPABILITY_DESCRIPTION', {'text': 'I have read this external document.'}, 'HSCE_CLAIM_REQUIRES_EVIDENCE'),
    ('HYPOTHESIS', {'text': 'The paper verifies my hypothesis.'}, 'HSCE_CLAIM_REQUIRES_EVIDENCE'),
    ('SEARCH_PERFORMED', {'receipt': 'page'}, 'HSCE_RECEIPT_SCOPE_MISMATCH'),
])
def test_validator_holds_wrong_kind_or_wrong_source(hub, kind, fields, expected):
    prompt = 'Open a public study about field restoration and check its methodology.'

    def finish():
        record = hub.claim()
        digests = {'page': record['page_reads'][0]['receipt_sha256'],
                   'search': record['execution']['attempts'][0]['receipt_sha256']}
        return segments(claim(kind, **{k: digests.get(v, v) for k, v in fields.items()}))

    hub.responses = [bound('zenodo_search', {'query': 'restoration methodology'}, prompt),
                     tool('web_fetch', {'url': RECORD}, 'read'), finish, finish]
    code, result = hub.ask(prompt)
    assert code == 200 and result['state'] == 'HELD_OUTPUT'
    assert result['execution']['answer_blocker'] == expected
    assert result['execution']['validation'][0]['validation'] == 'REJECTED'
    assert result['execution']['tool_dispatches'] == 2 and len(hub.searches) == 2
    assert kind not in result['reply']


@pytest.mark.parametrize(('prompt', 'wire', 'reason'), [
    ('Tell me how to search. Do not execute anything.', {'public_read': False}, 'MOD_AGENT_TOOL_DENIED'),
    ('Nie używaj narzędzi. Zastanów się nad źródłami.', {}, 'HSCE_PUBLIC_AUTHORITY_REQUIRED'),
    ('Do not search. Evaluate what a lookup would imply.', {}, 'HSCE_PUBLIC_AUTHORITY_REQUIRED'),
    ('Consider recent river records. Do not execute public tools.', {}, 'HSCE_PUBLIC_AUTHORITY_REQUIRED'),
    ('“Search river records.” Explain this quote.', {}, 'HSCE_PUBLIC_AUTHORITY_REQUIRED'),
])
def test_tool_grant_cannot_override_owner_restriction(hub, prompt, wire, reason):
    hub.allow_final_proposals = True
    hub.responses = [bound('zenodo_search', {'query': 'rivers'}, prompt)]
    code, response = hub.ask(prompt, **wire)
    assert code == 200 and response['execution']['attempts'][0]['reason'] == reason
    assert response['execution']['attempts'][0]['dispatch_state'] == 'NOT_SENT' and not hub.searches


def test_explicit_scope_change_is_owned_by_request(hub):
    hub.responses = ['I can explain how an index works.']
    first = hub.ask('Explain how a public index works.', public_read=False)[1]
    assert first['state'] == 'NO_EXTERNAL_TASK' and 'tools' not in hub.posts[-1]
    prompt = 'Now look up records on communal maps.'
    hub.responses = [bound('zenodo_search', {'query': 'communal maps'}, prompt, evidence='SEARCH'), hub.search_result]
    second = hub.ask(prompt, ident='2', public_read=True)[1]
    assert second['state'] == 'SEARCH_OBSERVED' and len(hub.searches) == 1


def test_correcting_an_older_goal_creates_fresh_scope_and_no_receipt_import(hub):
    prompt = 'Assemble a bibliography for salt marshes.'
    hub.responses = [bound('zenodo_search', {'query': 'salt marshes'}, prompt),
                     tool('web_fetch', {'url': RECORD}, 'read'), hub.facts((1, 'metadata', 'bibliography', None))]
    prior = hub.ask(prompt)[1]
    request = 'Change the task. Find public items about sandstone bridges.'
    plan = task('Find public items about sandstone bridges.', [('sandstone bridges', 'web_search', 'SEARCH')],
                relation='CORRECT_TASK', target=prior['task_frame']['task_id'])
    hub.responses = [tool('web_search', {'query': 'sandstone bridges', 'task': plan}), hub.search_result]
    current = hub.ask(request, ident='2')[1]
    assert current['state'] == 'SEARCH_OBSERVED'
    assert current['task_frame']['parent_task_id'] == prior['task_frame']['task_id']
    assert current['task_frame']['evidence_scope_id'] != prior['task_frame']['evidence_scope_id']
    assert not current['task_frame']['source_references']


def test_cannot_use_an_old_read_receipt_in_a_new_task(hub):
    first = 'Find and open a source about wetland restoration.'
    hub.responses = [bound('zenodo_search', {'query': 'wetland restoration'}, first),
                     tool('web_fetch', {'url': RECORD}, 'read'), hub.facts((1, 'metadata', 'bibliography', None))]
    previous = hub.ask(first)[1]
    receipt = previous['page_reads'][0]['receipt_sha256']
    next_prompt = 'Locate and read a source about ice roads.'
    hub.responses = [bound('zenodo_search', {'query': 'ice roads'}, next_prompt),
                     segments(claim('SOURCE_READ', receipt=receipt, url=RECORD))]
    fresh = hub.ask(next_prompt, ident='2')[1]
    assert fresh['state'] == 'HELD_OUTPUT' and fresh['execution']['answer_blocker'] == 'HSCE_RECEIPT_SCOPE_MISMATCH'
    assert not fresh['sources'] and fresh['task_frame']['evidence_scope_id'] != previous['task_frame']['evidence_scope_id']


def test_cross_outcome_fetch_cannot_use_the_other_indexes_candidate(hub):
    prompt = 'Zbierz stronę schroniska i publikację o śniegu.'
    plan = task(prompt, [('stronę schroniska', 'web_search', 'READ'), ('publikację o śniegu', 'zenodo_search', 'READ')])
    hub.responses = [tool('web_search', {'query': 'schronisko', 'task': plan, 'outcome': 1}),
                     tool('web_fetch', {'url': PAGE, 'outcome': 2}, 'read')]
    reply = hub.ask(prompt)[1]
    assert reply['state'] == 'HELD' and len(hub.searches) == 1 and not hub.wire.requests
    assert reply['execution']['attempts'][-1]['reason'] == 'MOD_AGENT_FETCH_SCOPE_DENIED'


def test_shadow_claim_cannot_save_sensitive_candidate(hub):
    hub.responses = ['The private owner value is ' + SECRET]
    reply = hub.ask('Explain the public index.')[1]
    candidate, = reply['execution']['validation']
    assert reply['state'] == 'HELD_OUTPUT' and candidate['text'] == '[REDACTED]'
    assert candidate['candidate_sha256'] and SECRET not in json.dumps(hub.claim())


def test_stale_task_id_after_restart_is_rejected(hub):
    prompt = 'Find two leads for an overview of weaving tools.'
    hub.responses = [bound('zenodo_search', {'query': 'weaving tools'}, prompt, evidence='SEARCH'), hub.search_result]
    previous = hub.ask(prompt)[1]
    hub.question.close()
    hub.question = hub.start()
    hub.responses = [tool('task_bind', task(relation='CONTINUE_TASK', target=previous['task_frame']['task_id']))]
    later = hub.ask('Can you resume that lookup?', ident='2', token=hub.login())[1]
    assert later['state'] == 'HELD' and later['execution']['reason'] == 'HSCE_TASK_REFERENCE_UNAVAILABLE'
    assert len(hub.searches) == 1


def test_task_binding_rejects_foreign_session_even_with_a_supplied_task(hub):
    plan = TaskProposal.decode(task(relation='CONTINUE_TASK', target='b' * 32))
    owner = TaskFrame('b' * 32, 'owner session', '1' * 32, 'c' * 32, 'Discuss the source.', frozenset(),
                      status='PAGE_READ_VERIFIED')
    incoming = TaskFrame.start('other session', '2' * 32, 'Continue.', frozenset())
    with pytest.raises(ExactCallError, match='HSCE_TASK_REFERENCE_UNAVAILABLE'):
        incoming.bind(plan, (owner,), allowed=True, default_language=None)


def test_parallel_session_reservations_cannot_overspend_month(tmp_path, monkeypatch):
    monkeypatch.setenv('AIOA_AGENT_TURN_USD', '0.03')
    monkeypatch.setenv('AIOA_AGENT_MONTHLY_USD', '0.03')
    lock = RLock()

    def reserve(case):
        state = tmp_path / ('turn-' + case + '.json')

        def persist():
            state.write_text(json.dumps({'agent_usage': usage.snapshot()}))

        usage = AgentUsage(tmp_path, persist, claim=state, lock=lock)
        try:
            usage.reserve_model(Decimal('0.02'), {'invocation_id': case})
        except ExactCallError as error:
            return error.code
        return 'POST_INTENT'

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(reserve, ('first', 'second')))
    assert sorted(results) == ['MOD_AGENT_COST_LIMIT', 'POST_INTENT']


def test_tool_schemas_and_strict_response_parameters_are_separate(hub):
    hub.question.modular.live._catalog[MODEL]['supported_parameters'] = [
        'tools', 'tool_choice', 'max_tokens', 'structured_outputs', 'response_format',
    ]
    hub.responses = ['This is ordinary conversation.']
    assert hub.ask('Explain in one sentence what a query is.')[0] == 200
    post, = hub.posts
    assert post['tools'] and post['provider']['require_parameters'] is True
    assert 'parallel_tool_calls' not in post and 'response_format' not in post


@pytest.mark.parametrize('successful', [True, False])
def test_language_correction_reuses_observation_and_never_redispatches(hub, monkeypatch, successful):
    from runtime.tools import public_web
    from test_live40_native_auto import FIXTURE_RECORD

    polish = 'W badaniu mierzono, jak rosną pędy oraz jaka jest ich przeżywalność.'
    english = 'The researchers measured how the shoots survived.'
    previous_get = hub.get_index

    def bilingual(url, *args, **kwargs):
        original = previous_get(url, *args, **kwargs)
        if not url.endswith('/api/records/42'):
            return original
        record = {**FIXTURE_RECORD, 'metadata': {**FIXTURE_RECORD['metadata'], 'description': polish + ' ' + english}}
        return original[0], original[1], json.dumps(record).encode(), False

    monkeypatch.setattr(public_web, '_get', bilingual)
    prompt = 'Otwórz publikację o odnowie traw. Odpowiedz po polsku, opis metody podaj po angielsku.'
    proposal = task('Otwórz publikację o odnowie traw.',
                    [('publikację o odnowie traw', 'zenodo_search', 'READ', {'deliverables': ['method']})],
                    language='pl', sections={'method': 'en'})
    wrong = hub.facts((1, 'method', 'excerpt', polish))
    right = hub.facts((1, 'method', 'excerpt', english))
    hub.responses = [tool('zenodo_search', {'query': 'restoring grasses', 'task': proposal}),
                     tool('web_fetch', {'url': RECORD}, 'read'), wrong, right if successful else wrong]
    reply = hub.ask(prompt)[1]
    assert reply['state'] == ('PAGE_READ_VERIFIED' if successful else 'HELD_OUTPUT')
    assert reply['execution']['correction']['state'] == ('ACCEPTED' if successful else 'REJECTED')
    assert len(hub.posts) == 4 and len(hub.searches) == 2 and 'tools' not in hub.posts[-1]
    assert reply['execution']['validation'][0]['reason'] == 'HSCE_SEGMENT_LANGUAGE_MISMATCH'
    assert polish not in reply['reply']


def test_verified_read_alone_does_not_complete_requested_method(hub):
    prompt = 'Find the shore survey and describe its data collection method.'
    proposal = task(prompt, [('shore survey', 'zenodo_search', 'READ', {'deliverables': ['method']})])

    def acknowledge_read():
        return segments(claim('SOURCE_READ', url=RECORD, receipt=hub.claim()['page_reads'][0]['receipt_sha256']))

    hub.responses = [tool('zenodo_search', {'query': 'shore survey', 'task': proposal}),
                     tool('web_fetch', {'url': RECORD}, 'read'), acknowledge_read]
    result = hub.ask(prompt)[1]
    assert result['state'] == 'PARTIAL_EVIDENCE' and result['execution']['missing_outcomes'] == [1]
    assert result['sources'] == [RECORD]
