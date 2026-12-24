import json
import time

import pytest

from providers.exact import CancellationToken, ExactCallError
from runtime.mission.modular_web_agent import WebAgentTurn
from runtime.tools import public_web as web


def safe(*args, **kwargs):
    return False


def test_keyless_index_has_credit_but_no_read_or_brave_secret(monkeypatch):
    monkeypatch.delenv('BRAVE_SEARCH_API_KEY', raising=False)
    monkeypatch.delenv('AIOA_SEARCH_PROVIDER', raising=False)
    urls = []

    def get(url, *args, **kw):
        assert kw['search'] and web.page_url(url, search=True).hostname == 'wiby.me'
        urls.append(url)
        row = dict(URL='https://example.org/', Title='Alpine Linux', Snippet='description')
        return url, 'application/json', json.dumps([row, row, {**row, 'URL':'https://127.0.0.1/'}]).encode(), False

    monkeypatch.setattr(web, '_get', get)
    result = web.search_pages('Alpine Linux', None, 1, protected=safe)
    assert result['status'] == 'SEARCH_OBSERVED' and len(result['results']) == 1
    assert result['index'] == 'Wiby' and result['attribution'] == 'https://wiby.me/'
    assert urls == ['https://wiby.me/json/?q=Alpine+Linux']
    assert web.search_backends()['WWW'] == 'Wiby'


@pytest.mark.parametrize('selection', ['off', 'google', 'https://evil.example/', 'brave'])
def test_unavailable_never_uses_another_transport(monkeypatch, selection):
    monkeypatch.setenv('AIOA_SEARCH_PROVIDER', selection)
    monkeypatch.delenv('BRAVE_SEARCH_API_KEY', raising=False)
    monkeypatch.setattr(web, '_get', lambda *a, **k: pytest.fail('unexpected egress'))
    with pytest.raises(ExactCallError, match='SEARCH_PROVIDER_UNAVAILABLE'):
        web.search_pages('example', None, 1, protected=safe)
    assert not web.search_configured()


def test_denial_never_retries_elsewhere(monkeypatch):
    monkeypatch.setenv('AIOA_SEARCH_PROVIDER', 'wiby')
    monkeypatch.setenv('BRAVE_SEARCH_API_KEY', 'q' * 24)
    calls = []

    def get(url, *a, **k):
        calls.append(url)
        raise ExactCallError('WEB_HTTP_429')

    monkeypatch.setattr(web, '_get', get)
    monkeypatch.setattr(web, '_brave_key', lambda: pytest.fail('unexpected credential lookup'))
    for value, error in [('q' * 24, 'WEB_PROTECTED_VALUE'), ('%71' * 24, 'WEB_PROTECTED_VALUE'),
                         ('ice', 'WEB_HTTP_429')]:
        with pytest.raises(ExactCallError, match=error):
            web.search_pages(value, None, 1, protected=safe)
    assert calls == ['https://wiby.me/json/?q=ice']


def test_qualified_title_and_topic_use_separate_index_terms(monkeypatch):
    turn = WebAgentTurn(zenodo=True)
    turn.topic_terms = ('abc', 'seagrass')
    seen = []

    def search(query, *args, **kwargs):
        seen.append(query)
        return {'index': 'Zenodo', 'results': []}

    monkeypatch.setattr(web, 'search_zenodo', search)
    turn.run_zenodo_search('abc seagrass', 'f' * 32, CancellationToken(), (), lambda *args: None)
    assert seen == ['title:"abc" AND "seagrass"']


LIVE37 = (
    'Find one publication about the LuciferSun Constant on Zenodo. Open the record and give the title, year, DOI and link. Based on the abstract, describe in one sentence what the constant is about. If reading the record fails, report the status and do not guess. Do not save files and do not use GitHub.',
    'can you find LSC project on zenodo ?',
    'can you find webpage project aioa sparkhat ?',
    'find lsc on zenodo about neutrino',
)


@pytest.mark.parametrize('prompt,needs_planner', list(zip(LIVE37, (True, False, False, True), strict=True)))
def test_original_live37_routing(prompt, needs_planner):
    from runtime.mission.modular_chat import classify, general_planner_candidate, Skill

    intent = classify(prompt)
    assert intent.skill == Skill.WEB and not intent.github_tools and not intent.python_execution
    assert bool(not intent.zenodo_query and general_planner_candidate(prompt)) is needs_planner
    if prompt == LIVE37[1]:
        assert intent.zenodo_query == 'LSC project'
    if prompt == LIVE37[2]:
        assert not intent.zenodo_query and not intent.exact_read
