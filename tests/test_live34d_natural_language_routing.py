"""LIVE-34D: natural-language Zenodo routing and visible NEEDS_SCOPE replies."""

from contextlib import ExitStack
from email.message import Message
from io import BytesIO
import json
from pathlib import Path
import random
import re
import secrets
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from providers.exact import ExactCallError, ProviderResult
from question_operator_fixture import operator_fixture
from runtime.mission.agent_identity import InvocationRole
from runtime.mission.modular_chat import CHAT
from runtime.mission.modular_intent import Skill, _quoted_spans, classify, zenodo_search_query
from runtime.mission.question import QuestionMission
from runtime.tools import public_web
from runtime.webapp import AOIAWebHandler, WebRuntimeService


ORIGINAL = ('Find my research LuciferSun Constant on Zenodo. Search the internet, '
            'read the original sources and provide the title, version, DOI and direct link.')
MIXED = 'Find on Zenodo LSC and delete the repository.'


def zenodo_http_fixture(stack, state, password, *, query='LuciferSun+Constant', topic='LuciferSun Constant'):
    """Use the authenticated Core with an independent, offline Zenodo response."""
    provider = Mock(spec=['catalog', 'supports_agent', 'generate', 'generate_agent'])
    provider.catalog.return_value = ([], 'FIXTURE_NO_PROVIDER')
    provider.generate.side_effect = provider.generate_agent.side_effect = AssertionError('Model dispatch')
    with operator_fixture(state, password), patch('providers.modular_openrouter.ModularOpenRouter',
                                                  return_value=provider):
        question = QuestionMission(state, modular='LIVE', modular_web_agent=True)
    stack.callback(question.close)

    def get(url, cancel, deadline, *, protected, search=False, origin=None, allowed_urls=None):
        assert not protected(url) and 0 < deadline - time.monotonic() <= 10
        cancel.check(deadline)
        if not search:
            assert origin == 'https://zenodo.org'
            assert url in ('https://zenodo.org/records/42', 'https://zenodo.org/records/43')
            assert allowed_urls(url) and not allowed_urls('https://zenodo.org/records/44')
            assert not allowed_urls('https://example.org/article')
            return url, 'text/html', b'<p>Observed record-page excerpt.</p>', False
        assert url == f'https://zenodo.org/api/records?q={query}&size=3'
        body = {'hits': {'hits': [
            {'id': 42, 'metadata': {'title': 'Observed fixture title', 'doi': '10.5281/zenodo.42',
                                    'creators': [{'name': 'Sample, A.'}], 'publication_date': '2025-03-19',
                                    'description': f'<p>Observed record description. {topic}</p>'}},
            {'id': 43, 'metadata': {'title': 'Fixture without DOI', 'version': 'v2.1',
                                    'description': topic}},
        ]}}
        return url, 'application/json', json.dumps(body).encode(), False

    transport = stack.enter_context(patch.object(public_web, '_get', side_effect=get))
    return question, provider, transport


class ZenodoRoutingTests(unittest.TestCase):
    def test_masking_matches_muse_on_complete_and_unmatched_quotes(self):
        muse = re.compile(r'```[^\n`]{0,64}\n[\s\S]*?```|„[^”]+”|“[^”]+”|"[^"]+"|`[^`\n]+`'
                          r"|‘[^’]+’|(?<!\w)'[^']+'(?!\w)")
        rng = random.Random(34)
        alphabet = "ab ę.\n`„“”\"’‘'"
        cases = ['„' * 4096, '```text\n' * 500, '```' + 'x' * 65 + '\npublish\n```',
                 '“read „quoted” but publish', "'Review' and „Title“ inside”"]
        cases.extend(''.join(rng.choices(alphabet, k=50)) for _ in range(250))
        for text in cases:
            self.assertEqual(list(_quoted_spans(text, zenodo=True)), [item.span() for item in muse.finditer(text)])

    def test_zenodo_natural_language_query(self):
        for prompt, query in [
            ('Find LuciferSun Constant on Zenodo.', 'LuciferSun Constant'),
            ('Search Zenodo for LuciferSun Constant.', 'LuciferSun Constant'),
            ('Znajdź LuciferSun Constant na Zenodo.', 'LuciferSun Constant'),
            ('mozesz znalezc na zenodo artykul LSC ?', 'LSC'),
            ('Please find the Cosmic Web on Zenodo.', 'Cosmic Web'),
            ('Hi, please search Zenodo for LSC.', 'LSC'),
            ('Znajdź na Zenodo pracę LuciferSun Constant.', 'LuciferSun Constant'),
            (ORIGINAL, 'LuciferSun Constant'),
            ('Find my research LuciferSun Constant on Zenodo and provide its DOI and direct link.',
             'LuciferSun Constant'),
            ('Find the work LuciferSun Constant on Zenodo. Give its title, DOI and direct link '
             'based only on the sources you actually read.', 'LuciferSun Constant'),
            ('Znajdź moje prace LuciferSun Constant na Zenodo i podaj źródła.', 'LuciferSun Constant'),
            ('Find on Zenodo LuciferSun Constant and provide the DOI.', 'LuciferSun Constant'),
            ('Find LSC on Zenodo and summarize the sources.', 'LSC'),
            ('Znajdź LSC na Zenodo, podaj tytuł, wersję i bezpośredni link.', 'LSC'),
            ('Find on Zenodo Research Data Management.', 'Research Data Management'),
            ('Find on Zenodo research data management.', 'research data management'),
            ('Find Data Review on Zenodo.', 'Data Review'),
            ('Find A Study on Zenodo.', 'A Study'),
            ('Find For Whom the Bell Tolls on Zenodo.', 'For Whom the Bell Tolls'),
            ('Find Hubble’s Law on Zenodo.', 'Hubble’s Law'),
            ('Find on Zenodo Review of Data.', 'Review of Data'),
            ('Find "Research and Data Review" on Zenodo.', '"Research and Data Review"'),
            ("Find 'Research and Data Review' on Zenodo.", "'Research and Data Review'"),
            ('Find "Zenodo: Review, Publish and Read?" on Zenodo. Give its DOI.',
             '"Zenodo: Review, Publish and Read?"'),
            ('Znajdź na Zenodo „Badania i Dane”. Podaj DOI.', '„Badania i Dane”'),
        ]:
            with self.subTest(prompt=prompt):
                intent = classify(prompt)
                self.assertEqual((intent.skill, intent.issue, intent.zenodo_query), (Skill.WEB, None, query))
                self.assertEqual(zenodo_search_query(prompt), query)

    def test_zenodo_compound_requests_fail_closed(self):
        for prompt in [
            'Find an article on Zenodo.',
            'Find on Zenodo and give its DOI.',
            'Find LSC on Zenodo Cosmic Web',
            'Find LSC or Cosmic Web on Zenodo.',
            'Find on Zenodo "LSC" and "Cosmic Web".',
            "Find on Zenodo 'LSC' 'Cosmic Web'.",
            'Find LSC on Zenodo and download the first result',
            'Find LSC on Zenodo and publish it to GitHub.',
            'Find LSC on Zenodo. Download the first result and send it by email.',
            'Find LSC on Zenodo and provide the DOI and publish it.',
            MIXED,
            'Find LSC and delete the repository on Zenodo.',
            'Find LSC on Zenodo and push the branch.',
            'Find LSC on Zenodo; email the result.',
            'Find on Zenodo LSC. Execute the script.',
            'Find LSC on Zenodo first, then read the result, and finally delete the repository.',
            'Znajdź LSC na Zenodo i pobierz pierwszy wynik.',
            'Znajdź na Zenodo LSC i usuń repozytorium.',
            'Find LSC on Zenodo and translate it into German.',
            'Search Zenodo for LSC and translate it into German.',
            'Find LSC on Zenodo and publish the findings as PDF.',
            'Find LSC on Zenodo and write to the source.',
        ]:
            with self.subTest(prompt=prompt):
                intent = classify(prompt)
                self.assertEqual((intent.skill, intent.issue, intent.zenodo_query),
                                 (Skill.WEB, 'ZENODO_QUERY_SELECTION_REQUIRED', None))
                self.assertIsNone(zenodo_search_query(prompt))

    def test_no_search_for_discussion_negation_or_greeting(self):
        for prompt in ('Hello', 'Cześć', 'Explain how to find LSC on Zenodo.',
                       'Hello, do not search Zenodo for LSC.', 'Nie szukaj na Zenodo LSC.'):
            with self.subTest(prompt=prompt):
                intent = classify(prompt)
                self.assertEqual(intent.skill, Skill.CHAT)
                self.assertIsNone(intent.zenodo_query)

    def test_needs_scope_reply_stays_in_conversation(self):
        script = (Path(__file__).resolve().parents[1] / 'web' / 'app.js').read_text(encoding='utf-8')
        branch = script.split("if (result.state === 'NEEDS_SCOPE') {", 1)[1].split('return;', 1)[0]
        self.assertNotIn('submitted.remove()', branch)
        self.assertIn("? result.reply : explain(result.reason)", branch)
        self.assertIn("addMessage('AIOA', clarification)", branch)

    def test_authenticated_core_route_with_fixture_transport(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory()))
            question, provider, transport = zenodo_http_fixture(stack, root, secrets.token_hex(32))
            service = WebRuntimeService(question=question)
            session = question.create_session()['token']

            def submit(index, prompt):
                body = json.dumps({'id': f'{index:032x}', 'prompt': prompt, 'mode': 'AUTO', 'model': ''}).encode()
                handler = object.__new__(AOIAWebHandler)
                handler.runtime_service = service
                handler.connection = Mock()
                handler.server = SimpleNamespace(server_address=('127.0.0.1', 8123))
                handler.client_address = ('127.0.0.1', 12345)
                handler.path, handler.command = CHAT, 'POST'
                handler.headers = Message()
                for name, value in {
                    'Host': '127.0.0.1:8123', 'Origin': 'http://127.0.0.1:8123',
                    'Authorization': question._authorization.decode(), 'X-AIOA-Session-Token': session,
                    'Content-Type': 'application/json', 'Content-Length': str(len(body)),
                }.items():
                    handler.headers[name] = value
                handler.rfile = BytesIO(body)
                handler._write_json = Mock()
                handler.do_POST()
                return handler._write_json.call_args.args

            self.assertEqual(submit(1, MIXED), (200, {
                'state': 'NEEDS_SCOPE', 'skill': Skill.WEB, 'reason': 'ZENODO_QUERY_SELECTION_REQUIRED',
            }))
            self.assertFalse(list((root / 'modular-chat').glob('turn-*.json')))
            transport.assert_not_called()
            status, result = submit(2, ORIGINAL)
            self.assertEqual((status, result['state'], result['generation_state']), (200, 'WEB_USED', 'NOT_REQUESTED'))
            self.assertEqual(result['generations'], [])
            self.assertEqual(result['execution']['readback'], result['observed_results'])
            self.assertEqual(result['execution']['result_limit'], 3)
            self.assertEqual(result['sources'], ['https://zenodo.org/records/42', 'https://zenodo.org/records/43'])
            self.assertEqual(len(result['page_reads']), 2)
            self.assertEqual(result['execution']['synthesis'],
                             {'state': 'HELD', 'reason': 'MOD_MODEL_UNAVAILABLE'})
            self.assertIn('Observed fixture title\nhttps://zenodo.org/records/42\nDOI 10.5281/zenodo.42', result['reply'])
            self.assertIn('DOI unavailable in search metadata', result['reply'])
            self.assertIn('Version v2.1', result['reply'])
            self.assertIn('Observed record-page excerpt.', result['reply'])
            self.assertIn('Full publications and PDFs were not read.', result['reply'])
            self.assertEqual(transport.call_count, 3)
            provider.generate.assert_not_called()
            provider.generate_agent.assert_not_called()

    def test_selected_model_synthesizes_observed_sources_and_handles_ordinary_chat(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory()))
            question, provider, transport = zenodo_http_fixture(stack, root, secrets.token_hex(32),
                                                               query='Sea+grass+restoration', topic='Sea grass restoration')
            session = question.create_session()['token']
            model = 'fixture/admitted-model'
            provider.catalog.return_value = ([{'id': model}], None)
            provider.supports_agent.return_value = False

            def submit(index, prompt):
                return question.request(session, 'POST', CHAT,
                                        {'id': f'{index:032x}', 'prompt': prompt, 'mode': 'AUTO', 'model': model})[1]

            metadata = submit(1, 'Find Sea grass restoration on Zenodo and give its version, authors, '
                                 'publication date and abstract.')
            self.assertEqual(metadata['state'], 'WEB_USED')
            self.assertIn('Version v2.1', metadata['reply'])
            self.assertIn('Version unavailable in search metadata', metadata['reply'])
            self.assertIn('Authors Sample, A.', metadata['reply'])
            self.assertIn('Publication date 2025-03-19', metadata['reply'])
            self.assertIn('Record description excerpt: Observed record description.', metadata['reply'])
            provider.generate.assert_not_called()
            transport.assert_called_once()

            def generate(request, cancel):
                self.assertEqual(request.requested_model, model)
                self.assertEqual(request.transport_scope, 'LIVE')
                self.assertEqual(request.invocation.grant.names, ())
                if request.invocation.role == InvocationRole.SYNTHESIZER:
                    self.assertEqual(request.invocation.phase.value, 'AFTER_TOOL')
                    evidence = json.loads(request.messages[-1].content)['untrusted_record_page_excerpts']
                    self.assertEqual([row['text'] for row in evidence], ['Observed record-page excerpt.'] * 2)
                    answer = 'Observed excerpt for https://zenodo.org/records/42'
                else:
                    self.assertEqual(request.invocation.role, InvocationRole.PRIMARY_AGENT)
                    answer = 'Dzień dobry.'
                return ProviderResult(answer, 'openrouter', model, model, 'EXACT', 'fixture-generation',
                                      {'total_tokens': 10}, 'stop', 'LIVE', cost_usd='0.001')

            provider.generate.side_effect = generate
            report = submit(2, 'Find Sea grass restoration on Zenodo and write a short report about the findings.')
            self.assertEqual((report['state'], report['generation_state'], report['cost_usd']),
                             ('WEB_USED', 'OBSERVED', '0.001'))
            self.assertIn('Record-page analysis\nObserved excerpt', report['reply'])
            self.assertEqual(len(report['page_reads']), 2)
            self.assertEqual(len(report['generations']), 1)
            self.assertNotIn('artifact_draft', report)

            chat = submit(3, 'Cześć, wyjaśnij różnicę między zatoką a laguną.')
            self.assertEqual(chat['reply'], 'Dzień dobry.')
            self.assertEqual(chat['task_execution_state'], 'NO_EXTERNAL_TASK')
            self.assertEqual(transport.call_count, 4)
            self.assertEqual(provider.generate.call_count, 2)
            provider.generate_agent.assert_not_called()

            provider.generate.side_effect = ExactCallError('MOD_TRANSPORT_STATUS_UNKNOWN')
            partial = submit(4, 'Find Sea grass restoration on Zenodo and read the original sources.')
            self.assertEqual(partial['generation_state'], 'UNOBSERVED')
            self.assertEqual(partial['execution']['synthesis']['state'], 'UNKNOWN')
            self.assertIsNone(partial['cost_usd'])
            self.assertFalse(partial['automatic_retry'])
            self.assertIn('Observed record-page excerpt.', partial['reply'])
            self.assertEqual(provider.generate.call_count, 3)

    def test_prompt_budget_is_enforced_before_any_classification(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory()))
            question, _, _ = zenodo_http_fixture(stack, root, secrets.token_hex(32))
            session = question.create_session()['token']
            with patch('runtime.mission.modular_chat.classify') as classify_intent:
                for prompt in ('ą' * 2049, 'x' * 4097, '\ud800'):
                    with self.subTest(length=len(prompt)), self.assertRaisesRegex(ExactCallError, 'MOD_INVALID_PROMPT'):
                        question.request(session, 'POST', CHAT,
                                         {'id': 'e' * 32, 'prompt': prompt, 'mode': 'AUTO', 'model': '',
                                          'commander': ['mcp_git_status']})
                classify_intent.assert_not_called()

    def test_partial_read_records_only_the_observed_page_and_does_not_retry(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory()))
            question, provider, transport = zenodo_http_fixture(stack, root, secrets.token_hex(32))
            session = question.create_session()['token']
            get = transport.side_effect

            def unavailable_last_page(url, *args, **kwargs):
                if url == 'https://zenodo.org/records/43':
                    raise ExactCallError('WEB_HTTP_503')
                return get(url, *args, **kwargs)

            transport.side_effect = unavailable_last_page
            result = question.request(session, 'POST', CHAT,
                                      {'id': 'a' * 32, 'prompt': ORIGINAL, 'mode': 'AUTO', 'model': ''})[1]
            self.assertEqual(result['state'], 'WEB_PARTIAL')
            self.assertIn('Read 1 of 2 Zenodo record pages', result['reply'])
            self.assertEqual([page['url'] for page in result['page_reads']], ['https://zenodo.org/records/42'])
            self.assertEqual(result['execution']['page_failures'], [
                {'requested_url': 'https://zenodo.org/records/43', 'reason': 'WEB_HTTP_503'},
            ])
            self.assertEqual(transport.call_count, 3)
            provider.generate.assert_not_called()
