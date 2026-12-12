"""LIVE-34D: natural-language Zenodo routing and visible NEEDS_SCOPE replies."""

from contextlib import ExitStack
from email.message import Message
from io import BytesIO
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from question_operator_fixture import operator_fixture
from runtime.mission.modular_chat import CHAT
from runtime.mission.modular_intent import Skill, classify, zenodo_search_query
from runtime.mission.question import QuestionMission
from runtime.tools import public_web
from runtime.webapp import AOIAWebHandler, WebRuntimeService


ORIGINAL = ('Find my research LuciferSun Constant on Zenodo. Search the internet, '
            'read the original sources and provide the title, version, DOI and direct link.')
MIXED = 'Find on Zenodo LSC and delete the repository.'


def zenodo_http_fixture(stack, state, password):
    """Use the authenticated Core with an independent, offline Zenodo response."""
    provider = Mock(spec=['catalog', 'supports_agent', 'generate', 'generate_agent'])
    provider.catalog.return_value = ([], 'FIXTURE_NO_PROVIDER')
    provider.generate.side_effect = provider.generate_agent.side_effect = AssertionError('Model dispatch')
    with operator_fixture(state, password), patch('providers.modular_openrouter.ModularOpenRouter',
                                                  return_value=provider):
        question = QuestionMission(state, modular='LIVE', modular_web_agent=True)
    stack.callback(question.close)

    def get(url, cancel, deadline, *, search, protected):
        assert url == 'https://zenodo.org/api/records?q=LuciferSun+Constant&size=3'
        assert search and not protected(url) and 0 < deadline - time.monotonic() <= 10
        cancel.check(deadline)
        body = {'hits': {'hits': [
            {'id': 42, 'metadata': {'title': 'Observed fixture title', 'doi': '10.5281/zenodo.42'}},
            {'id': 43, 'metadata': {'title': 'Fixture without DOI', 'version': 'unreported fixture version'}},
        ]}}
        return url, 'application/json', json.dumps(body).encode(), False

    transport = stack.enter_context(patch.object(public_web, '_get', side_effect=get))
    return question, provider, transport


class ZenodoRoutingTests(unittest.TestCase):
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
        self.assertIn("addMessage('AIOA', explain(result.reason))", branch)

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
            self.assertFalse(result.get('page_reads'))
            self.assertIn('Observed fixture title\nhttps://zenodo.org/records/42\nDOI 10.5281/zenodo.42', result['reply'])
            self.assertIn('DOI unavailable in search metadata', result['reply'])
            self.assertIn('Only Zenodo search metadata was read', result['reply'])
            self.assertIn('Verifying versions', result['reply'])
            self.assertNotIn('unreported fixture version', result['reply'])
            transport.assert_called_once()
            provider.generate.assert_not_called()
            provider.generate_agent.assert_not_called()
