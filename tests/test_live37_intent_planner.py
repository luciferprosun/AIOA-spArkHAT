"""LIVE-37 (D-B) general Intent Planner: offline fixture tests.

No paid model calls: planner responses are fixtures. LIVE behaviour is
proven only on the owner host (40920) after Codex Local integrates.
"""

import json
from contextlib import ExitStack
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from providers.exact import ProviderResult
from runtime.mission.agent_identity import InvocationRole
from runtime.mission.intent_planner import (
    GENERAL_PLAN_SCHEMA, admit_general_plan, clarification_reply,
    general_planner_candidate, owner_constraints,
)
from runtime.mission.modular_chat import CHAT
from test_live34d_natural_language_routing import zenodo_http_fixture

PL = ('Znajdź na Zenodo jedną publikację o odbudowie łąk trawy morskiej. Otwórz rekord '
      'i podaj tytuł, rok, DOI oraz link. Na podstawie abstraktu opisz w jednym zdaniu, '
      'jak badano odbudowę. Jeśli odczyt rekordu się nie powiedzie, podaj status i nie '
      'zgaduj. Bez zapisywania plików i bez używania GitHuba.')
EN = ('Find my scientific research LuciferSun Constant on Zenodo. Search the internet, '
      'read the original sources, identify the latest available version, provide the '
      'title, DOI and direct links. Explain the main scientific assumptions and findings '
      'based only on the sources you actually accessed.')


def proposal(text, subject, *, language, requirements, constraints=None, message='current'):
    start = text.index(subject)
    return {
        'decision': 'PUBLIC_SEARCH', 'message': message, 'start': start,
        'end': start + len(subject), 'read_sources': True,
        'metadata': ['publication_date', 'abstract'],
        'steps': [{'tool': 'zenodo_search', 'purpose': 'search'},
                  {'tool': 'web_fetch', 'purpose': 'read_record'},
                  {'tool': 'synthesize', 'purpose': 'synthesize'}],
        'constraints': constraints or {'no_files': False, 'no_github': False,
                                       'no_download': False},
        'requirements': requirements, 'language': language,
    }


class GeneralPlanAdmissionTests(unittest.TestCase):
    def test_polish_compound_request_plans_with_owner_constraints(self):
        self.assertTrue(general_planner_candidate(PL))
        plan = admit_general_plan(
            proposal(PL, 'odbudowie łąk trawy morskiej', language='pl',
                     requirements=['title', 'year', 'doi', 'link',
                                   'abstract_summary', 'status_if_fail']),
            PL)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.subject, 'odbudowie łąk trawy morskiej')
        self.assertTrue(plan.read_sources)
        # Core derives the owner's exclusions even if the model omits them.
        self.assertEqual(plan.constraints, frozenset({'no_files', 'no_github'}))
        self.assertEqual([tool for tool, _ in plan.steps],
                         ['zenodo_search', 'web_fetch', 'synthesize'])

    def test_english_compound_request_plans(self):
        self.assertTrue(general_planner_candidate(EN))
        plan = admit_general_plan(
            proposal(EN, 'LuciferSun Constant', language='en',
                     requirements=['title', 'doi', 'link', 'latest_version',
                                   'assumptions', 'findings']),
            EN)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.subject, 'LuciferSun Constant')
        self.assertEqual(plan.constraints, frozenset())

    def test_clarification_answer_continues_pending_operation(self):
        previous = 'Znajdź na Zenodo moją pracę i podaj DOI.'
        plan = admit_general_plan(
            proposal('LSC', 'LSC', language='pl', requirements=['doi']), 'LSC', previous)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.subject, 'LSC')
        self.assertIn('Doprecyzuj', clarification_reply('pl'))

    def test_legacy_zenodo_proposal_still_admitted(self):
        legacy = {'decision': 'PUBLIC_SEARCH', 'message': 'current',
                  'start': EN.index('LuciferSun Constant'),
                  'end': EN.index('LuciferSun Constant') + len('LuciferSun Constant'),
                  'read_sources': False, 'metadata': []}
        plan = admit_general_plan(legacy, EN)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.subject, 'LuciferSun Constant')

    def test_negative_proposals_fail_closed(self):
        good = proposal(EN, 'LuciferSun Constant', language='en', requirements=['doi'])
        unknown_tool = json.loads(json.dumps(good))
        unknown_tool['steps'][0]['tool'] = 'github_push'
        self.assertIsNone(admit_general_plan(unknown_tool, EN))
        outside_grant = json.loads(json.dumps(good))
        self.assertIsNone(admit_general_plan(outside_grant, EN, granted_tools=()))
        bad_span = json.loads(json.dumps(good))
        bad_span['end'] = len(EN) + 1
        self.assertIsNone(admit_general_plan(bad_span, EN))
        extra_key = json.loads(json.dumps(good))
        extra_key['download'] = True
        self.assertIsNone(admit_general_plan(extra_key, EN))
        no_read_step = json.loads(json.dumps(good))
        no_read_step['steps'] = [{'tool': 'zenodo_search', 'purpose': 'search'}]
        self.assertIsNone(admit_general_plan(no_read_step, EN))

    def test_smuggled_protected_effect_never_enters_planner_lane(self):
        for text in ('Find LuciferSun Constant on Zenodo and publish it.',
                     'Znajdź LSC na Zenodo i pobierz plik.'):
            self.assertFalse(general_planner_candidate(text), text)

    def test_owner_constraints_and_schema_shape(self):
        self.assertEqual(owner_constraints(PL), frozenset({'no_files', 'no_github'}))
        self.assertFalse(GENERAL_PLAN_SCHEMA['additionalProperties'])
        self.assertEqual(set(GENERAL_PLAN_SCHEMA['required']),
                         {'decision', 'message', 'subject', 'read_sources',
                          'metadata', 'steps', 'constraints', 'requirements', 'language'})


    def test_model_formulates_subject_without_owner_offsets(self):
        plan = proposal(PL, 'odbudowie łąk trawy morskiej', language='pl', requirements=['doi'])
        plan.pop('start')
        plan.pop('end')
        plan['subject'] = 'seagrass restoration — published experiments'
        result = admit_general_plan(plan, PL)
        self.assertEqual(result.subject, plan['subject'])
        self.assertEqual(result.constraints, frozenset({'no_files', 'no_github'}))
        for bad in (None, '', '  ', 'a\nb', 'a\x00b', 'ł' * 101):
            self.assertIsNone(admit_general_plan(dict(plan, subject=bad), PL))


class GeneralPlannerIntegrationTests(unittest.TestCase):
    """Fixture planner -> Core admission -> Zenodo fixture -> synthesis."""

    def test_polish_owner_request_executes_read_only_plan(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(TemporaryDirectory()))
        subject = 'odbudowie łąk trawy morskiej'
        query = 'odbudowie+%C5%82%C4%85k+trawy+morskiej'
        question, provider, wire = zenodo_http_fixture(
            stack, root, secrets.token_hex(32), query=query, topic=subject)
        model = 'fixture/admitted-model'
        provider.catalog.return_value = (
            [{'id': model, 'supported_parameters': ['response_format']}], None)
        provider.supports_agent.return_value = False
        session = question.create_session()['token']
        outcomes = [
            json.dumps(proposal(PL, subject, language='pl',
                                requirements=['title', 'year', 'doi', 'link',
                                              'abstract_summary', 'status_if_fail'])),
            'Tytuł z rekordu, rok 2025, DOI i link podane na podstawie abstraktu.',
        ]
        roles = []

        def generate(request, cancel):
            roles.append(request.invocation.role)
            return ProviderResult(outcomes.pop(0), 'openrouter', model, model, 'EXACT',
                                  'fixture-' + str(len(roles)), {'total_tokens': 10},
                                  'stop', 'LIVE', cost_usd='0.001')

        provider.generate.side_effect = generate
        body = {'id': f'{1:032x}', 'prompt': PL, 'mode': 'AUTO', 'model': model}
        result = question.request(session, 'POST', CHAT, body)[1]
        self.assertEqual(result['state'], 'WEB_USED')
        self.assertEqual(roles, [InvocationRole.INTENT_PLANNER, InvocationRole.SYNTHESIZER])
        self.assertEqual(result['read_plan']['decision'], 'PUBLIC_SEARCH')
        self.assertEqual(result['read_plan']['constraints'], ['no_files', 'no_github'])
        self.assertEqual(result['read_plan']['language'], 'pl')
        # "jedną publikację" caps the turn at one record read (audit 2026-12-12).
        self.assertEqual(len(result['page_reads']), 1)
        self.assertEqual(result['read_plan']['result_limit'], 1)
        self.assertEqual(wire.call_count, 2)


if __name__ == '__main__':
    unittest.main()
