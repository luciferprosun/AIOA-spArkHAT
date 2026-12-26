"""LIVE-37B: no promised search without a tool (offline fixtures only).

Owner evidence (release 541dcb3): "find github repo" landed in tool-less
CONVERSATION and the model promised "I will search... Please wait" twice
with zero tool calls and zero receipts, recorded as a normal reply.
"""

import unittest

from runtime.mission.modular_intent import (
    Skill, classify, guard_unexecuted_promise, promises_action, requests_search,
)

PROMISE_EN = ('I will search for a GitHub repository related to "AIOA spArkHAT." '
              'Please wait a moment.')
PROMISE_EN_2 = ('I have not yet found the GitHub repository for "AIOA spArkHAT." '
                'Let me perform a quick search now. Please hold on a moment.')
PROMISE_PL = 'Zaraz wyszukam to repozytorium, poczekaj chwilę.'


class SearchRoutingTests(unittest.TestCase):
    def test_owner_prompts_route_to_web_tool_lane(self):
        for prompt in ('find github repo', 'you find that repoo?',
                       'Find the AIOA repository on GitHub',
                       'znajdź repozytorium github', 'znalazłeś to repo?',
                       'szukaj informacji o kotach', 'wyszukaj publikacje o łąkach',
                       'can you find the sparkhat repository?',
                       'czy możesz znaleźć to repozytorium?'):
            self.assertTrue(requests_search(prompt), prompt)
            intent = classify(prompt)
            self.assertEqual(intent.skill, Skill.WEB, prompt)
            self.assertIsNone(intent.issue, prompt)

    def test_discussion_and_negation_stay_conversation(self):
        for prompt in ('what is a github repo?', 'jak znaleźć repozytorium?',
                       'how do I find a repository?', 'nie szukaj niczego',
                       '"find github repo"'):
            self.assertFalse(requests_search(prompt), prompt)
            self.assertEqual(classify(prompt).skill, Skill.CHAT, prompt)

    def test_search_with_protected_effect_is_held_not_chat(self):
        intent = classify('find github repo and then push the changes')
        self.assertEqual(intent.issue, 'MOD_UNIFIED_EFFECT_HELD')


class HonestyGuardTests(unittest.TestCase):
    def test_promised_search_without_receipt_is_blocked(self):
        for reply in (PROMISE_EN, PROMISE_EN_2, PROMISE_PL):
            self.assertTrue(promises_action(reply), reply)
            guarded, blocked = guard_unexecuted_promise(
                reply, tool_evidence=False, prompt='find github repo')
            self.assertTrue(blocked, reply)
            self.assertNotIn('wait', guarded.casefold())
            self.assertIn('no tool was called', guarded)

    def test_polish_owner_gets_polish_honest_status(self):
        guarded, blocked = guard_unexecuted_promise(
            PROMISE_PL, tool_evidence=False, prompt='znajdź repozytorium github')
        self.assertTrue(blocked)
        self.assertIn('Nie wykonałem', guarded)

    def test_real_tool_receipt_passes_unchanged(self):
        for reply in (PROMISE_EN, 'I searched and found the repository: link.'):
            guarded, blocked = guard_unexecuted_promise(
                reply, tool_evidence=True, prompt='find github repo')
            self.assertFalse(blocked)
            self.assertEqual(guarded, reply)

    def test_ordinary_reply_is_not_a_promise(self):
        reply = 'A GitHub repository stores code and its history.'
        self.assertFalse(promises_action(reply))
        guarded, blocked = guard_unexecuted_promise(
            reply, tool_evidence=False, prompt='what is a github repo?')
        self.assertFalse(blocked)
        self.assertEqual(guarded, reply)


if __name__ == '__main__':
    unittest.main()


class PlannerAuditTests(unittest.TestCase):
    """Codex orchestration audit 2026-12-12: rejection classes + limits."""

    PL = ('Znajdź na Zenodo jedną publikację o odbudowie łąk trawy morskiej. '
          'Otwórz rekord i podaj tytuł, rok, DOI oraz link.')

    def _proposal(self, **over):
        subject = 'odbudowie łąk trawy morskiej'
        base = {
            'decision': 'PUBLIC_SEARCH', 'message': 'current',
            'start': self.PL.index(subject), 'end': self.PL.index(subject) + len(subject),
            'read_sources': True, 'metadata': ['publication_date', 'abstract'],
            'steps': [{'tool': 'zenodo_search', 'purpose': 'search'},
                      {'tool': 'web_fetch', 'purpose': 'read_record'},
                      {'tool': 'synthesize', 'purpose': 'synthesize'}],
            'constraints': {'no_files': False, 'no_github': False, 'no_download': False},
            'requirements': ['title', 'year', 'doi', 'link'], 'language': 'pl',
        }
        return {**base, **over}

    def test_space_span_and_metadata_aliases_tolerated_one_result(self):
        from runtime.mission.intent_planner import admit_general_plan_diagnosed
        prop = self._proposal(metadata=['doi', 'year'])
        prop['start'] -= 1  # Unicode span including the preceding space
        plan, reason = admit_general_plan_diagnosed(prop, self.PL)
        self.assertIsNone(reason)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.subject, 'odbudowie łąk trawy morskiej')
        self.assertEqual(plan.metadata, ('publication_date',))
        self.assertEqual(plan.result_limit, 1)  # "jedną publikację"

    def test_invalid_classes_have_distinct_reasons(self):
        from runtime.mission.intent_planner import admit_general_plan_diagnosed
        cases = [
            (self._proposal(start=0, end=10 ** 6), 'PLAN_INVALID_RANGE'),
            (self._proposal(metadata=['bogus_field']), 'PLAN_INVALID_METADATA'),
            (self._proposal(steps=[{'tool': 'github_push', 'purpose': 'search'}]),
             'PLAN_INVALID_TOOL'),
            ({'decision': 'PUBLIC_SEARCH'}, 'PLAN_INVALID_SCHEMA'),
        ]
        for prop, expected in cases:
            plan, reason = admit_general_plan_diagnosed(prop, self.PL)
            self.assertIsNone(plan)
            self.assertEqual(reason, expected)

    def test_invalid_reply_differs_from_clarification(self):
        from runtime.mission.intent_planner import clarification_reply, plan_invalid_reply
        for language, explanation in (('pl', 'Nie odczytałem żadnych źródeł.'),
                                      ('en', 'No sources were read.')):
            for reason in ('PLAN_INVALID_FINISH', 'PLAN_INVALID_SUBJECT'):
                with self.subTest(language=language, reason=reason):
                    invalid = plan_invalid_reply(language, reason)
                    clarify = clarification_reply(language)
                    self.assertIn(explanation, invalid)
                    self.assertNotEqual(invalid, clarify)
                    for text in (invalid, clarify):
                        self.assertNotIn('PLAN_INVALID', text)
                        self.assertNotRegex(text.casefold(), r'search term|jednym hasłem|jedno hasło')

    def test_spark_transport_names_have_no_dot(self):
        from runtime.mission.spark_tool_contract import (
            SPARK_TOOLS, core_name, transport_name)
        for name in SPARK_TOOLS:
            transport = transport_name(name)
            self.assertNotIn('.', transport)
            self.assertEqual(core_name(transport), name)
