"""LIVE-34D fix: quoted-span masking must stay linear on hostile prompts.

The fence alternative of _QUOTED/_ZENODO_QUOTED used an unbounded
``[^\\n]*`` info string. On a long run of backticks with no newline the
engine rescanned the remaining input at every position, which is
quadratic (CodeQL py/polynomial-redos): 32k backticks took ~1.9 s in
zenodo_search_query before the fix. These tests pin both the linear
timing and the preserved masking semantics.
"""

import time
import unittest

from runtime.mission.modular_intent import classify, zenodo_search_query

# Generous ceiling: the fixed code needs single-digit milliseconds here,
# while the quadratic version needs seconds. The gap keeps the test
# stable on a weak host and still catches a regression.
BUDGET_SECONDS = 1.0


def _timed(call):
    started = time.perf_counter()
    result = call()
    return result, time.perf_counter() - started


class QuotedMaskingLinearTimeTests(unittest.TestCase):
    def test_backtick_flood_in_zenodo_request_is_fast(self):
        prompt = "find " + "`" * 32000 + " on zenodo"
        _, elapsed = _timed(lambda: zenodo_search_query(prompt))
        self.assertLess(elapsed, BUDGET_SECONDS)

    def test_backtick_flood_in_classify_is_fast(self):
        prompt = "find " + "`" * 32000 + " on zenodo"
        _, elapsed = _timed(lambda: classify(prompt))
        self.assertLess(elapsed, BUDGET_SECONDS)

    def test_unclosed_fence_flood_is_fast(self):
        prompt = "find ```" + "a" * 32000 + " on zenodo"
        _, elapsed = _timed(lambda: zenodo_search_query(prompt))
        self.assertLess(elapsed, BUDGET_SECONDS)

    def test_other_bounded_tails_stay_fast(self):
        prompts = [
            "find " + "the " * 8000 + "x on zenodo",
            "find x on zenodo and " + "provide " * 4000 + "doi",
            "find x on zenodo and send" + " " * 32000 + "x",
            "find '" + "a" * 32000 + " on zenodo",
        ]
        for prompt in prompts:
            with self.subTest(prompt=prompt[:32]):
                _, elapsed = _timed(lambda: zenodo_search_query(prompt))
                self.assertLess(elapsed, BUDGET_SECONDS)


class QuotedMaskingSemanticsTests(unittest.TestCase):
    def test_fenced_protected_words_still_fail_closed(self):
        # Same result as before the fix: a fence does not smuggle
        # protected instructions past the tail vocabulary check.
        prompt = (
            "find LuciferSun Constant on zenodo\n"
            "```text\nzenodo download publish\n```"
        )
        self.assertIsNone(zenodo_search_query(prompt))

    def test_quoted_title_with_scope_words_still_resolves(self):
        prompt = 'Find "Zenodo: Review, Publish and Read?" on Zenodo. Give its DOI.'
        self.assertEqual(
            zenodo_search_query(prompt), '"Zenodo: Review, Publish and Read?"'
        )

    def test_quoted_title_still_resolves(self):
        self.assertEqual(
            zenodo_search_query("find 'LuciferSun Constant' on zenodo"),
            "'LuciferSun Constant'",
        )

    def test_natural_language_request_still_resolves(self):
        prompt = (
            "Find my research LuciferSun Constant on Zenodo. "
            "Search the internet, read the original sources and provide "
            "the title, version, DOI and direct link."
        )
        self.assertEqual(zenodo_search_query(prompt), "LuciferSun Constant")

    def test_protected_tail_still_fails_closed(self):
        prompt = "Find LuciferSun Constant on Zenodo and download it."
        self.assertIsNone(zenodo_search_query(prompt))


if __name__ == "__main__":
    unittest.main()
