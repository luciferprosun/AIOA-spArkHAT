"""Offline checks for the Native S1 operator policy renderer."""

import unittest

from scripts.unification.native_writer_policy import storage_rules



class NativeWriterPolicyTests(unittest.TestCase):
    def test_ref_policy_emits_only_exact_link_destination(self):
        ref = "refs/heads/aioa/nz11-" + "2" * 32
        policy = storage_rules("1" * 32, ref)
        targets = [rule for rule in policy.splitlines() if "/refs/" in rule]
        self.assertEqual(2, len(targets))
        self.assertIn("/repo/" + ref + " -> ", targets[1])
        with self.assertRaisesRegex(ValueError, "POLICY_SCOPE"):
            storage_rules("1" * 32, "refs/heads/aioa/*")
