"""Offline guards for the pinned-Core distinct-key Appendix B regression."""

import copy
import json
import unittest
from pathlib import Path

from binohash_appendix_b_legacy_order_regtest import (
    POLICY_REJECTION, RELEASE, rejection_matches, report_passed)

REPORT = (Path(__file__).resolve().parents[1] /
          "tests/data/binohash-appendix-b-legacy-order-v30.3.json")


class BinohashAppendixBLegacyOrderTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(REPORT.read_text())

    def test_checked_report_passes(self):
        self.assertTrue(self.report["run_passed"])
        self.assertTrue(report_passed(self.report))
        self.assertEqual(self.report["bitcoin_core"]["commit"], RELEASE["commit"])
        self.assertEqual(self.report["validated_instance"]["deployment_class"],
                         "consensus-validated")
        self.assertEqual(self.report["production_55_byte_profile"]["deployment_class"],
                         "unclassified")
        self.assertEqual(self.report["fixture"]["selected_indices"], [0, 2])

    def test_core_execution_and_policy_boundary(self):
        valid = self.report["valid"]
        wrong = self.report["wrong_key_order"]
        self.assertTrue(valid["consensus"]["accepted"])
        self.assertFalse(valid["policy"]["allowed"])
        self.assertEqual(valid["policy"]["reject-reason"], POLICY_REJECTION)
        self.assertTrue(rejection_matches(wrong["consensus"],
                                          wrong["transaction"]["txid"]))

    def test_mutated_report_cannot_pass(self):
        mutations = [
            (("bitcoin_core", "commit"), "unknown"),
            (("fixture", "compiler", "commit"), "unknown"),
            (("fixture", "compiler", "policy"), "Script::compile"),
            (("validated_instance", "deployment_class"), "policy-validated"),
            (("production_55_byte_profile", "deployment_class"), "consensus-validated"),
            (("fixture", "pool_pubkeys_hex", 1),
             self.report["fixture"]["pool_pubkeys_hex"][0]),
            (("fixture", "selected_indices"), [2, 0]),
            (("valid", "consensus", "accepted"), False),
            (("valid", "policy", "allowed"), True),
            (("valid", "policy", "reject-reason"), "other failure"),
            (("wrong_key_order", "consensus", "accepted"), True),
            (("wrong_key_order", "consensus", "reason"), "other failure"),
        ]
        for path, value in mutations:
            with self.subTest(path=path):
                changed = copy.deepcopy(self.report)
                row = changed
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = value
                self.assertFalse(report_passed(changed))


if __name__ == "__main__":
    unittest.main()
