"""Offline guards for the real compact-pool Core report."""

import copy
import json
import unittest
from pathlib import Path

from binohash_appendix_b_compact_pool_regtest import RELEASE, report_passed

REPORT = (Path(__file__).resolve().parents[1] /
          "tests/data/binohash-appendix-b-compact-pool-v30.3.json")


class BinohashCompactPoolTests(unittest.TestCase):
    def setUp(self):
        self.report = json.loads(REPORT.read_text())

    def test_checked_report_and_scope(self):
        self.assertTrue(self.report["run_passed"])
        self.assertTrue(report_passed(self.report))
        self.assertEqual(self.report["bitcoin_core"]["commit"], RELEASE["commit"])
        self.assertEqual(self.report["validated_instance"]["deployment_class"],
                         "consensus-validated")
        self.assertEqual(self.report["fixture"]["puzzle_signature_bytes"], 71)
        self.assertEqual(self.report["fixture"]["puzzle_nonce_trials"], 2)
        self.assertEqual(self.report["fixture"]["alternate_puzzle_nonce_trials"], 1)
        self.assertEqual(self.report["fixture"]["valid"]["weight"], 2892)
        self.assertEqual(self.report["fixture"]["valid"]["script_sig_bytes"], [2, 584])

    def test_pool_and_selected_digest_are_distinct(self):
        fixture = self.report["fixture"]
        self.assertEqual(len(set(fixture["pool_signatures_hex"])), 120)
        self.assertEqual(len(set(fixture["pool_pubkeys_hex"])), 120)
        self.assertEqual(fixture["selected_indices"], list(range(8)))
        self.assertNotEqual(fixture["selected_puzzle_digest_hex"],
                            fixture["alternate_puzzle_digest_hex"])
        self.assertFalse(self.report["valid_policy"]["allowed"])
        self.assertTrue(self.report["valid_consensus"]["accepted"])
        self.assertTrue(self.report["alternate_valid_consensus"]["accepted"])
        self.assertTrue(self.report["alternate_valid_invalidated_before_canonical"])
        self.assertFalse(self.report["wrong_key_order_consensus"]["accepted"])
        self.assertFalse(self.report["wrong_opening_consensus"]["accepted"])
        self.assertFalse(self.report["wrong_subset_consensus"]["accepted"])

    def test_mutated_reports_do_not_pass(self):
        mutations = [
            (("bitcoin_core", "commit"), "unknown"),
            (("fixture", "locking_script_bytes"), 3992),
            (("fixture", "pool_pubkeys_hex", 1),
             self.report["fixture"]["pool_pubkeys_hex"][0]),
            (("fixture", "pool_signatures_hex", 1),
             self.report["fixture"]["pool_signatures_hex"][0]),
            (("fixture", "selected_puzzle_digest_hex"),
             self.report["fixture"]["alternate_puzzle_digest_hex"]),
            (("validated_instance", "deployment_class"), "policy-validated"),
            (("valid_policy", "allowed"), True),
            (("valid_consensus", "accepted"), False),
            (("alternate_valid_consensus", "accepted"), False),
            (("alternate_valid_invalidated_before_canonical",), False),
            (("fixture", "alternate_puzzle_nonce_trials"), 2),
            (("wrong_key_order_consensus", "accepted"), True),
            (("wrong_opening_consensus", "accepted"), True),
            (("wrong_subset_consensus", "accepted"), True),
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
