"""Offline checks for the pinned compact-routing Core report contract."""

import copy
import json
import unittest
from pathlib import Path

from binohash_appendix_b_compact_order_regtest import report_passed

ROOT = Path(__file__).resolve().parents[1]
CHECKED = ROOT / "tests/data/binohash-appendix-b-compact-order-v30.3.json"


class CompactOrderReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(CHECKED.read_text())

    def test_checked_distinct_key_verdict(self):
        self.assertTrue(report_passed(self.report))
        self.assertTrue(self.report["run_passed"])

    def test_swapped_key_or_policy_regression_fails(self):
        wrong = copy.deepcopy(self.report)
        wrong["wrong_key_order"]["consensus"]["accepted"] = True
        self.assertFalse(report_passed(wrong))
        policy = copy.deepcopy(self.report)
        policy["valid"]["policy"]["allowed"] = True
        self.assertFalse(report_passed(policy))

    def test_resource_or_layout_regression_fails(self):
        changed = copy.deepcopy(self.report)
        changed["routing_layout"] = "post-loop-altstack-dummy"
        self.assertFalse(report_passed(changed))
        changed = copy.deepcopy(self.report)
        changed["fixture"]["redeem_script_bytes"] += 1
        self.assertFalse(report_passed(changed))


if __name__ == "__main__":
    unittest.main()
