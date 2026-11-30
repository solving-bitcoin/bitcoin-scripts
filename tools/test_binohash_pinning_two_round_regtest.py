import copy
import json
import unittest
from pathlib import Path

import binohash_pinning_two_round_regtest as target


class ReportValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / "tests/data/binohash-pinning-two-round-v30.3.json"
        cls.report = json.loads(path.read_text())

    def test_rejects_incomplete_report(self):
        self.assertFalse(target.report_passed({}))

    def test_rejects_infrastructure_error(self):
        self.assertFalse(target.report_passed({"infrastructure_error": "offline"}))

    def test_checked_report_and_required_controls(self):
        self.assertTrue(target.report_passed(self.report))
        for missing in ("flip_first", "single_in_range", "version", "output_data"):
            changed = copy.deepcopy(self.report)
            del changed["rejections"][missing]
            self.assertFalse(target.report_passed(changed), missing)
        changed = copy.deepcopy(self.report)
        changed["rejections"] = {}
        self.assertFalse(target.report_passed(changed))
        changed = copy.deepcopy(self.report)
        changed["rejections"]["version"]["changed_modes"] = [False] * 4
        self.assertFalse(target.report_passed(changed))

    def test_checked_fee_is_final_fee(self):
        self.assertEqual(self.report["fixture"]["fee_sat"], 20_003)
        changed = copy.deepcopy(self.report)
        changed["fixture"]["fee_sat"] = 20_000
        self.assertFalse(target.report_passed(changed))


if __name__ == "__main__":
    unittest.main()
