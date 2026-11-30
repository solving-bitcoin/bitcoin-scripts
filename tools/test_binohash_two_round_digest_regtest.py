"""Guard the checked two-round digest export against missing Core evidence."""

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from binohash_two_round_digest_regtest import report_passed  # noqa: E402


class TwoRoundDigestReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(
            (ROOT / "tests/data/binohash-two-round-digest-v30.3.json").read_text())

    def test_checked_report_passes(self):
        self.assertTrue(report_passed(self.report))

    def test_critical_evidence_changes_fail(self):
        edits = [
            lambda r: r["fixture"].pop("compiler"),
            lambda r: r["fixture"].__setitem__("exported_pair_numeric", 1),
            lambda r: r["fixture"].__setitem__("pair_commitment_hex", "00" * 20),
            lambda r: r["fixture"].__setitem__("exported_selector_items_hex", ["", "01"]),
            lambda r: r["fixture"].__setitem__("script_entry_data_items", 6),
            lambda r: r.__setitem__("funding_search_attempt", 0),
            lambda r: r["fixture"].__setitem__("selected_pool_variant", 63),
            lambda r: r["fixture"].__setitem__("pool_variant_attempts", 64),
            lambda r: r["fixture"].__setitem__("round_candidate_counts", [2, 2]),
            lambda r: r["fixture"].__setitem__("redeem_script_bytes", 521),
            lambda r: r["fixture"].__setitem__("hint_items", 1),
            lambda r: r["fixture"]["transactions"]["valid"].__setitem__("weight", 1),
            lambda r: r["valid_policy"].__setitem__("allowed", True),
            lambda r: r["controls"]["wrong_claim"]["consensus"].__setitem__("accepted", True),
            lambda r: r["controls"]["nonminimal_first"]["consensus"].__setitem__("reason", "wrong failure"),
            lambda r: r["controls"]["negative_zero_second"]["consensus"].__setitem__("accepted", True),
        ]
        for index, edit in enumerate(edits):
            with self.subTest(index=index):
                changed = copy.deepcopy(self.report)
                edit(changed)
                self.assertFalse(report_passed(changed))


if __name__ == "__main__":
    unittest.main()
