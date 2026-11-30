import unittest

import binohash_pinning_two_round_regtest as target


class ReportValidationTests(unittest.TestCase):
    def test_rejects_incomplete_report(self):
        self.assertFalse(target.report_passed({}))

    def test_rejects_infrastructure_error(self):
        self.assertFalse(target.report_passed({"infrastructure_error": "offline"}))


if __name__ == "__main__":
    unittest.main()
