import unittest
from unittest.mock import patch

import run_mizan


class RunMizanExitContractTests(unittest.TestCase):
    @patch("builtins.open")
    @patch("run_mizan.SemgrepScanner")
    @patch("run_mizan.CodeQualityScanner")
    def test_scanner_execution_failure_is_nonzero(
        self, quality_cls, semgrep_cls, mock_open
    ):
        quality_cls.return_value.run_eslint.return_value = (False, [])
        semgrep_cls.return_value.run_semgrep.return_value = (True, [])
        with self.assertRaises(SystemExit) as raised:
            run_mizan.main()
        self.assertEqual(raised.exception.code, 2)

    @patch("builtins.open")
    @patch("run_mizan.SemgrepScanner")
    @patch("run_mizan.CodeQualityScanner")
    def test_findings_are_not_reported_as_clean(
        self, quality_cls, semgrep_cls, mock_open
    ):
        quality_cls.return_value.run_eslint.return_value = (
            False, [{"errorCount": 1, "warningCount": 0, "messages": []}]
        )
        semgrep_cls.return_value.run_semgrep.return_value = (True, [])
        with self.assertRaises(SystemExit) as raised:
            run_mizan.main()
        self.assertEqual(raised.exception.code, 1)

    @patch("builtins.open")
    @patch("run_mizan.SemgrepScanner")
    @patch("run_mizan.CodeQualityScanner")
    def test_findings_plus_scanner_failure_return_incomplete(
        self, quality_cls, semgrep_cls, mock_open
    ):
        quality_cls.return_value.run_eslint.return_value = (True, [])
        semgrep_cls.return_value.run_semgrep.return_value = (
            False, [{"ruleId": "finding"}]
        )
        semgrep_cls.return_value.failures = ["Bandit"]
        with self.assertRaises(SystemExit) as raised:
            run_mizan.main()
        self.assertEqual(raised.exception.code, 2)

    @patch("builtins.open")
    @patch("run_mizan.SemgrepScanner")
    @patch("run_mizan.CodeQualityScanner")
    def test_only_completed_clean_scans_return_zero(
        self, quality_cls, semgrep_cls, mock_open
    ):
        quality_cls.return_value.run_eslint.return_value = (True, [])
        semgrep_cls.return_value.run_semgrep.return_value = (True, [])
        with self.assertRaises(SystemExit) as raised:
            run_mizan.main()
        self.assertEqual(raised.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
