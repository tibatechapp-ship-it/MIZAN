import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mizan.code_quality import CodeQualityScanner
from mizan.semgrep_scanner import SemgrepScanner


class ScannerFailureSemanticsTests(unittest.TestCase):
    def test_missing_eslint_configuration_is_not_reported_as_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            success, results = CodeQualityScanner(temp).run_eslint()
        self.assertFalse(success)
        self.assertEqual(results, [])

    def test_missing_bandit_is_an_incomplete_scan(self):
        with patch(
            "mizan.semgrep_scanner.subprocess.run",
            side_effect=FileNotFoundError("bandit"),
        ):
            success, results = SemgrepScanner()._run_bandit()
        self.assertFalse(success)
        self.assertEqual(results, [])

    def test_missing_semgrep_is_an_incomplete_scan(self):
        with patch(
            "mizan.semgrep_scanner.subprocess.run",
            side_effect=FileNotFoundError("semgrep"),
        ):
            success, results = SemgrepScanner()._run_semgrep_tool()
        self.assertFalse(success)
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
