import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mizan.cli import full_scan_repository
from mizan.scanner import scan_repository


class SharedAnalysisTests(unittest.TestCase):
    def test_scanner_projects_shared_analysis_without_reparsing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            analysis = {
                "repository": str(root),
                "findings": [],
                "files_scanned": 0,
                "custom_rules_loaded": 0,
                "custom_rules_errors": [],
            }
            with patch("mizan.scanner.analyze_repository") as analyzer:
                result = scan_repository(root, analysis=analysis)
            analyzer.assert_not_called()
            self.assertEqual(result["repository"], str(root))

    def test_full_scan_runs_analyzer_once_and_reuses_its_result(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            analysis = {
                "repository": str(root),
                "findings": [],
                "files_scanned": 0,
                "custom_rules_loaded": 0,
                "custom_rules_errors": [],
            }
            with patch("mizan.cli.analyze_repository", return_value=analysis) as analyzer, \
                 patch("mizan.cli.scan_repository", return_value={"findings": []}) as scanner, \
                 patch("mizan.cli.detect_project", return_value={}), \
                 patch("mizan.cli.scan_git_repository", return_value={}), \
                 patch("mizan.cli.scan_ci_repository", return_value={}), \
                 patch("mizan.cli.scan_dependencies", return_value={}), \
                 patch("mizan.cli.scan_change_risk", return_value={}), \
                 patch("mizan.cli.scan_documentation_repository", return_value={}):
                result = full_scan_repository(root, jobs=1)

            analyzer.assert_called_once_with(root)
            scanner.assert_called_once_with(root, analysis=analysis)
            self.assertEqual(result["analysis"], analysis)
            self.assertEqual(result["scanners_failed"], [])


if __name__ == "__main__":
    unittest.main()
