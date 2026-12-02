"""Fail-closed validation of MIZAN scan reports consumed by the Action."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mizan.report_contract import (
    ReportContractError,
    validate_json_report,
    validate_sarif_report,
    main as validate_report_main,
)
from mizan.scan import main as scan_main


class ScanReportContractTests(unittest.TestCase):
    def test_sarif_complete_report_with_findings_is_accepted(self):
        report = {
            "version": "2.1.0",
            "runs": [{
                "properties": {
                    "scan_state": "completed",
                    "incomplete_sources": [],
                },
                "results": [{"ruleId": "MIZAN-test"}],
            }],
        }
        self.assertEqual(validate_sarif_report(report), 1)

    def test_sarif_rejects_findings_when_coverage_is_incomplete(self):
        report = {
            "version": "2.1.0",
            "runs": [{
                "properties": {
                    "scan_state": "incomplete",
                    "incomplete_sources": ["deps-unresolved"],
                },
                "results": [{"ruleId": "MIZAN-test"}],
            }],
        }
        with self.assertRaises(ReportContractError):
            validate_sarif_report(report)

    def test_sarif_rejects_missing_run_properties(self):
        report = {
            "version": "2.1.0",
            "runs": [{"results": []}],
        }
        with self.assertRaises(ReportContractError):
            validate_sarif_report(report)

    def test_json_complete_with_findings_is_accepted(self):
        report = {
            "scan_state": "complete-with-findings",
            "incomplete_sources": [],
            "findings": [{"id": "GHSA-test"}],
        }
        self.assertEqual(validate_json_report(report), 1)

    def test_json_rejects_partial_coverage_even_if_state_claims_complete(self):
        report = {
            "scan_state": "complete-with-findings",
            "incomplete_sources": ["file-collection"],
            "findings": [{"id": "GHSA-test"}],
        }
        with self.assertRaises(ReportContractError):
            validate_json_report(report)

    def test_json_rejects_incomplete_state(self):
        report = {
            "scan_state": "incomplete",
            "incomplete_sources": ["deps-unresolved"],
            "findings": [],
        }
        with self.assertRaises(ReportContractError):
            validate_json_report(report)

    def test_json_requires_all_completion_fields(self):
        with self.assertRaises(ReportContractError):
            validate_json_report({"findings": []})
        with self.assertRaises(ReportContractError):
            validate_json_report({
                "scan_state": [],
                "incomplete_sources": [],
                "findings": [],
            })

    def test_cli_rejects_missing_and_malformed_report_files(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.json"
            malformed = Path(directory) / "malformed.json"
            malformed.write_text("{not-json", encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                self.assertEqual(validate_report_main(["json", str(missing)]), 2)
                self.assertEqual(validate_report_main(["json", str(malformed)]), 2)

    def test_scan_state_is_incomplete_when_findings_and_gaps_coexist(self):
        from mizan.scan import scan_repository

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "requirements.txt").write_text(
                "requests==2.31.0\\nflask>=2\\n", encoding="utf-8"
            )
            checked = [{
                "name": "requests",
                "version": "2.31.0",
                "ecosystem": "PyPI",
                "manifest": "requirements.txt",
                "version_source": "manifest-pin",
                "vulns": [{"id": "GHSA-test"}],
            }]
            with (
                patch("mizan.scan.check_vulnerabilities_batch", return_value=checked),
                patch("mizan.scan.fetch_kev_catalog", return_value=[]),
                patch("mizan.scan.build_advisory", return_value={}),
            ):
                result = scan_repository(root)

        self.assertTrue(result["findings"])
        self.assertIn("deps-unresolved", result["incomplete_sources"])
        self.assertEqual(result["scan_state"], "incomplete")

    def test_cli_returns_incomplete_when_findings_and_gaps_coexist(self):
        result = {
            "scan_state": "incomplete",
            "incomplete_sources": ["deps-unresolved"],
            "findings": [{"id": "GHSA-test"}],
        }
        output = io.StringIO()
        with (
            patch("mizan.scan.scan_repository", return_value=result),
            contextlib.redirect_stdout(output),
        ):
            code = scan_main([".", "--format", "json"])
        self.assertEqual(code, 2)
        self.assertIn('"scan_state": "incomplete"', output.getvalue())


if __name__ == "__main__":
    unittest.main()
