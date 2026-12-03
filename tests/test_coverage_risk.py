"""Independent tests for conservative coverage and risk measurements."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mizan.maged import REQUIRED_SECTIONS, run_maged_scan

from mizan.coverage_risk import (
    assess_finding_risk,
    build_coverage_metrics,
    source_inventory_counts,
)


class CoverageMetricsTests(unittest.TestCase):
    def test_scanner_denominator_counts_only_completed_required_sections(self):
        metrics = build_coverage_metrics(
            ["code", "dependencies", "iac"],
            [
                {"name": "code", "status": "completed"},
                {"name": "dependencies", "status": "incomplete"},
                {"name": "iac", "status": "missing"},
            ],
        )
        self.assertEqual(metrics["scanner_sections"]["status"], "partial")
        self.assertEqual(metrics["scanner_sections"]["numerator"], 1)
        self.assertEqual(metrics["scanner_sections"]["denominator"], 3)

    def test_missing_file_language_and_rule_denominators_are_unknown(self):
        metrics = build_coverage_metrics(["code"], [
            {"name": "code", "status": "completed"},
        ])
        for dimension in ("files", "languages", "rules"):
            self.assertEqual(metrics[dimension]["status"], "unknown")
            self.assertIsNone(metrics[dimension]["numerator"])
            self.assertIsNone(metrics[dimension]["denominator"])

    def test_zero_eligible_rules_are_not_reported_as_perfect_coverage(self):
        metrics = build_coverage_metrics(
            ["code"], [{"name": "code", "status": "completed"}],
            rule_counts={"eligible": 0, "analyzed": 0},
        )
        self.assertEqual(metrics["rules"]["status"], "not_applicable")
        self.assertNotEqual(metrics["rules"]["status"], "complete")

    def test_invalid_counts_are_rejected(self):
        with self.assertRaises(ValueError):
            build_coverage_metrics(
                ["code"], [{"name": "code", "status": "completed"}],
                file_counts={"eligible": 2, "analyzed": 3},
            )

    def test_missing_denominator_never_becomes_zero(self):
        metrics = build_coverage_metrics(
            ["code"], [{"name": "code", "status": "completed"}],
            language_counts={"analyzed": 0},
        )
        self.assertEqual(metrics["languages"]["status"], "unknown")
        self.assertIsNone(metrics["languages"]["denominator"])


    def test_analyzer_inventory_produces_file_and_language_denominators(self):
        files, languages = source_inventory_counts({
            "source_inventory": {
                "eligible_files": 3,
                "analyzed_files": 2,
                "languages": {
                    "python": {"eligible_files": 2, "analyzed_files": 1},
                    "javascript": {"eligible_files": 1, "analyzed_files": 1},
                },
            },
        })
        metrics = build_coverage_metrics(
            ["code"], [{"name": "code", "status": "completed"}],
            file_counts=files, language_counts=languages,
        )
        self.assertEqual(metrics["files"]["numerator"], 2)
        self.assertEqual(metrics["files"]["denominator"], 3)
        self.assertEqual(metrics["files"]["status"], "partial")
        self.assertEqual(metrics["languages"]["numerator"], 1)
        self.assertEqual(metrics["languages"]["denominator"], 2)

    def test_incomplete_collection_invalidates_source_denominators(self):
        files, languages = source_inventory_counts({
            "source_inventory": {
                "eligible_files": 3, "analyzed_files": 3,
                "languages": {"python": {"eligible_files": 3, "analyzed_files": 3}},
            },
        }, collection_complete=False)
        self.assertIsNone(files)
        self.assertIsNone(languages)

    def test_missing_or_malformed_source_inventory_stays_unknown(self):
        self.assertEqual(source_inventory_counts({}), (None, None))
        self.assertEqual(source_inventory_counts({
            "source_inventory": {
                "eligible_files": 1, "analyzed_files": 2, "languages": {},
            },
        }), (None, None))


    def test_source_inventory_cross_totals_must_reconcile(self):
        files, languages = source_inventory_counts({
            "source_inventory": {
                "eligible_files": 4,
                "analyzed_files": 4,
                "languages": {
                    "python": {"eligible_files": 3, "analyzed_files": 3},
                },
            },
        })
        self.assertIsNone(files)
        self.assertIsNone(languages)


class FindingRiskTests(unittest.TestCase):
    def test_severity_does_not_become_a_composite_risk_score(self):
        result = assess_finding_risk({"severity": "high", "occurrences": []})
        self.assertEqual(result["dimensions"]["severity"]["value"], "high")
        self.assertIsNone(result["score"])
        self.assertEqual(result["priority"]["value"], "not_assessed")
        self.assertIn("confidence", result["missing_dimensions"])
        self.assertIn("reachability", result["missing_dimensions"])
        self.assertIn("impact", result["missing_dimensions"])

    def test_static_flow_is_not_upgraded_to_runtime_reachability(self):
        result = assess_finding_risk({
            "severity": "critical",
            "occurrences": [{"flow_evidence": {"analysis_scope": "single-file-static"}}],
        })
        self.assertEqual(result["dimensions"]["reachability"]["value"], "static-candidate")
        self.assertEqual(result["dimensions"]["reachability"]["state"], "static-only")
        self.assertIsNone(result["score"])
        self.assertNotIn("reachability", result["missing_dimensions"])

    def test_unknown_severity_stays_unknown(self):
        result = assess_finding_risk({"severity": None, "occurrences": []})
        self.assertEqual(result["dimensions"]["severity"]["value"], "unknown")

    def test_maged_publishes_unknown_dimensions_and_schema_valid_risk(self):
        report = {
            "version": "test-version",
            "execution": {},
            "scanners_failed": [],
        }
        for name in REQUIRED_SECTIONS:
            report[name] = {
                "engine": f"engine-{name}",
                "findings_count": 0,
                "findings": [],
                "mode": "read-only",
                "execution_performed": False,
            }
        report["analysis"]["findings"] = [{
            "rule": "test-rule",
            "severity": "high",
            "file": "src/app.py",
            "line": 3,
            "message": "Test finding.",
        }]
        report["analysis"]["findings_count"] = 1
        report["analysis"]["source_inventory"] = {
            "eligible_files": 2,
            "analyzed_files": 2,
            "languages": {
                "python": {"eligible_files": 1, "analyzed_files": 1},
                "javascript": {"eligible_files": 1, "analyzed_files": 1},
            },
        }
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "src").mkdir()
            (Path(temp) / "src" / "app.py").write_text("a" + chr(10) + "b" + chr(10) + "c" + chr(10), encoding="utf-8")
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)

        self.assertEqual(result["coverage"]["metrics"]["scanner_sections"]["status"], "complete")
        self.assertEqual(result["coverage"]["metrics"]["files"]["status"], "complete")
        self.assertEqual(result["coverage"]["metrics"]["files"]["denominator"], 2)
        self.assertEqual(result["coverage"]["metrics"]["languages"]["status"], "complete")
        self.assertEqual(result["coverage"]["metrics"]["languages"]["denominator"], 2)
        self.assertEqual(result["coverage"]["metrics"]["rules"]["status"], "unknown")
        risk = result["findings"][0]["risk_assessment"]
        self.assertEqual(risk["dimensions"]["severity"]["value"], "high")
        self.assertIsNone(risk["score"])
        self.assertEqual(risk["assessment_state"], "not_assessed")
        self.assertEqual(result["summary"]["risk_assessments_not_assessed"], 1)

        schema_path = Path(__file__).resolve().parents[1] / "docs" / "schemas" / "maged.v1.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        import jsonschema
        jsonschema.validate(result, schema)


    def test_source_read_error_forces_incomplete_and_partial_file_coverage(self):
        report = {
            "version": "test-version",
            "execution": {},
            "scanners_failed": [],
        }
        for name in REQUIRED_SECTIONS:
            report[name] = {
                "engine": f"engine-{name}",
                "findings_count": 0,
                "findings": [],
                "mode": "read-only",
                "execution_performed": False,
            }
        report["analysis"]["findings"] = [{
            "rule": "file-read-error",
            "severity": "warning",
            "file": "src/unreadable.py",
            "line": 0,
            "message": "Unable to read source file.",
        }]
        report["analysis"]["findings_count"] = 1
        report["analysis"]["source_inventory"] = {
            "eligible_files": 1,
            "analyzed_files": 0,
            "languages": {"python": {"eligible_files": 1, "analyzed_files": 0}},
        }
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)

        self.assertEqual(result["scan_state"], "incomplete")
        self.assertIn("source-read-errors", result["coverage"]["incomplete_sources"])
        self.assertEqual(result["coverage"]["metrics"]["files"]["status"], "partial")


if __name__ == "__main__":
    unittest.main()
