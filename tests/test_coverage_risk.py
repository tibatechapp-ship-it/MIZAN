"""Independent tests for conservative coverage and risk measurements."""
import unittest

from mizan.coverage_risk import assess_finding_risk, build_coverage_metrics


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


if __name__ == "__main__":
    unittest.main()
