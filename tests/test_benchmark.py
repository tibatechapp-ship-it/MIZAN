"""Tests for benchmark calculations and release gate."""
import unittest
from dataclasses import replace

from mizan.benchmark import (
    BenchmarkCounts, BenchmarkRun, benchmark_digest,
    calculate_metrics, evaluate_benchmark_run,
)


class BenchmarkTests(unittest.TestCase):
    def valid_run(self):
        return BenchmarkRun(
            "a" * 40, "golden-python-v1", "b" * 40, True, True,
            {"mizan": "0.17.0-dev", "semgrep": "1.99.0"},
            BenchmarkCounts(80, 5, 100, 10),
            200, 190, 10, 2, ("dynamic-import", "metaclass"),
            2, ("c" * 64, "c" * 64), True,
            ("generated files",), ("Python-only corpus",),
        )

    def test_metrics_use_raw_counts(self):
        result = calculate_metrics(BenchmarkCounts(80, 5, 100, 10))
        self.assertAlmostEqual(result.precision, 80 / 85)
        self.assertAlmostEqual(result.recall, 80 / 90)
        self.assertAlmostEqual(result.false_positive_rate, 5 / 105)
        self.assertAlmostEqual(result.false_negative_rate, 10 / 90)
        self.assertIsNotNone(result.f1)

    def test_zero_denominators_are_null(self):
        result = calculate_metrics(BenchmarkCounts(0, 0, 10, 0))
        self.assertIsNone(result.precision)
        self.assertIsNone(result.recall)
        self.assertIsNone(result.f1)
        self.assertEqual(result.false_positive_rate, 0)

    def test_f1_is_zero_when_precision_and_recall_are_defined_as_zero(self):
        result = calculate_metrics(BenchmarkCounts(0, 5, 10, 7))
        self.assertEqual(result.precision, 0)
        self.assertEqual(result.recall, 0)
        self.assertEqual(result.f1, 0.0)

    def test_reviewed_repeated_deterministic_run_is_publishable(self):
        gate = evaluate_benchmark_run(self.valid_run())
        self.assertTrue(gate.publishable, gate.reasons)
        self.assertTrue(gate.deterministic)

    def test_rights_and_ground_truth_review_are_mandatory(self):
        run = replace(self.valid_run(), corpus_license_reviewed=False,
                      labels_independently_reviewed=False)
        reasons = evaluate_benchmark_run(run).reasons
        self.assertIn("corpus_license_not_reviewed", reasons)
        self.assertIn("ground_truth_not_independently_reviewed", reasons)

    def test_nondeterminism_blocks_publication(self):
        run = replace(self.valid_run(), output_digests=("c" * 64, "d" * 64))
        gate = evaluate_benchmark_run(run)
        self.assertFalse(gate.publishable)
        self.assertIn("determinism_not_demonstrated", gate.reasons)

    def test_file_and_unsupported_accounting_are_required(self):
        run = replace(self.valid_run(), files_assessed=180,
                      unsupported_manifest=("dynamic-import",))
        reasons = evaluate_benchmark_run(run).reasons
        self.assertIn("file_accounting_incomplete", reasons)
        self.assertIn("unsupported_constructs_not_fully_accounted", reasons)

    def test_latest_tool_version_is_not_pinned(self):
        run = replace(self.valid_run(), tool_versions={"semgrep": "latest"})
        self.assertIn("tool_versions_not_pinned", evaluate_benchmark_run(run).reasons)

    def test_report_preserves_provenance_and_repeated_run_digests(self):
        gate = evaluate_benchmark_run(self.valid_run())
        report = gate.to_dict()
        self.assertEqual(report["run_count"], 2)
        self.assertEqual(report["output_digests"], ["c" * 64, "c" * 64])
        self.assertTrue(report["corpus_license_reviewed"])
        self.assertEqual(report["unsupported_manifest"], ["dynamic-import", "metaclass"])

    def test_digest_count_must_match_run_count(self):
        run = replace(self.valid_run(), run_count=3)
        gate = evaluate_benchmark_run(run)
        self.assertFalse(gate.publishable)
        self.assertIn("determinism_not_demonstrated", gate.reasons)

    def test_digest_is_deterministic(self):
        gate = evaluate_benchmark_run(self.valid_run())
        self.assertEqual(benchmark_digest(gate), benchmark_digest(gate))


if __name__ == "__main__":
    unittest.main()
