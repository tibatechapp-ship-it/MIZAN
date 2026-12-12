"""Contract tests for rights-gated intelligence benchmark evaluation."""
import unittest

from mizan.intelligence_benchmark import evaluate_intelligence_benchmark


def case(case_id, expected, predicted):
    return {
        "case_id": case_id,
        "source_ref": "https://github.com/example/project",
        "commit": "a" * 40,
        "license": "MIT",
        "file": "src/app.py",
        "sha256": "b" * 64,
        "rule_id": "MZ-TEST-001",
        "language": "python",
        "expected": expected,
        "predicted": predicted,
        "reviewer": "reviewer-1",
        "rationale": "independently adjudicated fixture",
    }


def evaluate(cases, **overrides):
    args = {
        "corpus_id": "fixture-corpus",
        "corpus_revision": "2026-12-10",
        "engine_revision": "c" * 40,
        "rights_review_status": "approved",
        "labels_independently_reviewed": True,
        "cases": cases,
        "run_output_digests": ["d" * 64, "d" * 64],
    }
    args.update(overrides)
    return evaluate_intelligence_benchmark(**args)


class IntelligenceBenchmarkTests(unittest.TestCase):
    def test_confusion_metrics_include_denominators(self):
        result = evaluate([
            case("tp", True, True),
            case("fp", False, True),
            case("tn", False, False),
            case("fn", True, False),
        ])
        self.assertEqual(result["metrics"]["tp"], 1)
        self.assertEqual(result["metrics"]["fp"], 1)
        self.assertEqual(result["metrics"]["tn"], 1)
        self.assertEqual(result["metrics"]["fn"], 1)
        self.assertEqual(result["metrics"]["precision"], 0.5)
        self.assertEqual(result["metrics"]["recall"], 0.5)
        self.assertEqual(result["metrics"]["denominators"]["precision"], 2)
        self.assertTrue(result["publishable"])

    def test_zero_denominator_is_not_reported_as_zero_or_perfect(self):
        result = evaluate([case("tn", False, False)])
        self.assertIsNone(result["metrics"]["precision"])
        self.assertIsNone(result["metrics"]["recall"])
        self.assertIsNone(result["metrics"]["false_negative_rate"])

    def test_unreviewed_rights_block_publication(self):
        result = evaluate(
            [case("tp", True, True)],
            rights_review_status="not_reviewed",
        )
        self.assertFalse(result["publishable"])

    def test_nondeterministic_repeated_runs_block_publication(self):
        result = evaluate(
            [case("tp", True, True)],
            run_output_digests=["d" * 64, "e" * 64],
        )
        self.assertEqual(result["determinism"]["status"], "unstable")
        self.assertFalse(result["publishable"])

    def test_comparator_agreement_is_not_ground_truth(self):
        result = evaluate(
            [case("tp", True, True)],
            comparators=[{
                "tool": "Semgrep", "version": "1.0", "ruleset": "rules-v1",
                "corpus_revision": "2026-12-10",
                "config_digest": "f" * 64,
                "outcomes": {"tp": True},
                "output_digests": ["e" * 64, "e" * 64],
            }],
        )
        self.assertEqual(
            result["comparators"][0]["interpretation"],
            "comparator_observation_not_ground_truth",
        )
        self.assertEqual(result["comparators"][0]["metrics"]["tp"], 1)
        self.assertEqual(result["comparison_status"], "complete")
        self.assertTrue(result["comparison_publishable"])

    def test_unreviewed_labels_block_publication(self):
        result = evaluate(
            [case("tp", True, True)],
            labels_independently_reviewed=False,
        )
        self.assertFalse(result["publishable"])

    def test_comparator_must_cover_the_exact_same_case_set(self):
        with self.assertRaisesRegex(ValueError, "exactly the benchmark case IDs"):
            evaluate(
                [case("tp", True, True), case("tn", False, False)],
                comparators=[{
                    "tool": "Semgrep", "version": "1.0", "ruleset": "rules-v1",
                    "corpus_revision": "2026-12-10", "config_digest": "f" * 64,
                    "outcomes": {"tp": True},
                    "output_digests": ["e" * 64, "e" * 64],
                }],
            )

    def test_comparator_must_pin_same_corpus_and_scan_configuration(self):
        with self.assertRaisesRegex(ValueError, "corpus_revision"):
            evaluate(
                [case("tp", True, True)],
                comparators=[{
                    "tool": "Semgrep", "version": "1.0", "ruleset": "rules-v1",
                    "corpus_revision": "different-corpus",
                    "config_digest": "f" * 64,
                    "outcomes": {"tp": True},
                    "output_digests": ["e" * 64, "e" * 64],
                }],
            )
        with self.assertRaisesRegex(ValueError, "config_digest"):
            evaluate(
                [case("tp", True, True)],
                comparators=[{
                    "tool": "Semgrep", "version": "1.0", "ruleset": "rules-v1",
                    "corpus_revision": "2026-12-10",
                    "config_digest": "bad",
                    "outcomes": {"tp": True},
                    "output_digests": ["e" * 64, "e" * 64],
                }],
            )

    def test_comparator_runs_must_be_deterministic_and_pinned(self):
        with self.assertRaisesRegex(ValueError, "identical SHA-256"):
            evaluate(
                [case("tp", True, True)],
                comparators=[{
                    "tool": "Semgrep", "version": "1.0", "ruleset": "rules-v1",
                    "corpus_revision": "2026-12-10", "config_digest": "f" * 64,
                    "outcomes": {"tp": True},
                    "output_digests": ["e" * 64, "f" * 64],
                }],
            )
        with self.assertRaisesRegex(ValueError, "pinned"):
            evaluate(
                [case("tp", True, True)],
                comparators=[{
                    "tool": "Semgrep", "version": "latest", "ruleset": "rules-v1",
                    "corpus_revision": "2026-12-10", "config_digest": "f" * 64,
                    "outcomes": {"tp": True},
                    "output_digests": ["e" * 64, "e" * 64],
                }],
            )

    def test_rejects_unpinned_or_malformed_provenance(self):
        with self.assertRaises(ValueError):
            evaluate([case("tp", True, True)], engine_revision="main")
        malformed = case("tp", True, True)
        malformed["sha256"] = "not-a-digest"
        with self.assertRaises(ValueError):
            evaluate([malformed])


if __name__ == "__main__":
    unittest.main()
