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


def rights_manifest(cases):
    return {
        "schema": "mizan.corpus-rights-review.v1",
        "corpus_id": "fixture-corpus",
        "corpus_revision": "2026-12-10",
        "entries": [{
            key: item[key] for key in ("case_id", "source_ref", "commit", "license", "file", "sha256")
        } | {
            "decision": "approved",
            "reviewer": "rights-reviewer",
            "review_ref": "review-record:" + item["case_id"],
            "reviewed_at": "2026-12-12T00:00:00Z",
        } for item in cases],
    }


def evaluate(cases, **overrides):
    args = {
        "corpus_id": "fixture-corpus",
        "corpus_revision": "2026-12-10",
        "engine_revision": "c" * 40,
        "rights_review_status": "approved",
        "cases": cases,
        "run_output_digests": ["d" * 64, "d" * 64],
        "rights_review_manifest": rights_manifest(cases),
        "file_accounting": {"total_files": 4, "assessed_files": 3, "skipped_files": 1},
        "unsupported_constructs": 0,
        "execution_profile": {
            "command": ["mizan", "scan", "--format", "json"],
            "exclusions": ["vendor/"],
            "timeout_seconds": 120,
            "environment": {"python": "3.12", "platform": "linux"},
        },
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

    def test_execution_accounting_and_profile_are_preserved(self):
        result = evaluate([case("tp", True, True)])
        self.assertEqual(result["file_accounting"], {
            "total_files": 4, "assessed_files": 3, "skipped_files": 1,
        })
        self.assertEqual(result["unsupported_constructs"], 0)
        self.assertEqual(result["execution_profile"]["command"], ["mizan", "scan", "--format", "json"])

    def test_invalid_file_accounting_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate([case("tp", True, True)], file_accounting={
                "total_files": 4, "assessed_files": 2, "skipped_files": 1,
            })

    def test_invalid_execution_profile_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate([case("tp", True, True)], execution_profile={
                "command": [], "exclusions": [], "timeout_seconds": 0, "environment": {},
            })

    def test_unsupported_construct_count_must_be_non_negative_integer(self):
        with self.assertRaises(ValueError):
            evaluate([case("tp", True, True)], unsupported_constructs=-1)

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

    def test_approved_status_without_item_bound_manifest_blocks_publication(self):
        result = evaluate(
            [case("tp", True, True)],
            rights_review_manifest=None,
        )
        self.assertFalse(result["publishable"])

    def test_manifest_must_match_each_exact_case_digest_and_provenance(self):
        item = case("tp", True, True)
        manifest = rights_manifest([item])
        manifest["entries"][0]["sha256"] = "e" * 64
        result = evaluate([item], rights_review_manifest=manifest)
        self.assertFalse(result["publishable"])

    def test_manifest_missing_case_blocks_publication(self):
        result = evaluate(
            [case("tp", True, True), case("fp", False, True)],
            rights_review_manifest=rights_manifest([case("tp", True, True)]),
        )
        self.assertFalse(result["publishable"])

    def test_comparator_rejects_unknown_case_and_non_boolean_outcome(self):
        with self.assertRaises(ValueError):
            evaluate([case("tp", True, True)], comparators=[{
                "tool": "Semgrep", "version": "1", "ruleset": "pinned",
                "outcomes": {"not-a-case": True},
            }])
        with self.assertRaises(ValueError):
            evaluate([case("tp", True, True)], comparators=[{
                "tool": "Semgrep", "version": "1", "ruleset": "pinned",
                "outcomes": {"tp": "maybe"},
            }])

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
                "tool": "Semgrep", "version": "1.0", "ruleset": "pinned",
                "outcomes": {"tp": True},
            }],
        )
        self.assertEqual(
            result["comparators"][0]["interpretation"],
            "comparator_observation_not_ground_truth",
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
