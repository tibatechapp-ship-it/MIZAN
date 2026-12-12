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


def corpus_manifest(cases):
    first = cases[0]
    return {
        "schema": "mizan.benchmark-corpus.v1",
        "corpus_id": "fixture-corpus",
        "revision": "2026-12-10",
        "sources": [{
            "source_id": "fixture-source",
            "source_url": first["source_ref"],
            "repository": "example/project",
            "commit": first["commit"],
            "retrieved_at": "2026-12-12T00:00:00Z",
            "license": {
                "identifier": first["license"],
                "redistribution": "allowed",
                "review_status": "approved",
                "reviewer": "rights-reviewer",
                "review_ref": "rights:fixture-source",
                "reviewed_at": "2026-12-12T00:00:00Z",
            },
            "samples": [{
                "sample_id": item["case_id"],
                "path": item["file"],
                "sha256": item["sha256"],
                "language": item["language"],
                "sample_type": "positive" if item["expected"] else "negative",
                "adjudication": {
                    "status": "reviewed",
                    "expected": item["expected"],
                    "reviewer": item["reviewer"],
                    "rationale": item["rationale"],
                    "review_ref": "adjudication:" + item["case_id"],
                    "reviewed_at": "2026-12-12T00:00:00Z",
                },
            } for item in cases],
        }],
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
        "corpus_manifest": corpus_manifest(cases),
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

    def test_missing_corpus_manifest_blocks_publication(self):
        result = evaluate([case("tp", True, True)], corpus_manifest=None)
        self.assertFalse(result["corpus_manifest_valid"])
        self.assertFalse(result["publishable"])

    def test_corpus_manifest_must_bind_exact_case_digest(self):
        item = case("tp", True, True)
        manifest = corpus_manifest([item])
        manifest["sources"][0]["samples"][0]["sha256"] = "e" * 64
        result = evaluate([item], corpus_manifest=manifest)
        self.assertFalse(result["corpus_manifest_valid"])
        self.assertFalse(result["publishable"])

    def test_corpus_manifest_must_match_corpus_identity(self):
        item = case("tp", True, True)
        manifest = corpus_manifest([item])
        manifest["revision"] = "different-revision"
        result = evaluate([item], corpus_manifest=manifest)
        self.assertFalse(result["corpus_manifest_valid"])
        self.assertFalse(result["publishable"])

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
