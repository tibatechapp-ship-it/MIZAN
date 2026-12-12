"""Tests for rights- and provenance-aware benchmark corpus intake."""
import unittest
from mizan.corpus_manifest import validate_corpus_manifest

def sample(sample_id="sample-1", **overrides):
    value = {
        "sample_id": sample_id, "path": "src/example.py", "sha256": "b" * 64,
        "language": "python", "sample_type": "positive",
        "adjudication": {
            "status": "reviewed", "expected": True,
            "reviewer": "independent-reviewer",
            "rationale": "source and sink confirmed in fixture",
            "review_ref": "review:sample-1",
            "reviewed_at": "2026-12-12T00:00:00Z",
        },
    }
    value.update(overrides)
    return value

def manifest(samples=None, **source_overrides):
    source = {
        "source_id": "repo-1", "source_url": "https://github.com/example/project",
        "repository": "example/project", "commit": "a" * 40,
        "retrieved_at": "2026-12-12T00:00:00Z",
        "license": {
            "identifier": "MIT", "redistribution": "allowed",
            "review_status": "approved", "reviewer": "rights-reviewer",
            "review_ref": "rights:repo-1", "reviewed_at": "2026-12-12T00:00:00Z",
        },
        "samples": samples or [sample()],
    }
    source.update(source_overrides)
    return {"schema": "mizan.benchmark-corpus.v1", "corpus_id": "security-fixtures",
            "revision": "2026-12-12.1", "sources": [source]}

class CorpusManifestTests(unittest.TestCase):
    def test_approved_corpus_is_publication_eligible(self):
        result = validate_corpus_manifest(manifest())
        self.assertTrue(result["publication_eligible"])
        self.assertEqual(result["sample_count"], 1)
        self.assertEqual(result["publication_eligible_sample_count"], 1)

    def test_reference_only_license_blocks_publication(self):
        value = manifest()
        value["sources"][0]["license"]["redistribution"] = "reference_only"
        result = validate_corpus_manifest(value)
        self.assertFalse(result["publication_eligible"])
        self.assertEqual(result["publication_eligible_sample_count"], 0)

    def test_unreviewed_license_blocks_publication(self):
        value = manifest()
        value["sources"][0]["license"]["review_status"] = "not_reviewed"
        self.assertFalse(validate_corpus_manifest(value)["publication_eligible"])

    def test_pending_adjudication_is_counted_but_not_publishable(self):
        item = sample(adjudication={"status": "pending", "expected": None})
        result = validate_corpus_manifest(manifest([item]))
        self.assertEqual(result["reviewed_sample_count"], 0)
        self.assertFalse(result["publication_eligible"])

    def test_rejects_duplicate_sample_ids(self):
        with self.assertRaisesRegex(ValueError, "duplicate sample_id"):
            validate_corpus_manifest(manifest([sample("same"), sample("same")]))

    def test_rejects_mutable_source_revision(self):
        value = manifest()
        value["sources"][0]["commit"] = "main"
        with self.assertRaisesRegex(ValueError, "immutable SHA-1"):
            validate_corpus_manifest(value)

    def test_rejects_path_traversal(self):
        with self.assertRaisesRegex(ValueError, "safe relative POSIX path"):
            validate_corpus_manifest(manifest([sample(path="../secret.py")]))

    def test_rejects_absolute_path(self):
        with self.assertRaisesRegex(ValueError, "safe relative POSIX path"):
            validate_corpus_manifest(manifest([sample(path="/etc/passwd")]))

    def test_rejects_bad_digest(self):
        with self.assertRaisesRegex(ValueError, "64 lowercase hex"):
            validate_corpus_manifest(manifest([sample(sha256="xyz")]))

    def test_reviewed_label_requires_reviewer_and_rationale(self):
        item = sample(adjudication={
            "status": "reviewed", "expected": True, "reviewer": "",
            "rationale": "", "review_ref": "", "reviewed_at": "2026-12-12T00:00:00Z",
        })
        with self.assertRaisesRegex(ValueError, "reviewer, rationale"):
            validate_corpus_manifest(manifest([item]))

    def test_pending_label_cannot_smuggle_expected_boolean(self):
        item = sample(adjudication={"status": "pending", "expected": True})
        with self.assertRaisesRegex(ValueError, "expected=null"):
            validate_corpus_manifest(manifest([item]))

    def test_approved_license_requires_review_evidence(self):
        value = manifest()
        value["sources"][0]["license"]["review_ref"] = ""
        with self.assertRaisesRegex(ValueError, "reviewer and review_ref"):
            validate_corpus_manifest(value)

    def test_rejects_wrong_schema(self):
        value = manifest()
        value["schema"] = "mizan.other.v1"
        with self.assertRaisesRegex(ValueError, "schema must be"):
            validate_corpus_manifest(value)

    def test_rejects_non_string_commit_without_crashing(self):
        value = manifest()
        value["sources"][0]["commit"] = []
        with self.assertRaisesRegex(ValueError, "immutable SHA-1"):
            validate_corpus_manifest(value)

    def test_rejects_non_string_digest_without_crashing(self):
        with self.assertRaisesRegex(ValueError, "64 lowercase hex"):
            validate_corpus_manifest(manifest([sample(sha256=[])]))

    def test_rejects_non_https_source_url(self):
        value = manifest()
        value["sources"][0]["source_url"] = "file:///tmp/repository"
        with self.assertRaisesRegex(ValueError, "source_url and repository"):
            validate_corpus_manifest(value)

    def test_rejects_dot_only_sample_path(self):
        with self.assertRaisesRegex(ValueError, "safe relative POSIX path"):
            validate_corpus_manifest(manifest([sample(path=".")]))

    def test_schema_file_is_valid_json_and_pins_contract(self):
        import json
        from pathlib import Path
        schema_path = Path(__file__).resolve().parents[1] / "docs/security/benchmark-corpus.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(schema["properties"]["schema"]["const"], "mizan.benchmark-corpus.v1")
        self.assertEqual(schema["properties"]["sources"]["items"]["properties"]["source_url"]["pattern"], "^https://")

if __name__ == "__main__":
    unittest.main()
