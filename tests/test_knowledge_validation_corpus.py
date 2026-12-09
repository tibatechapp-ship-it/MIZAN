"""Integrity checks for the pinned Postgraas CVE validation fixture."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "benchmarks" / "knowledge_validation" / "postgraas_cve_2018_25088"


class PostgraasCorpusIntegrityTests(unittest.TestCase):
    def test_vendored_file_manifest_integrity(self):
        manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "mizan.knowledge-validation-corpus.v1")
        self.assertEqual(manifest["cve_id"], "CVE-2018-25088")
        self.assertEqual(manifest["source_commit"], "6789dbbd1ad71398176885dc7edf9667f236602f")
        self.assertEqual(manifest["assessment"]["upstream_identity_verification"], "not_performed_by_this_test")
        self.assertEqual(manifest["license"]["spdx"], "Apache-2.0")
        self.assertEqual(len(manifest["files"]), 6)
        self.assertTrue((CORPUS / manifest["license"]["file"]).is_file())

        for record in manifest["files"]:
            path = CORPUS / record["path"]
            payload = path.read_bytes()
            header = f"blob {len(payload)}\0".encode("ascii")
            actual = hashlib.sha1(header + payload).hexdigest()
            self.assertEqual(actual, record["git_blob_sha"], record["path"])
            self.assertEqual(record["upstream_commit"], manifest["source_commit"])
            self.assertEqual(record["license_spdx"], "Apache-2.0")

    def test_corpus_does_not_claim_runtime_or_exploit_validation(self):
        manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
        assessment = manifest["assessment"]
        self.assertEqual(assessment["runtime_reachability"], "not_established")
        self.assertEqual(assessment["exploitability"], "not_tested")
        self.assertEqual(assessment["independent_adjudication"], "pending")
        self.assertEqual(assessment["scoring"], "excluded_from_synthetic_precision_recall")


if __name__ == "__main__":
    unittest.main()
