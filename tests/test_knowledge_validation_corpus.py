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
        self.assertEqual(
            manifest["assessment"]["upstream_identity_verification"],
            "verified_against_pinned_upstream_git_tree",
        )
        self.assertEqual(
            manifest["assessment"]["upstream_verification_artifact"],
            "upstream_verification.json",
        )
        self.assertEqual(manifest["license"]["spdx"], "Apache-2.0")
        self.assertEqual(len(manifest["files"]), 6)

        verification = json.loads(
            (CORPUS / "upstream_verification.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            verification["schema"], "mizan.upstream-provenance-verification.v1"
        )
        self.assertEqual(
            verification["source"]["repository"], "blue-yonder/postgraas_server"
        )
        self.assertEqual(verification["source"]["commit"], manifest["source_commit"])
        self.assertEqual(
            verification["source"]["tree_sha"],
            "a85a1dd79f7606becd1ad189146ed367d924b96c",
        )
        self.assertEqual(verification["source"]["tag_target_verified"], True)
        self.assertEqual(verification["source"]["commit_signature_status"], "unsigned")
        self.assertEqual(len(verification["files"]), len(manifest["files"]))

        verified_files = {
            item["vendored_path"]: item for item in verification["files"]
        }
        for record in manifest["files"]:
            path = CORPUS / record["path"]
            payload = path.read_bytes()
            header = f"blob {len(payload)}\0".encode("ascii")
            actual = hashlib.sha1(header + payload).hexdigest()
            self.assertEqual(actual, record["git_blob_sha"], record["path"])
            self.assertEqual(record["upstream_commit"], manifest["source_commit"])
            self.assertEqual(record["license_spdx"], "Apache-2.0")
            verified = verified_files[record["path"]]
            self.assertTrue(verified["match"])
            self.assertEqual(verified["upstream_path"], record["upstream_path"])
            self.assertEqual(verified["git_blob_sha"], actual)

        license_record = verification["license"]
        license_payload = (CORPUS / license_record["vendored_path"]).read_bytes()
        license_header = f"blob {len(license_payload)}\0".encode("ascii")
        self.assertEqual(
            hashlib.sha1(license_header + license_payload).hexdigest(),
            license_record["upstream_git_blob_sha"],
        )
        self.assertTrue(license_record["byte_identical"])

    def test_corpus_does_not_claim_runtime_or_exploit_validation(self):
        manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
        assessment = manifest["assessment"]
        self.assertEqual(assessment["runtime_reachability"], "not_established")
        self.assertEqual(assessment["exploitability"], "not_tested")
        self.assertEqual(assessment["independent_adjudication"], "pending")
        self.assertEqual(assessment["scoring"], "excluded_from_synthetic_precision_recall")


if __name__ == "__main__":
    unittest.main()
