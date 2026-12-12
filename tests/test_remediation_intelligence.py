"""Tests for ingestion of existing repair-verification reports."""
import unittest

from mizan.remediation_intelligence import ingest_remediation_verification


def report(**overrides):
    value = {
        "schema": "mizan.repair-verification.v1",
        "request": {
            "schema": "repair-request.v1",
            "finding_id": "finding-123",
            "evidence": {},
            "human_review_required": True,
        },
        "repo": "fixture",
        "head_before": "a" * 40,
        "patch_provenance": "trusted",
        "execution_surface": "host",
        "container": None,
        "worktree": {"path": "/tmp/wt", "base": "a" * 40, "created": True, "disposed": True, "isolation": "declared"},
        "patch": {"path": "patch.diff", "applied": True, "changed_files": ["app.py"], "diff_stat": "1 file changed"},
        "finding_check": {
            "original_finding_id": "finding-123",
            "original_still_fires": False,
            "before_findings_on_changed_files": 1,
            "after_findings_on_changed_files": 0,
            "new_findings_count": 0,
            "new_findings": [],
            "custom_rules_errors": [],
        },
        "tests": {"command": "python -m unittest", "ran": True, "passed": True, "returncode": 0, "cwd": "/tmp/wt", "environment": {}},
        "checks": [{"what": "tests", "status": "measured", "passed": True}],
        "verified": True,
        "transfer": {"requested": False, "branch": None, "approved": False, "done": False, "reason": None},
        "isolation_limits": ["environment-level"],
        "human_review_required": True,
    }
    value.update(overrides)
    return value


class RemediationIntelligenceTests(unittest.TestCase):
    def test_accepts_measured_verified_report_but_keeps_human_review(self):
        result = ingest_remediation_verification(report())
        self.assertEqual(result.status, "verified_static")
        self.assertTrue(result.tests_passed)
        self.assertTrue(result.human_review_required)
        self.assertFalse(result.transfer_done)
        self.assertEqual(result.changed_files, ("app.py",))

    def test_rejects_verified_claim_when_tests_failed(self):
        value = report()
        value["tests"]["passed"] = False
        value["tests"]["returncode"] = 1
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_rejects_fingerprint_mismatch(self):
        value = report()
        value["finding_check"]["original_finding_id"] = "other"
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_keeps_unverified_report_unverified(self):
        value = report()
        value["verified"] = False
        value["tests"]["ran"] = False
        value["tests"]["passed"] = False
        value["tests"]["returncode"] = None
        result = ingest_remediation_verification(value)
        self.assertEqual(result.status, "not_verified")

    def test_rejects_missing_original_finding_status(self):
        value = report()
        del value["finding_check"]["original_still_fires"]
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_rejects_non_hex_head_before(self):
        value = report()
        value["head_before"] = "z" * 40
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_rejects_unsafe_changed_file_path(self):
        value = report()
        value["patch"]["changed_files"] = ["../outside.py"]
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_rejects_report_that_drops_human_review_gate(self):
        value = report()
        value["human_review_required"] = False
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)


if __name__ == "__main__":
    unittest.main()
