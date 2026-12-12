"""D6 tests for evidence-bound verified-remediation graph records."""
import unittest

from mizan.intelligence_graph import GraphEvidence, build_intelligence_graph
from mizan.integrations.repair_request import build_repair_request
from mizan.remediation_graph import (
    evidence_digest_for_finding,
    record_remediation_verification,
)


class RemediationGraphTests(unittest.TestCase):
    def _fixture(self):
        finding_id = "finding-d6-1"
        graph = build_intelligence_graph(
            {"app.py": "eval(user_input)\n"},
            evidence_records=(GraphEvidence(
                evidence_id="ev-d6-source",
                kind="static_finding",
                path="app.py",
                start_line=1,
                start_column=0,
                end_line=1,
                end_column=16,
                statement="eval(user_input)",
                claim_level="static",
                verification_status="not_runtime_verified",
                rule_id="dynamic-execution",
                finding_id=finding_id,
            ),),
        )
        digest = evidence_digest_for_finding(graph, finding_id)
        finding = {
            "schema": "mizan.finding.v1",
            "fingerprint": finding_id,
            "source": {"tool": "MIZAN", "rule_id": "dynamic-execution"},
            "location": {"file": "app.py", "line": 1},
            "message": "dynamic execution of user input",
        }
        request = build_repair_request(finding, evidence_digest=digest)
        report = {
            "schema": "mizan.repair-verification.v1",
            "request": {
                "schema": "repair-request.v1",
                "finding_id": finding_id,
                "evidence": request["evidence"],
                "evidence_digest": digest,
                "human_review_required": True,
            },
            "finding_check": {
                "original_finding_id": finding_id,
                "original_still_fires": False,
                "new_findings_count": 0,
                "custom_rules_errors": [],
            },
            "tests": {"ran": True, "passed": True, "zero_tests_detected": False},
            "verified": True,
            "patch": {"changed_files": ["app.py"]},
            "transfer": {
                "requested": False, "branch": None, "approved": False,
                "done": False, "reason": None,
            },
            "isolation_limits": ["test environment scrubbing is not a sandbox"],
            "human_review_required": True,
        }
        return graph, report

    def test_verified_report_is_attached_to_original_finding(self):
        graph, report = self._fixture()
        updated = record_remediation_verification(graph, report)
        self.assertTrue(any(
            node.kind == "remediation_verification" and node.label == "measured_pass"
            for node in updated.nodes
        ))
        self.assertTrue(any(
            edge.relation == "has_remediation_verification"
            for edge in updated.edges
        ))
        record = next(
            item for item in updated.evidence
            if item.kind == "remediation_verification_report"
        )
        self.assertEqual(record.verification_status, "measured_pass")
        self.assertFalse(updated.execution_performed)

    def test_failed_report_is_recorded_without_claiming_success(self):
        graph, report = self._fixture()
        report["finding_check"]["original_still_fires"] = True
        report["tests"]["passed"] = False
        report["verified"] = False
        updated = record_remediation_verification(graph, report)
        record = next(
            item for item in updated.evidence
            if item.kind == "remediation_verification_report"
        )
        self.assertEqual(record.verification_status, "measured_failure")
        self.assertNotEqual(
            next(node for node in updated.nodes if node.kind == "remediation_verification").label,
            "measured_pass",
        )

    def test_digest_mismatch_is_rejected(self):
        graph, report = self._fixture()
        report["request"]["evidence_digest"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "evidence_digest"):
            record_remediation_verification(graph, report)


if __name__ == "__main__":
    unittest.main()
