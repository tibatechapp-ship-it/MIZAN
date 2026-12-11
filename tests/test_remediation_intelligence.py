"""Tests for evidence-gated verified remediation ingestion."""
import unittest

from mizan.intelligence_graph import build_intelligence_graph
from mizan.remediation_intelligence import (
    associate_remediation_verification,
    ingest_remediation_verification,
)


def report():
    return {
        "schema": "mizan.repair-verification.v1",
        "request": {"finding_id": "finding-1"},
        "head_before": "a" * 40,
        "patch_provenance": "untrusted",
        "execution_surface": "container",
        "patch": {"changed_files": ["app.py"]},
        "finding_check": {
            "original_finding_id": "finding-1",
            "original_still_fires": False,
            "new_findings_count": 0,
            "new_findings": [],
        },
        "tests": {"ran": True, "passed": True},
        "checks": [
            {"what": "the original finding no longer fires", "status": "measured", "passed": True},
            {"what": "no new findings of any rule appeared", "status": "measured", "passed": True},
            {"what": "the project's test suite passes", "status": "measured", "passed": True},
        ],
        "verified": True,
        "transfer": {"requested": False, "done": False},
        "isolation_limits": ["host or container boundary is explicitly reported"],
        "human_review_required": True,
    }


class RemediationIntelligenceTests(unittest.TestCase):
    def test_ingests_measured_verification_without_runtime_claim(self):
        result = ingest_remediation_verification(report())
        self.assertTrue(result.verified)
        self.assertEqual(result.status, "patch_verified")
        self.assertEqual(result.runtime_reachability, "not_assessed")
        self.assertTrue(result.human_review_required)
        self.assertFalse(result.execution_performed)
        self.assertEqual(result.changed_files, ("app.py",))

    def test_refuses_verified_claim_when_measured_check_fails(self):
        value = report()
        value["finding_check"]["original_still_fires"] = True
        value["checks"][0]["passed"] = False
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_rejects_finding_identity_mismatch(self):
        value = report()
        value["finding_check"]["original_finding_id"] = "different"
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_rejects_path_traversal_and_missing_human_review(self):
        value = report()
        value["patch"]["changed_files"] = ["../outside.py"]
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)
        value = report()
        value["human_review_required"] = False
        with self.assertRaises(ValueError):
            ingest_remediation_verification(value)

    def test_associates_with_existing_finding_without_mutating_graph(self):
        graph = build_intelligence_graph(
            {"app.py": "value = 1\n"},
            evidence_records=[],
        )
        # Supply a graph-like object with the explicit finding node for this contract test.
        from types import SimpleNamespace
        fake_graph = SimpleNamespace(nodes=(
            SimpleNamespace(kind="finding", label="finding-1", node_id="node-finding-1"),
        ))
        before = tuple(fake_graph.nodes)
        result = associate_remediation_verification(fake_graph, report())
        self.assertEqual(result.status, "linked")
        self.assertEqual(result.finding_node_id, "node-finding-1")
        self.assertEqual(tuple(fake_graph.nodes), before)
        self.assertFalse(graph.execution_performed)

    def test_unmatched_finding_is_reported_not_fabricated(self):
        from types import SimpleNamespace
        result = associate_remediation_verification(
            SimpleNamespace(nodes=()),
            report(),
        )
        self.assertEqual(result.status, "finding_not_in_graph")
        self.assertIsNone(result.finding_node_id)


if __name__ == "__main__":
    unittest.main()
