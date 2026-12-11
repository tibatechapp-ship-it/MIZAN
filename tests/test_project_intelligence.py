"""Tests for deterministic project snapshot deltas."""
import unittest

from mizan.intelligence_graph import GraphEvidence, build_intelligence_graph
from mizan.project_intelligence import compare_project_snapshots


class ProjectIntelligenceTests(unittest.TestCase):
    def test_compares_file_digests_and_finding_ids(self):
        old = build_intelligence_graph(
            {"app.py": "value = 1\n"},
            evidence_records=(GraphEvidence(
                "ev-old", "finding", "app.py", 1, 0, 1, 9, "value = 1",
                "static", "not_runtime_verified", finding_id="F-OLD",
            ),),
        )
        new = build_intelligence_graph(
            {"app.py": "value = 2\n", "new.py": "pass\n"},
            evidence_records=(GraphEvidence(
                "ev-new", "finding", "app.py", 1, 0, 1, 9, "value = 2",
                "static", "not_runtime_verified", finding_id="F-NEW",
            ),),
        )
        delta = compare_project_snapshots(old, new)
        self.assertEqual(delta.changed_files, ("app.py",))
        self.assertEqual(delta.added_files, ("new.py",))
        self.assertEqual(delta.added_findings, ("F-NEW",))
        self.assertEqual(delta.removed_findings, ("F-OLD",))
        self.assertFalse(delta.risk_absence_claimed)

    def test_partial_graph_produces_partial_delta(self):
        old = build_intelligence_graph({"app.py": "x = 1\n"})
        new = build_intelligence_graph({
            "app.py": "x = 2\n",
            "web/app.ts": "const x = 2;",
        })
        delta = compare_project_snapshots(old, new)
        self.assertEqual(delta.status, "partial")

    def test_rejects_non_graph_inputs(self):
        with self.assertRaises(TypeError):
            compare_project_snapshots(None, None)


if __name__ == "__main__":
    unittest.main()
