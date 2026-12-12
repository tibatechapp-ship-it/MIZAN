"""Tests for deterministic project snapshot deltas."""
import unittest

from mizan.intelligence_graph import GraphEvidence, build_intelligence_graph
from mizan.project_intelligence import SnapshotProvenance, compare_project_snapshots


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

    def test_complete_delta_requires_both_snapshot_provenance_records(self):
        graph = build_intelligence_graph({"app.py": "value = 1\n"})
        provenance = SnapshotProvenance(
            engine_revision="mizan-commit-abc123",
            ruleset_digest="a" * 64,
            config_digest="b" * 64,
        )
        delta = compare_project_snapshots(
            graph, graph,
            previous_provenance=provenance,
            current_provenance=provenance,
        )
        self.assertEqual(delta.status, "complete")
        self.assertTrue(delta.provenance_complete)
        self.assertEqual(delta.previous_provenance, provenance)

    def test_missing_snapshot_provenance_keeps_delta_partial(self):
        graph = build_intelligence_graph({"app.py": "value = 1\n"})
        delta = compare_project_snapshots(graph, graph)
        self.assertEqual(delta.status, "partial")
        self.assertFalse(delta.provenance_complete)

    def test_one_sided_or_invalid_snapshot_provenance_is_rejected(self):
        graph = build_intelligence_graph({"app.py": "value = 1\n"})
        provenance = SnapshotProvenance("rev", "a" * 64, "b" * 64)
        with self.assertRaisesRegex(ValueError, "supplied together"):
            compare_project_snapshots(
                graph, graph, previous_provenance=provenance
            )
        with self.assertRaisesRegex(ValueError, "ruleset_digest"):
            compare_project_snapshots(
                graph, graph,
                previous_provenance=SnapshotProvenance("rev", "bad", "b" * 64),
                current_provenance=provenance,
            )

    def test_rejects_non_graph_inputs(self):
        with self.assertRaises(TypeError):
            compare_project_snapshots(None, None)


if __name__ == "__main__":
    unittest.main()
