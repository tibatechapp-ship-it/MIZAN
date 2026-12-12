"""Tests for deterministic project snapshots and temporal diffs."""
import unittest

from mizan.project_snapshots import (
    compare_project_snapshots,
    create_project_snapshot,
)


def graph(status="complete", nodes=None, edges=None, sources=None):
    return {
        "schema": "mizan.intelligence-graph.v1",
        "status": status,
        "nodes": nodes or [],
        "edges": edges or [],
        "source_digests": sources or [],
        "diagnostics": [],
        "execution_performed": False,
    }


class ProjectSnapshotTests(unittest.TestCase):
    def test_snapshot_is_deterministic_and_timestamp_free(self):
        value = graph(
            nodes=[{"node_id": "n2", "kind": "file"}, {"node_id": "n1", "kind": "finding"}],
            sources=[{"path": "b.py", "sha256": "b" * 64}, {"path": "a.py", "sha256": "a" * 64}],
        )
        first = create_project_snapshot(value, engine_revision="abc")
        second = create_project_snapshot(value, engine_revision="abc")
        self.assertEqual(first, second)
        self.assertNotIn("created_at", first)
        self.assertEqual(first["runtime_reachability"], "not_assessed")

    def test_diff_reports_added_removed_and_changed_files_and_findings(self):
        before = create_project_snapshot(graph(
            nodes=[{"node_id": "old", "kind": "finding", "label": "old"}],
            sources=[{"path": "app.py", "sha256": "1" * 64}],
        ))
        after = create_project_snapshot(graph(
            nodes=[{"node_id": "new", "kind": "finding", "label": "new"}],
            sources=[{"path": "app.py", "sha256": "2" * 64}, {"path": "new.py", "sha256": "3" * 64}],
        ))
        diff = compare_project_snapshots(before, after)
        self.assertEqual(diff["finding_changes"]["added"], ["new"])
        self.assertEqual(diff["finding_changes"]["removed"], ["old"])
        self.assertEqual(diff["source_changes"]["changed"], ["app.py"])
        self.assertEqual(diff["source_changes"]["added"], ["new.py"])

    def test_diff_reports_removed_source_files(self):
        before = create_project_snapshot(graph(
            sources=[{"path": "removed.py", "sha256": "0" * 64}],
        ))
        after = create_project_snapshot(graph(sources=[]))
        diff = compare_project_snapshots(before, after)
        self.assertEqual(diff["source_changes"]["removed"], ["removed.py"])
        self.assertEqual(diff["status"], "complete")

    def test_diff_reports_changed_edge_payload(self):
        before = create_project_snapshot(graph(
            edges=[{"edge_id": "calls-1", "source": "a", "target": "b"}],
        ))
        after = create_project_snapshot(graph(
            edges=[{"edge_id": "calls-1", "source": "a", "target": "c"}],
        ))
        diff = compare_project_snapshots(before, after)
        self.assertEqual(diff["graph_changes"]["edges_changed"], ["calls-1"])
        self.assertEqual(diff["graph_changes"]["edges_added"], [])
        self.assertEqual(diff["graph_changes"]["edges_removed"], [])

    def test_duplicate_graph_identifiers_are_rejected(self):
        with self.assertRaises(ValueError):
            create_project_snapshot(graph(nodes=[
                {"node_id": "duplicate"}, {"node_id": "duplicate"},
            ]))
        with self.assertRaises(ValueError):
            create_project_snapshot(graph(edges=[
                {"edge_id": "duplicate"}, {"edge_id": "duplicate"},
            ]))

    def test_tampered_snapshot_is_rejected_before_comparison(self):
        before = create_project_snapshot(graph())
        after = create_project_snapshot(graph())
        after["status"] = "partial"
        with self.assertRaises(ValueError):
            compare_project_snapshots(before, after)

    def test_partial_input_stays_partial(self):
        before = create_project_snapshot(graph("partial"))
        after = create_project_snapshot(graph("complete"))
        self.assertEqual(compare_project_snapshots(before, after)["status"], "partial")

    def test_rejects_unsupported_graph_and_duplicate_source_paths(self):
        with self.assertRaises(ValueError):
            create_project_snapshot({"schema": "other"})
        with self.assertRaises(ValueError):
            create_project_snapshot(graph(sources=[
                {"path": "a.py", "sha256": "1"},
                {"path": "a.py", "sha256": "2"},
            ]))


if __name__ == "__main__":
    unittest.main()
