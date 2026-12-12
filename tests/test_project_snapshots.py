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
            sources=[{"path": "b.py", "sha256": "b"}, {"path": "a.py", "sha256": "a"}],
        )
        first = create_project_snapshot(value, engine_revision="abc")
        second = create_project_snapshot(value, engine_revision="abc")
        self.assertEqual(first, second)
        self.assertNotIn("created_at", first)
        self.assertEqual(first["runtime_reachability"], "not_assessed")

    def test_diff_reports_added_removed_and_changed_files_and_findings(self):
        before = create_project_snapshot(graph(
            nodes=[{"node_id": "old", "kind": "finding", "label": "old"}],
            sources=[{"path": "app.py", "sha256": "one"}],
        ))
        after = create_project_snapshot(graph(
            nodes=[{"node_id": "new", "kind": "finding", "label": "new"}],
            sources=[{"path": "app.py", "sha256": "two"}, {"path": "new.py", "sha256": "three"}],
        ))
        diff = compare_project_snapshots(before, after)
        self.assertEqual(diff["finding_changes"]["added"], ["new"])
        self.assertEqual(diff["finding_changes"]["removed"], ["old"])
        self.assertEqual(diff["source_changes"]["changed"], ["app.py"])
        self.assertEqual(diff["source_changes"]["added"], ["new.py"])

    def test_partial_input_stays_partial(self):
        before = create_project_snapshot(graph("partial"))
        after = create_project_snapshot(graph("complete"))
        self.assertEqual(compare_project_snapshots(before, after)["status"], "partial")

    def test_snapshot_requires_complete_ruleset_and_config_provenance(self):
        value = graph(status="complete")
        snapshot = create_project_snapshot(
            value,
            engine_revision="mizan-revision",
            ruleset_digest="a" * 64,
            config_digest="b" * 64,
        )
        self.assertTrue(snapshot["provenance_complete"])
        self.assertEqual(snapshot["ruleset_digest"], "a" * 64)
        self.assertEqual(snapshot["config_digest"], "b" * 64)

    def test_missing_provenance_keeps_snapshot_diff_partial(self):
        before = create_project_snapshot(graph(status="complete"))
        after = create_project_snapshot(graph(status="complete"))
        delta = compare_project_snapshots(before, after)
        self.assertEqual(delta["status"], "partial")
        self.assertFalse(delta["provenance_complete"])

    def test_provenance_changes_are_reported(self):
        value = graph(status="complete")
        before = create_project_snapshot(
            value, engine_revision="rev-a",
            ruleset_digest="a" * 64, config_digest="b" * 64,
        )
        after = create_project_snapshot(
            value, engine_revision="rev-b",
            ruleset_digest="c" * 64, config_digest="b" * 64,
        )
        delta = compare_project_snapshots(before, after)
        self.assertEqual(delta["status"], "complete")
        self.assertIn("engine_revision", delta["provenance_changes"])
        self.assertIn("ruleset_digest", delta["provenance_changes"])
        self.assertNotIn("config_digest", delta["provenance_changes"])

    def test_tampered_snapshot_content_is_rejected(self):
        snapshot = create_project_snapshot(
            graph(status="complete"),
            engine_revision="rev",
            ruleset_digest="a" * 64,
            config_digest="b" * 64,
        )
        snapshot["nodes"].append({"node_id": "tampered", "kind": "finding"})
        with self.assertRaisesRegex(ValueError, "snapshot digest"):
            compare_project_snapshots(snapshot, snapshot)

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
