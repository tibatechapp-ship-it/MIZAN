"""Tests for scheduled snapshot provenance and temporal comparison."""
import tempfile
import unittest
from pathlib import Path

from mizan.scheduled_intelligence import (
    build_scheduled_snapshot,
    compare_scheduled_snapshots,
)


class ScheduledIntelligenceTests(unittest.TestCase):
    def test_scheduled_snapshot_has_engine_ruleset_and_config_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            report = build_scheduled_snapshot(root, engine_revision="a" * 40)
        snapshot = report["snapshot"]
        self.assertTrue(snapshot["provenance_complete"])
        self.assertEqual(len(snapshot["ruleset_digest"]), 64)
        self.assertEqual(len(snapshot["config_digest"]), 64)
        self.assertFalse(report["execution_performed"])

    def test_collection_skips_keep_scheduled_comparison_unpublishable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            before = build_scheduled_snapshot(root, engine_revision="a" * 40)
            after = build_scheduled_snapshot(root, engine_revision="b" * 40)
        after["collection"]["files_skipped"] = 1
        delta = compare_scheduled_snapshots(before, after)
        self.assertFalse(delta["collection_complete"])
        self.assertTrue(delta["provenance_complete"])

    def test_complete_legacy_baseline_is_migrated_once_to_provenance(self):
        from mizan.project_snapshots import create_project_snapshot

        graph = {
            "schema": "mizan.intelligence-graph.v1",
            "status": "complete",
            "nodes": [],
            "edges": [],
            "source_digests": [],
            "diagnostics": [],
        }
        before_snapshot = create_project_snapshot(
            graph, engine_revision="legacy-revision"
        )
        after_snapshot = create_project_snapshot(
            graph,
            engine_revision="current-revision",
            ruleset_digest="a" * 64,
            config_digest="b" * 64,
        )
        before = {
            "schema": "mizan.scheduled-intelligence-report.v1",
            "engine_revision": "legacy-revision",
            "ruleset_digest": None,
            "config_digest": None,
            "snapshot": before_snapshot,
        }
        after = {
            "schema": "mizan.scheduled-intelligence-report.v1",
            "engine_revision": "current-revision",
            "ruleset_digest": "a" * 64,
            "config_digest": "b" * 64,
            "snapshot": after_snapshot,
        }
        delta = compare_scheduled_snapshots(before, after)
        self.assertTrue(delta["baseline_migration"])
        self.assertEqual(delta["delta"]["status"], "partial")

    def test_scheduled_report_rejects_mismatched_top_level_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            report = build_scheduled_snapshot(root, engine_revision="a" * 40)
        tampered = dict(report)
        tampered["ruleset_digest"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "provenance"):
            compare_scheduled_snapshots(report, tampered)

    def test_scheduled_report_comparison_surfaces_provenance_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            before = build_scheduled_snapshot(root, engine_revision="a" * 40)
            after = build_scheduled_snapshot(root, engine_revision="b" * 40)
        delta = compare_scheduled_snapshots(before, after)
        self.assertEqual(delta["delta"]["status"], "complete")
        self.assertIn("engine_revision", delta["delta"]["provenance_changes"])
        self.assertFalse(delta["execution_performed"])


if __name__ == "__main__":
    unittest.main()
