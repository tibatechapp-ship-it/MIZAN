"""Tests for bounded, read-only scheduled project snapshots."""
import tempfile
import unittest
from pathlib import Path

from mizan.project_monitor import collect_python_sources
from mizan.scheduled_intelligence import build_scheduled_snapshot


class ProjectMonitorTests(unittest.TestCase):
    def test_collects_python_without_executing_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "executed.txt"
            (root / "app.py").write_text(
                f"from pathlib import Path\\nPath({str(marker)!r}).write_text('bad')\\n",
                encoding="utf-8",
            )
            sources, stats = collect_python_sources(root)
            self.assertIn("app.py", sources)
            self.assertFalse(marker.exists())
            self.assertFalse(stats["execution_performed"])

    def test_symlinked_source_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root.parent / (root.name + "-outside.py")
            outside.write_text("value = 1\\n", encoding="utf-8")
            try:
                (root / "linked.py").symlink_to(outside)
                sources, stats = collect_python_sources(root)
                self.assertNotIn("linked.py", sources)
                self.assertGreaterEqual(stats["files_skipped"], 1)
            finally:
                outside.unlink(missing_ok=True)

    def test_file_and_total_budgets_are_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text("a = 1\\n", encoding="utf-8")
            (root / "b.py").write_text("b = 2\\n", encoding="utf-8")
            sources, stats = collect_python_sources(root, max_files=1)
            self.assertEqual(len(sources), 1)
            self.assertTrue(any(item["code"] == "file_count_limit" for item in stats["diagnostics"]))
            sources2, stats2 = collect_python_sources(root, max_file_bytes=2)
            self.assertEqual(sources2, {})
            self.assertEqual(stats2["files_skipped"], 2)

    def test_scheduled_snapshot_preserves_partial_collection_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\\n    pass\\n", encoding="utf-8")
            report = build_scheduled_snapshot(
                root, engine_revision="a" * 40, max_files=1
            )
            self.assertEqual(report["schema"], "mizan.scheduled-intelligence-report.v1")
            self.assertFalse(report["execution_performed"])
            self.assertEqual(report["snapshot"]["engine_revision"], "a" * 40)
            self.assertIn(report["snapshot"]["status"], {"complete", "partial"})


if __name__ == "__main__":
    unittest.main()
