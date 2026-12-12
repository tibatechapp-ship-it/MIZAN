"""Tests for the read-only project-intel CLI."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from mizan.cli import main


class ProjectIntelCliTests(unittest.TestCase):
    def _run(self, args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(args)
        return code, json.loads(output.getvalue())

    def test_project_intel_builds_complete_graph_without_executing_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "def account():\n"
                "    return 1\n",
                encoding="utf-8",
            )
            code, result = self._run(["project-intel", directory])
            self.assertEqual(code, 0, result)
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["schema"], "mizan.intelligence-graph.v1")
            self.assertEqual(result["source_files"], 1)
            self.assertTrue(result["graph_digest"])
            self.assertFalse(result["execution_performed"])
            self.assertEqual(result["runtime_reachability"], "not_assessed")
            self.assertEqual(result["exploitability"], "not_assessed")
            self.assertTrue(any(
                node["kind"] == "symbol" and node["label"] == "account"
                for node in result["nodes"]
            ))

    def test_project_intel_keeps_unresolved_framework_calls_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "@app.get('/account')\n"
                "def account():\n"
                "    return 1\n",
                encoding="utf-8",
            )
            code, result = self._run(["project-intel", directory])
            self.assertEqual(code, 2, result)
            self.assertEqual(result["status"], "partial")
            self.assertTrue(any(
                node["kind"] == "api_endpoint" for node in result["nodes"]
            ))
            self.assertIn(
                "call_boundary_unresolved",
                {item["code"] for item in result["diagnostics"]},
            )

    def test_project_intel_reports_file_size_limit_as_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "large.py").write_text("x = '" + ("a" * 100) + "'\n", encoding="utf-8")
            code, result = self._run([
                "project-intel", directory, "--max-file-bytes", "10",
            ])
            self.assertEqual(code, 2)
            self.assertEqual(result["status"], "partial")
            self.assertIn(
                "source_file_size_limit",
                {item["code"] for item in result["collection"]["diagnostics"]},
            )
            self.assertEqual(result["source_files"], 0)

    def test_project_intel_rejects_non_positive_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(SystemExit) as raised:
                main(["project-intel", directory, "--max-files", "0"])
            self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
