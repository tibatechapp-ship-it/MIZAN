"""Safety and fail-closed contract tests for the paired benchmark runner."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from scripts.benchmark_paired import run_paired, tree_digest, _run_scan

class PairedBenchmarkTests(unittest.TestCase):
    def test_tree_digest_is_stable_and_ignores_git_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            (root / "app.py").write_text("print('safe')\n", encoding="utf-8")
            first = tree_digest(root)
            (root / ".git").mkdir()
            (root / ".git" / "ignored").write_text("metadata", encoding="utf-8")
            self.assertEqual(first, tree_digest(root))

    def test_output_inside_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "outside"):
                run_paired(root, root / "reports")

    def test_nonzero_incomplete_tool_exit_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            report.write_text("{}", encoding="utf-8")
            failed = mock.Mock(returncode=2, stdout="", stderr="scanner failed")
            with mock.patch("scripts.benchmark_paired.subprocess.run", return_value=failed):
                with self.assertRaisesRegex(RuntimeError, "incomplete"):
                    _run_scan(["scanner"], report, "test")

    def test_runner_records_versions_and_preserves_raw_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / "target", Path(tmp) / "out"
            root.mkdir()
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")
            def fake_run(command, **kwargs):
                if command[-1] == "--version":
                    version = "MIZAN 0.16.0\n" if command[0] == "mizan" else "bandit 1.9.4\n"
                    return mock.Mock(returncode=0, stdout=version, stderr="")
                report = Path(command[command.index("--output") + 1]) if "--output" in command else Path(command[command.index("-o") + 1])
                report.write_text(json.dumps({"results": []}), encoding="utf-8")
                return mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch("scripts.benchmark_paired.subprocess.run", side_effect=fake_run):
                result = run_paired(root, out)
            self.assertTrue(result["target_unchanged"])
            self.assertEqual(result["tools"]["bandit"]["version"], "bandit 1.9.4")
            self.assertTrue((out / "mizan-security.json").is_file())
            self.assertTrue((out / "bandit.json").is_file())
            self.assertTrue((out / "paired-run-manifest.json").is_file())
            self.assertEqual(result["interpretation"]["accuracy_metrics"], "not_assessed")

if __name__ == "__main__":
    unittest.main()
