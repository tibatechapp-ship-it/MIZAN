"""Safety and common-scope contract tests for paired benchmark capture."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.benchmark_paired import (
    _build_common_python_scope,
    _run_scan,
    run_paired,
    tree_digest,
)

REVISION = "a" * 40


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

    def test_common_scope_copies_only_shared_python_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, staged = Path(tmp) / "source", Path(tmp) / "staged"
            (root / "src").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / "vendor").mkdir()
            (root / "i18n").mkdir()
            (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (root / "src" / "app.js").write_text("x = 1\n", encoding="utf-8")
            (root / "tests" / "test_app.py").write_text("x = 1\n", encoding="utf-8")
            (root / "vendor" / "vendored.py").write_text("x = 1\n", encoding="utf-8")
            (root / "i18n" / "locale.py").write_text("x = 1\n", encoding="utf-8")
            included = _build_common_python_scope(root, staged)
            self.assertEqual([item["path"] for item in included], ["src/app.py"])
            self.assertEqual((staged / "src" / "app.py").read_text(), "x = 1\n")

    def test_output_inside_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "outside"):
                run_paired(root, root / "reports", REVISION)

    def test_missing_or_invalid_engine_revision_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / "target", Path(tmp) / "out"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "40-character"):
                run_paired(root, out, "pull/139/merge")

    def test_nonzero_incomplete_tool_exit_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            report.write_text("{}", encoding="utf-8")
            failed = mock.Mock(returncode=2, stdout="", stderr="scanner failed")
            with mock.patch("scripts.benchmark_paired.subprocess.run", return_value=failed):
                with self.assertRaisesRegex(RuntimeError, "incomplete"):
                    _run_scan(["scanner"], report, "test")

    def test_runner_records_common_scope_and_exact_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / "target", Path(tmp) / "out"
            (root / "src").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / ".mizan").mkdir()
            (root / ".mizan" / "rules.json").write_text(json.dumps({"version": 1, "rules": []}) + "\\n", encoding="utf-8")
            (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            (root / "tests" / "test_app.py").write_text("x = 2\n", encoding="utf-8")
            staged_paths = []

            def fake_run(command, **kwargs):
                if command[-1] == "--version":
                    version = "MIZAN 0.17.0-dev\n" if command[0] == "mizan" else "bandit 1.9.4\n"
                    return mock.Mock(returncode=0, stdout=version, stderr="")
                scan_root = Path(command[2])
                staged_paths.append(scan_root)
                assert (scan_root / ".mizan" / "rules.json").is_file()
                report_flag = "--output" if "--output" in command else "-o"
                report = Path(command[command.index(report_flag) + 1])
                report.write_text(json.dumps({"results": []}), encoding="utf-8")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch("scripts.benchmark_paired.subprocess.run", side_effect=fake_run), mock.patch("scripts.benchmark_paired._distribution_fingerprint", side_effect=[{"version": "0.17.0-dev", "source_file_count": 20, "source_sha256": "a" * 64}, {"version": "1.9.4", "source_file_count": 10, "source_sha256": "b" * 64}]):
                result = run_paired(root, out, REVISION)
            self.assertEqual(result["engine_revision"], REVISION)
            self.assertEqual(result["common_scope"]["file_count"], 1)
            self.assertEqual(result["common_scope"]["policy_inputs"][0]["path"], ".mizan/rules.json")
            self.assertEqual(result["tools"]["bandit"]["source_sha256"], "b" * 64)
            self.assertTrue(result["common_scope"]["both_tools_scanned_same_staged_tree"])
            self.assertEqual(staged_paths[0], staged_paths[1])
            self.assertTrue(result["source_inventory"]["unchanged"])
            self.assertEqual(result["interpretation"]["accuracy_metrics"], "not_assessed")
            self.assertTrue((out / "mizan-security.json").is_file())
            self.assertTrue((out / "bandit.json").is_file())
            self.assertTrue((out / "paired-run-manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
