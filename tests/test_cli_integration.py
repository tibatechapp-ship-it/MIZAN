import io
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

import mizan
from pathlib import Path

from mizan import __version__
from mizan.cli import _collect_incomplete_sources, full_scan_repository, main


class MasterEngineTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        subprocess.run(
            ["git", "init", "-q", str(self.root)],
            check=True
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_all_engines_are_present(self):
        result = full_scan_repository(self.root)

        expected = {
            "analysis",
            "detection",
            "scanner",
            "git",
            "ci",
            "dependencies",
            "change_risk",
        }

        self.assertTrue(expected.issubset(result.keys()))

    def test_master_version_is_consistent(self):
        result = full_scan_repository(self.root)

        self.assertEqual(result["version"], __version__)
        self.assertEqual(result["version"], mizan.__version__)

    def test_master_engine_is_read_only(self):
        result = full_scan_repository(self.root)

        self.assertEqual(result["mode"], "read-only")
        self.assertFalse(result["execution_performed"])

    def test_all_engines_report_results(self):
        result = full_scan_repository(self.root)

        for engine in (
            "analysis",
            "detection",
            "scanner",
            "git",
            "ci",
            "dependencies",
            "change_risk",
        ):
            with self.subTest(engine=engine):
                self.assertIsInstance(result[engine], dict)

    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            full_scan_repository(
                self.root / "does-not-exist"
            )


    def test_dependency_incomplete_sources_reach_master_gate(self):
        result = {
            "dependencies": {
                "scan_state": "incomplete",
                "incomplete_sources": ["manifest-parse-error"],
            }
        }
        self.assertIn(
            "manifest-parse-error",
            _collect_incomplete_sources(result),
        )

    def test_dependency_scan_cli_returns_two_for_malformed_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text("{ invalid json", encoding="utf-8")
            with patch.dict(os.environ, {"MIZAN_OFFLINE": "1"}):
                with redirect_stdout(io.StringIO()):
                    code = main(["dependency-scan", str(root)])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
