import subprocess
import tempfile
import unittest

import mizan
from pathlib import Path

from mizan import __version__
from mizan.cli import full_scan_repository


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
            "containers",
            "iac",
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
            "containers",
            "iac",
            "dependencies",
            "change_risk",
        ):
            with self.subTest(engine=engine):
                self.assertIsInstance(result[engine], dict)

    def test_iac_engine_is_read_only(self):
        result = full_scan_repository(self.root)
        self.assertEqual(result["iac"]["mode"], "read-only")
        self.assertFalse(result["iac"]["execution_performed"])
        self.assertEqual(result["iac"]["files_scanned"], 0)

    def test_invalid_iac_marks_full_scan_incomplete(self):
        template = self.root / "infra" / "template.yaml"
        template.parent.mkdir(parents=True)
        template.write_text("Resources: [invalid", encoding="utf-8")
        result = full_scan_repository(self.root)
        self.assertIn("iac", result["scanners_failed"])
        self.assertIn("error", result["iac"])

    def test_invalid_compose_marks_full_scan_incomplete(self):
        (self.root / "compose.yaml").write_text(
            "services: [not-valid", encoding="utf-8")
        result = full_scan_repository(self.root)
        self.assertIn("containers", result["scanners_failed"])
        self.assertIn("error", result["containers"])

    def test_container_engine_is_read_only(self):
        result = full_scan_repository(self.root)
        self.assertEqual(result["containers"]["mode"], "read-only")
        self.assertFalse(result["containers"]["execution_performed"])
        self.assertEqual(result["containers"]["files_scanned"], 0)

    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            full_scan_repository(
                self.root / "does-not-exist"
            )


if __name__ == "__main__":
    unittest.main()
