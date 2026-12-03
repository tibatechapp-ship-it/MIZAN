"""Tests for bounded dependency-to-import evidence."""
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from mizan.dependency_reachability import build_dependency_reachability


class DependencyReachabilityTests(unittest.TestCase):
    def test_distinguishes_declared_locked_and_import_referenced(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("import requests\n", encoding="utf-8")
            result = build_dependency_reachability([
                {"name": "requests", "ecosystem": "PyPI", "source": "pyproject.toml",
                 "version": None, "version_source": "manifest-range-unresolved"},
                {"name": "requests", "ecosystem": "PyPI", "source": "uv.lock",
                 "version": "2.32.0", "version_source": "lockfile"},
            ], root)
        item = result["items"][0]
        self.assertEqual(item["declaration"], "declared")
        self.assertEqual(item["lock_status"], "locked")
        self.assertEqual(item["import_status"], "import-referenced")
        self.assertFalse(result["runtime_reachability_claimed"])

    def test_import_match_is_attributed_to_exact_source_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "api.py").write_text("import requests\n", encoding="utf-8")
            (root / "worker.py").write_text("print('worker')\n", encoding="utf-8")
            (root / "nested").mkdir()
            (root / "nested" / "other.py").write_text(
                "import flask\n", encoding="utf-8"
            )
            result = build_dependency_reachability([
                {"name": "requests", "ecosystem": "PyPI",
                 "source": "requirements.txt", "version": "2.32.0",
                 "version_source": "manifest-pin"},
            ], root)
        item = result["items"][0]
        self.assertEqual(item["matched_source_files"], ["api.py"])
        self.assertEqual(item["matched_source_files_count"], 1)
        self.assertFalse(item["matched_source_files_truncated"])

    def test_literal_python_dynamic_import_is_reported_separately(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "dynamic.py").write_text(
                "import importlib\nimportlib.import_module('requests')\n",
                encoding="utf-8",
            )
            (root / "legacy.py").write_text(
                "__import__('flask')\n", encoding="utf-8"
            )
            result = build_dependency_reachability([
                {"name": "requests", "ecosystem": "PyPI",
                 "source": "requirements.txt", "version": "2.32.0",
                 "version_source": "manifest-pin"},
            ], root)
        item = result["items"][0]
        self.assertEqual(item["import_status"], "not-import-referenced")
        self.assertEqual(
            item["dynamic_import_status"],
            "literal-dynamic-import-referenced",
        )
        self.assertEqual(item["matched_dynamic_source_files"], ["dynamic.py"])
        self.assertEqual(result["counts"]["dynamic_import_referenced"], 1)

    def test_no_import_match_is_not_runtime_unreachable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
            result = build_dependency_reachability([
                {"name": "flask", "ecosystem": "PyPI", "source": "requirements.txt",
                 "version": "3.0.0", "version_source": "manifest-pin"},
            ], root)
        self.assertEqual(result["items"][0]["import_status"], "not-import-referenced")
        self.assertIn("does not prove absence at runtime", result["interpretation"])

    def test_unknown_ecosystem_and_empty_source_are_not_evaluable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            result = build_dependency_reachability([
                {"name": "pkg", "ecosystem": "UnknownEco", "source": "x.lock",
                 "version": "1", "version_source": "lockfile"},
            ], root)
        self.assertEqual(result["items"][0]["import_status"], "not-evaluable")

    def test_dependency_cap_is_visible(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("import requests\n", encoding="utf-8")
            records = [
                {"name": f"pkg-{i}", "ecosystem": "PyPI", "source": "requirements.txt",
                 "version": "1.0", "version_source": "manifest-pin"}
                for i in range(3)
            ]
            result = build_dependency_reachability(records, root, max_dependencies=2)
        self.assertEqual(len(result["items"]), 2)
        self.assertEqual(result["state"], "partial")
        self.assertTrue(result["truncated"])

    def test_secret_shaped_dependency_names_are_redacted(self):
        secret = "ghp_" + "A" * 36
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("import requests\n", encoding="utf-8")
            result = build_dependency_reachability([
                {"name": secret, "ecosystem": "PyPI", "source": "requirements.txt",
                 "version": "1.0", "version_source": "manifest-pin"},
            ], root)
        self.assertNotIn(secret, str(result))
        self.assertIn("[REDACTED-GITHUB-TOKEN]", str(result))

    def test_reference_check_cap_marks_remaining_absence_not_evaluable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("import requests\n", encoding="utf-8")
            (root / "b.py").write_text("import flask\n", encoding="utf-8")
            records = [
                {"name": "flask", "ecosystem": "PyPI",
                 "source": "requirements.txt", "version": "3.0",
                 "version_source": "manifest-pin"},
                {"name": "requests", "ecosystem": "PyPI",
                 "source": "requirements.txt", "version": "2.32",
                 "version_source": "manifest-pin"},
            ]
            with patch(
                "mizan.dependency_reachability.MAX_IMPORT_REFERENCE_CHECKS", 1
            ):
                result = build_dependency_reachability(records, root)
        self.assertTrue(result["reference_checks_truncated"])
        self.assertEqual(result["state"], "partial")
        self.assertEqual(result["reference_checks"], 1)
        self.assertIn(
            "not-evaluable",
            {item["import_status"] for item in result["items"]},
        )

    def test_rejects_invalid_limit_and_root(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                build_dependency_reachability([], temp, max_dependencies=0)
            with self.assertRaises(ValueError):
                build_dependency_reachability([], Path(temp) / "missing")


if __name__ == "__main__":
    unittest.main()
