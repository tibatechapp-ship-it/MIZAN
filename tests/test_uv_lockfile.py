"""Regression tests for uv.lock dependency coverage."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mizan.dependency_scanner import parse_lockfile, scan_dependencies  # noqa: E402


class UvLockfileTests(unittest.TestCase):
    def test_uv_lock_registry_packages_are_exact_lockfile_records(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "uv.lock"
            path.write_text(
                'version = 1\n'
                'revision = 1\n'
                'requires-python = ">=3.11"\n'
                '\n'
                '[[package]]\n'
                'name = "fastapi"\n'
                'version = "0.115.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
                '\n'
                '[[package]]\n'
                'name = "starlette"\n'
                'version = "0.40.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            records = parse_lockfile(path)

        self.assertEqual(
            records,
            [
                {
                    "name": "fastapi",
                    "version": "0.115.0",
                    "version_source": "lockfile",
                    "source": "uv.lock",
                    "ecosystem": "PyPI",
                    "scope": "lockfile",
                },
                {
                    "name": "starlette",
                    "version": "0.40.0",
                    "version_source": "lockfile",
                    "source": "uv.lock",
                    "ecosystem": "PyPI",
                    "scope": "lockfile",
                },
            ],
        )

    def test_uv_lock_records_editable_workspace_package_visible_unresolved(self):
        # Merged contract (2026-12-02): non-registry lock records stay
        # VISIBLE but unresolved (version None + source_kind) — the
        # workspace root is reclassified by resolve_lockfile_intelligence
        # and the reconciliation lock map never treats it as a release.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "uv.lock"
            path.write_text(
                'version = 1\n'
                '\n'
                '[[package]]\n'
                'name = "model-council"\n'
                'version = "20.0.0"\n'
                'source = { editable = "." }\n'
                '\n'
                '[[package]]\n'
                'name = "httpx"\n'
                'version = "0.27.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            records = parse_lockfile(path)

        by_name = {record["name"]: record for record in records}
        self.assertEqual(set(by_name), {"model-council", "httpx"})
        root_record = by_name["model-council"]
        self.assertIsNone(root_record["version"])
        self.assertEqual(root_record["version_source"],
                         "lockfile-non-registry-source")
        self.assertEqual(root_record["source_kind"], "editable")
        self.assertEqual(by_name["httpx"]["version_source"], "lockfile")
        self.assertEqual(by_name["httpx"]["version"], "0.27.0")

    def test_inventory_reconciles_manifest_ranges_from_uv_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["fastapi>=0.115"]\n',
                encoding="utf-8",
            )
            (root / "uv.lock").write_text(
                'version = 1\n'
                '\n'
                '[[package]]\n'
                'name = "fastapi"\n'
                'version = "0.115.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            with patch("mizan.dependency_scanner.check_vulnerabilities_batch") as batch:
                with patch("mizan.dependency_scanner.fetch_kev_catalog", return_value=None):
                    batch.return_value = []
                    result = scan_dependencies(root)

        self.assertEqual(result["lockfiles"], ["uv.lock"])
        self.assertEqual(result["lockfiles_scanned"], 1)
        self.assertEqual(result["dependencies_checked"], 1)
        self.assertEqual(result["unresolved_count"], 0)
        provenance = {item["source"]: item["version_source"] for item in result["dependencies"]}
        self.assertEqual(provenance["pyproject.toml"], "lockfile")
        self.assertEqual(provenance["uv.lock"], "lockfile")
        manifest = next(item for item in result["dependencies"]
                        if item["source"] == "pyproject.toml")
        self.assertEqual(manifest["resolved_from"], "uv.lock")
        self.assertEqual(result["manifest_lockfile_reconciliation"],
                         {"checked": 1, "matched": 1, "unresolved": 0})
        batch.assert_called_once()
        queried = batch.call_args.args[0]
        self.assertEqual([(item["name"], item["version"]) for item in queried],
                         [("fastapi", "0.115.0")])

    def test_manifest_range_reconciles_only_when_unique_lock_version_satisfies_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["FastAPI>=0.115,<1"]\n',
                encoding="utf-8",
            )
            (root / "uv.lock").write_text(
                'version = 1\n'
                '\n'
                '[[package]]\n'
                'name = "fastapi"\n'
                'version = "0.165.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            with patch("mizan.dependency_scanner.check_vulnerabilities_batch") as batch:
                with patch("mizan.dependency_scanner.fetch_kev_catalog", return_value=None):
                    batch.return_value = []
                    result = scan_dependencies(root)

        manifest = next(item for item in result["dependencies"]
                        if item["source"] == "pyproject.toml")
        self.assertEqual(manifest["version"], "0.165.0")
        self.assertEqual(manifest["version_source"], "lockfile")
        self.assertEqual(manifest["resolved_from"], "uv.lock")
        self.assertEqual(result["unresolved_count"], 0)
        self.assertEqual(result["dependencies_checked"], 1)
        queried = batch.call_args.args[0]
        self.assertEqual([(item["name"], item["version"]) for item in queried],
                         [("fastapi", "0.165.0")])

    def test_manifest_lock_version_outside_declared_range_stays_unresolved(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["fastapi<0.1"]\n',
                encoding="utf-8",
            )
            (root / "uv.lock").write_text(
                'version = 1\n'
                '\n'
                '[[package]]\n'
                'name = "fastapi"\n'
                'version = "0.165.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            with patch("mizan.dependency_scanner.check_vulnerabilities_batch") as batch:
                with patch("mizan.dependency_scanner.fetch_kev_catalog", return_value=None):
                    batch.return_value = []
                    result = scan_dependencies(root)

        manifest = next(item for item in result["dependencies"]
                        if item["source"] == "pyproject.toml")
        self.assertIsNone(manifest["version"])
        self.assertEqual(manifest["version_source"], "manifest-range-unresolved")
        self.assertEqual(result["unresolved_count"], 1)
        self.assertTrue(any(item["rule"] == "manifest-lockfile-conflict"
                            for item in result["findings"]))

    def test_multiple_lock_versions_are_not_guessed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["fastapi>=0.1"]\n',
                encoding="utf-8",
            )
            (root / "uv.lock").write_text(
                'version = 1\n'
                '\n'
                '[[package]]\n'
                'name = "fastapi"\n'
                'version = "0.115.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
                '\n'
                '[[package]]\n'
                'name = "fastapi"\n'
                'version = "0.165.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            with patch("mizan.dependency_scanner.check_vulnerabilities_batch") as batch:
                with patch("mizan.dependency_scanner.fetch_kev_catalog", return_value=None):
                    batch.return_value = []
                    result = scan_dependencies(root)

        manifest = next(item for item in result["dependencies"]
                        if item["source"] == "pyproject.toml")
        self.assertIsNone(manifest["version"])
        self.assertEqual(result["unresolved_count"], 1)
        self.assertTrue(any(item["rule"] == "manifest-lockfile-ambiguous"
                            for item in result["findings"]))

    def test_unsupported_constraint_syntax_is_not_reconciled(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["fastapi~=0.115"]\n',
                encoding="utf-8",
            )
            (root / "uv.lock").write_text(
                'version = 1\n'
                '\n'
                '[[package]]\n'
                'name = "fastapi"\n'
                'version = "0.115.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            with patch("mizan.dependency_scanner.check_vulnerabilities_batch") as batch:
                with patch("mizan.dependency_scanner.fetch_kev_catalog", return_value=None):
                    batch.return_value = []
                    result = scan_dependencies(root)

        manifest = next(item for item in result["dependencies"]
                        if item["source"] == "pyproject.toml")
        self.assertIsNone(manifest["version"])
        self.assertEqual(result["unresolved_count"], 1)


if __name__ == "__main__":
    unittest.main()
