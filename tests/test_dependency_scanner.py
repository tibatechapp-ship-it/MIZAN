import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mizan.dependency_scanner import MAX_MANIFEST_SIZE, scan_dependencies


def _offline_env(testcase):
    """Hermetic OSV: the RW-204 batch check resolves offline (deterministic
    offline-miss) instead of hitting the network inside unit tests."""
    old = os.environ.get("MIZAN_OFFLINE")
    os.environ["MIZAN_OFFLINE"] = "1"
    testcase.addCleanup(
        lambda: os.environ.pop("MIZAN_OFFLINE", None) if old is None
        else os.environ.__setitem__("MIZAN_OFFLINE", old)
    )


class DependencyScannerTests(unittest.TestCase):

    def setUp(self):
        _offline_env(self)

    def test_detects_requirements(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "requirements.txt").write_text(
                "requests>=2.0\nPyYAML==6.0\n",
                encoding="utf-8"
            )

            result = scan_dependencies(root)

            self.assertEqual(result["dependencies_count"], 2)

    def test_requirements_includes_and_ranges_are_not_dropped(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests>=2.0\n"
                "PyYAML==6.0\n"
                "-r base.txt\n",
                encoding="utf-8",
            )
            (root / "base.txt").write_text(
                "urllib3==2.0.0\n", encoding="utf-8"
            )
            result = scan_dependencies(root)
            self.assertEqual(result["dependencies_count"], 3)
            by_name = {item["name"]: item for item in result["dependencies"]}
            self.assertIsNone(by_name["requests"]["version"])
            self.assertEqual(
                by_name["requests"]["version_source"],
                "manifest-range-unresolved",
            )
            self.assertEqual(by_name["urllib3"]["version"], "2.0.0")
            self.assertEqual(by_name["urllib3"]["source"], "base.txt")

    def test_included_requirements_file_is_not_counted_twice(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "-r requirements-dev.txt\n", encoding="utf-8"
            )
            (root / "requirements-dev.txt").write_text(
                "pytest==8.0.0\n", encoding="utf-8"
            )
            result = scan_dependencies(root)
            pytest_records = [
                item for item in result["dependencies"]
                if item["name"] == "pytest"
            ]
            self.assertEqual(len(pytest_records), 1)
            self.assertEqual(pytest_records[0]["scope"], "dev")
            self.assertEqual(pytest_records[0]["source"], "requirements-dev.txt")

    def test_compound_pypi_constraint_is_not_misclassified_as_exact(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests==2.31.0,!=2.32.0\n", encoding="utf-8"
            )
            result = scan_dependencies(root)
            dependency = result["dependencies"][0]
            self.assertIsNone(dependency["version"])
            self.assertEqual(
                dependency["version_source"],
                "manifest-range-unresolved",
            )

    def test_git_and_path_dependencies_remain_unresolved(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                "[project]\n"
                'dependencies = ["internal-lib @ git+https://example.invalid/lib.git"]\n'
                "\n"
                "[tool.poetry.dependencies]\n"
                'local-lib = {path = "../local-lib", version = "2.0.0"}\n',
                encoding="utf-8",
            )
            result = scan_dependencies(root)
            by_name = {item["name"]: item for item in result["dependencies"]}
            self.assertIsNone(by_name["internal-lib"]["version"])
            self.assertIsNone(by_name["local-lib"]["version"])
            self.assertEqual(
                by_name["local-lib"]["version_source"],
                "manifest-source-unresolved",
            )

    def test_poetry_prerelease_pin_preserves_full_version(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                "[tool.poetry.dependencies]\n"
                'requests = "2.31.0rc1"\n',
                encoding="utf-8",
            )
            result = scan_dependencies(root)
            dependency = result["dependencies"][0]
            self.assertEqual(dependency["version"], "2.31.0rc1")
            self.assertEqual(dependency["version_source"], "manifest-pin")


    def test_detects_package_json(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "package.json").write_text(
                json.dumps({
                    "dependencies": {"react": "^18.0.0"}
                }),
                encoding="utf-8"
            )

            result = scan_dependencies(root)

            self.assertEqual(result["dependencies_count"], 1)

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / "package.json").write_text(
                "{invalid json",
                encoding="utf-8"
            )

            result = scan_dependencies(root)

            self.assertEqual(result["findings_count"], 1)

    def test_read_only_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            result = scan_dependencies(temp)

            self.assertEqual(result["mode"], "read-only")
            self.assertFalse(result["execution_performed"])

    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            scan_dependencies("/invalid/mizan/path")


class PyprojectSectionCoverageTests(unittest.TestCase):
    """E-03 (2026-11-17 review): the pyproject.toml parser previously read
    ONLY ``project.dependencies``, silently skipping PEP 621 extras, PEP
    735 dependency groups and both Poetry forms — a coverage gap that
    made a vulnerable optional dependency invisible to the OSV check.
    Each documented section now has a deterministic parse + scope rule,
    and each rule below is the regression test for it."""

    def setUp(self):
        _offline_env(self)

    def _write(self, root, content):
        root = Path(root)
        (root / "pyproject.toml").write_text(content, encoding="utf-8")
        return scan_dependencies(root)

    def test_pep621_optional_dependencies_are_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._write(temp, (
                "[project]\n"
                'name = "demo"\n'
                'dependencies = ["requests>=2.0"]\n'
                "\n"
                "[project.optional-dependencies]\n"
                'socks = ["urllib3[socks]>=1.26"]\n'
            ))
            self.assertEqual(result["dependencies_count"], 2)
            socks = [d for d in result["dependencies"]
                     if d.get("section") == "project.optional-dependencies.socks"]
            self.assertEqual(len(socks), 1)
            self.assertEqual(socks[0]["name"], "urllib3")
            self.assertEqual(socks[0]["scope"], "runtime")

    def test_pep735_dependency_groups_are_scanned_as_dev(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._write(temp, (
                "[project]\n"
                'name = "demo"\n'
                "\n"
                "[dependency-groups]\n"
                'test = ["mypy>=1.0"]\n'
            ))
            self.assertEqual(result["dependencies_count"], 1)
            self.assertEqual(result["dependencies"][0]["name"], "mypy")
            self.assertEqual(result["dependencies"][0]["scope"], "dev")

    def test_poetry_classic_dependencies_are_scanned(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._write(temp, (
                "[tool.poetry.dependencies]\n"
                'python = "^3.10"\n'
                'requests = "2.28.0"\n'
                "\n"
                "[tool.poetry.dev-dependencies]\n"
                'black = "23.1.0"\n'
            ))
            self.assertEqual(result["dependencies_count"], 2)
            names = {d["name"]: d for d in result["dependencies"]}
            self.assertNotIn("python", names,
                             "language constraint is not a package")
            self.assertEqual(names["requests"]["scope"], "runtime")
            self.assertEqual(names["black"]["scope"], "dev")

    def test_poetry_table_constraint_folds_extras_into_name(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._write(temp, (
                "[tool.poetry.dependencies]\n"
                'requests = {version = "2.28.0", extras = ["socks"]}\n'
            ))
            dep = result["dependencies"][0]
            self.assertEqual(dep["name"], "requests[socks]")
            self.assertEqual(dep["constraint"], "2.28.0")

    def test_poetry_group_form_dev_and_runtime_scopes(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._write(temp, (
                "[tool.poetry.group.test.dependencies]\n"
                'pytest = ">=7"\n'
                "\n"
                "[tool.poetry.group.deploy.dependencies]\n"
                'ansible = "8.0"\n'
            ))
            names = {d["name"]: d for d in result["dependencies"]}
            self.assertEqual(names["pytest"]["scope"], "dev")
            self.assertEqual(names["ansible"]["scope"], "runtime")

    def test_broken_pyproject_is_a_loud_finding_not_a_clean_empty(self):
        """E-03: a parse failure must surface as invalid-dependency-manifest
        — never silently degrade to a clean zero-dependency report."""
        with tempfile.TemporaryDirectory() as temp:
            result = self._write(temp, "[project]\ndependencies = [unclosed\n")
            self.assertEqual(result["dependencies_count"], 0)
            rules = [f["rule"] for f in result.get("findings", [])]
            self.assertIn("invalid-dependency-manifest", rules)

    def test_pyproject_without_any_dependency_section_is_valid_zero(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._write(temp, (
                "[project]\n"
                'name = "demo"\n'
            ))
            self.assertEqual(result["dependencies_count"], 0)
            self.assertEqual(result.get("findings", []), [])


if __name__ == "__main__":
    unittest.main()



class UvLockfileCoverageTests(unittest.TestCase):
    """uv.lock registry entries are OSV-queryable; non-registry sources
    stay visible but are never misrepresented as PyPI releases.

    Regression contract: unsupported origins remain unresolved, not clean.
    """

    def setUp(self):
        _offline_env(self)

    def test_uv_registry_packages_are_scanned_as_exact_lockfile_versions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "uv.lock").write_text(
                'version = 1\n'
                '[[package]]\n'
                'name = "requests"\n'
                'version = "2.32.4"\n'
                'source = { registry = "https://pypi.org/simple" }\n',
                encoding="utf-8",
            )
            inventory = scan_dependencies(root)
            self.assertEqual(inventory["lockfiles"], ["uv.lock"])
            self.assertEqual(inventory["dependencies_count"], 1)
            dep = inventory["dependencies"][0]
            self.assertEqual(dep["name"], "requests")
            self.assertEqual(dep["version"], "2.32.4")
            self.assertEqual(dep["version_source"], "lockfile")
            self.assertEqual(dep["ecosystem"], "PyPI")
            self.assertEqual(dep["scope"], "lockfile")
            self.assertEqual(inventory["unresolved_count"], 0)

    def test_uv_non_registry_sources_are_visible_but_not_osv_queried(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "uv.lock").write_text(
                'version = 1\n'
                '[[package]]\n'
                'name = "internal-lib"\n'
                'version = "1.4.0"\n'
                'source = { git = "https://example.invalid/internal-lib", '
                'rev = "0123456789abcdef" }\n',
                encoding="utf-8",
            )
            result = scan_dependencies(root)
            self.assertEqual(result["dependencies_count"], 1)
            dep = result["dependencies"][0]
            self.assertIsNone(dep["version"])
            self.assertEqual(dep["source_kind"], "git")
            self.assertEqual(result["unresolved_count"], 1)
            self.assertEqual(result["osv_unchecked"], [])

    def test_invalid_uv_lock_is_reported_not_treated_as_empty(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "uv.lock").write_text(
                'version = 1\n[[package]\nname = "broken"\n',
                encoding="utf-8",
            )
            result = scan_dependencies(root)
            self.assertEqual(result["dependencies_count"], 0)
            self.assertIn(
                "invalid-dependency-manifest",
                [finding["rule"] for finding in result["findings"]],
            )


class DependencyInventoryCompletenessTests(unittest.TestCase):

    def setUp(self):
        _offline_env(self)

    def test_malformed_manifest_is_incomplete_not_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text("{ invalid json", encoding="utf-8")
            result = scan_dependencies(root)
        self.assertEqual(result["scan_state"], "incomplete")
        self.assertFalse(result["complete"])
        self.assertIn("manifest-parse-error", result["incomplete_sources"])
        self.assertTrue(any(
            finding["rule"] == "invalid-dependency-manifest"
            for finding in result["findings"]
        ))

    def test_oversized_manifest_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text(
                " " * (MAX_MANIFEST_SIZE + 1), encoding="utf-8"
            )
            result = scan_dependencies(root)
        self.assertEqual(result["scan_state"], "incomplete")
        self.assertIn("manifest-size-limit", result["incomplete_sources"])

    def test_skipped_symlinked_dependency_paths_are_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            outside = Path(temp) / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "package.json").write_text(
                '{"dependencies":{"requests":"2.0.0"}}', encoding="utf-8"
            )
            try:
                (root / "package-link.json").symlink_to(outside / "package.json")
                (root / "vendor-link").symlink_to(
                    outside, target_is_directory=True
                )
            except OSError as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            result = scan_dependencies(root)

        self.assertEqual(result["scan_state"], "incomplete")
        self.assertEqual(
            sum(error["error"] == "SymlinkSkipped"
                for error in result["traversal_errors"]),
            2,
        )
        self.assertEqual(result["dependencies_count"], 0)


