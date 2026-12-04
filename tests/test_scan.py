import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from mizan.detector import (
    _read_package_lock, _read_poetry_lock, iter_locked_packages,
)
from mizan.sarif import build_sarif
from mizan.scan import main as scan_main, scan_repository
from mizan.vulnerabilities import parse_dependencies
from mizan.vulnerabilities import OsvScanError, check_vulnerabilities, parse_requirements_txt


class LockFileTests(unittest.TestCase):
    def test_reads_package_lock_v3(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "package-lock.json"
            path.write_text(json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "version": "1.0.0"},
                    "node_modules/express": {"version": "4.17.0"},
                    "node_modules/@scope/pkg": {"version": "1.0.0"},
                },
            }), encoding="utf-8")
            deps = {(d["name"], d["version"]) for d in _read_package_lock(path)}
            self.assertIn(("express", "4.17.0"), deps)
            self.assertIn(("@scope/pkg", "1.0.0"), deps)

    def test_malformed_lockfiles_are_unresolved(self):
        invalid_contents = {
            "package-lock.json": "{ invalid json",
            "Pipfile.lock": "{ invalid json",
            "poetry.lock": "[[package]\\n",
            "Cargo.lock": "[[package\\n",
            "uv.lock": "[[package\\n",
        }
        with tempfile.TemporaryDirectory() as temp:
            for name, content in invalid_contents.items():
                path = Path(temp) / name
                path.write_text(content, encoding="utf-8")
                with self.subTest(manifest=name):
                    records = list(iter_locked_packages([path]))
                    self.assertEqual(len(records), 1)
                    self.assertIsNone(records[0]["version"])
                    self.assertEqual(
                        records[0]["version_source"], "manifest-parse-error"
                    )


    def test_reads_poetry_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "poetry.lock"
            path.write_text(
                '[[package]]\nname = "requests"\nversion = "2.0.0"\n\n'
                '[[package]]\nname = "flask"\nversion = "1.0.0"\n',
                encoding="utf-8",
            )
            deps = {(d["name"], d["version"]) for d in _read_poetry_lock(path)}
            self.assertEqual(deps, {("requests", "2.0.0"), ("flask", "1.0.0")})


    def test_reads_uv_lock_registry_truth_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "uv.lock"
            path.write_text(
                'version = 1\n\n'
                '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n\n'
                '[[package]]\nname = "demo"\nversion = "1.0.0"\n'
                'source = { editable = "." }\n\n'
                '[[package]]\nname = "localpkg"\nversion = "1.0.0"\n'
                'source = { editable = "packages/localpkg" }\n',
                encoding="utf-8")
            records = list(iter_locked_packages([path]))
            deps = {(d["name"], d["version"]) for d in records}
        # Registry entries are exact locked versions. The root workspace
        # package is skipped; a local member remains unresolved.
        self.assertEqual(deps, {("requests", "2.31.0"), ("localpkg", None)})
        unresolved = [d for d in records if d["version"] is None]
        self.assertEqual(
            unresolved[0]["version_source"], "lockfile-source-unresolved"
        )


class PyprojectOptionalTests(unittest.TestCase):
    def test_reads_optional_dependencies(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pyproject.toml"
            content = """[project]
name = "demo"
dependencies = ["flask>=2.0"]

[project.optional-dependencies]
legacy = ["requests==2.0.0"]
"""
            path.write_text(content, encoding="utf-8")
            from mizan.detector import _read_pyproject_dependencies
            deps = {(d["name"], d["version"]) for d in _read_pyproject_dependencies(path)}
            self.assertIn(("requests", "2.0.0"), deps)
            self.assertIn(("flask", None), deps)

    def test_reads_poetry_dependencies(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pyproject.toml"
            path.write_text(
                "[tool.poetry.dependencies]\n"
                "python = '^3.12'\n"
                "requests = '2.0.0'\n"
                "flask = '^2.3.0'\n"
                "django = '~4.2.0'\n"
                "localpkg = { path = '../localpkg' }\n",
                encoding="utf-8",
            )
            from mizan.detector import _read_pyproject_dependencies
            deps = {(d["name"], d["version"]) for d in _read_pyproject_dependencies(path)}
            self.assertIn(("requests", "2.0.0"), deps)
            self.assertIn(("flask", None), deps)
            self.assertIn(("django", None), deps)
            self.assertIn(("localpkg", None), deps)
            self.assertNotIn("python", {d["name"] for d in _read_pyproject_dependencies(path)})


class PyprojectTests(unittest.TestCase):
    def test_reads_exact_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pyproject.toml"
            path.write_text(
                '[project]\n'
                'name = "demo"\n'
                'dependencies = ["requests==2.0.0", "flask>=2.0"]\n',
                encoding="utf-8",
            )
            from mizan.detector import _read_pyproject_dependencies
            deps = {d["name"]: d["version"] for d in _read_pyproject_dependencies(path)}
            self.assertEqual(deps.get("requests"), "2.0.0")


class RequirementsTxtTests(unittest.TestCase):
    def test_extracts_exact_pins_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "requirements.txt"
            (Path(temp) / "base.txt").write_text(
                "urllib3==1.0.0\n", encoding="utf-8"
            )
            path.write_text(
                "requests==2.0.0\n"
                "flask>=1.0.0\n"
                "# comment\n"
                "-r base.txt\n"
                "django==3.2.0  # pinned\n"
                "-e git+https://example.org/project.git#egg=editable_pkg\n"
                "git+https://example.org/vcs.git#egg=vcs_pkg\n",
                encoding="utf-8",
            )
            deps = {(d["name"], d["version"]) for d in parse_requirements_txt(path, root=temp)}
            self.assertEqual(deps, {
                ("requests", "2.0.0"), ("flask", None),
                ("django", "3.2.0"), ("urllib3", "1.0.0"),
                ("editable_pkg", None), ("vcs_pkg", None),
            })


class OsvClientTests(unittest.TestCase):
    @patch.dict(os.environ, {"MIZAN_DISABLE_OSV": "1"})
    def test_disabled_raises_scan_error(self):
        with self.assertRaises(OsvScanError):
            check_vulnerabilities("requests", "2.0.0", "PyPI")

    @patch("mizan.vulnerabilities.http.client.HTTPSConnection")
    def test_returns_vulns_on_success(self, mock_urlopen):
        os.environ.pop("MIZAN_DISABLE_OSV", None)
        resp = MagicMock()
        resp.read.return_value = json.dumps({
            "vulns": [{"id": "GHSA-xxxx", "summary": "Test"}],
        }).encode("utf-8")
        resp.status = 200
        mock_urlopen.return_value.getresponse.return_value = resp
        result = check_vulnerabilities("requests", "2.0.0", "PyPI")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], "GHSA-xxxx")


class SarifTests(unittest.TestCase):
    def test_build_sarif_high_severity_is_error(self):
        scan_result = {
            "root": "/tmp/x", "files_scanned": 1, "truncated": False,
            "dependencies_checked": 1,
            "findings": [{
                "dependency": {
                    "name": "requests", "version": "2.0.0",
                    "ecosystem": "PyPI", "manifest": "requirements.txt",
                },
                "vuln": {
                    "id": "GHSA-xxxx", "summary": "Test vuln",
                    "database_specific": {"severity": "HIGH"},
                },
            }],
        }
        sarif = json.loads(build_sarif(scan_result))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")
        self.assertTrue(sarif["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertEqual(
            sarif["runs"][0]["results"][0]["ruleId"],
            "MIZAN-PyPI-GHSA-xxxx",
        )


    def test_sarif_marks_truncated_and_unreadable_scans_incomplete(self):
        sarif = json.loads(build_sarif({
            "findings": [],
            "osv_errors": [],
            "osv_unchecked": [],
            "unresolved_dependencies": [],
            "truncated": True,
            "traversal_errors": [{"path": "restricted", "error": "PermissionError"}],
        }))
        properties = sarif["runs"][0]["properties"]
        self.assertEqual(properties["scan_state"], "incomplete")
        self.assertIn("file-limit-truncated", properties["incomplete_sources"])
        self.assertIn("filesystem-traversal-errors", properties["incomplete_sources"])
        self.assertEqual(properties["filesystem_traversal_error_count"], 1)
        invocation = sarif["runs"][0]["invocations"][0]
        self.assertFalse(invocation["executionSuccessful"])
        self.assertIn(
            "file-limit-truncated",
            invocation["toolExecutionNotifications"][0]["message"]["text"],
        )


class BackupIgnoredTests(unittest.TestCase):
    def test_ignores_mizan_backup_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text("requests==2.33.0\n")
            backup = root / ".mizan" / "backup" / "20260101"
            backup.mkdir(parents=True)
            (backup / "requirements.txt").write_text("requests==2.0.0\n")

            from mizan.detector import collect_files
            files, _ = collect_files(root)
            names = {f.name for f in files}
            self.assertIn("requirements.txt", names)
            self.assertFalse(
                any(".mizan" in str(f) for f in files),
                "Backup files must be excluded from scan"
            )


class ManifestIdentityTests(unittest.TestCase):
    def test_same_named_requirements_files_keep_distinct_relative_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "service_a" / "requirements.txt"
            second = root / "service_b" / "requirements.txt"
            first.parent.mkdir()
            second.parent.mkdir()
            first.write_text("requests==2.0.0\n", encoding="utf-8")
            second.write_text("requests==2.0.0\n", encoding="utf-8")
            dependencies = parse_dependencies([first, second])
            manifests = {item["manifest"] for item in dependencies}
            self.assertEqual(manifests, {
                "service_a/requirements.txt",
                "service_b/requirements.txt",
            })


class ScanEndToEndTests(unittest.TestCase):
    @patch.dict(os.environ, {"MIZAN_DISABLE_OSV": "1"})
    def test_empty_project_returns_zero_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            result = scan_repository(Path(temp))
            self.assertEqual(result["dependencies_checked"], 0)
            self.assertEqual(result["findings"], [])


class ScanCompletenessTests(unittest.TestCase):
    def test_truncated_scan_exits_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            result = {
                "root": temp, "files_scanned": 10, "truncated": True,
                "traversal_errors": [], "dependencies_checked": 0,
                "dependencies_declared": 0, "unresolved_dependencies": [],
                "findings": [], "osv_errors": [], "osv_unchecked": [],
                "scan_state": "incomplete", "complete": False,
                "incomplete_sources": ["file-limit-truncated"],
            }
            with patch("mizan.scan.scan_repository", return_value=result):
                self.assertEqual(scan_main([temp, "--format", "json"]), 2)

    def test_malformed_pyproject_is_reported_as_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text(
                "[project\nname = 'broken'\n", encoding="utf-8"
            )
            result = scan_repository(root)
        self.assertEqual(result["scan_state"], "incomplete")
        self.assertFalse(result["complete"])
        self.assertEqual(len(result["unresolved_dependencies"]), 1)
        self.assertEqual(
            result["unresolved_dependencies"][0]["version_source"],
            "manifest-parse-error",
        )
        self.assertEqual(result["findings"], [])

    def test_skipped_symlinks_make_scan_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            outside = Path(temp) / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "requirements.txt").write_text(
                "requests==2.0.0\\n", encoding="utf-8"
            )
            try:
                (root / "requirements-link.txt").symlink_to(
                    outside / "requirements.txt"
                )
                (root / "vendor-link").symlink_to(
                    outside, target_is_directory=True
                )
            except OSError as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")

            result = scan_repository(root)

        self.assertEqual(result["scan_state"], "incomplete")
        self.assertEqual(
            sum(item["error"] == "SymlinkSkipped" for item in result["traversal_errors"]),
            2,
        )
        self.assertEqual(result["dependencies_checked"], 0)

    def test_traversal_error_exits_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            result = {
                "root": temp, "files_scanned": 10, "truncated": False,
                "traversal_errors": [{"path": "private", "error": "PermissionError"}],
                "dependencies_checked": 0, "dependencies_declared": 0,
                "unresolved_dependencies": [], "findings": [],
                "osv_errors": [], "osv_unchecked": [],
                "scan_state": "incomplete", "complete": False,
                "incomplete_sources": ["filesystem-traversal-errors"],
            }
            with patch("mizan.scan.scan_repository", return_value=result):
                self.assertEqual(scan_main([temp, "--format", "json"]), 2)


if __name__ == "__main__":
    unittest.main()
