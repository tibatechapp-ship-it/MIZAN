import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mizan.fix import (
    FixPlan,
    _apply_to_requirements_txt,
    _min_fixed_for_vuln,
    _parse_version,
    apply_fixes,
    detect_test_command,
    plan_fixes,
    run_tests,
)


def _vuln(vid, fixed):
    """Build a minimal OSV record with a single range."""
    return {
        "id": vid,
        "affected": [{
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": fixed}],
            }]
        }],
    }


class VersionTests(unittest.TestCase):
    def test_parse_and_compare(self):
        self.assertLess(_parse_version("2.0.0"), _parse_version("2.32.5"))
        self.assertLess(_parse_version("2.9.0"), _parse_version("2.10.0"))


class MinFixedTests(unittest.TestCase):
    def test_single_vuln(self):
        self.assertEqual(_min_fixed_for_vuln(_vuln("X", "2.32.4")), "2.32.4")

    def test_no_fix(self):
        self.assertIsNone(_min_fixed_for_vuln({"id": "X", "affected": []}))

    def test_fixed_version_requires_matching_package_and_ecosystem(self):
        vuln = {
            "id": "X",
            "affected": [
                {
                    "package": {"name": "other-package", "ecosystem": "PyPI"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "99.0.0"}]}],
                },
                {
                    "package": {"name": "requests", "ecosystem": "npm"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "88.0.0"}]}],
                },
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.5"}]}],
                },
            ],
        }
        self.assertEqual(
            _min_fixed_for_vuln(vuln, package="requests", ecosystem="PyPI"),
            "2.32.5",
        )

    def test_does_not_borrow_fixed_version_from_another_package(self):
        vuln = {
            "id": "X",
            "affected": [{
                "package": {"name": "other-package", "ecosystem": "PyPI"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "99.0.0"}]}],
            }],
        }
        self.assertIsNone(
            _min_fixed_for_vuln(vuln, package="requests", ecosystem="PyPI")
        )


class PlanTests(unittest.TestCase):
    def test_picks_max_of_minimums(self):
        scan_result = {
            "findings": [
                {"dependency": {"name": "requests", "version": "2.0.0",
                                 "ecosystem": "PyPI", "manifest": "requirements.txt"},
                 "vuln": _vuln("A", "2.20.0")},
                {"dependency": {"name": "requests", "version": "2.0.0",
                                 "ecosystem": "PyPI", "manifest": "requirements.txt"},
                 "vuln": _vuln("B", "2.32.4")},
                {"dependency": {"name": "requests", "version": "2.0.0",
                                 "ecosystem": "PyPI", "manifest": "requirements.txt"},
                 "vuln": _vuln("C", "2.33.0")},
            ]
        }
        plans = plan_fixes(scan_result)
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0].target_version, "2.33.0")
        self.assertEqual(sorted(plans[0].vuln_ids), ["A", "B", "C"])

    def test_unfixed_vuln_marks_no_fix(self):
        scan_result = {
            "findings": [{
                "dependency": {"name": "badpkg", "version": "1.0",
                                "ecosystem": "PyPI", "manifest": "requirements.txt"},
                "vuln": {"id": "Y", "affected": []},
            }]
        }
        plans = plan_fixes(scan_result)
        self.assertEqual(len(plans), 1)
        self.assertIsNone(plans[0].target_version)
        self.assertEqual(plans[0].reason, "no_fix_available")


class ApplyTests(unittest.TestCase):
    def test_rewrites_exact_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "requirements.txt"
            path.write_text(
                "# deps\nrequests==2.0.0\nflask==1.0.0\n",
                encoding="utf-8",
            )
            plan = FixPlan(
                manifest="requirements.txt", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.32.5", vuln_ids=["X"],
            )
            changed = _apply_to_requirements_txt(path, plan)
            self.assertTrue(changed)
            content = path.read_text(encoding="utf-8")
            self.assertIn("requests==2.32.5", content)
            self.assertIn("flask==1.0.0", content)
            self.assertIn("# deps", content)


class PyprojectFixTests(unittest.TestCase):
    def test_rewrites_pep621_pin(self):
        from mizan.fix import _apply_to_pyproject_toml
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pyproject.toml"
            path.write_text(
                '[project]\n'
                'name = "demo"\n'
                '[project.optional-dependencies]\n'
                'legacy = ["requests==2.0.0"]\n',
                encoding="utf-8",
            )
            plan = FixPlan(
                manifest="pyproject.toml", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.33.0", vuln_ids=["X"],
            )
            changed = _apply_to_pyproject_toml(path, plan)
            self.assertTrue(changed)
            content = path.read_text(encoding="utf-8")
            self.assertIn("requests==2.33.0", content)
            self.assertNotIn("requests==2.0.0", content)

    def test_rewrites_poetry_string(self):
        from mizan.fix import _apply_to_pyproject_toml
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pyproject.toml"
            path.write_text(
                '[tool.poetry.dependencies]\n'
                'requests = "2.0.0"\n',
                encoding="utf-8",
            )
            plan = FixPlan(
                manifest="pyproject.toml", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.33.0", vuln_ids=["X"],
            )
            changed = _apply_to_pyproject_toml(path, plan)
            self.assertTrue(changed)
            content = path.read_text(encoding="utf-8")
            self.assertIn('requests = "2.33.0"', content)


class TestRunnerTests(unittest.TestCase):
    def test_detects_unittest_when_tests_dir_present(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "tests").mkdir()
            cmd = detect_test_command(root)
            self.assertIsNotNone(cmd)
            self.assertIn("unittest", " ".join(cmd))

    def test_returns_none_for_empty_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertIsNone(detect_test_command(root))


class DetectTestCommandRobustTests(unittest.TestCase):
    def test_falls_back_to_unittest_when_pytest_missing(self):
        """When pyproject exists but pytest isn't installed, use unittest."""
        import unittest.mock as mock
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text("[project]\nname='x'\n")
            (root / "tests").mkdir()
            with mock.patch("mizan.fix._pytest_available", return_value=False):
                cmd = detect_test_command(root)
            self.assertIsNotNone(cmd)
            self.assertIn("unittest", " ".join(cmd))

    def test_uses_pytest_when_available_and_configured(self):
        import unittest.mock as mock
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text("[project]\nname='x'\n")
            (root / "conftest.py").write_text("")
            with mock.patch("mizan.fix._pytest_available", return_value=True):
                cmd = detect_test_command(root)
            self.assertIn("pytest", " ".join(cmd))


class ApplyFixesTests(unittest.TestCase):
    def test_rolls_back_on_test_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests==2.0.0\n", encoding="utf-8"
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_fake.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_fail(self):\n"
                "        self.fail('intentional')\n",
                encoding="utf-8",
            )
            plans = [FixPlan(
                manifest="requirements.txt", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.32.5", vuln_ids=["X"],
            )]
            result = apply_fixes(root, plans, validate=True, trust_tests=True)
            self.assertTrue(result.rolled_back)
            self.assertEqual(result.applied, [])
            self.assertFalse(result.tests_passed)
            content = (root / "requirements.txt").read_text(encoding="utf-8")
            self.assertIn("requests==2.0.0", content)

    def test_rolls_back_when_no_test_command_can_be_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = root / "requirements.txt"
            original = "requests==2.0.0\n"
            manifest.write_text(original, encoding="utf-8")
            plan = FixPlan(
                manifest="requirements.txt", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.32.5", vuln_ids=["X"],
            )
            result = apply_fixes(root, [plan], validate=True, trust_tests=True)
            self.assertIsNone(result.tests_passed)
            self.assertEqual(result.applied, [])
            self.assertEqual(result.rolled_back, ["requirements.txt"])
            self.assertEqual(manifest.read_text(encoding="utf-8"), original)

    def test_keeps_change_on_test_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests==2.0.0\n", encoding="utf-8"
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_ok.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            plans = [FixPlan(
                manifest="requirements.txt", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.32.5", vuln_ids=["X"],
            )]
            result = apply_fixes(root, plans, validate=True, trust_tests=True)
            self.assertFalse(result.rolled_back)
            self.assertEqual(len(result.applied), 1)
            self.assertTrue(result.tests_passed)
            content = (root / "requirements.txt").read_text(encoding="utf-8")
            self.assertIn("requests==2.32.5", content)


    def test_rollback_keeps_same_named_manifests_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "service_a" / "requirements.txt"
            second = root / "service_b" / "requirements.txt"
            first.parent.mkdir()
            second.parent.mkdir()
            first_original = "requests==2.0.0\n"
            second_original = "flask==1.0.0\n"
            first.write_text(first_original, encoding="utf-8")
            second.write_text(second_original, encoding="utf-8")
            tests = root / "tests"
            tests.mkdir()
            (tests / "test_failure.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_failure(self):\n"
                "        self.fail('intentional rollback')\n",
                encoding="utf-8",
            )
            plans = [
                FixPlan(
                    manifest="service_a/requirements.txt", package="requests",
                    ecosystem="PyPI", current_version="2.0.0",
                    target_version="2.32.5", vuln_ids=["A"],
                ),
                FixPlan(
                    manifest="service_b/requirements.txt", package="flask",
                    ecosystem="PyPI", current_version="1.0.0",
                    target_version="3.0.0", vuln_ids=["B"],
                ),
            ]
            result = apply_fixes(root, plans, validate=True, trust_tests=True)
            self.assertFalse(result.tests_passed)
            self.assertEqual(set(result.rolled_back), {
                "service_a/requirements.txt", "service_b/requirements.txt",
            })
            self.assertEqual(first.read_text(encoding="utf-8"), first_original)
            self.assertEqual(second.read_text(encoding="utf-8"), second_original)
            self.assertEqual(result.rollback_errors, [])

    def test_untrusted_repository_tests_are_not_executed_by_default(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = root / "requirements.txt"
            original = "requests==2.0.0\n"
            manifest.write_text(original, encoding="utf-8")
            plan = FixPlan(
                manifest="requirements.txt", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.32.5", vuln_ids=["X"],
            )
            with patch("mizan.fix.run_tests") as run_tests_mock:
                result = apply_fixes(root, [plan], validate=True)

            run_tests_mock.assert_not_called()
            self.assertIsNone(result.tests_passed)
            self.assertEqual(result.applied, [])
            self.assertEqual(result.rolled_back, ["requirements.txt"])
            self.assertIn("--trust-tests", result.test_output)
            self.assertEqual(manifest.read_text(encoding="utf-8"), original)

    def test_partial_write_exception_restores_manifest_and_aborts_batch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = root / "requirements.txt"
            original = "requests==2.0.0\n"
            manifest.write_text(original, encoding="utf-8")
            plan = FixPlan(
                manifest="requirements.txt", package="requests",
                ecosystem="PyPI", current_version="2.0.0",
                target_version="2.32.5", vuln_ids=["X"],
            )

            def partial_write_then_fail(root_arg, plan_arg):
                (root_arg / plan_arg.manifest).write_text(
                    "requests==9.9.9\n", encoding="utf-8"
                )
                raise OSError("simulated disk write failure")

            with patch("mizan.fix._apply_plan", side_effect=partial_write_then_fail):
                result = apply_fixes(root, [plan], validate=True)

            self.assertEqual(manifest.read_text(encoding="utf-8"), original)
            self.assertEqual(result.applied, [])
            self.assertEqual(result.rolled_back, ["requirements.txt"])
            self.assertEqual(result.rollback_errors, [])
            self.assertIsNone(result.tests_passed)
            self.assertEqual(result.skipped[0]["reason"], "apply_failed")


if __name__ == "__main__":
    unittest.main()


class BackupPathSafetyTests(unittest.TestCase):
    def _plan(self, manifest):
        return FixPlan(
            manifest=manifest, package="requests", ecosystem="PyPI",
            current_version="2.0.0", target_version="2.32.5",
            vuln_ids=["X"],
        )

    def test_backup_directory_symlinks_are_rejected(self):
        for link_name in (".mizan", ".mizan/backup"):
            with self.subTest(link=link_name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp) / "repo"
                outside = Path(temp) / "outside"
                root.mkdir()
                outside.mkdir()
                manifest = root / "requirements.txt"
                original = "requests==2.0.0\\n"
                manifest.write_text(original, encoding="utf-8")
                link = root / link_name
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(outside, target_is_directory=True)

                result = apply_fixes(
                    root, [self._plan("requirements.txt")], validate=False
                )

                self.assertEqual(manifest.read_text(encoding="utf-8"), original)
                self.assertEqual(list(outside.iterdir()), [])
                self.assertTrue(any(
                    item.get("reason") == "backup_directory_unsafe_or_unavailable"
                    for item in result.skipped
                ))

    def test_symlinked_manifest_path_is_not_modified(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            target = root / "real"
            target.mkdir(parents=True)
            (root / "alias").symlink_to(target, target_is_directory=True)
            manifest = target / "requirements.txt"
            original = "requests==2.0.0\\n"
            manifest.write_text(original, encoding="utf-8")

            result = apply_fixes(
                root, [self._plan("alias/requirements.txt")], validate=False
            )

            self.assertEqual(manifest.read_text(encoding="utf-8"), original)
            self.assertTrue(any(
                item.get("reason") == "symlinked_manifest_path"
                for item in result.skipped
            ))
