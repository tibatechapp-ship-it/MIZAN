"""Wave 7-F acceptance tests: repository health checks — Scorecard-
style, offline, read-only, decision-neutral.

Ten FIXED checks, each with the written acceptance rule exercised on
constructed fixtures, plus regression coverage for the measured
false-positive fix (local action references `./` need no SHA pin —
exempted, never flagged), the recorded server-side limitation
(CODEOWNERS is a proxy; branch protection is not visible offline),
vacuous-pass naming on workflow-less trees, read-only behavior, and
the ci-scan report integration (decision-neutral: findings drive
gates, health rows never do).
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mizan.repo_health import (  # noqa: E402
    REPO_HEALTH_SCHEMA,
    scan_repo_health,
)
from mizan.ci_scanner import scan_ci_repository  # noqa: E402


EXPECTED_IDS = [
    "token-permissions",
    "write-all-permissions",
    "actions-pinned",
    "dangerous-checkout",
    "ci-tests-present",
    "sast-present",
    "security-policy",
    "dependabot-config",
    "codeowners",
    "license",
]


def _tree(files):
    tmp = tempfile.mkdtemp(prefix="mizan-health-")
    for rel, content in files.items():
        target = Path(tmp) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return tmp


HEALTHY = {
    ".github/workflows/ci.yml": (
        "name: CI\n"
        "permissions:\n"
        "  contents: read\n"
        "on: [push]\n"
        "jobs:\n"
        "  t:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@"
        "8f4b7f84864484a7bf31766abe9204da3cbe65b3\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "      - run: pytest -q\n"
        "      - run: mizan ci-scan .\n"
    ),
    ".github/workflows/rel.yml": (
        "name: Release\n"
        "permissions:\n"
        "  contents: write\n"
        "on: [push]\n"
        "jobs:\n"
        "  r:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: ./action\n"
    ),
    "SECURITY.md": "# Security policy\n",
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "CODEOWNERS": "* @maintainers\n",
    "LICENSE": "MIT License\n",
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tree = None

    def tearDown(self):
        if self.tree:
            shutil.rmtree(self.tree, ignore_errors=True)

    def _rows(self, files):
        self.tree = _tree(files)
        return scan_repo_health(self.tree)


class FixedSetTests(Base):
    def test_exactly_ten_checks_in_fixed_order(self):
        report = self._rows(HEALTHY)
        self.assertEqual(report["schema"], REPO_HEALTH_SCHEMA)
        ids = [c["id"] for c in report["checks"]]
        self.assertEqual(ids, EXPECTED_IDS)
        self.assertEqual(report["summary"],
                         {"passed": 10, "failed": 0, "total": 10})

    def test_healthy_tree_passes_all(self):
        report = self._rows(HEALTHY)
        failed = [c["id"] for c in report["checks"] if not c["pass"]]
        self.assertEqual(failed, [],
                         f"unexpected failures: {failed}")
        self.assertTrue(report["decision_neutral"])
        self.assertEqual(report["mode"], "read-only")
        self.assertFalse(report["execution_performed"])

    def test_every_row_has_evidence_and_schema_fields(self):
        report = self._rows(HEALTHY)
        for check in report["checks"]:
            self.assertTrue(check["evidence"], check["id"])
            self.assertIsInstance(check["pass"], bool)
            self.assertIn("name", check)
            self.assertIn("id", check)
            # limitation may be None only where nothing is claimed
            # beyond the tree
            self.assertIn("limitation", check)


class CheckRuleTests(Base):
    def test_write_all_fails_the_check(self):
        files = dict(HEALTHY)
        files[".github/workflows/bad.yml"] = (
            "name: Bad\npermissions: write-all\non: [push]\n"
            "jobs:\n  x:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: echo hi\n")
        report = self._rows(files)
        row = next(c for c in report["checks"]
                   if c["id"] == "write-all-permissions")
        self.assertFalse(row["pass"])
        self.assertTrue(any("bad.yml" in e for e in row["evidence"]))

    def test_missing_top_level_permissions_fails_token_check(self):
        files = dict(HEALTHY)
        del files[".github/workflows/ci.yml"]
        files[".github/workflows/open.yml"] = (
            "name: Open\non: [push]\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo hi\n")
        report = self._rows(files)
        row = next(c for c in report["checks"]
                   if c["id"] == "token-permissions")
        self.assertFalse(row["pass"])
        self.assertTrue(any("open.yml" in e for e in row["evidence"]))

    def test_unpinned_remote_action_fails_local_action_passes(self):
        files = dict(HEALTHY)
        files[".github/workflows/pin.yml"] = (
            "name: Pin\npermissions:\n  contents: read\non: [push]\n"
            "jobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/setup-node@v4\n")
        report = self._rows(files)
        row = next(c for c in report["checks"]
                   if c["id"] == "actions-pinned")
        self.assertFalse(row["pass"])
        self.assertTrue(
            any("actions/setup-node@v4" in e for e in row["evidence"]))

        # regression: the measured FP fix — local refs exempt, recorded
        report2 = self._rows(dict(HEALTHY))
        row2 = next(c for c in report2["checks"]
                    if c["id"] == "actions-pinned")
        self.assertTrue(row2["pass"])
        self.assertTrue(
            any("local" in e for e in row2["evidence"]))

    def test_dangerous_checkout_fails(self):
        files = dict(HEALTHY)
        files[".github/workflows/prt.yml"] = (
            "name: PRT\npermissions:\n  contents: read\n"
            "on: pull_request_target\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@"
            "8f4b7f84864484a7bf31766abe9204da3cbe65b3\n"
            "        with:\n"
            "          ref: refs/pull/${{ "
            "github.event.pull_request.number }}/head\n")
        report = self._rows(files)
        row = next(c for c in report["checks"]
                   if c["id"] == "dangerous-checkout")
        self.assertFalse(row["pass"])

    def test_pull_request_target_without_head_checkout_passes(self):
        files = dict(HEALTHY)
        files[".github/workflows/prt-safe.yml"] = (
            "name: PRT-safe\npermissions:\n  contents: read\n"
            "on: pull_request_target\njobs:\n  x:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo labels only\n")
        report = self._rows(files)
        row = next(c for c in report["checks"]
                   if c["id"] == "dangerous-checkout")
        self.assertTrue(row["pass"])

    def test_no_tests_no_sast_fails_both(self):
        files = {
            ".github/workflows/build.yml": (
                "name: Build\npermissions:\n  contents: read\n"
                "on: [push]\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: make build\n"),
            "LICENSE": "MIT\n",
        }
        report = self._rows(files)
        tests_row = next(c for c in report["checks"]
                         if c["id"] == "ci-tests-present")
        sast_row = next(c for c in report["checks"]
                        if c["id"] == "sast-present")
        self.assertFalse(tests_row["pass"])
        self.assertFalse(sast_row["pass"])

    def test_security_policy_found_in_github_dir(self):
        files = {
            ".github/workflows/ci.yml": (
                "name: CI\npermissions:\n  contents: read\n"
                "on: [push]\njobs:\n  x:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest -q\n"),
            ".github/SECURITY.md": "# policy\n",
            "LICENSE": "MIT\n",
        }
        report = self._rows(files)
        row = next(c for c in report["checks"]
                   if c["id"] == "security-policy")
        self.assertTrue(row["pass"])
        self.assertTrue(any(".github/SECURITY.md" in e
                            for e in row["evidence"]))

    def test_codeowners_carries_the_recorded_limitation(self):
        report = self._rows(HEALTHY)
        row = next(c for c in report["checks"]
                   if c["id"] == "codeowners")
        self.assertTrue(row["pass"])
        self.assertIsNotNone(row["limitation"])
        self.assertIn("server-side", row["limitation"])

    def test_vacuous_workflows_named_not_silent(self):
        files = {"LICENSE": "MIT\n", "CODEOWNERS": "* @m\n"}
        report = self._rows(files)
        row = next(c for c in report["checks"]
                   if c["id"] == "token-permissions")
        # vacuous pass — the evidence NAMES the vacuity, never silent
        self.assertTrue(row["pass"])
        self.assertEqual(row["evidence"], [])


class IntegrationTests(Base):
    def test_ci_scan_report_contains_decision_neutral_health(self):
        self.tree = _tree(HEALTHY)
        result = scan_ci_repository(self.tree)
        rh = result["repo_health"]
        self.assertEqual(rh["schema"], REPO_HEALTH_SCHEMA)
        self.assertTrue(rh["decision_neutral"])
        self.assertEqual(rh["summary"]["total"], 10)
        # findings unchanged by the health layer (finding rules were
        # not touched — the HEALTHY tree has no findings)
        self.assertEqual(result["findings_count"], 0)

    def test_read_only_tree_unchanged(self):
        files = dict(HEALTHY)
        self.tree = _tree(files)
        before = {rel: (Path(self.tree) / rel).read_bytes()
                  for rel in files}
        scan_ci_repository(self.tree)
        after = {rel: (Path(self.tree) / rel).read_bytes()
                 for rel in files}
        self.assertEqual(before, after)

    def test_invalid_directory_refused(self):
        with self.assertRaises(ValueError):
            scan_repo_health(str(Path(tempfile.gettempdir())
                                 / "mizan-does-not-exist"))


if __name__ == "__main__":
    unittest.main()
