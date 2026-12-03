"""P0 fail-open guards (2026-11-30): the three P0 items from the external
review executed against the REAL tree, not assumptions.

P0-1  exit contracts & failure states — vuln-scan must not answer exit 0
      ("completed, no findings") when any declared dependency was left
      unverified (osv_errors / osv_unchecked / unresolved_dependencies).
P0-2  workflow security — the ggshield secret scan previously ended in
      `|| true`, turning FOUND secrets (exit 1) into a green job; these
      guards keep the fail-loud branches in the shipped workflow file.
P0-3  OSV/cache truthfulness — the SARIF document itself must carry the
      scan state, and the incomplete-source collector must stay ONE
      function shared by `scan` and `full-scan` (no contract drift).

The workflow guards parse the shipped YAML at runtime — the tests always
exercise what CI actually runs, never a drifted copy (the same doctrine
as test_rw2_hardening.py).
"""

import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml  # noqa: E402  (dev/test dependency, ships with CI image)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from mizan.cli import _collect_incomplete_sources, main as cli_main  # noqa: E402
from mizan.sarif import build_sarif  # noqa: E402
from mizan.scan import main as scan_main  # noqa: E402
from mizan.vulnerabilities import OsvScanError  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_FILES = [
    REPO_ROOT / ".github" / "workflows" / "mizan-scan.yml",
    REPO_ROOT / ".github" / "workflows" / "mizan.yml",
    REPO_ROOT / ".github" / "workflows" / "tests.yml",
    REPO_ROOT / ".github" / "workflows" / "pages.yml",
    REPO_ROOT / "action" / "action.yml",
]


def _batch_entry(name="requests", version="2.0.0", source="batch",
                 vulns=None, **extra):
    entry = {"name": name, "version": version, "ecosystem": "PyPI",
             "manifest": "requirements.txt", "source": source,
             "vulns": vulns or []}
    entry.update(extra)
    return entry


class TestVulnScanExitContract(unittest.TestCase):
    """P0-1/P0-3: the vuln-scan exit contract (0 completed-clean /
    1 findings / 2 incomplete) must hold on PARTIAL verification, not
    only on total outage. A partial OSV failure with zero findings is
    exit 2 — never a clean exit 0."""

    def _scan(self, requirements, batch_results):
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text(requirements, encoding="utf-8")
            out = Path(tmp) / "out.json"
            with patch("mizan.scan.check_vulnerabilities_batch",
                       return_value=batch_results):
                rc = scan_main([tmp, "--format", "json",
                                "--output", str(out)])
            return rc, (json.loads(out.read_text(encoding="utf-8"))
                        if out.exists() else None)

    def test_partial_osv_error_without_findings_exits_2(self):
        rc, payload = self._scan(
            "requests==2.0.0\nflask==2.2.0\n",
            [_batch_entry(name="requests", source="batch"),
             _batch_entry(name="flask", source="scan-error",
                          error="osv down")],
        )
        self.assertEqual(rc, 2)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(len(payload["osv_errors"]), 1)

    def test_offline_cache_miss_without_findings_exits_2(self):
        rc, payload = self._scan(
            "requests==2.0.0\n",
            [_batch_entry(name="requests", source="offline-miss")],
        )
        self.assertEqual(rc, 2)
        self.assertEqual(payload["osv_unchecked"][0]["source"],
                         "offline-miss")

    def test_unresolved_versions_without_findings_exits_2(self):
        # Wave 7-A: a dependency with no exact version is never OSV-checked;
        # the exit contract must say "incomplete", not "clean".
        # (requirements.txt only carries exact pins — the unpinned shape
        # lives in pyproject [project] dependencies.)
        with tempfile.TemporaryDirectory() as tmp:
            pyproject = Path(tmp) / "pyproject.toml"
            pyproject.write_text(
                '[project]\nname = "demo"\n'
                'dependencies = ["flask>=2.0"]\n',
                encoding="utf-8")
            out = Path(tmp) / "out.json"
            with patch("mizan.scan.check_vulnerabilities_batch",
                       return_value=[]):
                rc = scan_main([tmp, "--format", "json",
                                "--output", str(out)])
            payload = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(rc, 2)
        self.assertEqual(payload["unresolved_dependencies"][0]["name"],
                         "flask")

    def test_incompleteness_takes_precedence_over_findings_with_exit_2(self):
        # Findings remain visible, but incomplete coverage takes precedence:
        # exit 2 prevents a partial verification from being treated as complete.
        vuln = {"id": "GHSA-abc", "summary": "boom",
                "database_specific": {"severity": "HIGH"}}
        rc, payload = self._scan(
            "requests==2.0.0\nflask==2.2.0\n",
            [_batch_entry(name="requests", vulns=[vuln],
                          source="batch+detail"),
             _batch_entry(name="flask", source="scan-error",
                          error="osv down")],
        )
        self.assertEqual(rc, 2)
        self.assertEqual(payload["scan_state"], "incomplete")
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(len(payload["osv_errors"]), 1)

    def test_fully_verified_clean_scan_exits_0(self):
        rc, payload = self._scan(
            "requests==2.0.0\n",
            [_batch_entry(name="requests", source="batch", vulns=[])],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["osv_errors"], [])
        self.assertEqual(payload["osv_unchecked"], [])

    def test_total_osv_outage_still_exits_2(self):
        # The pre-existing contract (RW-203) must survive the unification.
        with tempfile.TemporaryDirectory() as tmp:
            with patch("mizan.scan.scan_repository",
                       side_effect=OsvScanError("osv down")):
                rc = scan_main([tmp, "--format", "json"])
        self.assertEqual(rc, 2)


class TestSarifStateVisibility(unittest.TestCase):
    """P0-3: the SARIF document alone must never read as a clean scan
    when the scan was incomplete — the state travels in run properties."""

    BASE = {"root": "/tmp/x", "files_scanned": 1, "truncated": False,
            "dependencies_checked": 1, "findings": []}

    def _sarif(self, **overrides):
        result = dict(self.BASE)
        result.update(overrides)
        return json.loads(build_sarif(result))

    def test_clean_scan_reports_completed(self):
        sarif = self._sarif()
        props = sarif["runs"][0]["properties"]
        self.assertEqual(props["scan_state"], "completed")
        self.assertEqual(props["incomplete_sources"], [])

    def test_osv_error_marks_run_incomplete(self):
        sarif = self._sarif(osv_errors=[{"name": "x", "source":
                                         "scan-error"}])
        props = sarif["runs"][0]["properties"]
        self.assertEqual(props["scan_state"], "incomplete")
        self.assertEqual(props["incomplete_sources"], ["osv"])
        self.assertEqual(props["osv_error_count"], 1)

    def test_offline_miss_and_unresolved_named_in_sarif(self):
        sarif = self._sarif(
            osv_unchecked=[{"name": "r", "source": "offline-miss"}],
            unresolved_dependencies=[{"name": "f"}],
        )
        props = sarif["runs"][0]["properties"]
        self.assertEqual(props["scan_state"], "incomplete")
        self.assertIn("osv-offline", props["incomplete_sources"])
        self.assertIn("deps-unresolved", props["incomplete_sources"])
        self.assertEqual(props["unresolved_dependency_count"], 1)

    def test_sarif_stays_schema_shaped_with_state(self):
        # The composite action validates runs[0].results is a list and
        # counts it — the state block must not break that contract.
        sarif = self._sarif(osv_errors=[{"name": "x"}])
        runs = sarif["runs"]
        self.assertIsInstance(runs, list)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["results"], [])
        self.assertEqual(runs[0]["tool"]["driver"]["name"],
                         "MIZAN Security")


class TestUnifiedIncompleteCollector(unittest.TestCase):
    """P0-1: ONE collector decides incomplete sources for `scan` and
    `full-scan` (gated and report-only) — the exit contract cannot drift
    between the paths anymore."""

    def test_full_scan_shape_nested_sections(self):
        result = {
            "scanners_failed": ["git"],
            "dependencies": {
                "osv_errors": [{"name": "x"}],
                "osv_unchecked": [],
                "unresolved_dependencies": [],
                "go_sum_candidates": [{"name": "g"}],
            },
            "analysis": {"custom_rules_errors": []},
        }
        self.assertEqual(
            _collect_incomplete_sources(result),
            ["git", "osv", "go-sum-candidates"],
        )

    def test_top_level_shape_single_scan(self):
        result = {
            "osv_errors": [],
            "osv_unchecked": [{"name": "r"}],
            "unresolved_dependencies": [{"name": "f"}],
            "custom_rules_errors": [{"rule": "broken"}],
        }
        self.assertEqual(
            _collect_incomplete_sources(result),
            ["osv-offline", "deps-unresolved", "custom-rules"],
        )

    def test_clean_result_collects_nothing(self):
        self.assertEqual(
            _collect_incomplete_sources({
                "scanners_failed": [],
                "dependencies": {"osv_errors": [], "osv_unchecked": [],
                                 "unresolved_dependencies": [],
                                 "go_sum_candidates": []},
                "analysis": {"custom_rules_errors": []},
            }),
            [],
        )

    def test_scan_command_report_only_exit_2_on_broken_rules(self):
        # The report-only scan path keeps its documented contract through
        # the unified collector (v0.11.0 behavior preserved).
        root = tempfile.mkdtemp(prefix="mizan-p0-scan-")
        with open(os.path.join(root, "app.py"), "w") as fh:
            fh.write("print('hello')\n")
        rules = Path(root) / ".mizan" / "rules.json"
        rules.parent.mkdir(parents=True)
        rules.write_text("{ definitely not json", encoding="utf-8")

        old_argv = sys.argv
        try:
            sys.argv = ["mizan", "scan", root]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli_main()
            self.assertEqual(code, 2)
        finally:
            sys.argv = old_argv


class TestWorkflowFailOpenGuards(unittest.TestCase):
    """P0-2: the shipped workflow files keep the fail-loud branches.
    These guards parse the REAL YAML — the fix cannot silently regress."""

    def _doc(self, path):
        return yaml.safe_load(path.read_text(encoding="utf-8"))

    def _job_steps(self, doc, job):
        return doc["jobs"][job]["steps"]

    def _step_by_name(self, steps, name):
        for step in steps:
            if step.get("name") == name:
                return step
        raise LookupError(name)

    def test_no_eval_in_any_workflow_or_action(self):
        for path in WORKFLOW_FILES:
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn(
                "eval ", raw,
                f"eval must never appear in {path.name}",
            )

    def test_no_dangerous_or_true_next_to_scans(self):
        # A scanner, uploader, or secret-scan invocation must NEVER end in
        # `|| true` — that is the exact fail-open the ggshield fix removed.
        # Benign git-plumbing `|| true` (display diff, reset of absent
        # staging entries, best-effort labels) is allowed.
        dangerous = re.compile(
            r"\b(mizan|ggshield|semgrep|bandit|eslint|upload-sarif|"
            r"codeql-action)\b")
        for path in WORKFLOW_FILES:
            raw = path.read_text(encoding="utf-8")
            for line in raw.splitlines():
                if "|| true" in line and dangerous.search(line):
                    self.fail(
                        f"scanner step swallows failures: {path.name}: "
                        f"{line.strip()}")

    def test_ggshield_step_fails_loud_on_findings(self):
        doc = self._doc(WORKFLOW_FILES[0])  # mizan-scan.yml
        steps = self._job_steps(doc, "publish")
        step = self._step_by_name(steps, "GitGuardian Secret Scan "
                                         "(trusted context)")
        script = step["run"]
        self.assertNotIn("|| true", script,
                         "the fail-open that started this fix must stay gone")
        # the ggshield contract is honored explicitly
        self.assertIn('[ "$GG_RC" -eq 1 ]', script)
        self.assertIn('[ "$GG_RC" -ge 2 ]', script)
        self.assertIn("::error::", script)
        # results file must not be silently dropped
        self.assertIn("--output ggshield-results.json", script)

    def test_ggshield_results_are_uploaded(self):
        doc = self._doc(WORKFLOW_FILES[0])
        steps = self._job_steps(doc, "publish")
        step = self._step_by_name(steps, "Upload GitGuardian results "
                                         "(on findings)")
        self.assertIn("hashFiles('ggshield-results.json')",
                      step["if"])
        self.assertEqual(step["with"]["name"], "ggshield-results")

    def test_pr_comment_inputs_travel_through_env(self):
        doc = self._doc(WORKFLOW_FILES[0])
        steps = self._job_steps(doc, "report")
        step = self._step_by_name(steps, "Comment on PR")
        env = step.get("env") or {}
        self.assertIn("PR_NUMBER", env)
        self.assertIn("PR_REPO", env)
        self.assertNotIn("${{ github.event.pull_request.number }}",
                         step["run"],
                         "interpolation must stay out of the script text")

    def test_no_pull_request_target_trigger(self):
        for path in WORKFLOW_FILES:
            doc = self._doc(path)
            triggers = doc.get(True) or doc.get("on") or {}
            self.assertNotIn(
                "pull_request_target", triggers,
                f"pull_request_target is forbidden: {path.name}",
            )


if __name__ == "__main__":
    unittest.main()
