import tempfile
import unittest
from pathlib import Path

from mizan.ci_scanner import scan_ci_repository


class CIScannerTests(unittest.TestCase):

    def test_detects_github_workflow(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)

            (workflow / "ci.yml").write_text(
                "name: CI\n"
                "on: push\n"
                "permissions: write-all\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n",
                encoding="utf-8"
            )

            result = scan_ci_repository(root)

            self.assertEqual(result["files_scanned"], 1)
            self.assertTrue(any(
                f["rule"] == "excessive-permissions"
                for f in result["findings"]
            ))

    def test_detects_gitlab(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            (root / ".gitlab-ci.yml").write_text(
                "job:\n"
                "  script:\n"
                "    - echo test\n",
                encoding="utf-8"
            )

            result = scan_ci_repository(root)
            self.assertEqual(result["files_scanned"], 1)

    def test_invalid_yaml(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)

            (workflow / "broken.yml").write_text(
                "jobs:\n  test: [invalid\n",
                encoding="utf-8"
            )

            result = scan_ci_repository(root)

            self.assertTrue(any(
                f["rule"] == "invalid-yaml"
                for f in result["findings"]
            ))

    def test_unpinned_action_dash_form_detected(self):
        """Wave 7-F regression: the rule missed the standard step form
        `      - uses: actions/x@v4` because the pattern required
        `uses` at line start — measured gap, closed here."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)
            (workflow / "ci.yml").write_text(
                "name: CI\n"
                "permissions:\n"
                "  contents: read\n"
                "on: push\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n",
                encoding="utf-8")
            result = scan_ci_repository(root)
            self.assertTrue(any(
                f["rule"] == "unpinned-action"
                for f in result["findings"]))

    def test_pinned_action_with_comment_not_flagged(self):
        """Real-world form: SHA pin + version comment must NOT fire."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)
            (workflow / "ci.yml").write_text(
                "name: CI\n"
                "permissions:\n"
                "  contents: read\n"
                "on: push\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@"
                "8f4b7f84864484a7bf31766abe9204da3cbe65b3 # v4.2.1\n",
                encoding="utf-8")
            result = scan_ci_repository(root)
            self.assertFalse(any(
                f["rule"] == "unpinned-action"
                for f in result["findings"]))

    def test_pull_request_target_on_form_detected(self):
        """Wave 7-F regression: `on: pull_request_target` (single-line
        trigger form) was invisible to the old pattern."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)
            (workflow / "prt.yml").write_text(
                "name: PRT\n"
                "permissions:\n"
                "  contents: read\n"
                "on: pull_request_target\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: echo hi\n",
                encoding="utf-8")
            result = scan_ci_repository(root)
            self.assertTrue(any(
                f["rule"] == "pull-request-target"
                for f in result["findings"]))

    def test_detects_inline_untrusted_pull_request_expression_in_run(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)
            (workflow / "inject.yml").write_text(
                "jobs:\n"
                "  comment:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: 'echo ${{ github.event.pull_request.title }}'\n",
                encoding="utf-8")
            result = scan_ci_repository(root)
            finding = next(
                f for f in result["findings"]
                if f["rule"] == "workflow-expression-injection")
            self.assertEqual(finding["severity"], "high")
            self.assertGreater(finding["line"], 0)

    def test_detects_multiline_untrusted_issue_body_in_run(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)
            (workflow / "inject.yml").write_text(
                "jobs:\n"
                "  comment:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: |\n"
                "          echo ${{ github.event.issue.body }}\n",
                encoding="utf-8")
            result = scan_ci_repository(root)
            self.assertTrue(any(
                f["rule"] == "workflow-expression-injection"
                for f in result["findings"]))

    def test_environment_indirection_is_not_flagged_as_run_injection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow = root / ".github/workflows"
            workflow.mkdir(parents=True)
            (workflow / "safe.yml").write_text(
                "jobs:\n"
                "  comment:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - env:\n"
                "          PR_TITLE: ${{ github.event.pull_request.title }}\n"
                "        run: echo $PR_TITLE\n",
                encoding="utf-8")
            result = scan_ci_repository(root)
            self.assertFalse(any(
                f["rule"] == "workflow-expression-injection"
                for f in result["findings"]))


    def test_ignores_unrelated_yaml(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "config.yml").write_text(
                "name: example\n",
                encoding="utf-8"
            )

            result = scan_ci_repository(root)
            self.assertEqual(result["files_scanned"], 0)

    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            scan_ci_repository("/path/that/does/not/exist")

    def test_read_only_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            result = scan_ci_repository(temp)

            self.assertEqual(result["mode"], "read-only")
            self.assertFalse(result["execution_performed"])


if __name__ == "__main__":
    unittest.main()
