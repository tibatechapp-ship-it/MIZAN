import unittest
from pathlib import Path


class AutoFixActionSafetyTests(unittest.TestCase):
    def test_pr_requires_validated_fix_status(self):
        action = (Path(__file__).resolve().parents[1] / "action" / "action.yml").read_text(encoding="utf-8")
        self.assertIn("steps.fix.outputs.fix-status == 'applied'", action)
        self.assertIn('result.get("tests_passed") is True', action)
        self.assertNotIn("git add -A", action)

    def test_host_test_execution_requires_explicit_action_opt_in(self):
        action = (Path(__file__).resolve().parents[1] / "action" / "action.yml").read_text(encoding="utf-8")
        self.assertIn("trust-tests:", action)
        self.assertIn("TRUST_TESTS:", action)
        self.assertIn("--trust-tests", action)
        self.assertIn("enable only for trusted source code", action)

    def test_worktree_is_checked_before_scan_creates_artifacts(self):
        action = (Path(__file__).resolve().parents[1] / "action" / "action.yml").read_text(encoding="utf-8")
        self.assertLess(
            action.index("Verify clean worktree before automatic fixes"),
            action.index("Run MIZAN vuln-scan"),
        )
        self.assertIn("git status --porcelain --untracked-files=all", action)

    def test_only_manifest_paths_from_fix_result_are_staged(self):
        action = (Path(__file__).resolve().parents[1] / "action" / "action.yml").read_text(encoding="utf-8")
        self.assertIn('result.get("applied", [])', action)
        self.assertIn('subprocess.run(["git", "add", "--", manifest], check=True)', action)
        self.assertIn('".." in path.parts', action)
        self.assertIn("path.is_symlink()", action)


if __name__ == "__main__":
    unittest.main()
