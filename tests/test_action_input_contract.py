"""Contract tests for the composite Action's auto-fix precedence.

GitHub Actions inputs expose the resolved value, not whether a caller
explicitly supplied the default. Therefore create-pr=true always implies
auto-fix; auto-fix=false cannot override it.
"""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent.parent


class ActionInputContractTests(unittest.TestCase):
    def test_create_pr_always_implies_auto_fix(self):
        action = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
        self.assertIn(
            "(inputs.auto-fix == 'true' || inputs.create-pr == 'true')",
            action,
        )

    def test_documented_precedence_matches_executable_condition(self):
        action = (ROOT / "action" / "action.yml").read_text(encoding="utf-8")
        description = next(
            line.strip()
            for line in action.splitlines()
            if line.lstrip().startswith("description:")
            and "create-pr: true" in line
        )
        self.assertIn("always implies auto-fix", description)
        self.assertNotIn("auto-fix: false wins", description)
        self.assertNotIn("degrades to a no-op", description)
        self.assertIn("mizan.report_contract sarif", action)
        self.assertIn("mizan.report_contract json", action)
        action_readme = (ROOT / "action" / "README.md").read_text(encoding="utf-8")
        self.assertIn("implies auto-fix even if", action_readme)
        self.assertIn("is false", action_readme)


if __name__ == "__main__":
    unittest.main()
