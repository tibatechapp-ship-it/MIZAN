import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from mizan.code_quality import CodeQualityScanner
from mizan.semgrep_scanner import SemgrepScanner


class ScannerFailureSemanticsTests(unittest.TestCase):
    def test_missing_eslint_configuration_is_not_reported_as_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            success, results = CodeQualityScanner(temp).run_eslint()
        self.assertFalse(success)
        self.assertEqual(results, [])

    def test_eslint_fatal_exit_is_not_a_clean_report(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "eslint.config.js").write_text("export default [];\n")
            result = MagicMock(
                returncode=2, stderr="fatal configuration error", stdout="[]"
            )
            with patch("mizan.code_quality.subprocess.run", return_value=result):
                success, results = CodeQualityScanner(temp).run_eslint()
        self.assertFalse(success)
        self.assertEqual(results, [])

    def test_missing_bandit_is_an_incomplete_scan(self):
        with patch(
            "mizan.semgrep_scanner.subprocess.run",
            side_effect=FileNotFoundError("bandit"),
        ):
            success, results = SemgrepScanner()._run_bandit()
        self.assertFalse(success)
        self.assertEqual(results, [])

    def test_missing_semgrep_is_an_incomplete_scan(self):
        with patch(
            "mizan.semgrep_scanner.subprocess.run",
            side_effect=FileNotFoundError("semgrep"),
        ):
            success, results = SemgrepScanner()._run_semgrep_tool()
        self.assertFalse(success)
        self.assertEqual(results, [])

    def test_scanner_failure_is_retained_when_other_scanner_has_findings(self):
        scanner = SemgrepScanner()
        with patch.object(scanner, "_run_bandit", return_value=(False, [])):
            with patch.object(
                scanner, "_run_semgrep_tool",
                return_value=(False, [{"ruleId": "test-rule"}]),
            ):
                success, results = scanner.run_semgrep()
        self.assertFalse(success)
        self.assertEqual(len(results), 1)
        self.assertEqual(scanner.failures, ["Bandit"])

    def test_malformed_semgrep_sarif_is_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            real_open = open
            scanner = SemgrepScanner(temp)

            def fake_run(command, **kwargs):
                if command[1] == "--version":
                    return MagicMock(returncode=0, stdout="1.0", stderr="")
                Path(temp, "semgrep.sarif").write_text("{}", encoding="utf-8")
                return MagicMock(returncode=0, stdout="", stderr="")

            with patch("mizan.semgrep_scanner.subprocess.run", side_effect=fake_run):
                with patch(
                    "mizan.semgrep_scanner.os.path.exists",
                    side_effect=lambda path: Path(temp, path).exists(),
                ):
                    with patch(
                        "mizan.semgrep_scanner.os.path.isfile",
                        side_effect=lambda path: Path(temp, path).is_file(),
                    ):
                        with patch(
                            "mizan.semgrep_scanner.os.remove",
                            side_effect=lambda path: Path(temp, path).unlink(),
                        ):
                            with patch(
                                "builtins.open",
                                side_effect=lambda path, *args, **kwargs: real_open(
                                    Path(temp, path), *args, **kwargs
                                ),
                            ):
                                success, results = scanner._run_semgrep_tool()
        self.assertFalse(success)
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
