"""CLI tests for the project threat-model workflow."""
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from mizan.cli import main


class ThreatModelCliTests(unittest.TestCase):
    def test_init_command_creates_draft_and_reports_no_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = StringIO()
            with redirect_stdout(output):
                code = main(["threat-model", "init", tmp])
            payload = json.loads(output.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(payload["status"], "draft")
            self.assertFalse(payload["facts_invented"])
            self.assertTrue((Path(tmp) / ".mizan" / "threat-model.json").is_file())

    def test_validate_command_accepts_generated_scaffold(self):
        with tempfile.TemporaryDirectory() as tmp:
            with redirect_stdout(StringIO()):
                main(["threat-model", "init", tmp])
            output = StringIO()
            with redirect_stdout(output):
                code = main(["threat-model", "validate", str(Path(tmp) / ".mizan" / "threat-model.json")])
            payload = json.loads(output.getvalue())
            self.assertEqual(code, 0)
            self.assertTrue(payload["valid"])

    def test_init_does_not_overwrite_existing_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            with redirect_stdout(StringIO()):
                main(["threat-model", "init", tmp])
            with self.assertRaises(SystemExit):
                with redirect_stdout(StringIO()):
                    main(["threat-model", "init", tmp])


if __name__ == "__main__":
    unittest.main()
