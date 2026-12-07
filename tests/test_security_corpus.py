"""Tests for the inert cybersecurity-corpus audit tooling."""
import json
import tempfile
import unittest
from pathlib import Path

from mizan.security_corpus import AuditLimits, audit_directory, main


class SecurityCorpusAuditTests(unittest.TestCase):
    def test_jsonl_indexes_detection_artifacts_without_raw_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "LICENSE").write_text(
                "SPDX-License-Identifier: Apache-2.0\n", encoding="utf-8"
            )
            records = [
                {"Output": 'rule Detect_Test {\n strings: $a = "malware"\n condition: $a\n}'},
                {
                    "title": "Suspicious sign-in",
                    "logsource": {"product": "azure"},
                    "detection": {"selection": {"EventID": 4625}},
                    "condition": "selection",
                },
                {
                    "query": "DeviceProcessEvents | where FileName == 'pwsh.exe'",
                    "reference": "CVE-2024-12345",
                },
            ]
            lines = [json.dumps(item) for item in records]
            lines.append(lines[0])
            (root / "sample.jsonl").write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
            report = audit_directory(root)
            self.assertEqual("complete", report["status"])
            self.assertEqual(4, report["summary"]["records_seen"])
            self.assertEqual(3, report["summary"]["records_assessed"])
            self.assertEqual(1, report["summary"]["duplicate_records"])
            counts = report["summary"]["candidate_artifacts"]
            self.assertEqual(1, counts["yara_rule"])
            self.assertEqual(1, counts["sigma_rule"])
            self.assertEqual(1, counts["kql_query"])
            self.assertEqual(1, counts["cve_reference"])
            self.assertFalse(report["interpretation"]["raw_content_included"])
            self.assertEqual("Apache-2.0", report["license_evidence"]["spdx_id"])
            rendered = json.dumps(report)
            self.assertNotIn("malware", rendered)
            self.assertNotIn("pwsh.exe", rendered)

    def test_json_array_and_semgrep_rule_are_indexed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "rules.json").write_text(
                json.dumps([{
                    "id": "unsafe-eval",
                    "languages": ["python"],
                    "pattern": "eval($X)",
                }]),
                encoding="utf-8",
            )
            report = audit_directory(root)
            self.assertEqual(1, report["summary"]["candidate_artifacts"]["semgrep_rule"])
            self.assertEqual("complete", report["status"])

    def test_invalid_jsonl_marks_report_partial(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "broken.jsonl").write_bytes(b'{"ok": true}\n{\xff}\n')
            report = audit_directory(root)
            self.assertEqual("partial", report["status"])
            self.assertEqual(1, report["summary"]["invalid_records"])
            self.assertEqual(1, report["summary"]["records_assessed"])

    def test_json_memory_limit_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "large.json").write_text('{"a": 1}', encoding="utf-8")
            report = audit_directory(root, AuditLimits(max_json_bytes=2))
            self.assertEqual("partial", report["status"])
            self.assertEqual("json_memory_limit", report["files"][0]["skip_reason"])
            self.assertEqual(1, report["summary"]["skipped_files"])

    def test_all_audit_limits_must_be_positive_integers(self):
        for field in (
            "max_file_bytes", "max_json_bytes", "max_total_bytes", "max_files",
            "max_records_per_file", "max_line_bytes", "max_text_bytes",
            "max_depth", "max_candidate_entries",
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, field):
                    AuditLimits(**{field: 0})
        with self.assertRaisesRegex(ValueError, "max_line_bytes"):
            AuditLimits(max_line_bytes=True)

    def test_cli_exposes_all_audit_limits(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "input"
            root.mkdir()
            (root / "records.jsonl").write_text('{"ok":true}\\n', encoding="utf-8")
            output = Path(temporary) / "report.json"
            result = main([
                "--root", str(root), "--output", str(output),
                "--max-file-bytes", "1000", "--max-json-bytes", "900",
                "--max-total-bytes", "800", "--max-files", "7",
                "--max-records-per-file", "6", "--max-line-bytes", "500",
                "--max-text-bytes", "400", "--max-depth", "5",
                "--max-candidate-entries", "30",
            ])
            self.assertEqual(0, result)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(500, report["limits"]["max_line_bytes"])
            self.assertEqual(400, report["limits"]["max_text_bytes"])
            self.assertEqual(5, report["limits"]["max_depth"])
            self.assertEqual(30, report["limits"]["max_candidate_entries"])

    def test_cli_rejects_non_positive_limits(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(SystemExit):
                main(["--root", temporary, "--output",
                      str(Path(temporary) / "out.json"), "--max-depth", "0"])

    def test_symlinked_json_is_not_followed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target.json"
            target.write_text('{"safe": true}', encoding="utf-8")
            link = root / "linked.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable on this platform")
            report = audit_directory(root)
            self.assertEqual(1, report["summary"]["discovered_files"])
            self.assertEqual("target.json", report["files"][0]["path"])


if __name__ == "__main__":
    unittest.main()
