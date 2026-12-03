"""MAGED meta-scanner contract tests."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mizan.cli import main
from mizan.maged import (
    MAX_CORRELATION_CLUSTERS,
    MAX_STATIC_FLOW_PATHS,
    REQUIRED_SECTIONS,
    _build_flow_paths,
    _correlate_findings,
    run_maged_scan,
)


def _complete_report():
    report = {
        "version": "test-version",
        "execution": {"jobs": 2, "wall_seconds": 0.1},
        "scanners_failed": [],
    }
    for name in REQUIRED_SECTIONS:
        report[name] = {
            "engine": f"engine-{name}",
            "findings_count": 0,
            "findings": [],
            "mode": "read-only",
            "execution_performed": False,
        }
    return report


class MagedTests(unittest.TestCase):
    def test_complete_empty_scan_is_complete_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository",
                       return_value=_complete_report()):
                result = run_maged_scan(temp)
        self.assertEqual(result["engine"], "MAGED")
        self.assertEqual(result["scan_state"], "complete-clean")
        self.assertTrue(result["coverage"]["complete"])
        self.assertEqual(result["summary"]["findings_unique"], 0)
        self.assertFalse(result["execution_performed"])

    def test_duplicate_shared_snapshot_finding_is_grouped_with_provenance(self):
        report = _complete_report()
        finding = {
            "rule": "hardcoded-secret-candidate",
            "severity": "high",
            "file": "src/app.py",
            "line": 12,
            "message": "Possible hardcoded credential. Manual verification required.",
        }
        report["analysis"]["findings"] = [finding]
        report["analysis"]["findings_count"] = 1
        report["scanner"]["findings"] = [finding]
        report["scanner"]["findings_count"] = 1
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "src").mkdir()
            (Path(temp) / "src" / "app.py").write_text(
                "\n" * 11 + "TOKEN = 'placeholder'\n", encoding="utf-8"
            )
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        self.assertEqual(result["summary"]["findings_unique"], 1)
        group = result["findings"][0]
        self.assertEqual(group["severity"], "high")
        self.assertEqual(set(group["scanner_sources"]), {"analysis", "scanner"})
        self.assertEqual(len(group["occurrences"]), 2)
        self.assertEqual(result["scan_state"], "complete-with-findings")

    def test_failed_scanner_forces_incomplete_even_when_no_findings(self):
        report = _complete_report()
        report["scanners_failed"] = ["iac"]
        report["iac"]["error"] = "invalid template"
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        self.assertEqual(result["scan_state"], "incomplete")
        self.assertFalse(result["coverage"]["complete"])
        self.assertIn("iac", result["coverage"]["incomplete_sources"])

    def test_incomplete_dependency_coverage_has_redacted_reason_details(self):
        report = _complete_report()
        report["dependencies"]["unresolved_dependencies"] = [{
            "name": "requests",
            "constraint": ">=2.0",
            "ecosystem": "PyPI",
            "source": "pyproject.toml",
            "scope": "runtime",
            "version_source": "manifest-range-unresolved",
        }]
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        self.assertEqual(result["scan_state"], "incomplete")
        details = result["coverage"]["incomplete_details"]["deps-unresolved"]
        self.assertEqual(details["count"], 1)
        self.assertEqual(details["records"][0]["name"], "requests")
        self.assertEqual(details["records"][0]["constraint"], ">=2.0")

    def test_missing_required_scanner_forces_incomplete(self):
        report = _complete_report()
        del report["iac"]
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        self.assertEqual(result["scan_state"], "incomplete")
        self.assertIn("missing-scanner:iac",
                      result["coverage"]["incomplete_sources"])

    def test_maged_cli_dispatch_emits_maged_report(self):
        with tempfile.TemporaryDirectory() as temp:
            output = io.StringIO()
            with patch("mizan.cli.full_scan_repository",
                       return_value=_complete_report()):
                with redirect_stdout(output):
                    code = main(["maged", temp])
        self.assertEqual(code, 0)
        self.assertIn('"engine": "MAGED"', output.getvalue())
        self.assertIn('"scan_state": "complete-clean"', output.getvalue())

    def test_invalid_jobs_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                run_maged_scan(temp, jobs=0)

    def test_invalid_directory_is_rejected_before_scanning(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                run_maged_scan(Path(temp) / "missing")

    def test_secret_patterns_are_redacted_from_messages_paths_and_dependencies(self):
        secret = "ghp_" + "A" * 36
        report = _complete_report()
        report["analysis"]["findings"] = [{
            "rule": "hardcoded-secret-candidate",
            "severity": "high",
            "file": f"secrets/{secret}.py",
            "line": 4,
            "message": f"token: '{secret}'",
            "dependency": {
                "name": secret,
                "version": "1.0",
                "ecosystem": "PyPI",
                "manifest": f"infra/{secret}.txt",
            },
        }]
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        rendered = json.dumps(result)
        self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED-GITHUB-TOKEN]", rendered)

    def test_cli_blocks_serialized_report_if_secret_scan_still_hits(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "maged.json"
            stderr = io.StringIO()
            with patch(
                "mizan.maged.run_maged_scan",
                return_value={"engine": "MAGED", "scan_state": "complete-clean",
                              "findings": []},
            ), patch(
                "mizan.report.redact.scan_text_for_secrets",
                return_value=["forced-test-hit"],
            ), redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                code = main(["maged", temp, "--output", str(output)])
            self.assertEqual(code, 2)
            self.assertFalse(output.exists())
            self.assertIn("blocked", stderr.getvalue())

    def test_correlation_clusters_only_exact_shared_evidence(self):
        report = _complete_report()
        report["analysis"]["findings"] = [
            {"rule": "rule-a", "severity": "high", "file": "src/a.py",
             "line": 4, "message": "first"},
            {"rule": "rule-b", "severity": "medium", "file": "src/a.py",
             "line": 19, "message": "second"},
            {"rule": "rule-c", "severity": "low", "file": "src/b.py",
             "line": 19, "message": "unrelated"},
            {"rule": "dep-a", "severity": "medium", "file": "package-a.json",
             "line": 1, "message": "dependency-a",
             "dependency": {"name": "eslint", "ecosystem": "npm",
                            "version": "10.15.0"}},
            {"rule": "dep-b", "severity": "low", "file": "package-b.json",
             "line": 2, "message": "dependency-b",
             "dependency": {"name": "ESLint", "ecosystem": "NPM",
                            "version": "9.0.0"}},
            {"rule": "outside-a", "severity": "medium", "file": "../outside.py",
             "line": 1, "message": "outside-a"},
            {"rule": "outside-b", "severity": "low", "file": "../outside.py",
             "line": 2, "message": "outside-b"},
            {"rule": "absolute-a", "severity": "medium",
             "file": "/tmp/external.py", "line": 3, "message": "absolute-a"},
            {"rule": "absolute-b", "severity": "low",
             "file": "/tmp/external.py", "line": 4, "message": "absolute-b"},
            {"rule": "windows-a", "severity": "medium",
             "file": "C:\\external\\outside.py", "line": 3, "message": "windows-a"},
            {"rule": "windows-b", "severity": "low",
             "file": "C:\\external\\outside.py", "line": 4, "message": "windows-b"},
        ]
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        correlation = result["correlation"]
        self.assertEqual(correlation["state"], "complete")
        self.assertEqual(correlation["attack_paths_claimed"], 0)
        self.assertEqual(len(correlation["clusters"]), 2)
        by_kind = {item["kind"]: item for item in correlation["clusters"]}
        self.assertEqual(set(by_kind), {"same-file", "same-dependency"})
        file_cluster = by_kind["same-file"]
        self.assertEqual(file_cluster["status"], "candidate")
        self.assertEqual(file_cluster["evidence"]["file"], "src/a.py")
        self.assertEqual(len(file_cluster["finding_ids"]), 2)
        dependency_cluster = by_kind["same-dependency"]
        self.assertEqual(dependency_cluster["status"], "candidate")
        self.assertEqual(dependency_cluster["evidence"]["name"], "eslint")
        self.assertEqual(dependency_cluster["evidence"]["ecosystem"], "npm")
        self.assertEqual(len(dependency_cluster["finding_ids"]), 2)
        self.assertNotIn("../outside.py", str(correlation))
        self.assertNotIn("/tmp/external.py", str(correlation))
        self.assertNotIn("C:/external/outside.py", str(correlation))

    def test_relative_windows_path_separators_are_normalized(self):
        report = _complete_report()
        report["analysis"]["findings"] = [
            {"rule": "win-path", "severity": "medium",
             "file": "src\\nested\\shared.py", "line": 3,
             "message": "windows separator"},
        ]
        report["scanner"]["findings"] = [
            {"rule": "posix-path", "severity": "low",
             "file": "src/nested/shared.py", "line": 9,
             "message": "posix separator"},
        ]
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        clusters = result["correlation"]["clusters"]
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["kind"], "same-file")
        self.assertEqual(
            clusters[0]["evidence"]["file"], "src/nested/shared.py"
        )

    def test_exact_vulnerability_identifier_is_correlated(self):
        result = _correlate_findings([
            {"id": "finding-a", "occurrences": [
                {"vulnerability_id": "CVE-2026-12345"}
            ]},
            {"id": "finding-b", "occurrences": [
                {"vulnerability_id": "cve-2026-12345"}
            ]},
            {"id": "finding-c", "occurrences": [
                {"vulnerability_id": "CVE-2026-99999"}
            ]},
            {"id": "finding-d", "occurrences": [
                {"vulnerability_id": "[REDACTED]"}
            ]},
        ])
        self.assertEqual(len(result["clusters"]), 1)
        cluster = result["clusters"][0]
        self.assertEqual(cluster["kind"], "same-vulnerability")
        self.assertEqual(cluster["finding_ids"], ["finding-a", "finding-b"])
        self.assertEqual(
            cluster["evidence"]["vulnerability_id"], "CVE-2026-12345"
        )

    def test_correlation_cluster_limit_is_fail_visible(self):
        findings = []
        for index in range(MAX_CORRELATION_CLUSTERS + 1):
            for suffix in ("a", "b"):
                findings.append({
                    "id": f"{index}-{suffix}",
                    "occurrences": [{
                        "file": f"src/{index}.py",
                        "dependency": {},
                    }],
                })
        result = _correlate_findings(findings)
        self.assertEqual(result["state"], "partial")
        self.assertTrue(result["truncated"])
        self.assertEqual(
            result["clusters_emitted"], MAX_CORRELATION_CLUSTERS
        )
        self.assertEqual(result["attack_paths_claimed"], 0)

    def test_static_flow_paths_require_consistent_structured_evidence(self):
        report = _complete_report()
        report["analysis"]["engine"] = "MIZAN AST Analyzer"
        report["analysis"]["findings"] = [
            {
                "rule": "input-to-subprocess", "severity": "high",
                "file": "src/worker.py", "line": 8,
                "message": "tainted command reaches process sink",
                "flow_evidence": {
                    "source_family": "input", "source_lines": [2, 4],
                    "sink_kind": "subprocess", "sink_line": 8,
                    "analysis_scope": "single-file-static",
                    "untrusted_extra": "must not pass through",
                },
            },
            {
                "rule": "bad-flow-evidence", "severity": "high",
                "file": "src/other.py", "line": 9,
                "message": "mismatched sink",
                "flow_evidence": {
                    "source_family": "request", "source_lines": [3],
                    "sink_kind": "sql-execute", "sink_line": 10,
                    "analysis_scope": "single-file-static",
                },
            },
        ]
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "src" / "worker.py"
            source.parent.mkdir(parents=True)
            source.write_text("\n" * 7 + "subprocess.run(command)\n", encoding="utf-8")
            report["analysis"]["engine"] = "MIZAN AST Analyzer"
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        self.assertEqual(result["summary"]["static_flow_paths"], 1)
        self.assertEqual(len(result["flow_paths"]), 1)
        path = result["flow_paths"][0]
        self.assertEqual(path["status"], "static-candidate")
        self.assertEqual(path["source_lines"], [2, 4])
        self.assertEqual(path["sink_line"], 8)
        self.assertFalse(path["runtime_exploitability_claimed"])
        self.assertNotIn("untrusted_extra", str(path))

    def test_static_flow_path_limit_is_fail_visible(self):
        findings = []
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src" / "flows.py"
            source.parent.mkdir(parents=True)
            source.write_text("x = input()\n" * 4, encoding="utf-8")
            for index in range(MAX_STATIC_FLOW_PATHS + 1):
                findings.append({
                    "id": f"flow-{index}",
                    "occurrences": [{
                        "section": "analysis", "engine": "MIZAN AST Analyzer",
                        "file": "src/flows.py", "line": 4,
                        "flow_evidence": {
                            "source_family": "input", "source_lines": [1],
                            "sink_kind": "subprocess", "sink_line": 4,
                            "analysis_scope": "single-file-static",
                        },
                    }],
                })
            paths, truncated = _build_flow_paths(findings, root)
        self.assertEqual(len(paths), MAX_STATIC_FLOW_PATHS)
        self.assertTrue(truncated)

    def test_severity_disagreement_is_reported_without_auto_resolution(self):
        report = _complete_report()
        report["analysis"]["findings"] = [{
            "rule": "same-rule", "severity": "high", "file": "src/a.py",
            "line": 10, "message": "same issue",
        }]
        report["scanner"]["findings"] = [{
            "rule": "same-rule", "severity": "medium", "file": "src/a.py",
            "line": 10, "message": "same issue",
        }]
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.maged.fingerprint",
                       side_effect=["shared-fingerprint", "shared-fingerprint"]):
                with patch("mizan.cli.full_scan_repository", return_value=report):
                    result = run_maged_scan(temp)
        self.assertEqual(result["summary"]["severity_conflicts"], 1)
        self.assertEqual(len(result["conflicts"]), 1)
        conflict = result["conflicts"][0]
        self.assertEqual(conflict["kind"], "severity-disagreement")
        self.assertEqual(conflict["status"], "review-required")
        self.assertEqual(
            conflict["reported_severities"], ["high", "medium"]
        )
        self.assertFalse(conflict["automatic_resolution"])
        self.assertEqual(len(conflict["reports"]), 2)
        self.assertEqual(result["summary"]["findings_unique"], 2)

    def test_published_schema_matches_report_shape(self):
        root = Path(__file__).resolve().parents[1]
        schema = json.loads(
            (root / "docs" / "schemas" / "maged.v1.json").read_text(
                encoding="utf-8"
            )
        )
        from jsonschema import Draft202012Validator

        Draft202012Validator.check_schema(schema)
        report_data = _complete_report()
        report_data["dependencies"]["dependencies"] = [{
            "name": "requests", "ecosystem": "PyPI",
            "source": "requirements.txt", "version": "2.32.0",
            "version_source": "manifest-pin",
        }]
        report_data["analysis"]["findings"] = [{
            "rule": "schema-sample", "severity": "medium",
            "file": "src/sample.py", "line": 5, "message": "sample",
            "vuln": {"id": "CVE-2026-12345"},
            "flow_evidence": {
                "source_family": "input", "source_lines": [3],
                "sink_kind": "subprocess", "sink_line": 5,
                "analysis_scope": "single-file-static",
            },
        }]
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "src" / "sample.py"
            source.parent.mkdir(parents=True)
            source.write_text("\n" * 4 + "subprocess.run(value)\n", encoding="utf-8")
            (Path(temp) / "deps.py").write_text("import requests\n", encoding="utf-8")
            report_data["analysis"]["engine"] = "MIZAN AST Analyzer"
            with patch("mizan.cli.full_scan_repository", return_value=report_data):
                report = run_maged_scan(temp)
        self.assertEqual(schema["properties"]["schema"]["const"], report["schema"])
        self.assertEqual(set(schema["required"]), set(report))
        for key, value in report.items():
            self.assertIn(key, schema["properties"])
        finding_schema = schema["$defs"]["finding"]
        self.assertTrue(set(finding_schema["required"]).issubset(report["findings"][0]))
        occurrence_schema = schema["$defs"]["occurrence"]
        self.assertTrue(set(occurrence_schema["required"]).issubset(
            report["findings"][0]["occurrences"][0]
        ))
        cluster_schema = schema["$defs"]["cluster"]
        if report["correlation"]["clusters"]:
            self.assertTrue(set(cluster_schema["required"]).issubset(
                report["correlation"]["clusters"][0]
            ))
        self.assertEqual(report["findings"][0]["occurrences"][0]["vulnerability_id"],
                         "CVE-2026-12345")

        self.assertEqual(
            report["dependency_reachability"]["items"][0]["import_status"],
            "import-referenced",
        )
        self.assertEqual(len(report["flow_paths"]), 1)
        self.assertEqual(report["flow_paths"][0]["source_lines"], [3])
        Draft202012Validator(schema).validate(report)

    def test_output_does_not_copy_arbitrary_finding_fields(self):
        report = _complete_report()
        report["analysis"]["findings"] = [{
            "rule": "example",
            "severity": "medium",
            "file": "a.py",
            "line": 1,
            "message": "review this",
            "source_snippet": "PRIVATE_SENTINEL",
            "secret_value": "PRIVATE_SENTINEL",
        }]
        with tempfile.TemporaryDirectory() as temp:
            with patch("mizan.cli.full_scan_repository", return_value=report):
                result = run_maged_scan(temp)
        rendered = str(result)
        self.assertNotIn("PRIVATE_SENTINEL", rendered)


if __name__ == "__main__":
    unittest.main()
