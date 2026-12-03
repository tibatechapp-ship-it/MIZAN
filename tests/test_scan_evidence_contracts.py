"""Independent scan/evidence JSON Schema contract tests."""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from mizan.maged import (
    build_scan_evidence_contracts,
    validate_scan_evidence_contracts,
)


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs" / "schemas"


def _load(name):
    schema = json.loads((SCHEMAS / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _scan():
    return {
        "schema": "mizan.scan.v1",
        "scan_id": "scan-20261203-abcdef012345",
        "engine": "MAGED",
        "engine_version": "0.17.0-dev",
        "started_at": "2026-12-03T12:00:00Z",
        "completed_at": "2026-12-03T12:00:02Z",
        "state": "complete-clean",
        "mode": "read-only",
        "execution_performed": False,
        "target": {"kind": "local-path", "display_name": "repository"},
        "coverage": {
            "state": "complete",
            "required_sections": ["analysis", "dependencies"],
            "completed_sections": ["analysis", "dependencies"],
            "missing_sections": [],
            "failed_sections": [],
            "incomplete_sources": []
        },
        "finding_ids": [],
        "evidence_ids": [],
        "limitations": ["Static analysis does not prove runtime exploitability."]
    }


def _finding():
    return {
        "schema": "mizan.finding.v1",
        "finding_id": "finding-abcdef012345",
        "fingerprint": "0123456789abcdef0123456789abcdef",
        "rule_id": "request-to-sql",
        "severity": "high",
        "status": "candidate",
        "description": "Candidate SQL sink finding.",
        "scanner_sources": ["analysis"],
        "evidence_ids": ["evidence-abcdef012345"],
        "limitations": ["Static evidence only."],
    }


def _bundle(evidence=None):
    evidence = evidence or _evidence()
    finding = _finding()
    scan = _scan()
    scan["state"] = "complete-with-findings"
    scan["finding_ids"] = [finding["finding_id"]]
    scan["evidence_ids"] = [evidence["evidence_id"]]
    return {
        "schema": "mizan.scan-evidence-bundle.v1",
        "scan": scan,
        "findings": [finding],
        "evidence": [evidence],
    }


def _evidence():
    return {
        "schema": "mizan.evidence.v1",
        "evidence_id": "evidence-abcdef012345",
        "finding_id": "finding-abcdef012345",
        "kind": "source-location",
        "source": {
            "engine": "MIZAN AST Analyzer",
            "engine_version": "0.17.0-dev",
            "rule_id": "request-to-sql",
            "rule_version": "1",
            "source_section": "analysis"
        },
        "locator": {
            "path": "src/app.py",
            "line_start": 12,
            "line_end": 12,
            "subject": "request parameter reaches SQL execution candidate"
        },
        "observation": {
            "summary": "Static source and sink locations were recorded.",
            "value_class": "code-pattern",
            "content_digest": None
        },
        "collected_at": "2026-12-03T12:00:01Z",
        "validation": {
            "state": "unvalidated",
            "method": "No independent source recheck",
            "checked_at": None
        },
        "limitations": ["No runtime execution or exploitability is established."],
        "redaction": {"state": "not-required", "policy": "mizan-report-redaction-v1"}
    }


class ScanEvidenceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan_validator = _load("scan.v1.json")
        cls.evidence_validator = _load("evidence.v1.json")

    def test_scan_contract_accepts_complete_read_only_scan(self):
        self.scan_validator.validate(_scan())

    def test_scan_contract_rejects_started_after_completed(self):
        from datetime import datetime
        from mizan.maged import validate_scan_evidence_contracts
        bundle = _bundle()
        bundle["scan"]["started_at"] = "2026-12-03T12:00:03Z"
        with self.assertRaises(ValueError):
            validate_scan_evidence_contracts(bundle)

    def test_scan_contract_rejects_complete_clean_with_findings(self):
        from mizan.maged import validate_scan_evidence_contracts
        bundle = _bundle()
        bundle["scan"]["state"] = "complete-clean"
        with self.assertRaises(ValueError):
            validate_scan_evidence_contracts(bundle)

    def test_scan_contract_rejects_complete_coverage_missing_required_section(self):
        from mizan.maged import validate_scan_evidence_contracts
        bundle = _bundle()
        bundle["scan"]["coverage"]["completed_sections"] = ["analysis"]
        bundle["scan"]["coverage"]["required_sections"] = ["analysis", "dependencies"]
        with self.assertRaises(ValueError):
            validate_scan_evidence_contracts(bundle)

    def test_scan_contract_rejects_read_only_execution_claim(self):
        value = _scan()
        value["execution_performed"] = True
        self.assertTrue(list(self.scan_validator.iter_errors(value)))

    def test_scan_contract_rejects_clean_state_with_incomplete_coverage(self):
        value = _scan()
        value["coverage"]["missing_sections"] = ["dependencies"]
        self.assertTrue(list(self.scan_validator.iter_errors(value)))

    def test_scan_contract_rejects_completed_state_without_completion_time(self):
        value = _scan()
        value["completed_at"] = None
        self.assertTrue(list(self.scan_validator.iter_errors(value)))

    def test_scan_contract_rejects_duplicate_ids(self):
        value = _scan()
        value["finding_ids"] = ["finding-12345678", "finding-12345678"]
        self.assertTrue(list(self.scan_validator.iter_errors(value)))

    def test_finding_schema_requires_evidence_reference(self):
        finding = _finding()
        finding["evidence_ids"] = []
        validator = _load("finding.v1.json")
        self.assertTrue(list(validator.iter_errors(finding)))

    def test_evidence_contract_accepts_bounded_validated_observation(self):
        self.evidence_validator.validate(_evidence())

    def test_evidence_contract_rejects_absolute_or_traversal_paths(self):
        for path in ("/etc/passwd", "../outside.py", "src/../../outside.py", "C:/secret.txt"):
            with self.subTest(path=path):
                value = _evidence()
                value["locator"]["path"] = path
                self.assertTrue(list(self.evidence_validator.iter_errors(value)))

    def test_evidence_contract_rejects_inverted_line_range(self):
        from mizan.maged import validate_scan_evidence_contracts
        value = _evidence()
        value["locator"]["line_start"] = 20
        value["locator"]["line_end"] = 10
        bundle = _bundle(value)
        with self.assertRaises(ValueError):
            validate_scan_evidence_contracts(bundle)

    def test_evidence_contract_requires_source_rule_provenance_fields(self):
        value = _evidence()
        del value["source"]["rule_version"]
        self.assertTrue(list(self.evidence_validator.iter_errors(value)))

    def test_evidence_contract_rejects_unknown_fields(self):
        value = _evidence()
        value["secret_value"] = "must-not-be-serialized"
        self.assertTrue(list(self.evidence_validator.iter_errors(value)))

    def test_maged_adapter_emits_valid_scan_and_evidence_contracts(self):
        report = {
            "schema": "mizan.maged.v1",
            "engine": "MAGED",
            "version": "0.17.0-dev",
            "scan_state": "complete-with-findings",
            "coverage": {
                "complete": True,
                "required_sections": ["analysis"],
                "sections": [{"name": "analysis", "status": "completed"}],
                "incomplete_sources": [],
            },
            "findings": [{
                "id": "group-12345678",
                "fingerprint": "0123456789abcdef0123456789abcdef",
                "rule": "request-to-sql",
                "severity": "high",
                "message": "Input reaches a SQL execution candidate.",
                "scanner_sources": ["analysis"],
                "occurrences": [{
                    "section": "analysis",
                    "engine": "MIZAN AST Analyzer",
                    "rule": "request-to-sql",
                    "file": "src/app.py",
                    "line": 7,
                    "message": "Input reaches a SQL execution candidate.",
                    "severity": "high",
                    "flow_evidence": {"source_family": "request"},
                }],
            }],
        }
        bundle = build_scan_evidence_contracts(report, target="test-repo")
        validate_scan_evidence_contracts(bundle)
        self.assertEqual(bundle["scan"]["schema"], "mizan.scan.v1")
        self.assertEqual(bundle["scan"]["finding_ids"], ["group-12345678"])
        self.assertEqual(len(bundle["findings"]), 1)
        self.assertEqual(bundle["findings"][0]["schema"], "mizan.finding.v1")
        self.assertEqual(
            bundle["findings"][0]["evidence_ids"],
            [bundle["evidence"][0]["evidence_id"]],
        )
        self.assertEqual(len(bundle["evidence"]), 1)
        self.assertEqual(
            bundle["scan"]["evidence_ids"],
            [bundle["evidence"][0]["evidence_id"]],
        )
        self.assertEqual(bundle["evidence"][0]["validation"]["state"], "unvalidated")
        self.assertEqual(bundle["evidence"][0]["finding_id"], "group-12345678")

    def test_maged_adapter_marks_any_incomplete_coverage_incomplete(self):
        report = {
            "schema": "mizan.maged.v1", "engine": "MAGED",
            "version": None, "scan_state": "complete-with-findings",
            "coverage": {
                "complete": False, "required_sections": ["analysis"],
                "sections": [{"name": "analysis", "status": "incomplete"}],
                "incomplete_sources": ["analysis"],
            },
            "findings": [],
        }
        bundle = build_scan_evidence_contracts(report)
        self.assertEqual(bundle["scan"]["state"], "incomplete")
        validate_scan_evidence_contracts(bundle)

    def test_maged_adapter_marks_bad_clean_claim_incomplete(self):
        report = {
            "schema": "mizan.maged.v1", "engine": "MAGED",
            "version": None, "scan_state": "complete-clean",
            "coverage": {
                "complete": False, "required_sections": ["analysis"],
                "sections": [{"name": "analysis", "status": "incomplete"}],
                "incomplete_sources": ["analysis"],
            },
            "findings": [],
        }
        bundle = build_scan_evidence_contracts(report)
        self.assertEqual(bundle["scan"]["state"], "incomplete")
        self.assertEqual(bundle["scan"]["coverage"]["state"], "partial")
        validate_scan_evidence_contracts(bundle)

    def test_maged_adapter_rejects_non_maged_input(self):
        with self.assertRaises(ValueError):
            build_scan_evidence_contracts({"schema": "unknown"})

    def test_maged_adapter_does_not_emit_unsafe_locator(self):
        report = {
            "schema": "mizan.maged.v1", "engine": "MAGED",
            "version": None, "scan_state": "complete-with-findings",
            "coverage": {
                "complete": True, "required_sections": ["analysis"],
                "sections": [{"name": "analysis", "status": "completed"}],
                "incomplete_sources": [],
            },
            "findings": [{
                "id": "group-12345678",
                "fingerprint": "0123456789abcdef0123456789abcdef",
                "rule": "unsafe-path", "severity": "high",
                "message": "Unsafe path is never exported.",
                "scanner_sources": ["analysis"],
                "occurrences": [{
                    "section": "analysis", "engine": "AST", "rule": "unsafe-path",
                    "file": "../../outside.py", "line": 4,
                    "message": "Unsafe path is never exported.",
                }],
            }],
        }
        bundle = build_scan_evidence_contracts(report)
        self.assertIsNone(bundle["evidence"][0]["locator"]["path"])
        validate_scan_evidence_contracts(bundle)

    def test_bundle_rejects_orphaned_evidence_reference(self):
        bundle = _bundle()
        bundle["evidence"][0]["finding_id"] = "other-finding-abcdef"
        with self.assertRaises(ValueError):
            validate_scan_evidence_contracts(bundle)

    def test_bundle_rejects_scan_reference_mismatch(self):
        bundle = _bundle()
        bundle["scan"]["finding_ids"] = []
        with self.assertRaises(ValueError):
            validate_scan_evidence_contracts(bundle)

    def test_cli_writes_contract_bundle_only_after_both_outputs_validate(self):
        import io
        import tempfile
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch
        from mizan.cli import main

        report = {
            "schema": "mizan.maged.v1",
            "engine": "MAGED",
            "version": "0.17.0-dev",
            "repository": "repo",
            "mode": "read-only",
            "execution_performed": False,
            "execution": {},
            "scan_state": "complete-with-findings",
            "coverage": {
                "complete": True,
                "required_sections": ["analysis"],
                "sections": [{"name": "analysis", "status": "completed", "findings": 1}],
                "missing_sections": [],
                "scanners_failed": [],
                "incomplete_sources": [],
                "incomplete_details": {},
            },
            "summary": {
                "scanner_sections": 1, "findings_unique": 1,
                "findings_by_severity": {"high": 1},
                "severity_conflicts": 0, "static_flow_paths": 0,
                "security_graph_nodes": 0, "security_graph_edges": 0,
                "cross_file_module_imports": 0, "cross_file_symbol_references": 0,
                "cross_file_call_sites": 0, "cross_file_call_chains": 0,
            },
            "findings": [{
                "id": "group-12345678",
                "fingerprint": "0123456789abcdef0123456789abcdef",
                "rule": "request-to-sql",
                "severity": "high",
                "file": "src/app.py",
                "line": 7,
                "message": "SQL sink candidate",
                "scanner_sources": ["analysis"],
                "occurrences": [{
                    "section": "analysis", "engine": "AST",
                    "rule": "request-to-sql", "severity": "high",
                    "file": "src/app.py", "line": 7, "message": "SQL sink candidate",
                }],
            }],
            "conflicts": [], "flow_paths": [], "flow_paths_truncated": False,
            "security_graph": {
                "schema": "mizan.security-graph.v1", "state": "complete",
                "nodes": [], "edges": [], "node_count": 0, "edge_count": 0,
                "node_limit": 5000, "edge_limit": 10000, "truncated": False,
                "causal_edges_claimed": 0, "interpretation": "explicit references only",
            },
            "dependency_reachability": {
                "schema": "mizan.dependency-reachability.v1",
                "state": "complete", "items": [],
                "counts": {
                    "dependencies": 0, "declared": 0, "locked": 0,
                    "import_referenced": 0, "not_import_referenced": 0,
                    "not_evaluable": 0, "dynamic_import_referenced": 0,
                },
                "source_files_considered": 0, "source_file_limit": 20000,
                "source_files_truncated": False, "reference_checks": 0,
                "reference_check_limit": 1000000,
                "reference_checks_truncated": False,
                "dependency_limit": 5000, "truncated": False,
                "runtime_reachability_claimed": False,
                "interpretation": "Static import evidence only.",
            },
            "cross_file_references": {
                "schema": "mizan.cross-file-references.v1", "state": "complete",
                "modules_indexed": 0, "source_files_considered": 0,
                "file_limit": 5000, "ast_nodes": 0, "ast_node_limit": 500000,
                "references_limit": 50000, "module_imports": [],
                "symbol_references": [], "call_site_references": [],
                "unresolved_references": [], "parse_errors": [],
                "truncated": False, "runtime_reachability_claimed": False,
                "causal_edges_claimed": 0, "interpretation": "Static references only.",
                "source_bytes": 0, "file_byte_limit": 2000000,
                "total_source_byte_limit": 50000000, "skipped_large_files": [],
                "file_truncated": False, "ast_truncated": False,
                "references_truncated": False, "call_chains": [],
                "call_chain_depth_limit": 8, "call_chain_path_limit": 1000,
                "call_chain_expansion_limit": 100000, "call_chains_truncated": False,
            },
            "correlation": {
                "state": "complete", "clusters": [], "clusters_emitted": 0,
                "cluster_limit": 2000, "truncated": False,
                "attack_paths_claimed": 0,
                "interpretation": "Exact repository-relative evidence only.",
            },
            "interpretation": {
                "corroboration_policy": "No confidence uplift.",
                "limitations": "Static only.",
            },
        }
        with tempfile.TemporaryDirectory() as temp:
            main_report = Path(temp) / "maged.json"
            contracts_report = Path(temp) / "contracts.json"
            with patch("mizan.maged.run_maged_scan", return_value=report):
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    code = main([
                        "maged", temp, "--output", str(main_report),
                        "--contracts-output", str(contracts_report),
                    ])
            self.assertEqual(code, 1)
            self.assertTrue(main_report.exists())
            self.assertTrue(contracts_report.exists())
            bundle = json.loads(contracts_report.read_text(encoding="utf-8"))
            validate_scan_evidence_contracts(bundle)

    def test_evidence_schema_contains_no_unbounded_free_form_payload(self):
        schema = json.loads((SCHEMAS / "evidence.v1.json").read_text(encoding="utf-8"))
        self.assertIs(schema["additionalProperties"], False)
        self.assertIn("maxLength", schema["properties"]["observation"]["properties"]["summary"])
        self.assertIn("maxItems", schema["properties"]["limitations"])


if __name__ == "__main__":
    unittest.main()
