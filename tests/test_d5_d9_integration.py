"""End-to-end contract test for the D5-D9 intelligence evidence path."""

import hashlib
import unittest

from mizan.contextual_risk import assess_contextual_risk
from mizan.intelligence_benchmark import evaluate_intelligence_benchmark
from mizan.intelligence_graph import GraphEvidence, build_intelligence_graph
from mizan.project_snapshots import create_project_snapshot
from mizan.remediation_intelligence import ingest_remediation_verification


class D5ToD9IntegrationTests(unittest.TestCase):
    def test_ai_evidence_flows_through_remediation_risk_snapshot_and_benchmark(self):
        source = (
            "def handler(request):\n"
            "    prompt = request.json['prompt']\n"
            "    answer = llm.invoke(prompt)\n"
            "    eval(answer)\n"
            "@mcp.tool()\n"
            "def delete_record(record_id):\n"
            "    return record_id\n"
        )
        finding_id = "finding-ai-boundary-001"
        evidence = GraphEvidence(
            evidence_id="ev-ai-boundary-001",
            kind="ai_dynamic_execution_candidate",
            path="app.py",
            start_line=4,
            start_column=4,
            end_line=4,
            end_column=15,
            statement="eval(answer)",
            claim_level="static",
            verification_status="not_runtime_verified",
            rule_id="MZ-AI-EXEC-001",
            finding_id=finding_id,
        )
        verification_report = {
            "schema": "mizan.repair-verification.v1",
            "request": {
                "schema": "repair-request.v1",
                "finding_id": finding_id,
                "evidence": {},
                "human_review_required": True,
            },
            "repo": "fixture",
            "head_before": "a" * 40,
            "patch_provenance": "trusted",
            "execution_surface": "host",
            "container": None,
            "worktree": {"path": "/tmp/wt", "base": "a" * 40, "created": True,
                         "disposed": True, "isolation": "declared"},
            "patch": {"path": "patch.diff", "applied": True,
                      "changed_files": ["app.py"], "diff_stat": "1 file changed"},
            "finding_check": {
                "original_finding_id": finding_id,
                "original_still_fires": False,
                "before_findings_on_changed_files": 1,
                "after_findings_on_changed_files": 0,
                "new_findings_count": 0,
                "new_findings": [],
                "custom_rules_errors": [],
            },
            "tests": {"command": "python -m unittest", "ran": True,
                      "passed": True, "returncode": 0, "cwd": "/tmp/wt",
                      "environment": {}},
            "checks": [{"what": "tests", "status": "measured", "passed": True}],
            "verified": True,
            "transfer": {"requested": False, "branch": None, "approved": False,
                         "done": False, "reason": None},
            "isolation_limits": ["environment-level"],
            "human_review_required": True,
        }

        # D5: static AI/MCP candidates enter the unified graph with evidence.
        graph = build_intelligence_graph(
            {"app.py": source},
            evidence_records=[evidence],
            remediation_reports=[verification_report],
        )
        graph_dict = graph.to_dict()
        self.assertTrue(any(n["kind"] == "ai_security_candidate"
                            for n in graph_dict["nodes"]))
        self.assertTrue(any(n["kind"] == "mcp_tool" for n in graph_dict["nodes"]))
        self.assertFalse(graph_dict["execution_performed"])
        self.assertEqual(graph_dict["runtime_reachability"], "not_assessed")

        # D6: a measured report links to the exact finding without transferring a patch.
        remediation = ingest_remediation_verification(verification_report)
        self.assertEqual(remediation.finding_id, finding_id)
        self.assertEqual(remediation.status, "verified_static")
        self.assertTrue(remediation.human_review_required)
        self.assertFalse(remediation.transfer_done)
        self.assertTrue(any(
            edge["relation"] == "addresses_finding"
            for edge in graph_dict["edges"]
        ))

        # D7: contextual risk is separately assessed from explicit inventory inputs.
        risk = assess_contextual_risk({
            "finding_id": finding_id,
            "severity": "high",
            "confidence": 0.9,
            "asset_criticality": 4,
            "exposure": "internal",
        })
        self.assertEqual(risk.status, "assessed")
        self.assertEqual(risk.finding_id, finding_id)
        self.assertEqual(risk.exploitability, "not_assessed")

        # D8: graph evidence becomes a deterministic project snapshot.
        snapshot = create_project_snapshot(graph_dict, engine_revision="b" * 40)
        self.assertEqual(snapshot["schema"], "mizan.project-snapshot.v1")
        self.assertEqual(snapshot["engine_revision"], "b" * 40)
        self.assertFalse(snapshot["execution_performed"])

        # D9: benchmark evaluates adjudicated labels, not comparator consensus.
        file_digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        case = {
            "case_id": "case-ai-boundary-001",
            "source_ref": "https://example.invalid/fixture",
            "commit": "c" * 40,
            "license": "MIT",
            "file": "app.py",
            "sha256": file_digest,
            "rule_id": "MZ-AI-EXEC-001",
            "language": "python",
            "expected": True,
            "predicted": True,
            "reviewer": "independent-reviewer",
            "rationale": "Fixture ground truth is explicitly adjudicated.",
        }
        rights_manifest = {
            "schema": "mizan.corpus-rights-review.v1",
            "corpus_id": "d5-d9-integration-fixture",
            "corpus_revision": "1",
            "entries": [{
                "case_id": case["case_id"],
                "source_ref": case["source_ref"],
                "commit": case["commit"],
                "license": case["license"],
                "file": case["file"],
                "sha256": case["sha256"],
                "decision": "approved",
                "reviewer": "independent-reviewer",
                "review_ref": "fixture-review-001",
                "reviewed_at": "2026-12-12T00:00:00Z",
            }],
        }
        benchmark = evaluate_intelligence_benchmark(
            corpus_id="d5-d9-integration-fixture",
            corpus_revision="1",
            engine_revision="b" * 40,
            rights_review_status="approved",
            cases=[case],
            run_output_digests=["d" * 64, "d" * 64],
            rights_review_manifest=rights_manifest,
            file_accounting={"total_files": 1, "assessed_files": 1, "skipped_files": 0},
            unsupported_constructs=0,
            execution_profile={
                "command": ["mizan", "scan", "app.py"],
                "exclusions": [],
                "timeout_seconds": 60,
                "environment": {"python": "3.12", "platform": "linux"},
            },
        )
        self.assertTrue(benchmark["publishable"])
        self.assertEqual(benchmark["metrics"]["tp"], 1)
        self.assertEqual(benchmark["determinism"]["status"], "stable")


if __name__ == "__main__":
    unittest.main()
