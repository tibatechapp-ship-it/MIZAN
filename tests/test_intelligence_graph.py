"""Contract tests for the unified MIZAN intelligence graph."""
import unittest

from mizan.intelligence_graph import (
    GraphEvidence,
    SCHEMA,
    build_intelligence_graph,
)


class IntelligenceGraphTests(unittest.TestCase):
    def test_builds_file_symbol_call_and_evidence_nodes(self):
        graph = build_intelligence_graph({
            "pkg/__init__.py": "from .service import run\n",
            "pkg/service.py": "def run():\n    return 1\n",
            "pkg/app.py": "from .service import run\nrun()\n",
        })
        self.assertEqual(graph.schema, SCHEMA)
        self.assertEqual(graph.status, "complete")
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")
        self.assertEqual(graph.exploitability, "not_assessed")
        self.assertTrue(any(node.kind == "file" for node in graph.nodes))
        self.assertTrue(any(node.kind == "symbol" for node in graph.nodes))
        self.assertTrue(any(edge.relation == "calls" for edge in graph.edges))
        self.assertTrue(any(edge.relation == "imports" for edge in graph.edges))
        self.assertTrue(graph.evidence)

    def test_parameter_return_transfer_is_integrated_into_graph(self):
        graph = build_intelligence_graph({
            "pkg/__init__.py": "",
            "pkg/worker.py": "def passthrough(value):\n    return value\n",
            "app.py": (
                "from pkg.worker import passthrough\n"
                "def handle(request):\n"
                "    return passthrough(request.args.get('q'))\n"
            ),
        })
        transfers = [
            edge for edge in graph.edges
            if edge.relation == "parameter_to_return"
        ]
        self.assertTrue(transfers, graph.to_dict())
        self.assertTrue(any(
            item.kind == "interprocedural_parameter_to_return"
            and item.verification_status == "not_runtime_verified"
            for item in graph.evidence
        ))
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")

    def test_multi_hop_path_is_exposed_with_static_evidence(self):
        graph = build_intelligence_graph({
            "app.py": (
                "def first(value):\n"
                "    return value\n"
                "def second(value):\n"
                "    return value\n"
                "def third(value):\n"
                "    return value\n"
                "def entry():\n"
                "    return third(second(first('input')))\n"
            ),
        })
        paths = [node for node in graph.nodes if node.kind == "dataflow_path"]
        self.assertTrue(paths, graph.to_dict())
        self.assertTrue(any(
            item.kind == "interprocedural_multi_hop_path"
            and item.claim_level == "static"
            and item.verification_status == "not_runtime_verified"
            for item in graph.evidence
        ))
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")

    def test_all_declared_symbols_are_defined_by_their_file(self):
        graph = build_intelligence_graph({
            "a.py": "def first():\n    pass\n",
            "b.py": "def second():\n    pass\n",
        })
        definitions = [edge for edge in graph.edges if edge.relation == "defines"]
        self.assertEqual(len(definitions), 2)
        symbols = [node for node in graph.nodes if node.kind == "symbol"]
        self.assertEqual({node.label for node in symbols}, {"first", "second"})
        self.assertEqual(len({node.node_id for node in symbols}), 2)

    def test_unresolved_calls_are_explicit_not_fabricated(self):
        graph = build_intelligence_graph({
            "app.py": "def run():\n    missing_target()\n"
        })
        unresolved = [node for node in graph.nodes if node.kind == "unresolved_reference"]
        self.assertTrue(unresolved)
        call = next(edge for edge in graph.edges if edge.relation == "calls")
        self.assertEqual(call.resolution, "unresolved")

    def test_inheritance_is_represented(self):
        graph = build_intelligence_graph({
            "models.py": "class Base:\n    pass\nclass Child(Base):\n    pass\n"
        })
        edge = next(edge for edge in graph.edges if edge.relation == "inherits")
        self.assertEqual(edge.resolution, "direct")

    def test_external_evidence_links_finding_to_file(self):
        record = GraphEvidence(
            evidence_id="ev-finding-1",
            kind="source_location",
            path="app.py",
            start_line=1,
            start_column=0,
            end_line=1,
            end_column=12,
            statement="user_input()",
            claim_level="static",
            verification_status="not_runtime_verified",
            rule_id="MZ-TEST-001",
            finding_id="finding-1",
        )
        graph = build_intelligence_graph(
            {"app.py": "value = user_input()\n"},
            evidence_records=[record],
        )
        self.assertTrue(any(node.kind == "finding" for node in graph.nodes))
        self.assertTrue(any(node.kind == "rule" and node.label == "MZ-TEST-001" for node in graph.nodes))
        self.assertTrue(any(edge.relation == "references_rule" for edge in graph.edges))
        self.assertTrue(any(edge.relation == "supported_by" for edge in graph.edges))
        self.assertTrue(any(edge.relation == "located_in" for edge in graph.edges))

    def test_unknown_evidence_symbol_is_diagnostic_not_fabricated(self):
        record = GraphEvidence(
            evidence_id="ev-orphan",
            kind="source_location",
            path="app.py",
            start_line=1,
            start_column=0,
            end_line=1,
            end_column=5,
            statement="value",
            claim_level="static",
            verification_status="not_verified",
            symbol_id="does-not-exist",
        )
        graph = build_intelligence_graph(
            {"app.py": "value = 1\n"},
            evidence_records=[record],
        )
        self.assertIn(
            "evidence_symbol_unresolved",
            {item["code"] for item in graph.diagnostics},
        )
        self.assertFalse(any(
            node.symbol_id == "does-not-exist" for node in graph.nodes
        ))

    def test_non_python_files_create_visible_coverage_gap(self):
        graph = build_intelligence_graph({
            "app.py": "value = 1\n",
            "web/app.ts": "export const value = 1;\n",
        })
        self.assertEqual(graph.status, "partial")
        self.assertIn(
            "unsupported_language_not_indexed",
            {item["code"] for item in graph.diagnostics},
        )
        self.assertEqual(graph.source_files, 2)

    def test_rejects_path_traversal_and_noncanonical_paths(self):
        for path in ("../secret.py", "/tmp/app.py", "pkg\\app.py", "pkg//app.py"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    build_intelligence_graph({path: "value = 1\n"})

    def test_rejects_non_text_source(self):
        with self.assertRaises(TypeError):
            build_intelligence_graph({"app.py": b"not text"})

    def test_rejects_invalid_evidence_status_and_location(self):
        bad_status = GraphEvidence(
            evidence_id="ev-bad-status", kind="source_location", path="app.py",
            start_line=1, start_column=0, end_line=1, end_column=1,
            statement="x", claim_level="static", verification_status="exploitable",
        )
        with self.assertRaises(ValueError):
            build_intelligence_graph({"app.py": "x = 1\n"}, evidence_records=[bad_status])
        bad_location = GraphEvidence(
            evidence_id="ev-bad-location", kind="source_location", path="app.py",
            start_line=0, start_column=0, end_line=1, end_column=1,
            statement="x", claim_level="static", verification_status="not_verified",
        )
        with self.assertRaises(ValueError):
            build_intelligence_graph({"app.py": "x = 1\n"}, evidence_records=[bad_location])

    def test_static_graph_rejects_runtime_attestation(self):
        record = GraphEvidence(
            evidence_id="ev-runtime-claim",
            kind="source_location",
            path="app.py",
            start_line=1,
            start_column=0,
            end_line=1,
            end_column=5,
            statement="value",
            claim_level="runtime",
            verification_status="runtime_verified",
        )
        with self.assertRaises(ValueError):
            build_intelligence_graph(
                {"app.py": "value = 1\n"}, evidence_records=[record]
            )

    def test_authorization_links_are_scoped_to_exact_handler_declaration(self):
        graph = build_intelligence_graph({
            "app.py": (
                "@app.get('/public')\n"
                "def view():\n"
                "    pass\n"
                "@require_auth\n"
                "@app.get('/private')\n"
                "def view():\n"
                "    pass\n"
            ),
        })
        links = [
            edge for edge in graph.edges
            if edge.relation == "has_declared_authorization"
        ]
        self.assertEqual(len(links), 1, graph.to_dict())
        source = next(
            node for node in graph.nodes
            if node.kind == "api_endpoint" and "/private" in node.label
        )
        self.assertEqual(links[0].source_id, source.node_id)

    def test_attack_candidate_links_only_exact_handler_declaration(self):
        graph = build_intelligence_graph({
            "app.py": (
                "import subprocess\n"
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/first')\n"
                "def run(request):\n"
                "    raw = request.args.get('cmd')\n"
                "    subprocess.run(raw, shell=True)\n"
                "@app.get('/second')\n"
                "def run(request):\n"
                "    pass\n"
            )
        })
        candidates = [node for node in graph.nodes if node.kind == "attack_path_candidate"]
        self.assertTrue(candidates)
        links = [
            edge for edge in graph.edges
            if edge.relation == "contains_static_attack_candidate"
        ]
        self.assertEqual(len(links), 1, graph.to_dict())
        endpoint = next(
            node for node in graph.nodes
            if node.kind == "api_endpoint" and "/first" in node.label
        )
        self.assertEqual(links[0].source_id, endpoint.node_id)
        self.assertEqual(links[0].resolution, "same_handler_declaration")
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")

    def test_ai_security_candidates_and_mcp_tools_are_in_graph(self):
        graph = build_intelligence_graph({
            "app.py": (
                "def handler(request):\n"
                "    prompt = request.json['prompt']\n"
                "    answer = llm.invoke(prompt)\n"
                "    eval(answer)\n"
                "@mcp.tool()\n"
                "def delete_record(record_id):\n"
                "    return record_id\n"
            )
        })
        self.assertTrue(any(node.kind == "ai_security_candidate" for node in graph.nodes))
        self.assertTrue(any(node.kind == "mcp_tool" for node in graph.nodes))
        self.assertTrue(any(
            item.kind.startswith("ai_")
            and item.claim_level == "static"
            and item.verification_status == "not_runtime_verified"
            for item in graph.evidence
        ))
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")

    def test_remediation_report_links_only_to_indexed_finding(self):
        record = GraphEvidence(
            evidence_id="ev-finding-123",
            kind="source_location",
            path="app.py",
            start_line=1,
            start_column=0,
            end_line=1,
            end_column=5,
            statement="value",
            claim_level="static",
            verification_status="not_runtime_verified",
            finding_id="finding-123",
        )
        report = {
            "schema": "mizan.repair-verification.v1",
            "request": {
                "schema": "repair-request.v1",
                "finding_id": "finding-123",
            },
            "head_before": "a" * 40,
            "patch": {"applied": True, "changed_files": ["app.py"]},
            "tests": {"ran": True, "passed": True, "returncode": 0},
            "finding_check": {
                "original_finding_id": "finding-123",
                "original_still_fires": False,
                "new_findings_count": 0,
                "custom_rules_errors": [],
            },
            "verified": True,
            "transfer": {"requested": False, "done": False},
            "human_review_required": True,
        }
        graph = build_intelligence_graph(
            {"app.py": "value = 1\n"},
            evidence_records=[record],
            remediation_reports=[report],
        )
        self.assertTrue(any(node.kind == "remediation" for node in graph.nodes))
        self.assertTrue(any(node.kind == "verification_report" for node in graph.nodes))
        self.assertTrue(any(
            edge.relation == "addresses_finding"
            and edge.resolution == "verified_static"
            for edge in graph.edges
        ))
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")

    def test_remediation_report_without_indexed_finding_is_not_fabricated(self):
        report = {
            "schema": "mizan.repair-verification.v1",
            "request": {"schema": "repair-request.v1", "finding_id": "absent"},
            "head_before": "b" * 40,
            "patch": {"applied": True, "changed_files": ["app.py"]},
            "tests": {"ran": True, "passed": True, "returncode": 0},
            "finding_check": {
                "original_finding_id": "absent",
                "original_still_fires": False,
                "new_findings_count": 0,
                "custom_rules_errors": [],
            },
            "verified": True,
            "transfer": {"requested": False, "done": False},
            "human_review_required": True,
        }
        graph = build_intelligence_graph(
            {"app.py": "value = 1\n"},
            remediation_reports=[report],
        )
        self.assertFalse(any(
            node.kind == "finding" and node.label == "absent"
            for node in graph.nodes
        ))
        self.assertIn(
            "remediation_finding_not_indexed",
            {item["code"] for item in graph.diagnostics},
        )

    def test_graph_serialization_and_digest_are_deterministic(self):
        sources = {
            "z.py": "def z():\n    return 1\n",
            "a.py": "def a():\n    z()\n",
        }
        first = build_intelligence_graph(sources)
        second = build_intelligence_graph(dict(reversed(list(sources.items()))))
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.digest(), second.digest())

    def test_syntax_error_keeps_partial_graph_and_diagnostic(self):
        graph = build_intelligence_graph({
            "good.py": "def good():\n    pass\n",
            "bad.py": "def broken(:\n    pass\n",
        })
        self.assertEqual(graph.status, "partial")
        self.assertIn("python-syntax-error", {
            item["code"] for item in graph.diagnostics
        })
        self.assertTrue(any(node.path == "good.py" for node in graph.nodes))

    def test_duplicate_external_evidence_is_rejected(self):
        record = GraphEvidence(
            evidence_id="ev-duplicate", kind="source_location", path="app.py",
            start_line=1, start_column=0, end_line=1, end_column=1,
            statement="x", claim_level="static", verification_status="not_verified",
        )
        with self.assertRaises(ValueError):
            build_intelligence_graph(
                {"app.py": "x = 1\n"}, evidence_records=[record, record]
            )


if __name__ == "__main__":
    unittest.main()
