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

    def test_external_evidence_statement_must_be_present_in_source_lines(self):
        record = GraphEvidence(
            evidence_id="ev-forged-statement",
            kind="source_location",
            path="app.py",
            start_line=1,
            start_column=0,
            end_line=1,
            end_column=20,
            statement="subprocess.run('unrelated')",
            claim_level="static",
            verification_status="not_verified",
        )
        with self.assertRaisesRegex(ValueError, "not present in its declared source lines"):
            build_intelligence_graph(
                {"app.py": "value = user_input()\n"},
                evidence_records=[record],
            )

    def test_external_evidence_cannot_overwrite_generated_ai_evidence(self):
        sources = {
            "app.py": (
                "def handle(request):\n"
                "    prompt = request.args.get('q')\n"
                "    response = client.chat.completions.create(messages=prompt)\n"
            ),
        }
        generated = build_intelligence_graph(sources)
        ai_record = next(
            item for item in generated.evidence
            if item.kind == "ai_security_untrusted_input_to_model"
        )
        collision = GraphEvidence(
            evidence_id=ai_record.evidence_id,
            kind="caller_supplied_override",
            path=ai_record.path,
            start_line=ai_record.start_line,
            start_column=ai_record.start_column,
            end_line=ai_record.end_line,
            end_column=ai_record.end_column,
            statement=ai_record.statement,
            claim_level="static",
            verification_status="not_runtime_verified",
        )
        with self.assertRaisesRegex(ValueError, "collides with existing graph evidence"):
            build_intelligence_graph(sources, evidence_records=[collision])

    def test_external_evidence_coordinates_reject_boolean_values(self):
        record = GraphEvidence(
            evidence_id="ev-bool-coordinate",
            kind="source_location",
            path="app.py",
            start_line=True,
            start_column=0,
            end_line=1,
            end_column=1,
            statement="x",
            claim_level="static",
            verification_status="not_verified",
        )
        with self.assertRaisesRegex(ValueError, "coordinates must be integers"):
            build_intelligence_graph(
                {"app.py": "x = 1\n"},
                evidence_records=[record],
            )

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

    def test_graph_includes_interprocedural_taint_candidate_and_evidence(self):
        graph = build_intelligence_graph({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "import subprocess\n"
                "def execute(command):\n"
                "    subprocess.run(command, shell=True)\n"
            ),
            "app.py": (
                "from pkg.worker import execute\n"
                "def route(request):\n"
                "    execute(request.args.get('cmd'))\n"
            ),
        })
        self.assertTrue(any(
            node.kind == "interprocedural_attack_candidate"
            for node in graph.nodes
        ))
        self.assertTrue(any(
            edge.relation == "taint_flows_to"
            and edge.resolution == "static_dataflow_candidate"
            for edge in graph.edges
        ))
        self.assertTrue(any(
            item.kind == "interprocedural_source_process_execution"
            for item in graph.evidence
        ))
        self.assertFalse(graph.execution_performed)

    def test_graph_integrates_ai_security_findings(self):
        graph = build_intelligence_graph({
            "app.py": (
                "def handle(request):\n"
                "    prompt = request.args.get('q')\n"
                "    response = client.chat.completions.create(messages=prompt)\n"
            ),
        })
        self.assertTrue(any(
            node.kind == "ai_security_candidate"
            for node in graph.nodes
        ))
        self.assertTrue(any(
            item.kind == "ai_security_untrusted_input_to_model"
            for item in graph.evidence
        ))
        self.assertTrue(any(
            node.kind == "finding" for node in graph.nodes
        ))
        self.assertFalse(graph.execution_performed)

    def test_graph_materializes_evidence_backed_attack_path_candidates(self):
        graph = build_intelligence_graph({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "import subprocess\n"
                "def execute(command):\n"
                "    subprocess.run(command, shell=True)\n"
            ),
            "app.py": (
                "from pkg.worker import execute\n"
                "def route(request):\n"
                "    execute(request.args.get('cmd'))\n"
            ),
        })
        path_nodes = [
            node for node in graph.nodes if node.kind == "attack_path_candidate"
        ]
        self.assertEqual(len(path_nodes), 1, graph.to_dict())
        path_node = path_nodes[0]
        self.assertTrue(any(
            edge.source_id == path_node.node_id
            and edge.relation == "supported_by"
            for edge in graph.edges
        ))
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")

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
        private_endpoint = next(
            node for node in graph.nodes
            if node.kind == "api_endpoint" and "/private" in node.label
        )
        self.assertEqual(links[0].source_id, private_endpoint.node_id)

    def test_attack_path_correlates_across_two_resolved_call_boundaries(self):
        graph = build_intelligence_graph({
            "app.py": (
                "import subprocess\n"
                "def execute(command):\n"
                "    subprocess.run(command, shell=True)\n"
                "def relay(command):\n"
                "    execute(command)\n"
                "def route(request):\n"
                "    relay(request.args.get('cmd'))\n"
            ),
        })
        paths = [
            node for node in graph.nodes if node.kind == "attack_path_candidate"
        ]
        self.assertEqual(len(paths), 1, graph.to_dict())
        path_node = paths[0]
        self.assertGreaterEqual(sum(
            edge.source_id == path_node.node_id and edge.relation == "supported_by"
            for edge in graph.edges
        ), 2)
        self.assertFalse(graph.execution_performed)
        self.assertEqual(graph.runtime_reachability, "not_assessed")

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
