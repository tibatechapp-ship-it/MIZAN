import unittest

from mizan.security_graph import build_security_graph


class SecurityGraphTests(unittest.TestCase):
    def test_graph_uses_explicit_evidence_edges_only(self):
        findings = [{
            "id": "finding-1", "rule": "dependency-vuln",
            "severity": "high", "occurrences": [{
                "file": "src/app.py", "line": 12,
                "dependency": {
                    "name": "requests", "ecosystem": "PyPI", "version": "2.0"
                },
                "vulnerability_id": "CVE-2026-12345",
            }],
        }]
        graph = build_security_graph(findings)
        self.assertEqual(graph["state"], "complete")
        self.assertEqual(graph["causal_edges_claimed"], 0)
        self.assertEqual(
            {edge["kind"] for edge in graph["edges"]},
            {"located-in", "references-dependency", "references-vulnerability"},
        )
        self.assertEqual(
            {node["kind"] for node in graph["nodes"]},
            {"finding", "file", "dependency", "vulnerability"},
        )

    def test_graph_excludes_absolute_and_traversal_paths(self):
        findings = [{
            "id": "f", "occurrences": [
                {"file": "../outside.py"},
                {"file": "/etc/passwd"},
                {"file": "C:\\outside\\secret.py"},
                {"file": "src/inside.py"},
            ],
        }]
        graph = build_security_graph(findings)
        file_nodes = [n["path"] for n in graph["nodes"] if n["kind"] == "file"]
        self.assertEqual(file_nodes, ["src/inside.py"])

    def test_static_flow_requires_consistent_line_evidence(self):
        findings = [{"id": "f", "occurrences": []}]
        valid = {
            "id": "flow-1", "finding_id": "f", "file": "src/app.py",
            "source_lines": [2, 4], "sink_line": 8,
            "source_family": "request", "sink_kind": "subprocess",
            "analysis_scope": "single-file-static",
        }
        invalid = {**valid, "id": "flow-2", "source_lines": [9]}
        graph = build_security_graph(findings, [valid, invalid])
        kinds = {edge["kind"] for edge in graph["edges"]}
        self.assertIn("has-static-flow", kinds)
        self.assertIn("has-source-location", kinds)
        self.assertIn("has-sink-location", kinds)
        flow_nodes = [n for n in graph["nodes"] if n["kind"] == "static-flow"]
        self.assertEqual(len(flow_nodes), 1)

    def test_cross_file_references_become_explicit_graph_edges(self):
        references = {
            "module_imports": [{
                "source_module": "app", "source_file": "app.py",
                "target_module": "service", "target_file": "service.py",
                "status": "resolved-in-repo",
            }],
            "symbol_references": [{
                "source_module": "app", "source_file": "app.py",
                "target_module": "service", "target_file": "service.py",
                "symbol": "run", "status": "resolved-in-repo",
            }],
            "call_site_references": [{
                "source_module": "app", "source_file": "app.py",
                "target_module": "service", "target_file": "service.py",
                "symbol": "run", "line": 9, "column": 4,
                "call_form": "direct-imported-symbol",
                "resolution_kind": "imported-symbol",
                "caller_scope": "function", "caller_function": "dispatch",
                "caller_definition_line": 3, "target_definition_line": 1,
                "status": "resolved-in-repo",
            }],
            "unresolved_references": [{
                "source_module": "app", "target": "external",
                "status": "unresolved",
            }],
        }
        graph = build_security_graph([], cross_file_references=references)
        self.assertEqual(
            {edge["kind"] for edge in graph["edges"]},
            {
                "imports-module", "references-symbol",
                "contains-call-site", "calls-function",
            },
        )
        self.assertEqual(
            {node["kind"] for node in graph["nodes"]},
            {"module", "symbol", "call-site", "function"},
        )
        self.assertEqual(graph["causal_edges_claimed"], 0)

    def test_class_method_call_target_is_not_labelled_top_level(self):
        references = {
            "call_site_references": [{
                "status": "resolved-in-repo",
                "source_module": "app", "target_module": "service",
                "symbol": "run", "target_class": "Worker",
                "source_file": "app.py", "target_file": "service.py",
                "line": 4, "column": 4,
                "call_form": "imported-class-method",
                "resolution_kind": "imported-class-method",
                "caller_scope": "function", "caller_function": "handler",
                "caller_definition_line": 2, "target_definition_line": 7,
                "target_method_kind": "instance",
            }],
        }
        graph = build_security_graph([], cross_file_references=references)
        target = next(
            node for node in graph["nodes"]
            if node["kind"] == "function" and node.get("class_name") == "Worker"
        )
        self.assertEqual(target["symbol"], "Worker.run")
        self.assertEqual(target["scope"], "class-method")
        self.assertEqual(target["method_kind"], "instance")
        self.assertEqual(target["definition_line"], 7)

    def test_graph_preserves_lexical_receiver_and_inheritance_metadata(self):
        references = {
            "call_site_references": [{
                "status": "resolved-in-repo",
                "source_module": "child", "target_module": "base",
                "symbol": "run", "target_class": "Base",
                "source_file": "child.py", "target_file": "base.py",
                "line": 8, "column": 15,
                "call_form": "self-method",
                "resolution_kind": "inherited-method",
                "caller_scope": "function", "caller_function": "Child.handle",
                "caller_definition_line": 5, "target_definition_line": 2,
                "caller_class": "Child", "caller_method": "handle",
                "receiver_kind": "self", "inheritance_depth": 1,
                "target_method_kind": "instance",
            }],
        }
        graph = build_security_graph([], cross_file_references=references)
        call_node = next(node for node in graph["nodes"] if node["kind"] == "call-site")
        caller = next(
            node for node in graph["nodes"]
            if node["kind"] == "function" and node.get("class_name") == "Child"
        )
        target = next(
            node for node in graph["nodes"]
            if node["kind"] == "function" and node.get("class_name") == "Base"
        )
        self.assertEqual(call_node["receiver_kind"], "self")
        self.assertEqual(call_node["inheritance_depth"], 1)
        self.assertEqual(call_node["target_method_kind"], "instance")
        self.assertEqual(caller["method_name"], "handle")
        self.assertEqual(target["scope"], "class-method")
        self.assertEqual(graph["causal_edges_claimed"], 0)

    def test_graph_caps_are_fail_visible(self):
        from unittest.mock import patch
        findings = [
            {"id": f"f-{i}", "occurrences": []}
            for i in range(4)
        ]
        with patch("mizan.security_graph.MAX_GRAPH_NODES", 2):
            graph = build_security_graph(findings)
        self.assertEqual(graph["state"], "partial")
        self.assertTrue(graph["truncated"])
        self.assertEqual(graph["node_count"], 2)


if __name__ == "__main__":
    unittest.main()
