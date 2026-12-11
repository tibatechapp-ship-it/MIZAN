"""Tests for bounded evidence-backed attack path correlation."""
import unittest

from mizan.attack_path_correlation import (
    AttackPathAnchor,
    AttackPathRelation,
    PathEvidence,
    correlate_attack_paths,
)


class AttackPathCorrelationTests(unittest.TestCase):
    def test_finds_only_evidence_backed_directed_dataflow_path(self):
        evidence = tuple(
            PathEvidence(f"ev-{i}", f"static transfer {i}", "app.py")
            for i in range(1, 4)
        )
        result = correlate_attack_paths(
            relations=(
                AttackPathRelation("source", "parameter", "argument_to_parameter",
                                   "resolved_static_call_boundary", "ev-2"),
                AttackPathRelation("parameter", "return", "parameter_to_return",
                                   "static_dataflow_candidate", "ev-3"),
            ),
            anchors=(
                AttackPathAnchor("source", "ev-1", "source"),
                AttackPathAnchor("return", "ev-3", "sink"),
            ),
            evidence=evidence,
        )
        self.assertEqual(len(result.paths), 1)
        self.assertEqual(result.paths[0].node_ids, ("source", "parameter", "return"))
        self.assertEqual(result.paths[0].runtime_reachability, "not_assessed")

    def test_disconnected_nodes_do_not_create_a_path(self):
        result = correlate_attack_paths(
            relations=(
                AttackPathRelation("a", "b", "argument_to_parameter",
                                   "resolved_static_call_boundary", "ev-1"),
            ),
            anchors=(
                AttackPathAnchor("a", "ev-1", "source"),
                AttackPathAnchor("z", "ev-2", "sink"),
            ),
            evidence=(
                PathEvidence("ev-1", "arg", "a.py"),
                PathEvidence("ev-2", "sink", "z.py"),
            ),
        )
        self.assertEqual(result.paths, ())

    def test_untrusted_relation_is_excluded_with_diagnostic(self):
        result = correlate_attack_paths(
            relations=(
                AttackPathRelation("a", "b", "calls", "resolved", "ev-1"),
            ),
            anchors=(
                AttackPathAnchor("a", "ev-1", "source"),
                AttackPathAnchor("b", "ev-1", "sink"),
            ),
            evidence=(PathEvidence("ev-1", "call site", "a.py"),),
        )
        self.assertEqual(result.paths, ())
        self.assertIn("relation_not_eligible", {
            item["code"] for item in result.diagnostics
        })

    def test_missing_relation_evidence_is_not_traversed(self):
        result = correlate_attack_paths(
            relations=(
                AttackPathRelation("a", "b", "taint_flows_to",
                                   "static_alias", "missing"),
            ),
            anchors=(
                AttackPathAnchor("a", "ev-1", "source"),
                AttackPathAnchor("b", "ev-2", "sink"),
            ),
            evidence=(
                PathEvidence("ev-1", "source", "a.py"),
                PathEvidence("ev-2", "sink", "b.py"),
            ),
        )
        self.assertEqual(result.paths, ())
        self.assertIn("relation_evidence_missing", {
            item["code"] for item in result.diagnostics
        })

    def test_correlates_interprocedural_taint_from_unified_graph(self):
        from mizan.attack_path_correlation import correlate_intelligence_graph
        from mizan.intelligence_graph import build_intelligence_graph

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
        result = correlate_intelligence_graph(graph)
        self.assertEqual(len(result.paths), 1, result.to_dict())
        self.assertEqual(
            result.paths[0].relation_types, ("taint_flows_to",)
        )
        self.assertEqual(result.paths[0].runtime_reachability, "not_assessed")
        self.assertFalse(result.execution_performed)

    def test_runtime_evidence_and_unbounded_limits_are_rejected(self):
        with self.assertRaises(ValueError):
            correlate_attack_paths(
                relations=(), anchors=(),
                evidence=(PathEvidence(
                    "ev-runtime", "runtime proof", "a.py",
                    verification_status="runtime_verified",
                ),),
            )
        with self.assertRaises(ValueError):
            correlate_attack_paths(relations=(), anchors=(), evidence=(), max_depth=100)


if __name__ == "__main__":
    unittest.main()
