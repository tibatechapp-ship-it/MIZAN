"""Contracts for the conservative Python AST rule registry."""
import unittest

from mizan.rule_registry import (
    PYTHON_AST_RULES,
    build_python_ast_registry,
    build_python_ast_rule_metrics,
    validate_python_ast_rule_ids,
)


class PythonAstRuleRegistryTests(unittest.TestCase):
    def test_registry_is_unique_and_versioned(self):
        registry = build_python_ast_registry()
        self.assertEqual(len(registry), len(PYTHON_AST_RULES))
        self.assertEqual(len(registry), len(set(PYTHON_AST_RULES)))
        self.assertTrue(all(item.rule_version for item in registry.values()))
        self.assertTrue(all(item.implementation == "src/mizan/analyzer.py"
                            for item in registry.values()))

    def test_uninstrumented_rules_remain_unknown(self):
        metrics = build_python_ast_rule_metrics([])
        self.assertEqual(metrics["state"], "unknown")
        self.assertIsNone(metrics["eligible"])
        self.assertEqual(metrics["evaluated"], 0)
        self.assertEqual(metrics["unknown"], len(PYTHON_AST_RULES))
        self.assertFalse(metrics["denominator_known"])

    def test_emitted_finding_does_not_increment_evaluated(self):
        metrics = build_python_ast_rule_metrics([
            {"rule": "dynamic-execution", "severity": "high"}
        ])
        self.assertEqual(metrics["evaluated"], 0)
        self.assertEqual(metrics["findings_emitted"], 1)
        self.assertEqual(metrics["emitted_by_rule"]["dynamic-execution"], 1)

    def test_unregistered_ast_rule_is_reported(self):
        metrics = build_python_ast_rule_metrics([
            {"rule": "new-unregistered-rule", "rule_source": "python-ast"}
        ])
        self.assertEqual(metrics["state"], "incomplete")
        self.assertEqual(metrics["unregistered_emitted_rules"],
                         ["new-unregistered-rule"])

    def test_registry_integrity_guard_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "unregistered"):
            validate_python_ast_rule_ids({"dynamic-execution",
                                          "new-unregistered-rule"})

    def test_all_catalog_entries_are_explicitly_uninstrumented(self):
        self.assertTrue(all(not item.evaluator_instrumented
                            for item in build_python_ast_registry().values()))


if __name__ == "__main__":
    unittest.main()
