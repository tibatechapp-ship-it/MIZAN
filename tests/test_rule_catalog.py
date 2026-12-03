"""Consistency checks for MIZAN's canonical source-security rule catalog."""

import unittest
from pathlib import Path

from mizan.plugins import PLUGINS
from mizan.rule_catalog import (
    AI_DANGEROUS_DESERIALIZATION_RULE_ID,
    GOLDEN_BENCHMARK_RULE_IDS,
    RULE_CATALOG,
    SECURITY_PLUGIN_RULE_IDS,
    SECURITY_RULE_IDS,
    UNAUTHORIZED_OBJECT_ACCESS_RULE_ID,
)


class RuleCatalogTests(unittest.TestCase):
    def test_rule_ids_are_unique_and_complete(self):
        self.assertEqual(len(SECURITY_RULE_IDS), 34)
        self.assertEqual(len(set(SECURITY_RULE_IDS)), 34)
        self.assertEqual(len(SECURITY_PLUGIN_RULE_IDS), 32)
        self.assertEqual(len(GOLDEN_BENCHMARK_RULE_IDS), 25)

    def test_plugin_registry_is_derived_from_the_catalog(self):
        security = next(
            plugin for plugin in PLUGINS if plugin.name == "security"
        )
        self.assertEqual(tuple(security.rules), SECURITY_PLUGIN_RULE_IDS)

    def test_non_plugin_emitters_are_explicitly_registered(self):
        self.assertIn(
            AI_DANGEROUS_DESERIALIZATION_RULE_ID, SECURITY_RULE_IDS
        )
        self.assertIn(
            UNAUTHORIZED_OBJECT_ACCESS_RULE_ID, SECURITY_RULE_IDS
        )
        self.assertEqual(
            {
                rule.rule_id
                for rule in RULE_CATALOG
                if rule.emitter != "plugin:security"
            },
            {
                AI_DANGEROUS_DESERIALIZATION_RULE_ID,
                UNAUTHORIZED_OBJECT_ACCESS_RULE_ID,
            },
        )

    def test_every_rule_has_implementation_and_test_provenance(self):
        root = Path(__file__).resolve().parents[1]
        for rule in RULE_CATALOG:
            with self.subTest(rule=rule.rule_id):
                self.assertTrue((root / rule.implementation).is_file())
                self.assertTrue(rule.test_paths)
                for test_path in rule.test_paths:
                    self.assertTrue((root / test_path).is_file(), test_path)
                self.assertIn(
                    rule.measurement_scope,
                    {"golden-25", "targeted-only"},
                )


if __name__ == "__main__":
    unittest.main()
