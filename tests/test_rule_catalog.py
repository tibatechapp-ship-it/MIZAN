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
    CI_FINDING_RULES,
    REPO_HEALTH_CHECKS,
    DEPENDENCY_FINDING_RULES,
    DEPENDENCY_ADVISORY_SCHEMA_ID,
    MIZAN_SBOM_SCHEMA_ID,
    OSV_FINDING_ID_PREFIX,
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


    def test_subsystem_signal_ids_are_unique_and_provenanced(self):
        groups = (CI_FINDING_RULES, REPO_HEALTH_CHECKS, DEPENDENCY_FINDING_RULES)
        all_ids = [item.signal_id for group in groups for item in group]
        self.assertEqual(len(all_ids), 22)
        self.assertEqual(len(set(all_ids)), len(all_ids))
        root = Path(__file__).resolve().parents[1]
        for group in groups:
            for item in group:
                with self.subTest(signal=item.signal_id):
                    self.assertTrue((root / item.implementation).is_file())
                    self.assertTrue(item.test_paths)
                    for path in item.test_paths:
                        self.assertTrue((root / path).is_file(), path)

    def test_output_contract_ids_and_osv_namespace_are_stable(self):
        self.assertEqual(DEPENDENCY_ADVISORY_SCHEMA_ID, "dependency-advisory.v1")
        self.assertEqual(MIZAN_SBOM_SCHEMA_ID, "mizan-sbom.v1")
        self.assertEqual(OSV_FINDING_ID_PREFIX, "osv-")

    def test_subsystem_signal_kinds_keep_semantics_separate(self):
        self.assertEqual({x.signal_kind for x in CI_FINDING_RULES}, {"scanner-finding"})
        self.assertEqual({x.signal_kind for x in REPO_HEALTH_CHECKS}, {"posture-check"})
        self.assertEqual({x.signal_kind for x in DEPENDENCY_FINDING_RULES}, {"inventory-finding"})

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
