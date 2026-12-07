"""Contract tests for the versioned, fail-closed security rule registry."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from mizan.rule_catalog import RULE_CATALOG, SECURITY_RULE_IDS
from mizan.rule_registry import (
    DEFAULT_REGISTRY_PATH,
    RuleRegistryError,
    load_rule_registry,
    validate_rule_registry,
)


class RuleRegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = load_rule_registry()
        self.payload = json.loads(DEFAULT_REGISTRY_PATH.read_text(encoding="utf-8"))

    def test_registry_ids_match_the_existing_emitter_catalog(self):
        self.assertEqual(set(self.registry.rule_ids), set(SECURITY_RULE_IDS))
        self.assertEqual(len(self.registry.rule_ids), 34)
        self.assertEqual(len(set(self.registry.rule_ids)), 34)

    def test_registry_traceability_matches_canonical_rule_catalog(self):
        catalog = {item.rule_id: item for item in RULE_CATALOG}
        for rule in self.registry.rules:
            source = catalog[rule["rule_id"]]
            self.assertEqual(rule["family"], source.family)
            self.assertEqual(rule["emitter"], source.emitter)
            self.assertEqual(rule["implementation"], source.implementation)
            self.assertEqual(tuple(rule["test_paths"]), source.test_paths)
            self.assertEqual(rule["measurement_scope"], source.measurement_scope)

    def test_benchmark_scope_is_loaded_from_registry_data(self):
        self.assertEqual(len(self.registry.benchmark_rule_ids), 25)
        self.assertEqual(
            set(self.registry.benchmark_rule_ids),
            {
                rule["rule_id"] for rule in self.payload["rules"]
                if rule["measurement_scope"] == "golden-25"
            },
        )

    def test_unassessed_rules_are_not_production_eligible(self):
        self.assertEqual(self.registry.production_eligible_ids, ())
        for rule in self.registry.rules:
            self.assertFalse(rule["production_eligible"])
            self.assertEqual(rule["severity"]["status"], "not_assessed")
            self.assertEqual(rule["confidence"]["status"], "not_assessed")
            self.assertEqual(rule["evidence"]["status"], "not_assessed")
            self.assertEqual(rule["remediation"]["status"], "not_assessed")

    def test_duplicate_rule_ids_are_rejected(self):
        payload = copy.deepcopy(self.payload)
        payload["rules"].append(copy.deepcopy(payload["rules"][0]))
        with self.assertRaisesRegex(RuleRegistryError, "duplicate rule_id"):
            validate_rule_registry(payload)

    def test_missing_contract_field_is_rejected(self):
        payload = copy.deepcopy(self.payload)
        del payload["rules"][0]["evidence"]
        with self.assertRaisesRegex(RuleRegistryError, "evidence"):
            validate_rule_registry(payload)

    def test_production_promotion_requires_review_evidence(self):
        payload = copy.deepcopy(self.payload)
        payload["rules"][0]["production_eligible"] = True
        with self.assertRaisesRegex(RuleRegistryError, "lacks required review"):
            validate_rule_registry(payload)

    def test_unknown_registry_field_is_rejected(self):
        payload = copy.deepcopy(self.payload)
        payload["unexpected"] = True
        with self.assertRaisesRegex(RuleRegistryError, "unsupported fields"):
            validate_rule_registry(payload)

    def test_unknown_rule_field_is_rejected(self):
        payload = copy.deepcopy(self.payload)
        payload["rules"][0]["unreviewed_claim"] = "critical"
        with self.assertRaisesRegex(RuleRegistryError, "unsupported fields"):
            validate_rule_registry(payload)

    def test_false_positive_test_paths_must_be_non_empty_strings(self):
        payload = copy.deepcopy(self.payload)
        payload["rules"][0]["false_positive_tests"]["paths"] = [""]
        with self.assertRaisesRegex(RuleRegistryError, "non-empty paths"):
            validate_rule_registry(payload)

    def test_registry_byte_limit_is_enforced_before_json_parse(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "registry.json"
            path.write_bytes(b" " * 128)
            with self.assertRaisesRegex(RuleRegistryError, "max_bytes"):
                load_rule_registry(path, max_bytes=64)

    def test_registry_symlink_is_rejected_when_supported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target.json"
            target.write_text(DEFAULT_REGISTRY_PATH.read_text(encoding="utf-8"),
                              encoding="utf-8")
            link = root / "link.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable on this platform")
            with self.assertRaises(RuleRegistryError):
                load_rule_registry(link)


if __name__ == "__main__":
    unittest.main()
