"""Wave 7-J-2 tests: the ATT&CK categorical reference layer contract.

The layer is display-only reference data — these tests lock its honest
contract offline (no network): provenance on every mapping record, every
technique resolving against the embedded pinned-snapshot metadata, the
mapped rule-id set matching the registries exactly, explicit no-technique
records for the robustness/integrity classes, and read-only additive
enrichment over findings that never mutates the caller's data.

Written in unittest style so the docs-consistency gate's discovery
(unittest.TestLoader) and pytest count the same suite — the measured
counter contract.
"""

import unittest

from mizan.attack_ref import (
    ANALYZER_EMITTED_EXTRA,
    ATTACK_MAPPING,
    ATTACK_SNAPSHOT,
    ATTACK_TECHNIQUES,
    attach_attack_reference,
    attack_reference_for_rule,
    mapping_surface,
)
from mizan.plugins import PLUGINS


def _security_rule_ids():
    ids = set()
    for plugin in PLUGINS:
        if plugin.category == "security":
            ids.update(plugin.rules)
    return ids


class TestProvenanceContract(unittest.TestCase):
    """Every mapping record carries its provenance verbatim."""

    def test_every_mapping_has_source_license_fetched_at(self):
        for record in ATTACK_MAPPING:
            assert record["source"], record["rule_id"]
            assert record["license"], record["rule_id"]
            assert record["fetched_at"], record["rule_id"]
            assert "MITRE ATT&CK" in record["source"], record["rule_id"]

    def test_snapshot_metadata_is_complete(self):
        self.assertEqual(ATTACK_SNAPSHOT["tag"], "v20.1")
        self.assertEqual(len(ATTACK_SNAPSHOT["upstream_sha256"]), 64)
        self.assertGreater(ATTACK_SNAPSHOT["upstream_bytes"], 0)
        self.assertGreater(ATTACK_SNAPSHOT["upstream_objects"], 0)
        self.assertEqual(ATTACK_SNAPSHOT["fetched_at"], "2026-11-29")
        self.assertIn("royalty-free", ATTACK_SNAPSHOT["license"])
        self.assertIn("NOTICE.md", ATTACK_SNAPSHOT["attribution"])

    def test_every_mapped_technique_resolves_with_metadata(self):
        for record in ATTACK_MAPPING:
            tid = record["technique_id"]
            if tid is None:
                self.assertEqual(
                    record["relationship"],
                    "no-categorical-technique-recorded")
                continue
            tech = ATTACK_TECHNIQUES[tid]
            self.assertEqual(record["technique_name"], tech["name"])
            self.assertEqual(record["technique_tactics"],
                             list(tech["tactics"]))
            self.assertEqual(record["technique_url"], tech["url"])
            self.assertTrue(record["technique_url"].startswith(
                "https://attack.mitre.org/techniques/"))
            self.assertEqual(record["relationship"],
                             "vulnerable-pattern-for")


class TestMappingSurface(unittest.TestCase):
    """The mapped set matches the registries exactly — no more, no less."""

    def test_mapped_ids_cover_registry_plus_extras(self):
        expected = _security_rule_ids() | set(ANALYZER_EMITTED_EXTRA)
        mapped = {m["rule_id"] for m in ATTACK_MAPPING}
        self.assertEqual(mapped, expected)

    def test_no_security_rule_left_unmapped(self):
        mapped = {m["rule_id"] for m in ATTACK_MAPPING}
        self.assertEqual(_security_rule_ids() - mapped, set())

    def test_no_unknown_rule_ids(self):
        mapped = {m["rule_id"] for m in ATTACK_MAPPING}
        self.assertEqual(
            mapped - _security_rule_ids() - set(ANALYZER_EMITTED_EXTRA),
            set())

    def test_analyzer_emitted_extras_are_mapped(self):
        mapped = {m["rule_id"] for m in ATTACK_MAPPING}
        for rule_id in ANALYZER_EMITTED_EXTRA:
            self.assertIn(rule_id, mapped)

    def test_quality_rules_stay_outside_the_security_layer(self):
        mapped = {m["rule_id"] for m in ATTACK_MAPPING}
        for plugin in PLUGINS:
            if plugin.category != "security":
                self.assertTrue(mapped.isdisjoint(plugin.rules))

    def test_mapping_surface_booleans_all_true(self):
        surface = mapping_surface()
        self.assertTrue(surface["every_mapping_has_provenance"])
        self.assertTrue(surface["every_technique_resolves"])
        self.assertTrue(surface["mapped_rule_ids_covered"])
        self.assertEqual(surface["registry_gap"],
                         list(ANALYZER_EMITTED_EXTRA))
        self.assertEqual(surface["mapping_count"], 34)
        self.assertEqual(surface["mapped"], 31)
        self.assertEqual(surface["recorded_without_technique"], 3)


class TestExplicitNoTechniqueRecords(unittest.TestCase):
    """A missing mapping is published with its reason — never invented."""

    def test_the_three_recorded_classes(self):
        by_rule = {m["rule_id"]: m for m in ATTACK_MAPPING}
        for rule_id in ("request-without-timeout",
                        "hardcoded-tmp-path",
                        "bidi-override-chars"):
            record = by_rule[rule_id]
            self.assertIsNone(record["technique_id"])
            self.assertTrue(record["rationale"], rule_id)
            self.assertTrue(record["source"] and record["license"])

    def test_null_mapping_never_carries_a_technique_name(self):
        for record in ATTACK_MAPPING:
            if record["technique_id"] is None:
                self.assertIsNone(record["technique_name"])
                self.assertIsNone(record["technique_tactics"])
                self.assertIsNone(record["technique_url"])


class TestEnrichment(unittest.TestCase):
    """attach_attack_reference is additive, read-only, never guessed."""

    def _finding(self, rule_id):
        return {"rule_id": rule_id, "severity": "high", "line": 12}

    def test_mapped_finding_carries_full_record(self):
        enriched = attach_attack_reference([self._finding("shell-true")])
        ref = enriched[0]["attack_ref"]
        self.assertTrue(ref["mapped"])
        self.assertEqual(ref["technique_id"], "T1059.004")
        self.assertEqual(ref["technique_name"], "Unix Shell")
        self.assertTrue(ref["license"])
        self.assertEqual(ref["fetched_at"], "2026-11-29")
        # the original fields survive verbatim, additively
        self.assertEqual(enriched[0]["rule_id"], "shell-true")
        self.assertEqual(enriched[0]["severity"], "high")

    def test_original_findings_are_not_mutated(self):
        finding = self._finding("sql-injection")
        attach_attack_reference([finding])
        self.assertNotIn("attack_ref", finding)

    def test_null_mapped_rule_records_mapped_false_with_reason(self):
        enriched = attach_attack_reference(
            [self._finding("request-without-timeout")])
        ref = enriched[0]["attack_ref"]
        self.assertFalse(ref["mapped"])
        self.assertIn("robustness/availability", ref["reason"])
        self.assertTrue(ref["license"] and ref["fetched_at"])

    def test_unknown_rule_id_records_no_guessed_technique(self):
        enriched = attach_attack_reference([self._finding("made-up-rule")])
        ref = enriched[0]["attack_ref"]
        self.assertFalse(ref["mapped"])
        self.assertIn("no categorical mapping recorded", ref["reason"])
        self.assertNotIn("technique_id", ref)


class TestLookupAPI(unittest.TestCase):
    """attack_reference_for_rule is exact: record or None, never guess."""

    def test_known_rule_returns_the_record(self):
        record = attack_reference_for_rule("hardcoded-secret-candidate")
        self.assertEqual(record["technique_id"], "T1552.001")
        self.assertEqual(record["technique_name"], "Credentials In Files")

    def test_quality_rule_returns_none(self):
        self.assertIsNone(attack_reference_for_rule("todo"))
        self.assertIsNone(attack_reference_for_rule("python-syntax-error"))

    def test_unknown_rule_returns_none(self):
        self.assertIsNone(attack_reference_for_rule("not-a-rule"))
        self.assertIsNone(attack_reference_for_rule(None))
