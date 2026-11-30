"""Wave 7-J-4 tests: the MITRE ATLAS AI-threat reference layer contract.

The layer is display-only reference data — these tests lock its honest
contract offline (no network): provenance on every mapping record, every
technique resolving against the embedded pinned-snapshot metadata, the
mapped rule-id set matching the registries exactly, the explicit
non-AI-surface reason for every recorded-without-technique rule, official
mitigations resolving from ATLAS's own relationship data, and read-only
additive enrichment over findings that never mutates the caller's data.

Written in unittest style so the docs-consistency gate's discovery
(unittest.TestLoader) and pytest count the same suite — the measured
counter contract.
"""

import unittest

from mizan.atlas_ref import (
    ANALYZER_EMITTED_EXTRA,
    ATLAS_MAPPING,
    ATLAS_MITIGATIONS,
    ATLAS_SNAPSHOT,
    ATLAS_TECHNIQUES,
    attach_atlas_reference,
    atlas_reference_for_rule,
    countermeasures_for_rule,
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
        for record in ATLAS_MAPPING:
            assert record["source"], record["rule_id"]
            assert record["license"], record["rule_id"]
            assert record["fetched_at"], record["rule_id"]
            assert "MITRE ATLAS" in record["source"], record["rule_id"]

    def test_snapshot_metadata_is_complete(self):
        self.assertEqual(ATLAS_SNAPSHOT["repo"], "mitre-atlas/atlas-data")
        self.assertEqual(ATLAS_SNAPSHOT["tag"], "v2026.11")
        self.assertEqual(ATLAS_SNAPSHOT["asset"], "stix-atlas.json")
        self.assertEqual(len(ATLAS_SNAPSHOT["upstream_sha256"]), 64)
        self.assertGreater(ATLAS_SNAPSHOT["upstream_bytes"], 0)
        self.assertGreater(ATLAS_SNAPSHOT["upstream_objects"], 0)
        self.assertEqual(ATLAS_SNAPSHOT["fetched_at"], "2026-11-30")
        self.assertIn("Apache-2.0", ATLAS_SNAPSHOT["license"])
        self.assertIn("NOTICE.md", ATLAS_SNAPSHOT["attribution"])

    def test_every_mapped_technique_resolves_with_metadata(self):
        for record in ATLAS_MAPPING:
            tid = record["technique_id"]
            if tid is None:
                self.assertEqual(
                    record["relationship"],
                    "no-ai-surface-technique-recorded")
                continue
            tech = ATLAS_TECHNIQUES[tid]
            self.assertEqual(record["technique_name"], tech["name"])
            self.assertEqual(record["technique_tactics"],
                             list(tech["tactics"]))
            self.assertEqual(record["technique_url"], tech["url"])
            self.assertTrue(record["technique_url"].startswith(
                "https://atlas.mitre.org/techniques/"))
            self.assertEqual(record["relationship"],
                             "vulnerable-pattern-for")


class TestMappingSurface(unittest.TestCase):
    """The mapped set matches the registries exactly — no more, no less."""

    def test_mapped_ids_cover_registry_plus_extras(self):
        expected = _security_rule_ids() | set(ANALYZER_EMITTED_EXTRA)
        mapped = {m["rule_id"] for m in ATLAS_MAPPING}
        self.assertEqual(mapped, expected)

    def test_no_security_rule_left_unmapped(self):
        mapped = {m["rule_id"] for m in ATLAS_MAPPING}
        self.assertEqual(_security_rule_ids() - mapped, set())

    def test_no_unknown_rule_ids(self):
        mapped = {m["rule_id"] for m in ATLAS_MAPPING}
        self.assertEqual(
            mapped - _security_rule_ids() - set(ANALYZER_EMITTED_EXTRA),
            set())

    def test_mapping_surface_booleans_all_true(self):
        surface = mapping_surface()
        self.assertTrue(surface["every_mapping_has_provenance"])
        self.assertTrue(surface["every_technique_resolves"])
        self.assertTrue(surface["every_mitigation_resolves"])
        self.assertTrue(surface["mapped_rule_ids_covered"])
        self.assertEqual(surface["registry_gap"],
                         list(ANALYZER_EMITTED_EXTRA))
        self.assertEqual(surface["mapping_count"], 34)
        self.assertEqual(surface["mapped"], 5)
        self.assertEqual(surface["recorded_without_technique"], 29)
        self.assertEqual(surface["technique_count"], 3)
        self.assertEqual(surface["mitigation_count"], 13)


class TestExplicitNoTechniqueRecords(unittest.TestCase):
    """A missing mapping is published with its reason — never invented."""

    def test_non_ai_rules_recorded_with_explicit_reason(self):
        by_rule = {m["rule_id"]: m for m in ATLAS_MAPPING}
        for rule_id in ("sql-injection", "shell-true",
                        "request-without-timeout"):
            record = by_rule[rule_id]
            self.assertIsNone(record["technique_id"], rule_id)
            self.assertIn("non-AI surface", record["rationale"], rule_id)
            self.assertIn("ATT&CK Enterprise layer (wave 7-J-2)",
                          record["rationale"], rule_id)
            self.assertTrue(record["source"] and record["license"])

    def test_null_mapping_never_carries_a_technique_name(self):
        for record in ATLAS_MAPPING:
            if record["technique_id"] is None:
                self.assertIsNone(record["technique_name"])
                self.assertIsNone(record["technique_tactics"])
                self.assertIsNone(record["technique_url"])


class TestOfficialMitigations(unittest.TestCase):
    """Countermeasures resolve from ATLAS's own relationship data."""

    def test_mapped_rule_serves_official_mitigations(self):
        result = countermeasures_for_rule("torch-unsafe-load")
        self.assertTrue(result["mapped"])
        self.assertEqual(result["technique_id"], "AML.T0011.000")
        ids = [m["mitigation_id"] for m in result["mitigations"]]
        self.assertEqual(ids, ["AML.M0011", "AML.M0013", "AML.M0014",
                               "AML.M0016", "AML.M0018"])
        for m in result["mitigations"]:
            self.assertTrue(m["url"].startswith(
                "https://atlas.mitre.org/mitigations/"))
            self.assertEqual(ATLAS_MITIGATIONS[m["mitigation_id"]]["name"],
                             m["name"])
            self.assertTrue(m["source"] and m["license"]
                            and m["fetched_at"])

    def test_mitigation_counts_match_the_pinned_bundle(self):
        self.assertEqual(
            len(countermeasures_for_rule("hf-unpinned-download")
                ["mitigations"]), 8)
        self.assertEqual(
            len(countermeasures_for_rule("hardcoded-secret-candidate")
                ["mitigations"]), 3)
        self.assertEqual(
            len(countermeasures_for_rule("ai-dangerous-deserialization")
                ["mitigations"]), 5)

    def test_non_ai_and_unknown_rules_get_zero_mitigations(self):
        result = countermeasures_for_rule("sql-injection")
        self.assertFalse(result["mapped"])
        self.assertIn("non-AI surface", result["reason"])
        self.assertEqual(result["mitigations"], [])
        unknown = countermeasures_for_rule("made-up-rule")
        self.assertFalse(unknown["mapped"])
        self.assertEqual(unknown["mitigations"], [])
        self.assertNotIn("technique_id", unknown)


class TestEnrichment(unittest.TestCase):
    """attach_atlas_reference is additive, read-only, never guessed."""

    def _finding(self, rule_id):
        return {"rule_id": rule_id, "severity": "high", "line": 12}

    def test_mapped_finding_carries_full_record(self):
        enriched = attach_atlas_reference(
            [self._finding("torch-unsafe-load")])
        ref = enriched[0]["atlas_ref"]
        self.assertTrue(ref["mapped"])
        self.assertEqual(ref["technique_id"], "AML.T0011.000")
        self.assertEqual(ref["technique_name"], "Unsafe AI Artifacts")
        self.assertEqual(ref["technique_tactics"], ["execution"])
        self.assertIn("Apache-2.0", ref["license"])
        self.assertEqual(ref["fetched_at"], "2026-11-30")
        self.assertEqual(enriched[0]["rule_id"], "torch-unsafe-load")
        self.assertEqual(enriched[0]["severity"], "high")

    def test_original_findings_are_not_mutated(self):
        finding = self._finding("hf-trust-remote-code")
        attach_atlas_reference([finding])
        self.assertNotIn("atlas_ref", finding)

    def test_null_mapped_rule_records_mapped_false_with_reason(self):
        enriched = attach_atlas_reference([self._finding("sql-injection")])
        ref = enriched[0]["atlas_ref"]
        self.assertFalse(ref["mapped"])
        self.assertIn("non-AI surface", ref["reason"])
        self.assertTrue(ref["license"] and ref["fetched_at"])

    def test_unknown_rule_id_records_no_guessed_technique(self):
        enriched = attach_atlas_reference([self._finding("made-up-rule")])
        ref = enriched[0]["atlas_ref"]
        self.assertFalse(ref["mapped"])
        self.assertIn("no AI-surface mapping recorded", ref["reason"])
        self.assertNotIn("technique_id", ref)


class TestLookupAPI(unittest.TestCase):
    """atlas_reference_for_rule is exact: record or None, never guess."""

    def test_known_rule_returns_the_record(self):
        record = atlas_reference_for_rule("hf-unpinned-download")
        self.assertEqual(record["technique_id"], "AML.T0010.003")
        self.assertEqual(record["technique_name"], "Model Repository")

    def test_quality_rule_returns_none(self):
        self.assertIsNone(atlas_reference_for_rule("todo"))
        self.assertIsNone(atlas_reference_for_rule("python-syntax-error"))

    def test_unknown_rule_returns_none(self):
        self.assertIsNone(atlas_reference_for_rule("not-a-rule"))
        self.assertIsNone(atlas_reference_for_rule(None))


if __name__ == "__main__":
    unittest.main()
