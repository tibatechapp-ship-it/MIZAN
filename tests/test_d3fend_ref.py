"""Wave 7-J-3 tests: the MITRE D3FEND defensive display layer contract.

The layer chains the 7-J-2 categorical ATT&CK mapping into the official
D3FEND inferred-mapping artifact (pinned release 1.6.0). These tests
lock the honest contract offline (no network): complete snapshot
evidence, provenance on every record, official D3-ids everywhere, the
measured parent-fallback for T1059.004 recorded and never presented as
a direct mapping, and a display-only chain that never guesses.

Written in unittest style so the docs-consistency gate's discovery
(unittest.TestLoader) and pytest count the same suite.
"""

import unittest

from mizan.attack_ref import ATTACK_MAPPING, ATTACK_TECHNIQUES
from mizan.d3fend_ref import (
    D3FEND_SNAPSHOT,
    OFFICIAL_COUNTERMEASURES,
    PARENT_FALLBACK,
    countermeasures_for_rule,
    countermeasures_for_technique,
    d3fend_surface,
)


class TestSnapshotEvidence(unittest.TestCase):
    """The pinned artifacts carry complete, checkable evidence."""

    def test_snapshot_metadata_is_complete(self):
        self.assertEqual(D3FEND_SNAPSHOT["release"], "1.6.0")
        for field in ("ontology_sha256", "mappings_sha256"):
            self.assertEqual(len(D3FEND_SNAPSHOT[field]), 64)
        self.assertEqual(D3FEND_SNAPSHOT["ontology_bytes"], 4833645)
        self.assertEqual(D3FEND_SNAPSHOT["mappings_bytes"], 60304720)
        self.assertEqual(D3FEND_SNAPSHOT["ontology_objects"], 7688)
        self.assertEqual(D3FEND_SNAPSHOT["mappings_bindings"], 16249)
        self.assertEqual(D3FEND_SNAPSHOT["fetched_at"], "2026-11-29")
        self.assertIn("royalty-free", D3FEND_SNAPSHOT["license"])
        self.assertIn("NOTICE.md", D3FEND_SNAPSHOT["attribution"])

    def test_pinned_urls_use_the_versioned_release(self):
        self.assertIn("/1.6.0/", D3FEND_SNAPSHOT["ontology_url"])
        self.assertIn("/1.6.0/", D3FEND_SNAPSHOT["mappings_url"])


class TestCountermeasureContract(unittest.TestCase):
    """Every embedded record is provenance-complete with an official id."""

    def test_every_record_has_provenance_and_official_id(self):
        for tid, records in OFFICIAL_COUNTERMEASURES.items():
            for rec in records:
                self.assertTrue(rec["source"], tid)
                self.assertTrue(rec["license"], tid)
                self.assertEqual(rec["fetched_at"], "2026-11-29")
                self.assertTrue(rec["d3fend_id"].startswith("D3-"),
                                (tid, rec["d3fend_id"]))

    def test_technique_keys_are_attack_ref_techniques(self):
        mapped = {m["technique_id"] for m in ATTACK_MAPPING
                  if m["technique_id"] is not None}
        self.assertEqual(set(OFFICIAL_COUNTERMEASURES), mapped)

    def test_measured_counts_are_locked(self):
        self.assertEqual(d3fend_surface()["countermeasure_records"], 68)
        self.assertEqual(len(OFFICIAL_COUNTERMEASURES["T1059"]), 15)
        self.assertEqual(len(OFFICIAL_COUNTERMEASURES["T1190"]), 14)
        self.assertEqual(len(OFFICIAL_COUNTERMEASURES["T1552.001"]), 11)
        self.assertEqual(len(OFFICIAL_COUNTERMEASURES["T1110.002"]), 14)
        self.assertEqual(len(OFFICIAL_COUNTERMEASURES["T1557"]), 9)
        self.assertEqual(len(OFFICIAL_COUNTERMEASURES["T1040"]), 1)
        self.assertEqual(len(OFFICIAL_COUNTERMEASURES["T1195.002"]), 4)

    def test_the_parent_fallback_claim_is_recorded(self):
        self.assertEqual(OFFICIAL_COUNTERMEASURES["T1059.004"], ())
        self.assertEqual(PARENT_FALLBACK, {"T1059.004": "T1059"})

    def test_surface_booleans_all_true(self):
        surface = d3fend_surface()
        self.assertTrue(surface["every_record_has_provenance"])
        self.assertTrue(surface["every_record_has_official_id"])
        self.assertEqual(surface["techniques_covered"], 8)
        self.assertEqual(surface["parent_fallbacks"],
                         {"T1059.004": "T1059"})


class TestTechniqueLookup(unittest.TestCase):
    """countermeasures_for_technique: direct, fallback, or None."""

    def test_direct_lookup_serves_records_verbatim(self):
        layer = countermeasures_for_technique("T1190")
        self.assertIsNone(layer["via_parent"])
        self.assertEqual(len(layer["countermeasures"]), 14)
        first = layer["countermeasures"][0]
        self.assertEqual(first["d3fend_id"], "D3-APCA")
        self.assertEqual(first["relationship"], "Detect")

    def test_sub_technique_serves_parent_with_fallback_marked(self):
        layer = countermeasures_for_technique("T1059.004")
        self.assertEqual(layer["via_parent"], "T1059")
        self.assertEqual(len(layer["countermeasures"]), 15)

    def test_unknown_technique_returns_none_never_a_guess(self):
        self.assertIsNone(countermeasures_for_technique("T9999"))
        self.assertIsNone(countermeasures_for_technique(None))


class TestRuleChain(unittest.TestCase):
    """countermeasures_for_rule chains 7-J-2 into D3FEND honestly."""

    def test_mapped_rule_chains_through_the_parent_fallback(self):
        record = countermeasures_for_rule("shell-true")
        self.assertTrue(record["mapped"])
        self.assertEqual(record["technique_id"], "T1059.004")
        self.assertEqual(record["via_parent"], "T1059")
        self.assertTrue(record["countermeasures"])
        self.assertTrue(record["license"] and record["fetched_at"])

    def test_direct_mapped_rule_has_no_fallback(self):
        record = countermeasures_for_rule("sql-injection")
        self.assertTrue(record["mapped"])
        self.assertEqual(record["technique_id"], "T1190")
        self.assertIsNone(record["via_parent"])
        self.assertEqual(len(record["countermeasures"]), 14)

    def test_null_mapped_rule_records_mapped_false_with_reason(self):
        record = countermeasures_for_rule("request-without-timeout")
        self.assertFalse(record["mapped"])
        self.assertIn("robustness/availability", record["reason"])
        self.assertEqual(record["countermeasures"], [])

    def test_unknown_rule_records_no_guessed_countermeasure(self):
        record = countermeasures_for_rule("made-up-rule")
        self.assertFalse(record["mapped"])
        self.assertIn("no categorical mapping recorded",
                      record["reason"])
        self.assertEqual(record["countermeasures"], [])

    def test_all_mapped_rules_resolve_without_crash(self):
        for record in ATTACK_MAPPING:
            result = countermeasures_for_rule(record["rule_id"])
            self.assertIn(result["mapped"], (True, False))
            self.assertTrue(result["license"] and result["fetched_at"])
