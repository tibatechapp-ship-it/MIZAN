"""Wave 7.4-completion gate artifacts — the fingerprint guard.

The mandatory FP gate (scripts/measure_74_gate.py, MEASUREMENT.md §11)
pinned a pre-change baseline (git-stashed analyzer) and measured the
after state. This test locks the published verdict against artifact
drift, mirroring the 7.5 discipline:

  * sample A (the 7-E quintet): before/after totals identical (54),
    every repo digest byte-identical, zero new-rule hits;
  * sample B (the 23-repo fp_gate sample): every repo digest
    byte-identical EXCEPT microsoft__markitdown, whose delta is
    EXACTLY the 4 manually-adjudicated xml-external-entity-parser
    candidates and nothing else — 0 false positives, new pinned
    totals 54/315.
"""

import json
import unittest
from pathlib import Path

RESULTS = Path(__file__).resolve().parent / "benchmark" / "results"
NEW_RULES = {
    "untrusted-proxy-header-trust",
    "xml-external-entity-parser",
    "xml-parser-dangerous-settings",
}
ADJUDICATED_REPO = "microsoft__markitdown"
ADJUDICATED_DELTA = 4


def _load(sample: str, state: str) -> dict:
    path = RESULTS / f"gate74_{state}_{sample}.json"
    return json.loads(path.read_text(encoding="utf-8"))


class Gate74ArtifactGuard(unittest.TestCase):

    def test_artifacts_exist_for_both_samples_and_states(self):
        for sample in ("quintet", "fp23"):
            for state in ("before", "after"):
                self.assertTrue(
                    (RESULTS / f"gate74_{state}_{sample}.json").exists())

    def test_quintet_zero_hits_and_digest_identical(self):
        before, after = _load("quintet", "before"), _load("quintet", "after")
        self.assertEqual(before["totals"]["total_findings"], 54)
        self.assertEqual(after["totals"]["total_findings"], 54)
        for rule in NEW_RULES:
            self.assertEqual(after["totals"]["new_rule_findings"][rule], 0)
        for rb, ra in zip(before["repos"], after["repos"]):
            self.assertEqual(rb["repo"], ra["repo"])
            self.assertEqual(
                rb["digest"], ra["digest"],
                f"{rb['repo']}: prior findings must stay "
                f"fingerprint-identical on sample A")

    def test_fp23_delta_is_exactly_the_adjudicated_candidates(self):
        before, after = _load("fp23", "before"), _load("fp23", "after")
        self.assertEqual(before["totals"]["total_findings"], 311)
        self.assertEqual(after["totals"]["total_findings"], 315)
        self.assertEqual(after["totals"]["new_rule_findings"][
            "xml-external-entity-parser"], ADJUDICATED_DELTA)
        for rule in NEW_RULES - {"xml-external-entity-parser"}:
            self.assertEqual(after["totals"]["new_rule_findings"][rule], 0)
        for rb, ra in zip(before["repos"], after["repos"]):
            self.assertEqual(rb["repo"], ra["repo"])
            if rb["repo"] == ADJUDICATED_REPO:
                by_rule = ra["by_rule"]
                hits = sum(
                    count for rule, count in by_rule.items()
                    if rule in NEW_RULES)
                self.assertEqual(hits, ADJUDICATED_DELTA)
                # nothing else moved in the adjudicated repo: the
                # non-new-rule inventory is unchanged
                legacy_b = {k: v for k, v in rb["by_rule"].items()
                            if k not in NEW_RULES}
                legacy_a = {k: v for k, v in ra["by_rule"].items()
                            if k not in NEW_RULES}
                self.assertEqual(legacy_b, legacy_a)
            else:
                self.assertEqual(
                    rb["digest"], ra["digest"],
                    f"{rb['repo']}: digest drift without adjudication "
                    f"is forbidden")
