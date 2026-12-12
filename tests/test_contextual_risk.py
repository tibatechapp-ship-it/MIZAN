"""Tests for explainable contextual risk prioritization."""
import unittest

from mizan.contextual_risk import assess_contextual_risk


class ContextualRiskTests(unittest.TestCase):
    def test_scores_explicit_context_deterministically(self):
        context = {
            "finding_id": "f-1",
            "severity": "high",
            "confidence": 0.9,
            "asset_criticality": 5,
            "exposure": "internet_facing",
        }
        first = assess_contextual_risk(context)
        second = assess_contextual_risk(dict(reversed(list(context.items()))))
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.band, "high")
        self.assertEqual(first.status, "assessed")
        self.assertEqual(first.runtime_reachability, "not_assessed")

    def test_missing_context_is_incomplete_not_guessed(self):
        result = assess_contextual_risk({"finding_id": "f-2", "severity": "high"})
        self.assertEqual(result.status, "incomplete")
        self.assertIsNone(result.score)
        self.assertEqual(result.band, "undetermined")
        self.assertIn("missing_explicit_context:exposure", result.reasons)

    def test_unknown_exposure_is_not_treated_as_public_or_safe(self):
        result = assess_contextual_risk({
            "finding_id": "f-3", "severity": "medium",
            "confidence": 0.8, "asset_criticality": 3, "exposure": "unknown",
        })
        self.assertEqual(dict(result.factors)["exposure"], "unknown")
        self.assertIn("exposure:unknown", result.reasons)

    def test_conflicting_severity_and_confidence_are_ranked_by_explicit_score(self):
        critical_low_confidence = assess_contextual_risk({
            "finding_id": "critical-low",
            "severity": "critical",
            "confidence": 0.1,
            "asset_criticality": 1,
            "exposure": "internal",
        })
        high_high_confidence = assess_contextual_risk({
            "finding_id": "high-high",
            "severity": "high",
            "confidence": 1.0,
            "asset_criticality": 5,
            "exposure": "internet_facing",
        })
        self.assertLess(critical_low_confidence.score, high_high_confidence.score)
        self.assertEqual(critical_low_confidence.exploitability, "not_assessed")
        self.assertEqual(high_high_confidence.runtime_reachability, "not_assessed")

    def test_rejects_out_of_range_confidence_and_criticality(self):
        base = {"finding_id": "f", "severity": "high", "confidence": 0.5,
                "asset_criticality": 3, "exposure": "internal"}
        for change in ({"confidence": 1.1}, {"asset_criticality": 6}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                assess_contextual_risk({**base, **change})


if __name__ == "__main__":
    unittest.main()
