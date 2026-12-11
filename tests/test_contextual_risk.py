"""Tests for evidence-gated contextual risk prioritization."""
import unittest

from mizan.contextual_risk import (
    ContextualRiskInput,
    RiskEvidence,
    RiskFact,
    assessment_digest,
    assess_contextual_risk,
)


class ContextualRiskTests(unittest.TestCase):
    def evidence(self, key):
        return RiskEvidence(
            evidence_id=key,
            statement=f"Reviewed static context: {key}",
            path="app.py",
            line=10,
        )

    def test_context_adjustments_require_linked_evidence(self):
        item = ContextualRiskInput(
            finding_id="F-1",
            base_severity="high",
            confidence=0.8,
            facts=(
                RiskFact("exposure", "internet", "ev-internet"),
                RiskFact("asset_criticality", "critical", "ev-asset"),
                RiskFact("authentication", "absent", "ev-auth"),
            ),
            evidence=(
                self.evidence("ev-internet"),
                self.evidence("ev-asset"),
                self.evidence("ev-auth"),
            ),
        )
        result = assess_contextual_risk(item)
        self.assertEqual(result.base_score, 70)
        self.assertEqual(result.contextual_score, 100)
        self.assertEqual(result.priority, "critical")
        self.assertEqual(result.runtime_reachability, "not_assessed")
        self.assertEqual(result.exploitability, "not_assessed")

    def test_unknown_context_never_increases_priority(self):
        item = ContextualRiskInput(
            "F-2", "medium", 0.5,
            (RiskFact("exposure", "unknown", "ev-1"),
             RiskFact("flow_status", "not_assessed", "ev-2")),
            (self.evidence("ev-1"), self.evidence("ev-2")),
        )
        result = assess_contextual_risk(item)
        self.assertEqual(result.contextual_score, result.base_score)
        self.assertEqual(result.unknown_context, ("exposure", "flow_status"))

    def test_missing_evidence_fails_closed(self):
        item = ContextualRiskInput(
            "F-3", "high", 0.9,
            (RiskFact("exposure", "internet", "missing"),), (),
        )
        with self.assertRaises(ValueError):
            assess_contextual_risk(item)

    def test_runtime_attestation_is_rejected(self):
        record = RiskEvidence(
            "ev-runtime", "runtime proof", claim_level="runtime",
            verification_status="runtime_verified",
        )
        item = ContextualRiskInput("F-4", "high", 0.9, (), (record,))
        with self.assertRaises(ValueError):
            assess_contextual_risk(item)

    def test_duplicate_and_invalid_facts_are_rejected(self):
        evidence = self.evidence("ev-1")
        duplicate = ContextualRiskInput(
            "F-5", "low", 0.5,
            (RiskFact("exposure", "internet", "ev-1"),
             RiskFact("exposure", "internal", "ev-1")),
            (evidence,),
        )
        with self.assertRaises(ValueError):
            assess_contextual_risk(duplicate)

    def test_confidence_range_is_validated(self):
        item = ContextualRiskInput("F-6", "low", 1.1, (), ())
        with self.assertRaises(ValueError):
            assess_contextual_risk(item)

    def test_invalid_evidence_line_type_is_rejected(self):
        record = RiskEvidence(
            "ev-line", "source location", path="app.py", line=True
        )
        item = ContextualRiskInput("F-8", "low", 0.5, (), (record,))
        with self.assertRaises(ValueError):
            assess_contextual_risk(item)

    def test_context_fact_requires_string_values(self):
        item = ContextualRiskInput(
            "F-9", "low", 0.5,
            (RiskFact("exposure", "internet", "ev-1"),),
            (self.evidence("ev-1"),),
        )
        malformed = ContextualRiskInput(
            item.finding_id, item.base_severity, item.confidence,
            (RiskFact("exposure", "internet", "ev-1"),), item.evidence,
        )
        self.assertEqual(assess_contextual_risk(malformed).contextual_score, 30)

    def test_digest_is_deterministic(self):
        item = ContextualRiskInput(
            "F-7", "medium", 0.7,
            (RiskFact("data_sensitivity", "sensitive", "ev-1"),),
            (self.evidence("ev-1"),),
        )
        result = assess_contextual_risk(item)
        self.assertEqual(assessment_digest(result), assessment_digest(result))


if __name__ == "__main__":
    unittest.main()
