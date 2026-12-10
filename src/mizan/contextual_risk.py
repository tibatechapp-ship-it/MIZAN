"""Explainable contextual risk prioritization over explicit, reviewed context.

The score is a triage aid. It is not exploitability, runtime reachability,
or a replacement for severity/CVSS. Missing context yields an incomplete
assessment rather than a guessed score.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Mapping


_SEVERITY = {"critical": 40.0, "high": 30.0, "medium": 20.0, "low": 10.0, "info": 3.0}
_EXPOSURE = {"internet_facing": 1.25, "internal": 1.0, "unknown": 1.0}


@dataclass(frozen=True, slots=True)
class ContextualRiskAssessment:
    assessment_id: str
    finding_id: str
    status: str
    score: float | None
    band: str
    factors: tuple[tuple[str, str], ...]
    reasons: tuple[str, ...]
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"

    def to_dict(self) -> dict:
        return asdict(self)


def assess_contextual_risk(context: Mapping) -> ContextualRiskAssessment:
    """Assess one finding using explicit severity, confidence, asset and exposure."""
    if not isinstance(context, Mapping):
        raise TypeError("risk context must be a mapping")
    finding_id = context.get("finding_id")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("finding_id must be a non-empty string")
    severity = context.get("severity")
    confidence = context.get("confidence")
    criticality = context.get("asset_criticality")
    exposure = context.get("exposure")
    missing = [
        name for name, value in (
            ("severity", severity), ("confidence", confidence),
            ("asset_criticality", criticality), ("exposure", exposure),
        ) if value is None
    ]
    if missing:
        status, score, band = "incomplete", None, "undetermined"
        reasons = tuple(f"missing_explicit_context:{name}" for name in missing)
        factors = ()
    else:
        if severity not in _SEVERITY:
            raise ValueError("severity must be critical/high/medium/low/info")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
            raise ValueError("confidence must be a number between 0 and 1")
        if isinstance(criticality, bool) or not isinstance(criticality, int) or not 1 <= criticality <= 5:
            raise ValueError("asset_criticality must be an integer from 1 to 5")
        if exposure not in _EXPOSURE:
            raise ValueError("exposure must be internet_facing/internal/unknown")
        asset_factor = 0.8 + (0.2 * criticality)
        score = round(min(
            100.0,
            _SEVERITY[severity] * float(confidence) * asset_factor * _EXPOSURE[exposure],
        ), 2)
        band = (
            "critical" if score >= 80 else
            "high" if score >= 60 else
            "medium" if score >= 35 else "low"
        )
        status = "assessed"
        reasons = (
            f"rule_severity:{severity}",
            f"rule_confidence:{float(confidence):.2f}",
            f"asset_criticality:{criticality}/5",
            f"exposure:{exposure}",
            "score_is_triage_priority_not_exploitability",
        )
        factors = tuple(sorted({
            "severity": severity,
            "confidence": f"{float(confidence):.2f}",
            "asset_criticality": str(criticality),
            "exposure": exposure,
            "asset_factor": f"{asset_factor:.2f}",
            "exposure_factor": f"{_EXPOSURE[exposure]:.2f}",
        }.items()))
    canonical = json.dumps(
        {"finding_id": finding_id, "status": status, "score": score,
         "band": band, "factors": factors, "reasons": reasons},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    assessment_id = "risk_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return ContextualRiskAssessment(
        assessment_id, finding_id, status, score, band, factors, reasons
    )
