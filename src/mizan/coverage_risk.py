"""Conservative coverage and finding-risk assessments for MAGED.

Unknown denominators and unmeasured risk dimensions remain explicit. This
module deliberately does not manufacture percentages or a composite score.
"""
from __future__ import annotations

from typing import Any


def _metric(numerator: int | None, denominator: int | None, unit: str,
            unknown_reason: str) -> dict[str, Any]:
    if denominator is None or numerator is None:
        return {
            "status": "unknown",
            "numerator": None,
            "denominator": None,
            "unit": unit,
            "reason": unknown_reason,
        }
    if (isinstance(numerator, bool) or isinstance(denominator, bool)
            or not isinstance(numerator, int) or not isinstance(denominator, int)
            or numerator < 0 or denominator < 0 or numerator > denominator):
        raise ValueError("coverage counts must be non-negative integers with numerator <= denominator")
    if denominator == 0:
        return {
            "status": "not_applicable",
            "numerator": 0,
            "denominator": 0,
            "unit": unit,
            "reason": "No eligible items were declared for this dimension.",
        }
    return {
        "status": "complete" if numerator == denominator else "partial",
        "numerator": numerator,
        "denominator": denominator,
        "unit": unit,
        "reason": None if numerator == denominator else "Some eligible items were not evaluated.",
    }


def build_coverage_metrics(required_sections: list[str],
                           sections: list[dict[str, Any]], *,
                           file_counts: dict[str, int] | None = None,
                           language_counts: dict[str, int] | None = None,
                           rule_counts: dict[str, int] | None = None) -> dict[str, Any]:
    """Build explicit numerator/denominator metrics without guessing inventory.

    File/language/rule counts are accepted only from producer-native counters.
    The current MAGED scanner adapter does not yet expose those denominators,
    so callers must leave them unknown rather than infer them from findings.
    """
    required = set(required_sections)
    completed = {
        item.get("name") for item in sections
        if isinstance(item, dict) and item.get("status") == "completed"
    }
    scanner = _metric(len(required & completed), len(required), "scanner-sections",
                      "Required scanner section inventory is unavailable.")

    def inventory(counts: dict[str, int] | None, unit: str) -> dict[str, Any]:
        if counts is None:
            return _metric(None, None, unit,
                           f"No producer-native eligible/analyzed {unit} counters are available.")
        eligible = counts.get("eligible")
        analyzed = counts.get("analyzed")
        return _metric(analyzed, eligible, unit,
                       f"No producer-native eligible/analyzed {unit} counters are available.")

    return {
        "scanner_sections": scanner,
        "files": inventory(file_counts, "files"),
        "languages": inventory(language_counts, "languages"),
        "rules": inventory(rule_counts, "rules"),
    }


def source_inventory_counts(analysis: dict[str, Any], *,
                           collection_complete: bool = True
                           ) -> tuple[dict[str, int] | None,
                                      dict[str, int] | None]:
    """Read analyzer-native file/language counters when discovery is complete."""
    if not collection_complete or not isinstance(analysis, dict):
        return None, None
    inventory = analysis.get("source_inventory")
    if not isinstance(inventory, dict):
        return None, None
    eligible = inventory.get("eligible_files")
    analyzed = inventory.get("analyzed_files")
    languages = inventory.get("languages")
    if (isinstance(eligible, bool) or isinstance(analyzed, bool)
            or not isinstance(eligible, int) or not isinstance(analyzed, int)
            or eligible < 0 or analyzed < 0 or analyzed > eligible
            or not isinstance(languages, dict)):
        return None, None

    language_eligible = 0
    language_analyzed = 0
    for counts in languages.values():
        if not isinstance(counts, dict):
            return None, None
        total = counts.get("eligible_files")
        done = counts.get("analyzed_files")
        if (isinstance(total, bool) or isinstance(done, bool)
                or not isinstance(total, int) or not isinstance(done, int)
                or total < 0 or done < 0 or done > total):
            return None, None
        if total == 0:
            continue
        language_eligible += 1
        if done == total:
            language_analyzed += 1

    if (
        sum(item["eligible_files"] for item in languages.values()) != eligible
        or sum(item["analyzed_files"] for item in languages.values()) != analyzed
    ):
        return None, None

    return (
        {"eligible": eligible, "analyzed": analyzed},
        {"eligible": language_eligible, "analyzed": language_analyzed},
    )


def assess_finding_risk(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a non-numeric, evidence-bounded risk assessment for one finding."""
    severity = finding.get("severity")
    if not isinstance(severity, str) or severity not in {
        "critical", "high", "medium", "low", "info", "warning", "unknown"
    }:
        severity = "unknown"

    has_static_flow = any(
        isinstance(item, dict) and isinstance(item.get("flow_evidence"), dict)
        for item in finding.get("occurrences", [])
    )
    reachability = "static-candidate" if has_static_flow else None
    reachability_state = "static-only" if has_static_flow else "unknown"

    missing = ["confidence", "impact", "priority"]
    if not has_static_flow:
        missing.append("reachability")

    return {
        "model_version": "mizan.risk.v1",
        "assessment_state": "not_assessed",
        "dimensions": {
            "severity": {"value": severity, "state": "reported-by-scanner"},
            "confidence": {"value": None, "state": "unknown"},
            "reachability": {"value": reachability, "state": reachability_state},
            "impact": {"value": None, "state": "unknown"},
        },
        "priority": {"value": "not_assessed", "state": "not_assessed"},
        "missing_dimensions": missing,
        "score": None,
        "limitations": [
            "Scanner-reported severity is preserved and is not a calibrated risk score.",
            "Static flow evidence is a candidate path, not runtime reachability.",
            "Confidence and impact require independent evidence not present in this finding contract.",
        ],
    }
