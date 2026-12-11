"""Evidence-gated contextual prioritization for MIZAN findings.

This module ranks an existing finding using explicitly supplied, evidence-backed
project context. It does not create findings, infer exposure, or assert runtime
reachability/exploitability.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass


_SCHEMA = "mizan.contextual-risk.v1"
_BASE = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 5}
_ALLOWED_FACTS = {
    "exposure": {"internet", "internal", "unknown"},
    "asset_criticality": {"critical", "high", "medium", "low", "unknown"},
    "data_sensitivity": {"regulated", "sensitive", "public", "unknown"},
    "authentication": {"absent", "present", "unknown"},
    "flow_status": {"static_candidate", "unresolved", "not_assessed"},
}
_ALLOWED_EVIDENCE_STATUS = {"not_verified", "not_runtime_verified", "unknown"}


@dataclass(frozen=True, slots=True)
class RiskEvidence:
    evidence_id: str
    statement: str
    path: str | None = None
    line: int | None = None
    claim_level: str = "static"
    verification_status: str = "not_runtime_verified"


@dataclass(frozen=True, slots=True)
class RiskFact:
    name: str
    value: str
    evidence_id: str


@dataclass(frozen=True, slots=True)
class ContextualRiskInput:
    finding_id: str
    base_severity: str
    confidence: float
    facts: tuple[RiskFact, ...]
    evidence: tuple[RiskEvidence, ...]


@dataclass(frozen=True, slots=True)
class RiskAdjustment:
    fact: str
    value: str
    points: int
    evidence_id: str
    rationale: str


@dataclass(frozen=True, slots=True)
class ContextualRiskAssessment:
    schema: str
    finding_id: str
    base_severity: str
    base_score: int
    contextual_score: int
    priority: str
    confidence: float
    adjustments: tuple[RiskAdjustment, ...]
    unknown_context: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            **asdict(self),
            "adjustments": [asdict(item) for item in self.adjustments],
            "unknown_context": list(self.unknown_context),
            "evidence_ids": list(self.evidence_ids),
        }


def _priority(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def assess_contextual_risk(item: ContextualRiskInput) -> ContextualRiskAssessment:
    """Calculate a transparent priority score from evidence-backed context."""
    if not isinstance(item, ContextualRiskInput):
        raise TypeError("item must be ContextualRiskInput")
    if not isinstance(item.finding_id, str) or not item.finding_id.strip():
        raise ValueError("finding_id must be non-empty")
    if item.base_severity not in _BASE:
        raise ValueError(f"unsupported base_severity: {item.base_severity!r}")
    if isinstance(item.confidence, bool) or not isinstance(item.confidence, (int, float)):
        raise ValueError("confidence must be a number between 0 and 1")
    if not 0 <= item.confidence <= 1:
        raise ValueError("confidence must be a number between 0 and 1")

    evidence_by_id: dict[str, RiskEvidence] = {}
    for record in item.evidence:
        if not isinstance(record, RiskEvidence):
            raise TypeError("evidence must contain RiskEvidence values")
        if not isinstance(record.evidence_id, str) or not record.evidence_id.strip():
            raise ValueError("evidence_id must be non-empty")
        if not isinstance(record.statement, str) or not record.statement.strip():
            raise ValueError("evidence statement must be non-empty")
        if record.evidence_id in evidence_by_id:
            raise ValueError(f"duplicate evidence_id: {record.evidence_id}")
        if record.claim_level != "static":
            raise ValueError("contextual risk v1 accepts static evidence only")
        if record.verification_status not in _ALLOWED_EVIDENCE_STATUS:
            raise ValueError("evidence status cannot claim runtime verification")
        if record.path is not None and (
            not isinstance(record.path, str) or not record.path.strip()
        ):
            raise ValueError("evidence path must be a non-empty string when provided")
        if record.line is not None and (
            isinstance(record.line, bool) or not isinstance(record.line, int)
            or record.line < 1
        ):
            raise ValueError("evidence line must be a positive integer")
        evidence_by_id[record.evidence_id] = record

    facts_seen: set[str] = set()
    adjustments: list[RiskAdjustment] = []
    unknown: list[str] = []
    score = _BASE[item.base_severity]
    for fact in item.facts:
        if not isinstance(fact, RiskFact):
            raise TypeError("facts must contain RiskFact values")
        if not isinstance(fact.name, str) or not isinstance(fact.value, str):
            raise ValueError("context fact name and value must be strings")
        if not isinstance(fact.evidence_id, str) or not fact.evidence_id.strip():
            raise ValueError("context fact evidence_id must be non-empty")
        if fact.name not in _ALLOWED_FACTS:
            raise ValueError(f"unsupported context fact: {fact.name!r}")
        if fact.name in facts_seen:
            raise ValueError(f"duplicate context fact: {fact.name}")
        facts_seen.add(fact.name)
        if fact.value not in _ALLOWED_FACTS[fact.name]:
            raise ValueError(f"invalid value for {fact.name}: {fact.value!r}")
        if fact.evidence_id not in evidence_by_id:
            raise ValueError(f"context fact {fact.name} references missing evidence")
        points, rationale = 0, ""
        if fact.value == "unknown" or fact.value in {"unresolved", "not_assessed"}:
            unknown.append(fact.name)
            rationale = "Unknown or unresolved context does not increase priority."
        elif fact.name == "exposure" and fact.value == "internet":
            points, rationale = 10, "Internet exposure increases potential attack surface."
        elif fact.name == "asset_criticality" and fact.value == "critical":
            points, rationale = 10, "Critical asset context increases business impact."
        elif fact.name == "asset_criticality" and fact.value == "high":
            points, rationale = 5, "High criticality increases business impact."
        elif fact.name == "data_sensitivity" and fact.value == "regulated":
            points, rationale = 10, "Regulated data context increases impact."
        elif fact.name == "data_sensitivity" and fact.value == "sensitive":
            points, rationale = 5, "Sensitive data context increases impact."
        elif fact.name == "authentication" and fact.value == "absent":
            points, rationale = 10, "Evidence indicates no authentication boundary."
        elif fact.name == "flow_status" and fact.value == "static_candidate":
            points, rationale = 5, "A static flow candidate exists; runtime reachability remains unassessed."
        else:
            rationale = "This context does not increase priority under the v1 policy."
        score += points
        adjustments.append(RiskAdjustment(
            fact.name, fact.value, points, fact.evidence_id, rationale
        ))

    adjustments.sort(key=lambda x: (x.fact, x.value, x.evidence_id))
    unknown.sort()
    evidence_ids = tuple(sorted({fact.evidence_id for fact in item.facts}))
    return ContextualRiskAssessment(
        schema=_SCHEMA,
        finding_id=item.finding_id,
        base_severity=item.base_severity,
        base_score=_BASE[item.base_severity],
        contextual_score=min(score, 100),
        priority=_priority(min(score, 100)),
        confidence=float(item.confidence),
        adjustments=tuple(adjustments),
        unknown_context=tuple(unknown),
        evidence_ids=evidence_ids,
    )


def assessment_digest(result: ContextualRiskAssessment) -> str:
    payload = json.dumps(
        result.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True, slots=True)
class ContextualRiskGraphLink:
    schema: str
    finding_id: str
    finding_node_id: str
    assessment: ContextualRiskAssessment
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "finding_id": self.finding_id,
            "finding_node_id": self.finding_node_id,
            "assessment": self.assessment.to_dict(),
            "execution_performed": self.execution_performed,
            "runtime_reachability": self.runtime_reachability,
        }


def assess_graph_finding_context(
    graph,
    item: ContextualRiskInput,
) -> ContextualRiskGraphLink:
    """Attach an evidence-backed risk assessment to an existing graph finding."""
    assessment = assess_contextual_risk(item)
    nodes = getattr(graph, "nodes", None)
    graph_evidence = getattr(graph, "evidence", None)
    if nodes is None or graph_evidence is None:
        raise TypeError("graph must expose nodes and evidence collections")
    evidence_by_id = {}
    for record in graph_evidence:
        evidence_id = getattr(record, "evidence_id", None)
        if not isinstance(evidence_id, str) or not evidence_id:
            raise TypeError("graph evidence records must have non-empty evidence IDs")
        if evidence_id in evidence_by_id:
            raise ValueError(f"duplicate graph evidence_id: {evidence_id}")
        evidence_by_id[evidence_id] = record
    for supplied in item.evidence:
        indexed = evidence_by_id.get(supplied.evidence_id)
        if indexed is None:
            raise ValueError(
                f"context evidence {supplied.evidence_id!r} is not present in the graph"
            )
        if (
            indexed.path != supplied.path
            or indexed.start_line != supplied.line
            or indexed.statement != supplied.statement
            or indexed.claim_level != supplied.claim_level
            or indexed.verification_status != supplied.verification_status
        ):
            raise ValueError(
                f"context evidence {supplied.evidence_id!r} does not exactly match "
                "graph evidence metadata"
            )
    finding = next((
        node for node in nodes
        if node.kind == "finding" and node.label == assessment.finding_id
    ), None)
    if finding is None:
        raise ValueError(
            f"finding {assessment.finding_id!r} does not exist in the supplied graph"
        )
    return ContextualRiskGraphLink(
        schema="mizan.contextual-risk-graph-link.v1",
        finding_id=assessment.finding_id,
        finding_node_id=finding.node_id,
        assessment=assessment,
    )
