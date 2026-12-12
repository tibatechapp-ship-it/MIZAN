"""Human-gated bridge from verified repair reports into graph evidence."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace

from .integrations.repair_request import REPAIR_SCHEMA
from .integrations.verify_repair import VERIFY_SCHEMA
from .intelligence_graph import (
    GraphEdge,
    GraphEvidence,
    GraphNode,
    IntelligenceGraph,
    _stable_id,
)


def _canonical_digest(payload: object) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _matching_evidence(graph: IntelligenceGraph, finding_id: str):
    return tuple(sorted(
        (
            item for item in graph.evidence
            if item.finding_id == finding_id
            and item.kind != "remediation_verification_report"
        ),
        key=lambda item: item.evidence_id,
    ))


def evidence_digest_for_finding(
    graph: IntelligenceGraph, finding_id: str
) -> str:
    """Return the stable digest that must travel through repair and verification."""
    if not isinstance(graph, IntelligenceGraph):
        raise TypeError("graph must be an IntelligenceGraph")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("finding_id must be a non-empty string")
    records = _matching_evidence(graph, finding_id)
    if not records:
        raise ValueError("finding has no graph evidence to bind")
    payload = [
        {
            "evidence_id": item.evidence_id,
            "kind": item.kind,
            "path": item.path,
            "start_line": item.start_line,
            "start_column": item.start_column,
            "end_line": item.end_line,
            "end_column": item.end_column,
            "statement": item.statement,
            "claim_level": item.claim_level,
            "verification_status": item.verification_status,
            "rule_id": item.rule_id,
            "finding_id": item.finding_id,
        }
        for item in records
    ]
    return _canonical_digest(payload)


def record_remediation_verification(
    graph: IntelligenceGraph, report: dict
) -> IntelligenceGraph:
    """Attach a measured repair report; never execute a patch or transfer a branch."""
    if not isinstance(graph, IntelligenceGraph):
        raise TypeError("graph must be an IntelligenceGraph")
    if not isinstance(report, dict) or report.get("schema") != VERIFY_SCHEMA:
        raise ValueError(f"report schema must be {VERIFY_SCHEMA!r}")

    request = report.get("request")
    if not isinstance(request, dict) or request.get("schema") != REPAIR_SCHEMA:
        raise ValueError("verification report has no valid repair-request block")
    finding_id = request.get("finding_id")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("report request finding_id is missing")
    if request.get("human_review_required") is not True or report.get(
        "human_review_required"
    ) is not True:
        raise ValueError("human_review_required must remain true")

    finding_nodes = [
        node for node in graph.nodes
        if node.kind == "finding" and node.label == finding_id
    ]
    if not finding_nodes:
        raise ValueError("originating finding is not present in the intelligence graph")

    evidence = request.get("evidence")
    if not isinstance(evidence, dict):
        raise ValueError("report request evidence is missing")
    file_path = evidence.get("file")
    line = evidence.get("line")
    rule_id = evidence.get("rule_id")
    if (
        not isinstance(file_path, str) or not file_path
        or not isinstance(line, int) or isinstance(line, bool) or line < 1
        or not isinstance(rule_id, str) or not rule_id
    ):
        raise ValueError("report evidence needs file, positive line, and rule_id")

    graph_records = tuple(
        item for item in _matching_evidence(graph, finding_id)
        if item.path == file_path
        and item.start_line == line
        and item.rule_id == rule_id
    )
    if not graph_records:
        raise ValueError("report evidence does not identify the graph's finding evidence")
    expected_digest = evidence_digest_for_finding(graph, finding_id)
    if request.get("evidence_digest") != expected_digest:
        raise ValueError("repair report evidence_digest does not match the intelligence graph")

    finding_check = report.get("finding_check")
    tests = report.get("tests")
    patch = report.get("patch")
    transfer = report.get("transfer")
    limits = report.get("isolation_limits")
    if not isinstance(finding_check, dict) or not isinstance(tests, dict):
        raise ValueError("report must include finding_check and tests")
    if finding_check.get("original_finding_id") != finding_id:
        raise ValueError("finding_check identity differs from the repair request")
    still_fires = finding_check.get("original_still_fires")
    new_count = finding_check.get("new_findings_count")
    custom_errors = finding_check.get("custom_rules_errors")
    if (
        not isinstance(still_fires, bool)
        or not isinstance(new_count, int) or isinstance(new_count, bool) or new_count < 0
        or not isinstance(custom_errors, list)
    ):
        raise ValueError("finding_check contains invalid measured fields")
    tests_ran = tests.get("ran")
    tests_passed = tests.get("passed")
    if not isinstance(tests_ran, bool) or not isinstance(tests_passed, bool):
        raise ValueError("test run status must be explicitly measured")
    zero_tests = tests.get("zero_tests_detected") is True
    measured_pass = (
        not still_fires and new_count == 0 and tests_ran and tests_passed
        and not zero_tests and not custom_errors
    )
    if report.get("verified") is not measured_pass:
        raise ValueError("report verified flag contradicts its measured checks")
    if (
        not isinstance(patch, dict)
        or not isinstance(patch.get("changed_files"), list)
        or not patch["changed_files"]
        or not all(isinstance(item, str) and item for item in patch["changed_files"])
    ):
        raise ValueError("report patch.changed_files must contain relative file paths")
    if not isinstance(limits, list) or not limits or not all(
        isinstance(item, str) and item for item in limits
    ):
        raise ValueError("report isolation_limits must be preserved")
    if not isinstance(transfer, dict):
        raise ValueError("report transfer state is missing")
    if transfer.get("done") is True and not (
        transfer.get("requested") is True
        and transfer.get("approved") is True
        and measured_pass
    ):
        raise ValueError("transfer state contradicts approval or verification")

    report_digest = _canonical_digest(report)
    evidence_id = "ev_remediation_" + report_digest[:24]
    status = "measured_pass" if measured_pass else "measured_failure"
    summary = {
        "report_schema": VERIFY_SCHEMA,
        "report_digest": report_digest,
        "finding_id": finding_id,
        "evidence_digest": expected_digest,
        "verified": measured_pass,
        "original_still_fires": still_fires,
        "new_findings_count": new_count,
        "tests_ran": tests_ran,
        "tests_passed": tests_passed,
        "changed_files": sorted(patch["changed_files"]),
        "isolation_limits": list(limits),
        "transfer": {
            "requested": bool(transfer.get("requested")),
            "approved": bool(transfer.get("approved")),
            "done": bool(transfer.get("done")),
        },
    }
    statement = json.dumps(
        summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    record = GraphEvidence(
        evidence_id=evidence_id,
        kind="remediation_verification_report",
        path=file_path,
        start_line=line,
        start_column=0,
        end_line=line,
        end_column=0,
        statement=statement,
        claim_level="external_verification_report",
        verification_status=status,
        rule_id=rule_id,
        finding_id=finding_id,
    )
    existing = next(
        (item for item in graph.evidence if item.evidence_id == evidence_id),
        None,
    )
    if existing is not None:
        if existing != record:
            raise ValueError("remediation evidence ID collision")
        return graph

    report_node_id = _stable_id(
        "n_", "remediation_verification", finding_id, report_digest
    )
    evidence_node_id = _stable_id("n_", "evidence", evidence_id)
    report_node = GraphNode(
        node_id=report_node_id,
        kind="remediation_verification",
        label=status,
        path=file_path,
    )
    evidence_node = GraphNode(
        node_id=evidence_node_id,
        kind="evidence",
        label=evidence_id,
        path=file_path,
    )
    new_edges = [
        GraphEdge(
            _stable_id(
                "e_", finding_nodes[0].node_id, report_node_id,
                "has_remediation_verification", status, evidence_id,
            ),
            finding_nodes[0].node_id, report_node_id,
            "has_remediation_verification", status, evidence_id,
        ),
        GraphEdge(
            _stable_id(
                "e_", report_node_id, evidence_node_id,
                "supported_by", "evidence_digest_match", evidence_id,
            ),
            report_node_id, evidence_node_id,
            "supported_by", "evidence_digest_match", evidence_id,
        ),
    ]
    existing_nodes = {node.node_id for node in graph.nodes}
    if report_node_id in existing_nodes or evidence_node_id in existing_nodes:
        raise ValueError("remediation graph node ID collision")
    for source_record in graph_records:
        source_node = next(
            (
                node for node in graph.nodes
                if node.kind == "evidence" and node.label == source_record.evidence_id
            ),
            None,
        )
        if source_node is None:
            raise ValueError("originating graph evidence node is missing")
        new_edges.append(GraphEdge(
            _stable_id(
                "e_", report_node_id, source_node.node_id,
                "verifies_against", "evidence_digest_match",
                source_record.evidence_id,
            ),
            report_node_id, source_node.node_id,
            "verifies_against", "evidence_digest_match",
            source_record.evidence_id,
        ))

    return replace(
        graph,
        nodes=tuple(sorted(
            (*graph.nodes, report_node, evidence_node),
            key=lambda item: item.node_id,
        )),
        edges=tuple(sorted(
            (*graph.edges, *new_edges), key=lambda item: item.edge_id
        )),
        evidence=tuple(sorted(
            (*graph.evidence, record), key=lambda item: item.evidence_id
        )),
    )


__all__ = [
    "evidence_digest_for_finding",
    "record_remediation_verification",
]
