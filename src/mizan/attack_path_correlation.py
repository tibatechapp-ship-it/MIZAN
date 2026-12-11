"""Evidence-gated correlation of source-to-sink attack-path candidates."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Iterable


_ALLOWED_RELATIONS = {
    "argument_to_parameter",
    "parameter_to_return",
    "return_to_callsite",
    "taint_flows_to",
}
_ALLOWED_RESOLUTIONS = {
    "resolved_static_call_boundary",
    "static_dataflow_candidate",
    "static_alias",
}
_ALLOWED_EVIDENCE = {"not_verified", "not_runtime_verified", "unknown"}


@dataclass(frozen=True, slots=True)
class PathEvidence:
    evidence_id: str
    statement: str
    path: str
    claim_level: str = "static"
    verification_status: str = "not_runtime_verified"


@dataclass(frozen=True, slots=True)
class AttackPathAnchor:
    node_id: str
    evidence_id: str
    role: str


@dataclass(frozen=True, slots=True)
class AttackPathRelation:
    source_node_id: str
    target_node_id: str
    relation: str
    resolution: str
    evidence_id: str


@dataclass(frozen=True, slots=True)
class CorrelatedAttackPath:
    path_id: str
    source_node_id: str
    sink_node_id: str
    node_ids: tuple[str, ...]
    relation_types: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    status: str = "static_attack_path_candidate"
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"


@dataclass(frozen=True, slots=True)
class AttackPathCorrelationResult:
    schema: str
    status: str
    paths: tuple[CorrelatedAttackPath, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "status": self.status,
            "paths": [asdict(item) for item in self.paths],
            "diagnostics": list(self.diagnostics),
            "execution_performed": self.execution_performed,
            "runtime_reachability": "not_assessed",
            "exploitability": "not_assessed",
        }


def _stable_id(*parts: object) -> str:
    payload = json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()
    return "ap_" + hashlib.sha256(payload).hexdigest()[:24]


def correlate_attack_paths(
    *,
    relations: Iterable[AttackPathRelation],
    anchors: Iterable[AttackPathAnchor],
    evidence: Iterable[PathEvidence],
    max_depth: int = 16,
    max_paths: int = 100,
) -> AttackPathCorrelationResult:
    """Find bounded directed paths between explicitly evidenced source/sink anchors.

    Only allowlisted static dataflow relations are traversed. This function
    does not infer source/sink roles, create evidence, or assess execution.
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 64:
        raise ValueError("max_depth must be an integer from 1 to 64")
    if isinstance(max_paths, bool) or not isinstance(max_paths, int) or not 1 <= max_paths <= 1000:
        raise ValueError("max_paths must be an integer from 1 to 1000")

    evidence_map = {}
    for item in evidence:
        if not isinstance(item, PathEvidence):
            raise TypeError("evidence must contain PathEvidence records")
        if not item.evidence_id or not item.statement.strip() or not item.path.strip():
            raise ValueError("evidence identifiers, statements, and paths must be non-empty")
        if item.claim_level != "static" or item.verification_status not in _ALLOWED_EVIDENCE:
            raise ValueError("runtime or non-static evidence cannot be used by this correlator")
        if item.evidence_id in evidence_map:
            raise ValueError(f"duplicate evidence_id: {item.evidence_id}")
        evidence_map[item.evidence_id] = item

    source_anchors, sink_anchors = [], []
    seen_anchor_keys = set()
    diagnostics = []
    for anchor in anchors:
        if not isinstance(anchor, AttackPathAnchor):
            raise TypeError("anchors must contain AttackPathAnchor records")
        if anchor.role not in {"source", "sink"} or not anchor.node_id:
            raise ValueError("anchor role must be source or sink and node_id non-empty")
        if anchor.evidence_id not in evidence_map:
            raise ValueError(f"anchor references missing evidence: {anchor.evidence_id}")
        key = (anchor.node_id, anchor.evidence_id, anchor.role)
        if key in seen_anchor_keys:
            raise ValueError("duplicate attack path anchor")
        seen_anchor_keys.add(key)
        (source_anchors if anchor.role == "source" else sink_anchors).append(anchor)

    adjacency = {}
    accepted = []
    seen_relations = set()
    for item in relations:
        if not isinstance(item, AttackPathRelation):
            raise TypeError("relations must contain AttackPathRelation records")
        if not item.source_node_id or not item.target_node_id or not item.evidence_id:
            raise ValueError("relation endpoints and evidence_id must be non-empty")
        if item.evidence_id not in evidence_map:
            diagnostics.append({
                "code": "relation_evidence_missing",
                "evidence_id": item.evidence_id,
                "message": "Relation omitted because its evidence record is absent.",
            })
            continue
        if item.relation not in _ALLOWED_RELATIONS or item.resolution not in _ALLOWED_RESOLUTIONS:
            diagnostics.append({
                "code": "relation_not_eligible",
                "evidence_id": item.evidence_id,
                "relation": item.relation,
                "resolution": item.resolution,
                "message": "Relation omitted because it is not an allowlisted static dataflow edge.",
            })
            continue
        key = (
            item.source_node_id, item.target_node_id, item.relation,
            item.resolution, item.evidence_id,
        )
        if key in seen_relations:
            continue
        seen_relations.add(key)
        accepted.append(item)
        adjacency.setdefault(item.source_node_id, []).append(item)

    for outgoing in adjacency.values():
        outgoing.sort(key=lambda x: (x.target_node_id, x.relation, x.evidence_id))

    paths = {}
    for source in sorted(source_anchors, key=lambda x: (x.node_id, x.evidence_id)):
        for sink in sorted(sink_anchors, key=lambda x: (x.node_id, x.evidence_id)):
            # Bounded breadth-first search; simple paths only.
            queue = [(source.node_id, (source.node_id,), (), ())]
            while queue and len(paths) < max_paths:
                current, node_path, rel_path, ev_path = queue.pop(0)
                if len(rel_path) >= max_depth:
                    continue
                for edge in adjacency.get(current, ()):
                    if edge.target_node_id in node_path:
                        continue
                    next_nodes = node_path + (edge.target_node_id,)
                    next_rels = rel_path + (edge.relation,)
                    next_evidence = ev_path + (edge.evidence_id,)
                    if edge.target_node_id == sink.node_id:
                        all_evidence = tuple(dict.fromkeys(
                            (source.evidence_id, *next_evidence, sink.evidence_id)
                        ))
                        path_id = _stable_id(
                            source.node_id, sink.node_id, next_nodes,
                            next_rels, all_evidence,
                        )
                        paths[path_id] = CorrelatedAttackPath(
                            path_id, source.node_id, sink.node_id,
                            next_nodes, next_rels, all_evidence,
                        )
                    else:
                        queue.append((
                            edge.target_node_id, next_nodes, next_rels, next_evidence
                        ))
            if len(paths) >= max_paths:
                diagnostics.append({
                    "code": "path_limit_reached",
                    "limit": max_paths,
                    "message": "Path enumeration stopped at the configured safety limit.",
                })
                break
        if len(paths) >= max_paths:
            break

    ordered = tuple(sorted(paths.values(), key=lambda x: x.path_id))
    return AttackPathCorrelationResult(
        schema="mizan.attack-path-correlation.v1",
        status="partial" if diagnostics else "complete",
        paths=ordered,
        diagnostics=tuple(sorted(diagnostics, key=lambda x: (
            x.get("code", ""), x.get("evidence_id", "")
        ))),
    )



def correlate_intelligence_graph(
    graph,
    *,
    max_depth: int = 16,
    max_paths: int = 100,
) -> AttackPathCorrelationResult:
    """Correlate source/sink anchors explicitly evidenced in a MIZAN graph."""
    nodes = getattr(graph, "nodes", None)
    edges = getattr(graph, "edges", None)
    graph_evidence = getattr(graph, "evidence", None)
    if nodes is None or edges is None or graph_evidence is None:
        raise TypeError("graph must expose nodes, edges, and evidence collections")

    node_by_id = {item.node_id: item for item in nodes}
    evidence_by_id = {item.evidence_id: item for item in graph_evidence}
    eligible_evidence = {}
    anchors = []
    relations = []

    def add_evidence(item):
        if (
            item is None
            or item.claim_level != "static"
            or item.verification_status not in _ALLOWED_EVIDENCE
            or not isinstance(item.statement, str) or not item.statement.strip()
            or not isinstance(item.path, str) or not item.path.strip()
        ):
            return False
        eligible_evidence[item.evidence_id] = PathEvidence(
            item.evidence_id, item.statement, item.path,
            item.claim_level, item.verification_status,
        )
        return True

    for edge in edges:
        relation_evidence = evidence_by_id.get(edge.evidence_id)
        if (
            edge.relation in _ALLOWED_RELATIONS
            and edge.resolution in _ALLOWED_RESOLUTIONS
            and add_evidence(relation_evidence)
        ):
            relations.append(AttackPathRelation(
                edge.source_id, edge.target_id, edge.relation,
                edge.resolution, edge.evidence_id,
            ))
        source_node = node_by_id.get(edge.source_id)
        target_node = node_by_id.get(edge.target_id)
        if (
            edge.relation != "supported_by"
            or source_node is None or source_node.kind != "dataflow_value"
            or target_node is None or target_node.kind != "evidence"
        ):
            continue
        record = evidence_by_id.get(edge.evidence_id)
        if record is None:
            continue
        if record.kind.startswith("interprocedural_source_") and add_evidence(record):
            anchors.append(AttackPathAnchor(
                source_node.node_id, record.evidence_id, "source"
            ))
        elif record.kind.startswith("interprocedural_sink_") and add_evidence(record):
            anchors.append(AttackPathAnchor(
                source_node.node_id, record.evidence_id, "sink"
            ))

    return correlate_attack_paths(
        relations=relations,
        anchors=anchors,
        evidence=tuple(eligible_evidence.values()),
        max_depth=max_depth,
        max_paths=max_paths,
    )
