"""Unified, evidence-first graph over existing MIZAN analysis primitives.

This module composes repository_analysis rather than replacing its parsers.
It is a static inventory: it never executes inspected source and never
promotes a candidate relationship to runtime reachability or exploitability.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Iterable, Mapping
from types import SimpleNamespace

from .repository_analysis import RepositoryAnalysisResult, analyze_python_repository
from .symbols import analyze_python_symbols
from .interprocedural_dataflow import analyze_interprocedural_dataflow
from .interprocedural_taint import analyze_interprocedural_taint
from .ai_security import analyze_ai_security
from .attack_path_correlation import correlate_intelligence_graph
from .project_surface_inventory import analyze_project_surface_inventory


SCHEMA = "mizan.intelligence-graph.v1"
@dataclass(frozen=True, slots=True)
class GraphNode:
    node_id: str
    kind: str
    label: str
    path: str | None = None
    symbol_id: str | None = None
    symbol_kind: str | None = None


@dataclass(frozen=True, slots=True)
class GraphEvidence:
    evidence_id: str
    kind: str
    path: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    statement: str
    claim_level: str
    verification_status: str
    rule_id: str | None = None
    finding_id: str | None = None
    symbol_id: str | None = None


@dataclass(frozen=True, slots=True)
class GraphEdge:
    edge_id: str
    source_id: str
    target_id: str
    relation: str
    resolution: str
    evidence_id: str


@dataclass(frozen=True, slots=True)
class IntelligenceGraph:
    schema: str
    status: str
    source_files: int
    source_digests: tuple[tuple[str, str], ...]
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    evidence: tuple[GraphEvidence, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"

    def to_dict(self) -> dict:
        """Return a deterministic JSON-compatible representation."""
        return {
            "schema": self.schema,
            "status": self.status,
            "source_files": self.source_files,
            "source_digests": [
                {"path": path, "sha256": digest}
                for path, digest in self.source_digests
            ],
            "nodes": [asdict(item) for item in self.nodes],
            "edges": [asdict(item) for item in self.edges],
            "evidence": [asdict(item) for item in self.evidence],
            "diagnostics": list(self.diagnostics),
            "execution_performed": self.execution_performed,
            "runtime_reachability": self.runtime_reachability,
            "exploitability": self.exploitability,
        }

    def digest(self) -> str:
        payload = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def _stable_id(prefix: str, *parts: object) -> str:
    raw = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return prefix + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _canonical_source_path(raw: object) -> str:
    if not isinstance(raw, str) or not raw or "\\" in raw:
        raise ValueError("source paths must be non-empty POSIX relative paths")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in raw.split("/")):
        raise ValueError(f"unsafe or non-canonical source path: {raw!r}")
    normalized = path.as_posix()
    if normalized != raw:
        raise ValueError(f"source path is not canonical: {raw!r}")
    return normalized


def _span_dict(span) -> dict:
    return {
        "start_line": span.start_line,
        "start_column": span.start_column,
        "end_line": span.end_line,
        "end_column": span.end_column,
    }


def build_intelligence_graph(
    sources: Mapping[str, str],
    *,
    evidence_records: Iterable[GraphEvidence] = (),
) -> IntelligenceGraph:
    """Build a deterministic graph from caller-supplied Python source text.

    Supported source inputs are .py and .pyi. Other suffixes are reported as
    coverage gaps and are not parsed. No filesystem traversal or code execution
    is performed by this function.
    """
    if not isinstance(sources, Mapping):
        raise TypeError("sources must be a mapping of repository-relative paths to text")

    normalized: dict[str, str] = {}
    diagnostics: list[dict] = []
    for raw_path, text in sources.items():
        path = _canonical_source_path(raw_path)
        if not isinstance(text, str):
            raise TypeError(f"source text for {path!r} must be str")
        if path in normalized:
            raise ValueError(f"duplicate source path: {path}")
        normalized[path] = text

    python_sources = {
        path: text for path, text in normalized.items()
        if PurePosixPath(path).suffix.lower() in {".py", ".pyi"}
    }
    unsupported = sorted(set(normalized) - set(python_sources))
    for path in unsupported:
        diagnostics.append({
            "code": "unsupported_language_not_indexed",
            "path": path,
            "message": "This graph slice indexes Python source only; this file remains unassessed.",
        })

    analysis: RepositoryAnalysisResult = analyze_python_repository(python_sources)
    for item in analysis.diagnostics:
        diagnostics.append({
            "code": item.code,
            "message": item.message,
            "line": item.line,
            "column": item.column,
        })

    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}
    evidence: dict[str, GraphEvidence] = {}

    def add_node(kind: str, label: str, *, path: str | None = None,
                 symbol_id: str | None = None, symbol_kind: str | None = None,
                 identity: tuple | None = None) -> str:
        key = identity if identity is not None else (kind, path, symbol_id, label)
        node_id = _stable_id("n_", *key)
        nodes.setdefault(node_id, GraphNode(
            node_id, kind, label, path, symbol_id, symbol_kind
        ))
        return node_id

    def add_evidence(kind: str, path: str, span, statement: str,
                     *, identity: tuple) -> str:
        evidence_id = _stable_id("ev_", *identity)
        record = GraphEvidence(
            evidence_id=evidence_id,
            kind=kind,
            path=path,
            start_line=span.start_line,
            start_column=span.start_column,
            end_line=span.end_line,
            end_column=span.end_column,
            statement=statement,
            claim_level="static",
            verification_status="not_runtime_verified",
        )
        evidence.setdefault(evidence_id, record)
        return evidence_id

    def add_edge(source_id: str, target_id: str, relation: str,
                 resolution: str, evidence_id: str) -> None:
        edge_id = _stable_id("e_", source_id, target_id, relation, resolution, evidence_id)
        edges.setdefault(edge_id, GraphEdge(
            edge_id, source_id, target_id, relation, resolution, evidence_id
        ))

    file_nodes = {
        path: add_node("file", path, path=path, identity=("file", path))
        for path in sorted(python_sources)
    }

    # Index every declared symbol, not only symbols that participate in a
    # call or inheritance edge. Symbol IDs are file-local, so every lookup
    # is keyed by (path, symbol_id), never by symbol_id alone.
    symbol_nodes: dict[tuple[str, str], str] = {}
    for path, source_text in sorted(python_sources.items()):
        symbol_result = analyze_python_symbols(source_text, path=path)
        if symbol_result.status == "failed":
            continue
        for symbol in symbol_result.symbols:
            symbol_node = add_node(
                "symbol", symbol.name, path=path, symbol_id=symbol.symbol_id,
                symbol_kind=symbol.kind,
                identity=("symbol", path, symbol.symbol_id),
            )
            symbol_nodes[(path, symbol.symbol_id)] = symbol_node
            for declaration in symbol.declarations:
                ev_id = add_evidence(
                    "static_symbol_declaration", path, declaration,
                    f"Declared {symbol.kind} {symbol.name!r}",
                    identity=("symbol_declaration", path, symbol.symbol_id,
                              _span_dict(declaration)),
                )
                add_edge(file_nodes[path], symbol_node, "defines", "direct", ev_id)

    for item in analysis.imports:
        source_id = file_nodes.get(item.source_path)
        if source_id is None:
            continue
        if item.target_path and item.target_symbol_id:
            target_id = add_node(
                "symbol", item.local_name, path=item.target_path,
                symbol_id=item.target_symbol_id,
                identity=("symbol", item.target_path, item.target_symbol_id),
            )
        elif item.target_path:
            target_id = file_nodes.get(item.target_path) or add_node(
                "file", item.target_path, path=item.target_path,
                identity=("file", item.target_path),
            )
        else:
            target_id = add_node(
                "unresolved_reference", item.local_name,
                path=item.source_path,
                identity=("unresolved_import", item.source_path, item.local_name,
                          item.span.start_line, item.resolution),
            )
        ev_id = add_evidence(
            "static_import_relationship", item.source_path, item.span,
            f"Import {item.local_name!r}: {item.resolution}",
            identity=("import", item.source_path, item.local_name,
                      _span_dict(item.span), item.resolution),
        )
        add_edge(source_id, target_id, "imports", item.resolution, ev_id)

    for item in analysis.calls:
        source_id = file_nodes.get(item.source_path)
        if source_id is None:
            continue
        if item.caller_symbol_id:
            caller_id = symbol_nodes.get((item.source_path, item.caller_symbol_id))
            if caller_id is None:
                caller_id = add_node(
                    "symbol", f"symbol:{item.caller_symbol_id}",
                    path=item.source_path, symbol_id=item.caller_symbol_id,
                    identity=("symbol", item.source_path, item.caller_symbol_id),
                )
            source_id = caller_id
        if item.target_path and item.target_symbol_id:
            target_id = symbol_nodes.get((item.target_path, item.target_symbol_id))
            if target_id is None:
                target_id = add_node(
                    "symbol", item.callee_name, path=item.target_path,
                    symbol_id=item.target_symbol_id,
                    identity=("symbol", item.target_path, item.target_symbol_id),
                )
        else:
            target_id = add_node(
                "unresolved_reference", item.callee_name,
                path=item.source_path,
                identity=("unresolved_call", item.source_path, item.callee_name,
                          item.span.start_line, item.span.start_column, item.resolution),
            )
        ev_id = add_evidence(
            "static_call_relationship", item.source_path, item.span,
            f"Call {item.callee_name!r}: {item.resolution}",
            identity=("call", item.source_path, item.callee_name,
                      _span_dict(item.span), item.resolution),
        )
        add_edge(source_id, target_id, "calls", item.resolution, ev_id)

    for item in analysis.inheritance:
        child_id = symbol_nodes.get((item.source_path, item.child_symbol_id))
        if child_id is None:
            child_id = add_node(
                "symbol", f"symbol:{item.child_symbol_id}",
                path=item.source_path, symbol_id=item.child_symbol_id,
                identity=("symbol", item.source_path, item.child_symbol_id),
            )
        if item.base_path and item.base_symbol_id:
            base_id = symbol_nodes.get((item.base_path, item.base_symbol_id))
            if base_id is None:
                base_id = add_node(
                    "symbol", item.base_name, path=item.base_path,
                    symbol_id=item.base_symbol_id,
                    identity=("symbol", item.base_path, item.base_symbol_id),
                )
        else:
            base_id = add_node(
                "unresolved_reference", item.base_name, path=item.source_path,
                identity=("unresolved_base", item.source_path, item.base_name,
                          item.span.start_line, item.resolution),
            )
        ev_id = add_evidence(
            "static_inheritance_relationship", item.source_path, item.span,
            f"Inheritance {item.base_name!r}: {item.resolution}",
            identity=("inheritance", item.source_path, item.base_name,
                      _span_dict(item.span), item.resolution),
        )
        add_edge(child_id, base_id, "inherits", item.resolution, ev_id)

    # Add argument/return transfer edges only for uniquely resolved local calls.
    # These are static boundary relationships, not proof that a call executes.
    dataflow = analyze_interprocedural_dataflow(python_sources)
    for diagnostic in dataflow.diagnostics:
        diagnostics.append({
            "code": diagnostic["code"],
            "message": diagnostic["message"],
            "path": diagnostic.get("path"),
            "line": diagnostic.get("line"),
        })
    for transfer in dataflow.transfers:
        source_id = add_node(
            "dataflow_value", transfer.source_label,
            path=transfer.source_path,
            identity=("dataflow_source", transfer.transfer_id),
        )
        target_id = add_node(
            "dataflow_value", transfer.target_label,
            path=transfer.target_path,
            identity=("dataflow_target", transfer.transfer_id),
        )
        for item in transfer.evidence:
            record = GraphEvidence(
                evidence_id=item.evidence_id,
                kind=f"interprocedural_{transfer.kind}",
                path=item.path,
                start_line=item.start_line,
                start_column=item.start_column,
                end_line=item.end_line,
                end_column=item.end_column,
                statement=item.statement,
                claim_level="static",
                verification_status="not_runtime_verified",
            )
            evidence.setdefault(record.evidence_id, record)
            evidence_node = add_node(
                "evidence", record.evidence_id, path=record.path,
                identity=("evidence", record.evidence_id),
            )
            if record.path in file_nodes:
                add_edge(evidence_node, file_nodes[record.path],
                         "located_in", "declared", record.evidence_id)
            add_edge(source_id, target_id, transfer.kind,
                     transfer.resolution, record.evidence_id)

    # Add one-call-boundary source-to-sink taint candidates with explicit evidence.
    # These edges remain static candidates and do not establish runtime execution.
    interprocedural_taint = analyze_interprocedural_taint(python_sources)
    for diagnostic in interprocedural_taint.diagnostics:
        diagnostics.append({
            "code": diagnostic["code"],
            "path": diagnostic.get("path"),
            "line": diagnostic.get("line"),
            "message": diagnostic["message"],
        })
    for candidate in interprocedural_taint.candidates:
        candidate_node = add_node(
            "interprocedural_attack_candidate", candidate.candidate_id,
            path=candidate.caller_path,
            identity=("interprocedural_attack_candidate", candidate.candidate_id),
        )
        source_node = add_node(
            "dataflow_value",
            f"source@{candidate.source.path}:{candidate.source.line}:{candidate.source.column}",
            path=candidate.source.path,
            identity=("interprocedural_taint_source", candidate.candidate_id),
        )
        sink_node = add_node(
            "dataflow_value",
            f"sink@{candidate.sink.path}:{candidate.sink.line}:{candidate.sink.column}",
            path=candidate.sink.path,
            identity=("interprocedural_taint_sink", candidate.candidate_id),
        )
        evidence_ids = {}
        for label, item in (
            ("source", candidate.source),
            ("callsite", candidate.callsite),
            ("sink", candidate.sink),
        ):
            ev_id = _stable_id(
                "ev_ipt_", candidate.candidate_id, label,
                item.path, item.line, item.column,
            )
            evidence_ids[label] = ev_id
            record = GraphEvidence(
                evidence_id=ev_id,
                kind=f"interprocedural_{label}_{candidate.kind}",
                path=item.path,
                start_line=item.line,
                start_column=item.column,
                end_line=item.line,
                end_column=item.column,
                statement=item.expression,
                claim_level="static",
                verification_status="not_runtime_verified",
            )
            evidence.setdefault(ev_id, record)
            evidence_node = add_node(
                "evidence", ev_id, path=item.path,
                identity=("evidence", ev_id),
            )
            add_edge(candidate_node, evidence_node, "supported_by",
                     "static_candidate", ev_id)
            if item.path in file_nodes:
                add_edge(evidence_node, file_nodes[item.path],
                         "located_in", "declared", ev_id)
            if label == "source":
                add_edge(candidate_node, source_node, "source_value",
                         "static_candidate", ev_id)
                add_edge(source_node, evidence_node, "supported_by",
                         "static_candidate", ev_id)
            elif label == "sink":
                add_edge(candidate_node, sink_node, "sink_value",
                         "static_candidate", ev_id)
                add_edge(sink_node, evidence_node, "supported_by",
                         "static_candidate", ev_id)
        add_edge(source_node, sink_node, "taint_flows_to",
                 "static_dataflow_candidate", evidence_ids["callsite"])

    # Integrate static AI security candidates into the same evidence graph.
    ai_security = analyze_ai_security(python_sources)
    for diagnostic in ai_security.diagnostics:
        diagnostics.append({
            "code": diagnostic["code"],
            "path": diagnostic.get("path"),
            "line": diagnostic.get("line"),
            "message": diagnostic["message"],
        })
    for finding in ai_security.findings:
        finding_node = add_node(
            "finding", finding.finding_id,
            path=finding.path,
            identity=("finding", finding.finding_id),
        )
        signal_node = add_node(
            "ai_security_candidate",
            f"{finding.kind}:{finding.severity}",
            path=finding.path,
            identity=("ai_security_candidate", finding.finding_id),
        )
        ev_id = _stable_id("ev_ai_", finding.finding_id)
        record = GraphEvidence(
            evidence_id=ev_id,
            kind=f"ai_security_{finding.kind}",
            path=finding.path,
            start_line=finding.start_line,
            start_column=finding.start_column,
            end_line=finding.end_line,
            end_column=finding.end_column,
            statement=finding.statement,
            claim_level="static",
            verification_status="not_runtime_verified",
            finding_id=finding.finding_id,
        )
        evidence.setdefault(ev_id, record)
        evidence_node = add_node(
            "evidence", ev_id, path=finding.path,
            identity=("evidence", ev_id),
        )
        add_edge(finding_node, signal_node, "classified_as",
                 "static_candidate", ev_id)
        add_edge(finding_node, evidence_node, "supported_by",
                 "not_runtime_verified", ev_id)
        if finding.path in file_nodes:
            add_edge(evidence_node, file_nodes[finding.path],
                     "located_in", "declared", ev_id)

    # Inventory API, authorization, data, network, and input surfaces.
    project_inventory = analyze_project_surface_inventory(normalized)
    for diagnostic in project_inventory.diagnostics:
        if not any(
            existing.get("code") == diagnostic.get("code")
            and existing.get("path") == diagnostic.get("path")
            and existing.get("line") == diagnostic.get("line")
            for existing in diagnostics
        ):
            diagnostics.append(diagnostic)
    endpoint_nodes: dict[tuple[str, int], list[str]] = {}
    auth_nodes: list[tuple[str, int, str, str]] = []
    for surface in project_inventory.surfaces:
        if surface.path not in file_nodes:
            continue
        attrs = dict(surface.attributes)
        source_text = normalized[surface.path]
        source_lines = source_text.splitlines(keepends=True)
        line_start = sum(len(item) for item in source_lines[:surface.line - 1])
        start_offset = source_text.find(surface.evidence, line_start)
        if (
            isinstance(surface.line, bool)
            or not isinstance(surface.line, int)
            or surface.line < 1 or surface.line > len(source_lines)
            or start_offset < 0
            or source_text.count("\n", 0, start_offset) + 1 != surface.line
        ):
            diagnostics.append({
                "code": "project_surface_evidence_not_bound",
                "path": surface.path,
                "line": surface.line,
                "message": "Project surface omitted because its evidence text is absent from the declared source line.",
            })
            continue
        end_offset = start_offset + len(surface.evidence)
        start_line_start = source_text.rfind("\n", 0, start_offset) + 1
        end_line_start = source_text.rfind("\n", 0, end_offset) + 1
        start_line = source_text.count("\n", 0, start_offset) + 1
        end_line = source_text.count("\n", 0, max(start_offset, end_offset - 1)) + 1
        start_column = len(source_text[start_line_start:start_offset].encode("utf-8"))
        end_column = len(source_text[end_line_start:end_offset].encode("utf-8"))
        ev_id = surface.surface_id
        if ev_id in evidence:
            diagnostics.append({
                "code": "project_surface_evidence_id_collision",
                "path": surface.path,
                "line": surface.line,
                "evidence_id": ev_id,
                "message": "Project surface omitted because its evidence ID already exists.",
            })
            continue
        surface_node = add_node(
            surface.kind, surface.label, path=surface.path,
            identity=("project_surface", ev_id),
        )
        record = GraphEvidence(
            evidence_id=ev_id,
            kind=f"project_{surface.kind}",
            path=surface.path,
            start_line=start_line,
            start_column=start_column,
            end_line=end_line,
            end_column=end_column,
            statement=surface.evidence,
            claim_level="static",
            verification_status="not_runtime_verified",
        )
        evidence[ev_id] = record
        evidence_node = add_node(
            "evidence", ev_id, path=surface.path,
            identity=("evidence", ev_id),
        )
        add_edge(evidence_node, file_nodes[surface.path],
                 "located_in", "declared", ev_id)
        add_edge(surface_node, evidence_node,
                 "supported_by", "static_declaration", ev_id)
        raw_handler_line = attrs.get("handler_line")
        try:
            handler_line = int(raw_handler_line)
        except (TypeError, ValueError):
            handler_line = 0
        if surface.kind == "api_endpoint" and handler_line > 0:
            endpoint_nodes.setdefault((surface.path, handler_line), []).append(surface_node)
        elif surface.kind == "authorization_declaration" and handler_line > 0:
            auth_nodes.append((surface.path, handler_line, surface_node, ev_id))
    for path, handler_line, auth_node, relation_evidence in auth_nodes:
        for endpoint_node in endpoint_nodes.get((path, handler_line), []):
            add_edge(endpoint_node, auth_node,
                     "has_declared_authorization", "static_declaration",
                     relation_evidence)

    known_symbols = dict(symbol_nodes)
    seen_external_evidence: set[str] = set()
    for record in evidence_records:
        if not isinstance(record, GraphEvidence):
            raise TypeError("evidence_records must contain GraphEvidence values")
        if (
            not isinstance(record.evidence_id, str) or not record.evidence_id.strip()
            or not isinstance(record.kind, str) or not record.kind.strip()
            or not isinstance(record.statement, str) or not record.statement.strip()
        ):
            raise ValueError("evidence_id, kind, and statement must be non-empty strings")
        if record.evidence_id in seen_external_evidence:
            raise ValueError(f"duplicate evidence_id: {record.evidence_id}")
        if record.evidence_id in evidence:
            raise ValueError(
                f"external evidence_id collides with existing graph evidence: "
                f"{record.evidence_id}"
            )
        seen_external_evidence.add(record.evidence_id)
        path = _canonical_source_path(record.path)
        if path not in file_nodes:
            diagnostics.append({
                "code": "evidence_source_not_indexed",
                "evidence_id": record.evidence_id,
                "path": path,
                "message": "Evidence points to a file outside the indexed Python source set.",
            })
            continue
        source_lines = normalized[path].splitlines()
        location_values = (
            record.start_line, record.start_column,
            record.end_line, record.end_column,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in location_values
        ):
            raise ValueError(f"evidence coordinates must be integers: {record.evidence_id}")
        if (
            record.start_line < 1 or record.end_line < record.start_line
            or record.end_line > len(source_lines)
            or record.start_column < 0 or record.end_column < 0
            or (
                record.start_line == record.end_line
                and record.end_column < record.start_column
            )
            or record.start_column > len(source_lines[record.start_line - 1].encode("utf-8"))
            or record.end_column > len(source_lines[record.end_line - 1].encode("utf-8"))
        ):
            raise ValueError(f"invalid evidence location: {record.evidence_id}")
        source_window = "\n".join(
            source_lines[record.start_line - 1:record.end_line]
        )
        if record.statement not in source_window:
            raise ValueError(
                f"evidence statement is not present in its declared source lines: "
                f"{record.evidence_id}"
            )
        if record.verification_status not in {
            "not_verified", "not_runtime_verified", "rejected", "unknown",
        }:
            raise ValueError(
                "verification_status must not claim verification this static graph cannot perform"
            )
        if record.claim_level not in {"static", "unknown"}:
            raise ValueError(
                "claim_level must be static or unknown for this static graph"
            )
        for optional_value in (record.rule_id, record.finding_id, record.symbol_id):
            if optional_value is not None and (
                not isinstance(optional_value, str) or not optional_value.strip()
            ):
                raise ValueError("optional evidence identifiers must be non-empty strings")
        evidence[record.evidence_id] = record
        evidence_node = add_node(
            "evidence", record.evidence_id, path=path,
            identity=("evidence", record.evidence_id),
        )
        add_edge(evidence_node, file_nodes[path], "located_in", "declared", record.evidence_id)
        if record.finding_id:
            finding_node = add_node(
                "finding", record.finding_id, path=path,
                identity=("finding", record.finding_id),
            )
            add_edge(finding_node, evidence_node, "supported_by",
                     record.verification_status, record.evidence_id)
        if record.rule_id:
            rule_node = add_node(
                "rule", record.rule_id, path=path,
                identity=("rule", record.rule_id),
            )
            add_edge(evidence_node, rule_node, "references_rule",
                     "declared", record.evidence_id)
        if record.symbol_id:
            target = known_symbols.get((path, record.symbol_id))
            if target is None:
                diagnostics.append({
                    "code": "evidence_symbol_unresolved",
                    "evidence_id": record.evidence_id,
                    "symbol_id": record.symbol_id,
                    "message": "Evidence symbol reference was not linked; no symbol was fabricated.",
                })
            else:
                add_edge(evidence_node, target, "anchors", "declared", record.evidence_id)

    # Materialize D4's evidence-backed source-to-sink paths as graph nodes.
    # The correlator consumes only the already-built graph and allowlisted
    # static dataflow edges; it does not infer anchors or runtime reachability.
    path_result = correlate_intelligence_graph(SimpleNamespace(
        nodes=tuple(nodes.values()),
        edges=tuple(edges.values()),
        evidence=tuple(evidence.values()),
    ))
    for diagnostic in path_result.diagnostics:
        diagnostics.append({
            "code": diagnostic["code"],
            "message": diagnostic["message"],
            "evidence_id": diagnostic.get("evidence_id"),
        })
    for path in path_result.paths:
        path_node = add_node(
            "attack_path_candidate", path.path_id,
            identity=("attack_path_candidate", path.path_id),
        )
        add_edge(
            path_node, path.source_node_id, "source_anchor",
            "static_attack_path_candidate", path.evidence_ids[0],
        )
        add_edge(
            path_node, path.sink_node_id, "sink_anchor",
            "static_attack_path_candidate", path.evidence_ids[-1],
        )
        for evidence_id in path.evidence_ids:
            record = evidence.get(evidence_id)
            if record is None:
                continue
            evidence_node = add_node(
                "evidence", evidence_id, path=record.path,
                identity=("evidence", evidence_id),
            )
            add_edge(
                path_node, evidence_node, "supported_by",
                "static_attack_path_candidate", evidence_id,
            )

    source_digests = tuple(
        (path, hashlib.sha256(text.encode("utf-8")).hexdigest())
        for path, text in sorted(normalized.items())
    )
    partial = analysis.status != "complete" or bool(unsupported) or bool(diagnostics)
    return IntelligenceGraph(
        schema=SCHEMA,
        status="partial" if partial else "complete",
        source_files=len(normalized),
        source_digests=source_digests,
        nodes=tuple(sorted(nodes.values(), key=lambda item: item.node_id)),
        edges=tuple(sorted(edges.values(), key=lambda item: item.edge_id)),
        evidence=tuple(sorted(evidence.values(), key=lambda item: item.evidence_id)),
        diagnostics=tuple(sorted(diagnostics, key=lambda item: (
            item.get("path") or "", item.get("line") or 0, item.get("code") or ""
        ))),
    )
