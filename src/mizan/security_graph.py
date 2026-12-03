"""Evidence-only security graph for MAGED.

Nodes and edges represent explicit scanner evidence and shared identifiers.
Edges are typed associations, not causal, exploit, or reachability claims.
"""
from __future__ import annotations

import hashlib
import posixpath
from typing import Any

from .report.redact import redact

MAX_GRAPH_NODES = 5000
MAX_GRAPH_EDGES = 10000


def _identifier(kind: str, value: str) -> str:
    return hashlib.sha256(f"{kind}|{value}".encode("utf-8")).hexdigest()[:20]


def _safe_repo_path(value: Any) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 4096:
        return None
    normalized = posixpath.normpath(value.replace("\\", "/"))
    if (
        normalized in ("", ".") or normalized.startswith(("../", "/"))
        or (len(normalized) >= 2 and normalized[1] == ":")
        or "[REDACTED" in normalized
    ):
        return None
    return normalized


def build_security_graph(
    findings: list[dict],
    flow_paths: list[dict] | None = None,
    cross_file_references: dict | None = None,
) -> dict:
    """Build a bounded graph from validated findings, flows, and local references."""
    nodes: dict[str, dict] = {}
    edges: dict[str, dict] = {}
    truncated = False

    def add_node(kind: str, value: str, **attributes: Any) -> str | None:
        nonlocal truncated
        node_id = _identifier(kind, value)
        if node_id in nodes:
            return node_id
        if len(nodes) >= MAX_GRAPH_NODES:
            truncated = True
            return None
        safe_attributes = {
            key: redact(val) if isinstance(val, str) else val
            for key, val in attributes.items()
            if isinstance(val, (str, int, float, bool)) or val is None
        }
        nodes[node_id] = {"id": node_id, "kind": kind, **safe_attributes}
        return node_id

    def add_edge(source: str | None, target: str | None, kind: str) -> None:
        nonlocal truncated
        if not source or not target:
            return
        identity = f"{kind}|{source}|{target}"
        edge_id = _identifier("edge", identity)
        if edge_id in edges:
            return
        if len(edges) >= MAX_GRAPH_EDGES:
            truncated = True
            return
        edges[edge_id] = {
            "id": edge_id, "source": source, "target": target, "kind": kind,
        }

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding_id = finding.get("id")
        if not isinstance(finding_id, str) or not finding_id:
            continue
        fnode = add_node(
            "finding", finding_id, finding_id=finding_id,
            rule=finding.get("rule", ""), severity=finding.get("severity", ""),
        )
        for occurrence in finding.get("occurrences", []):
            if not isinstance(occurrence, dict):
                continue
            path = _safe_repo_path(occurrence.get("file"))
            if path:
                file_node = add_node("file", path, path=path)
                add_edge(fnode, file_node, "located-in")
            dependency = occurrence.get("dependency")
            if isinstance(dependency, dict):
                name = dependency.get("name")
                ecosystem = dependency.get("ecosystem")
                if (
                    isinstance(name, str) and name
                    and isinstance(ecosystem, str) and ecosystem
                    and "[REDACTED" not in name + ecosystem
                ):
                    identity = f"{ecosystem.casefold()}|{name.casefold()}"
                    dep_node = add_node(
                        "dependency", identity, name=name,
                        ecosystem=ecosystem,
                        version=dependency.get("version", ""),
                    )
                    add_edge(fnode, dep_node, "references-dependency")
            vuln_id = occurrence.get("vulnerability_id")
            if isinstance(vuln_id, str) and vuln_id and "[REDACTED" not in vuln_id:
                vuln_node = add_node(
                    "vulnerability", vuln_id.casefold(),
                    vulnerability_id=vuln_id.upper(),
                )
                add_edge(fnode, vuln_node, "references-vulnerability")

    for flow in flow_paths or []:
        if not isinstance(flow, dict):
            continue
        finding_id = flow.get("finding_id")
        path = _safe_repo_path(flow.get("file"))
        source_lines = flow.get("source_lines")
        sink_line = flow.get("sink_line")
        if (
            not isinstance(finding_id, str) or not finding_id
            or not path or not isinstance(source_lines, list)
            or not source_lines or len(source_lines) > 100
            or not all(isinstance(n, int) and not isinstance(n, bool) and n > 0
                       for n in source_lines)
            or not isinstance(sink_line, int) or isinstance(sink_line, bool)
            or sink_line < 1 or any(n > sink_line for n in source_lines)
            or flow.get("analysis_scope") != "single-file-static"
            or flow.get("source_family") not in {"input", "request"}
            or flow.get("sink_kind") not in {
                "sql-execute", "subprocess", "outbound-http", "file-open"
            }
            or not isinstance(flow.get("id"), str) or not flow.get("id")
        ):
            continue
        fnode = _identifier("finding", finding_id)
        if fnode not in nodes:
            continue
        flow_id = str(flow.get("id") or "")
        flow_node = add_node(
            "static-flow", flow_id, status="static-candidate",
            file=path, analysis_scope="single-file-static",
        )
        add_edge(fnode, flow_node, "has-static-flow")
        for line in sorted(set(source_lines)):
            source_node = add_node(
                "source-location", f"{path}:{line}",
                file=path, line=line, source_family=flow.get("source_family", ""),
            )
            add_edge(flow_node, source_node, "has-source-location")
        sink_node = add_node(
            "sink-location", f"{path}:{sink_line}",
            file=path, line=sink_line, sink_kind=flow.get("sink_kind", ""),
        )
        add_edge(flow_node, sink_node, "has-sink-location")

    references = cross_file_references if isinstance(cross_file_references, dict) else {}
    for row in references.get("module_imports", []):
        if not isinstance(row, dict) or row.get("status") != "resolved-in-repo":
            continue
        source_module = row.get("source_module")
        target_module = row.get("target_module")
        source_path = _safe_repo_path(row.get("source_file"))
        target_path = _safe_repo_path(row.get("target_file"))
        if not all(isinstance(value, str) and value for value in (
            source_module, target_module, source_path, target_path
        )):
            continue
        source_node = add_node(
            "module", source_module, module_name=source_module, file=source_path
        )
        target_node = add_node(
            "module", target_module, module_name=target_module, file=target_path
        )
        add_edge(source_node, target_node, "imports-module")

    for row in references.get("symbol_references", []):
        if not isinstance(row, dict) or row.get("status") != "resolved-in-repo":
            continue
        source_module = row.get("source_module")
        target_module = row.get("target_module")
        symbol = row.get("symbol")
        target_class = row.get("target_class")
        source_path = _safe_repo_path(row.get("source_file"))
        target_path = _safe_repo_path(row.get("target_file"))
        if not all(isinstance(value, str) and value for value in (
            source_module, target_module, symbol, source_path, target_path
        )):
            continue
        source_node = add_node(
            "module", source_module, module_name=source_module, file=source_path
        )
        symbol_node = add_node(
            "symbol", f"{target_module}|{symbol}", module_name=target_module,
            symbol=symbol, file=target_path,
        )
        add_edge(source_node, symbol_node, "references-symbol")

    for row in references.get("call_site_references", []):
        if not isinstance(row, dict) or row.get("status") != "resolved-in-repo":
            continue
        source_module = row.get("source_module")
        target_module = row.get("target_module")
        symbol = row.get("symbol")
        target_class = row.get("target_class")
        source_path = _safe_repo_path(row.get("source_file"))
        target_path = _safe_repo_path(row.get("target_file"))
        line = row.get("line")
        column = row.get("column")
        call_form = row.get("call_form")
        resolution_kind = row.get("resolution_kind")
        caller_scope = row.get("caller_scope")
        caller_function = row.get("caller_function")
        caller_definition_line = row.get("caller_definition_line")
        target_definition_line = row.get("target_definition_line")
        if (
            not all(isinstance(value, str) and value for value in (
                source_module, target_module, symbol, source_path, target_path,
                call_form, resolution_kind,
            ))
            or caller_scope not in {"module", "function"}
            or not isinstance(caller_function, str)
            or not isinstance(line, int) or isinstance(line, bool) or line < 1
            or not isinstance(column, int) or isinstance(column, bool) or column < 0
            or not isinstance(caller_definition_line, int)
            or isinstance(caller_definition_line, bool) or caller_definition_line < 0
            or not isinstance(target_definition_line, int)
            or isinstance(target_definition_line, bool) or target_definition_line < 1
            or (caller_scope == "module" and (caller_function or caller_definition_line != 0))
            or (caller_scope == "function" and (not caller_function or caller_definition_line < 1))
        ):
            continue
        if caller_scope == "module":
            source_node = add_node(
                "module", source_module, module_name=source_module, file=source_path
            )
        else:
            caller_identity = (
                f"{source_module}|{caller_function}|{caller_definition_line}"
            )
            source_node = add_node(
                "function", caller_identity, module_name=source_module,
                symbol=caller_function, file=source_path,
                definition_line=caller_definition_line, scope="caller",
                class_name=row.get("caller_class") or "",
                method_name=row.get("caller_method") or "",
            )
        target_symbol = (
            f"{target_class}.{symbol}" if isinstance(target_class, str) else symbol
        )
        call_identity = f"{source_path}|{line}|{column}|{target_module}|{target_symbol}"
        call_node = add_node(
            "call-site", call_identity, file=source_path, line=line,
            column=column, call_form=call_form, resolution_kind=resolution_kind,
            caller_scope=caller_scope, caller_function=caller_function,
            caller_definition_line=caller_definition_line,
            caller_class=row.get("caller_class") or "",
            caller_method=row.get("caller_method") or "",
            receiver_kind=row.get("receiver_kind") or "",
            inheritance_depth=row.get("inheritance_depth", 0),
            target_method_kind=row.get("target_method_kind") or "",
        )
        target_node = add_node(
            "function", f"{target_module}|{target_symbol}", module_name=target_module,
            symbol=target_symbol, file=target_path,
            definition_line=target_definition_line,
            scope="class-method" if isinstance(target_class, str) else "top-level",
            class_name=target_class if isinstance(target_class, str) else "",
            method_kind=row.get("target_method_kind") or "",
        )
        add_edge(source_node, call_node, "contains-call-site")
        add_edge(call_node, target_node, "calls-function")


    return {
        "schema": "mizan.security-graph.v1",
        "state": "partial" if truncated else "complete",
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": [edges[key] for key in sorted(edges)],
        "node_count": len(nodes),
        "edge_count": len(edges),
        "node_limit": MAX_GRAPH_NODES,
        "edge_limit": MAX_GRAPH_EDGES,
        "truncated": truncated,
        "causal_edges_claimed": 0,
        "interpretation": (
            "Typed edges encode explicit scanner associations and resolved static "
            "Python references only. They do not establish causality, exploitability, "
            "runtime reachability, or attack paths."
        ),
    }
