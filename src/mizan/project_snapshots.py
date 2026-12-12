"""Deterministic project snapshots and evidence-aware change comparison."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping


SNAPSHOT_SCHEMA = "mizan.project-snapshot.v1"
DIFF_SCHEMA = "mizan.project-snapshot-diff.v1"


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(value) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _index_unique(items, key: str, label: str) -> dict:
    if not isinstance(items, list):
        raise ValueError(f"{label} must be an array")
    indexed = {}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError(f"{label} entries must be objects")
        identifier = item.get(key)
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError(f"{label} entries require a non-empty {key}")
        if identifier in indexed:
            raise ValueError(f"duplicate {label} identifier: {identifier}")
        indexed[identifier] = dict(item)
    return indexed


def _validated_snapshot(snapshot: Mapping, label: str) -> tuple[dict, dict, dict]:
    if not isinstance(snapshot, Mapping) or snapshot.get("schema") != SNAPSHOT_SCHEMA:
        raise ValueError(f"{label} snapshot schema is unsupported")
    expected = snapshot.get("snapshot_digest")
    payload = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    if not isinstance(expected, str) or _digest(payload) != expected:
        raise ValueError(f"{label} snapshot digest is missing or invalid")
    nodes = _index_unique(snapshot.get("nodes"), "node_id", f"{label} nodes")
    edges = _index_unique(snapshot.get("edges"), "edge_id", f"{label} edges")
    source_items = snapshot.get("source_digests")
    if not isinstance(source_items, list):
        raise ValueError(f"{label} source_digests must be an array")
    sources = {}
    for item in source_items:
        if not isinstance(item, Mapping):
            raise ValueError(f"{label} source digest entries must be objects")
        path, digest = item.get("path"), item.get("sha256")
        if (not isinstance(path, str) or not path.strip()
                or not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
            raise ValueError(f"{label} source digest entries require a path and SHA-256")
        if path in sources:
            raise ValueError(f"duplicate {label} source path: {path}")
        sources[path] = digest
    return nodes, edges, sources


def create_project_snapshot(graph: Mapping, *, engine_revision: str | None = None) -> dict:
    """Create a timestamp-free, deterministic snapshot from a graph payload."""
    if not isinstance(graph, Mapping):
        raise TypeError("graph must be a mapping")
    if graph.get("schema") != "mizan.intelligence-graph.v1":
        raise ValueError("unsupported intelligence graph schema")
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    source_digests = graph.get("source_digests")
    if not isinstance(nodes, list) or not isinstance(edges, list) or not isinstance(source_digests, list):
        raise ValueError("graph nodes, edges, and source_digests must be arrays")
    node_index = _index_unique(nodes, "node_id", "graph nodes")
    edge_index = _index_unique(edges, "edge_id", "graph edges")
    nodes = list(node_index.values())
    edges = list(edge_index.values())
    sources = {}
    for item in source_digests:
        if not isinstance(item, Mapping):
            raise ValueError("source digest entries must be objects")
        path, digest = item.get("path"), item.get("sha256")
        if (not isinstance(path, str) or not path.strip()
                or not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
            raise ValueError("source digest entries require path and a SHA-256 hex digest")
        if path in sources:
            raise ValueError(f"duplicate source digest path: {path}")
        sources[path] = digest
    ordered_nodes = sorted((dict(item) for item in nodes), key=lambda x: x["node_id"])
    ordered_edges = sorted((dict(item) for item in edges), key=lambda x: x["edge_id"])
    ordered_sources = [{"path": path, "sha256": sources[path]} for path in sorted(sources)]
    payload = {
        "schema": SNAPSHOT_SCHEMA,
        "graph_schema": graph["schema"],
        "status": graph.get("status", "unknown"),
        "engine_revision": engine_revision,
        "source_digests": ordered_sources,
        "nodes": ordered_nodes,
        "edges": ordered_edges,
        "diagnostics": sorted(
            (dict(item) for item in graph.get("diagnostics", [])),
            key=lambda item: _canonical(item),
        ),
        "execution_performed": False,
        "runtime_reachability": "not_assessed",
        "exploitability": "not_assessed",
    }
    payload["graph_digest"] = _digest({
        "nodes": ordered_nodes, "edges": ordered_edges,
        "source_digests": ordered_sources, "diagnostics": payload["diagnostics"],
    })
    payload["snapshot_digest"] = _digest(payload)
    return payload


def compare_project_snapshots(before: Mapping, after: Mapping) -> dict:
    """Compare two snapshots without treating missing/unsupported data as clean."""
    before_nodes, before_edges, before_sources = _validated_snapshot(before, "before")
    after_nodes, after_edges, after_sources = _validated_snapshot(after, "after")

    added_nodes = sorted(set(after_nodes) - set(before_nodes))
    removed_nodes = sorted(set(before_nodes) - set(after_nodes))
    changed_nodes = sorted(
        key for key in set(before_nodes) & set(after_nodes)
        if before_nodes[key] != after_nodes[key]
    )
    added_edges = sorted(set(after_edges) - set(before_edges))
    removed_edges = sorted(set(before_edges) - set(after_edges))
    changed_edges = sorted(
        key for key in set(before_edges) & set(after_edges)
        if before_edges[key] != after_edges[key]
    )
    changed_files = sorted(
        path for path in set(before_sources) & set(after_sources)
        if before_sources[path] != after_sources[path]
    )
    added_files = sorted(set(after_sources) - set(before_sources))
    removed_files = sorted(set(before_sources) - set(after_sources))

    before_findings = {
        item["node_id"]: item for item in before.get("nodes", [])
        if item.get("kind") == "finding"
    }
    after_findings = {
        item["node_id"]: item for item in after.get("nodes", [])
        if item.get("kind") == "finding"
    }
    status_complete = (
        before.get("status") == "complete" and after.get("status") == "complete"
    )
    return {
        "schema": DIFF_SCHEMA,
        "before_digest": before.get("snapshot_digest"),
        "after_digest": after.get("snapshot_digest"),
        "status": "complete" if status_complete else "partial",
        "source_changes": {
            "added": added_files, "removed": removed_files, "changed": changed_files,
        },
        "graph_changes": {
            "nodes_added": added_nodes,
            "nodes_removed": removed_nodes,
            "nodes_changed": changed_nodes,
            "edges_added": added_edges,
            "edges_removed": removed_edges,
            "edges_changed": changed_edges,
        },
        "finding_changes": {
            "added": sorted(set(after_findings) - set(before_findings)),
            "removed": sorted(set(before_findings) - set(after_findings)),
            "changed": sorted(
                key for key in set(before_findings) & set(after_findings)
                if before_findings[key] != after_findings[key]
            ),
        },
        "execution_performed": False,
        "runtime_reachability": "not_assessed",
        "exploitability": "not_assessed",
    }
