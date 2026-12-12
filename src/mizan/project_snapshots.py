"""Deterministic project snapshots and evidence-aware change comparison."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping


SNAPSHOT_SCHEMA = "mizan.project-snapshot.v1"
DIFF_SCHEMA = "mizan.project-snapshot-diff.v1"


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(value) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def create_project_snapshot(
    graph: Mapping,
    *,
    engine_revision: str | None = None,
    ruleset_digest: str | None = None,
    config_digest: str | None = None,
) -> dict:
    """Create a timestamp-free, deterministic snapshot from a graph payload."""
    if not isinstance(graph, Mapping):
        raise TypeError("graph must be a mapping")
    if graph.get("schema") != "mizan.intelligence-graph.v1":
        raise ValueError("unsupported intelligence graph schema")
    if engine_revision is not None and (
        not isinstance(engine_revision, str) or not engine_revision.strip()
    ):
        raise ValueError("engine_revision must be a non-empty immutable revision")
    if (ruleset_digest is None) != (config_digest is None):
        raise ValueError("ruleset_digest and config_digest must be supplied together")
    for name, digest in (
        ("ruleset_digest", ruleset_digest),
        ("config_digest", config_digest),
    ):
        if digest is not None and (
            not isinstance(digest, str) or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise ValueError(f"{name} must be a lowercase SHA-256 hex digest")
    provenance_complete = (
        engine_revision is not None
        and ruleset_digest is not None
        and config_digest is not None
    )
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    source_digests = graph.get("source_digests")
    if not isinstance(nodes, list) or not isinstance(edges, list) or not isinstance(source_digests, list):
        raise ValueError("graph nodes, edges, and source_digests must be arrays")
    for item in nodes:
        if not isinstance(item, Mapping) or not isinstance(item.get("node_id"), str):
            raise ValueError("every graph node must have a node_id")
    for item in edges:
        if not isinstance(item, Mapping) or not isinstance(item.get("edge_id"), str):
            raise ValueError("every graph edge must have an edge_id")
    sources = {}
    for item in source_digests:
        if not isinstance(item, Mapping):
            raise ValueError("source digest entries must be objects")
        path, digest = item.get("path"), item.get("sha256")
        if not isinstance(path, str) or not isinstance(digest, str):
            raise ValueError("source digest entries require path and sha256")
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
        "ruleset_digest": ruleset_digest,
        "config_digest": config_digest,
        "provenance_complete": provenance_complete,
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


def _validate_snapshot(snapshot: Mapping, label: str) -> None:
    if not isinstance(snapshot, Mapping) or snapshot.get("schema") != SNAPSHOT_SCHEMA:
        raise ValueError(f"{label} snapshot schema is unsupported")
    snapshot_digest = snapshot.get("snapshot_digest")
    if not isinstance(snapshot_digest, str):
        raise ValueError(f"{label} snapshot digest is missing")
    payload = dict(snapshot)
    payload.pop("snapshot_digest", None)
    if _digest(payload) != snapshot_digest:
        raise ValueError(f"{label} snapshot digest does not match its content")
    graph_payload = {
        "nodes": snapshot.get("nodes"),
        "edges": snapshot.get("edges"),
        "source_digests": snapshot.get("source_digests"),
        "diagnostics": snapshot.get("diagnostics"),
    }
    if _digest(graph_payload) != snapshot.get("graph_digest"):
        raise ValueError(f"{label} graph digest does not match its content")
    if snapshot.get("provenance_complete") is True:
        if not isinstance(snapshot.get("engine_revision"), str) or not snapshot["engine_revision"]:
            raise ValueError(f"{label} engine revision is invalid")
        for key in ("ruleset_digest", "config_digest"):
            value = snapshot.get(key)
            if (
                not isinstance(value, str) or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
            ):
                raise ValueError(f"{label} {key} is invalid")


def compare_project_snapshots(before: Mapping, after: Mapping) -> dict:
    """Compare two snapshots without treating missing/unsupported data as clean."""
    for label, snapshot in (("before", before), ("after", after)):
        _validate_snapshot(snapshot, label)
    before_nodes = {item["node_id"]: item for item in before.get("nodes", [])}
    after_nodes = {item["node_id"]: item for item in after.get("nodes", [])}
    before_edges = {item["edge_id"]: item for item in before.get("edges", [])}
    after_edges = {item["edge_id"]: item for item in after.get("edges", [])}
    before_sources = {item["path"]: item["sha256"] for item in before.get("source_digests", [])}
    after_sources = {item["path"]: item["sha256"] for item in after.get("source_digests", [])}

    added_nodes = sorted(set(after_nodes) - set(before_nodes))
    removed_nodes = sorted(set(before_nodes) - set(after_nodes))
    changed_nodes = sorted(
        key for key in set(before_nodes) & set(after_nodes)
        if before_nodes[key] != after_nodes[key]
    )
    added_edges = sorted(set(after_edges) - set(before_edges))
    removed_edges = sorted(set(before_edges) - set(after_edges))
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
    before_provenance = {
        "engine_revision": before.get("engine_revision"),
        "ruleset_digest": before.get("ruleset_digest"),
        "config_digest": before.get("config_digest"),
    }
    after_provenance = {
        "engine_revision": after.get("engine_revision"),
        "ruleset_digest": after.get("ruleset_digest"),
        "config_digest": after.get("config_digest"),
    }
    provenance_complete = (
        before.get("provenance_complete") is True
        and after.get("provenance_complete") is True
    )
    provenance_changes = {
        key: {"before": before_provenance[key], "after": after_provenance[key]}
        for key in before_provenance
        if before_provenance[key] != after_provenance[key]
    }
    status_complete = (
        before.get("status") == "complete"
        and after.get("status") == "complete"
        and provenance_complete
    )
    return {
        "schema": DIFF_SCHEMA,
        "before_digest": before.get("snapshot_digest"),
        "after_digest": after.get("snapshot_digest"),
        "status": "complete" if status_complete else "partial",
        "provenance_complete": provenance_complete,
        "provenance_changes": provenance_changes,
        "source_changes": {
            "added": added_files, "removed": removed_files, "changed": changed_files,
        },
        "graph_changes": {
            "nodes_added": added_nodes,
            "nodes_removed": removed_nodes,
            "nodes_changed": changed_nodes,
            "edges_added": added_edges,
            "edges_removed": removed_edges,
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
