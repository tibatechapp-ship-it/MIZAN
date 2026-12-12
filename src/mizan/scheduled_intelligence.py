"""Read-only scheduled intelligence snapshot orchestration."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Mapping

from .intelligence_graph import build_intelligence_graph
from .project_monitor import _EXCLUDED_DIRS, collect_python_sources
from .project_snapshots import compare_project_snapshots, create_project_snapshot


_RULESET_FILES = (
    "ai_security.py",
    "attack_path_correlation.py",
    "contextual_risk.py",
    "language_analysis.py",
    "rule_catalog.py",
    "intelligence_graph.py",
    "interprocedural_dataflow.py",
    "interprocedural_taint.py",
    "project_surface_inventory.py",
    "taint.py",
)


def _ruleset_digest() -> str:
    package_root = Path(__file__).resolve().parent
    manifest = []
    for name in _RULESET_FILES:
        path = package_root / name
        if not path.is_file():
            raise ValueError(f"ruleset component is missing: {name}")
        manifest.append({
            "path": name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        })
    payload = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _config_digest(
    *, max_files: int, max_file_bytes: int, max_total_bytes: int
) -> str:
    policy = {
        "max_files": max_files,
        "max_file_bytes": max_file_bytes,
        "max_total_bytes": max_total_bytes,
        "include_extensions": [".py", ".pyi"],
        "excluded_directories": sorted(_EXCLUDED_DIRS),
        "follow_symlinks": False,
        "encoding": "utf-8-strict",
        "path_policy": "canonical-relative-posix",
    }
    payload = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_scheduled_snapshot(
    root: str | Path,
    *,
    engine_revision: str,
    max_files: int = 5000,
    max_file_bytes: int = 1_048_576,
    max_total_bytes: int = 20_971_520,
) -> dict:
    sources, collection = collect_python_sources(
        root,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    graph = build_intelligence_graph(sources).to_dict()
    if collection["diagnostics"]:
        graph["status"] = "partial"
        graph["diagnostics"] = list(graph.get("diagnostics", [])) + [
            {
                "code": item["code"],
                "path": item.get("path"),
                "message": item["message"],
            }
            for item in collection["diagnostics"]
        ]
    ruleset_digest = _ruleset_digest()
    config_digest = _config_digest(
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    snapshot = create_project_snapshot(
        graph,
        engine_revision=engine_revision,
        ruleset_digest=ruleset_digest,
        config_digest=config_digest,
    )
    return {
        "schema": "mizan.scheduled-intelligence-report.v1",
        "engine_revision": engine_revision,
        "ruleset_digest": ruleset_digest,
        "config_digest": config_digest,
        "collection": collection,
        "snapshot": snapshot,
        "execution_performed": False,
        "runtime_reachability": "not_assessed",
        "exploitability": "not_assessed",
    }


def write_scheduled_snapshot(report: Mapping, output: str | Path) -> Path:
    """Write the report outside the scanned source set; no repository mutation is attempted."""
    target = Path(output).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(payload, encoding="utf-8")
    temporary.replace(target)
    return target


def compare_scheduled_snapshots(before: Mapping, after: Mapping) -> dict:
    """Compare two scheduled reports and retain provenance and evidence limits."""
    for label, report in (("before", before), ("after", after)):
        if (
            not isinstance(report, Mapping)
            or report.get("schema") != "mizan.scheduled-intelligence-report.v1"
            or not isinstance(report.get("snapshot"), Mapping)
        ):
            raise ValueError(f"{label} scheduled snapshot report is unsupported")
        snapshot = report["snapshot"]
        if (
            report.get("engine_revision") != snapshot.get("engine_revision")
            or report.get("ruleset_digest") != snapshot.get("ruleset_digest")
            or report.get("config_digest") != snapshot.get("config_digest")
        ):
            raise ValueError(f"{label} report provenance differs from its snapshot")
    def collection_complete(report: Mapping) -> bool:
        collection = report.get("collection")
        return (
            isinstance(collection, Mapping)
            and collection.get("files_skipped") == 0
            and collection.get("files_assessed") == collection.get("files_considered")
            and collection.get("diagnostics") == []
        )

    delta = compare_project_snapshots(before["snapshot"], after["snapshot"])
    provenance_complete = (
        before["snapshot"].get("provenance_complete") is True
        and after["snapshot"].get("provenance_complete") is True
    )
    collections_complete = collection_complete(before) and collection_complete(after)
    baseline_migration = (
        before["snapshot"].get("status") == "complete"
        and before["snapshot"].get("provenance_complete") is not True
        and after["snapshot"].get("status") == "complete"
        and after["snapshot"].get("provenance_complete") is True
    )
    return {
        "schema": "mizan.scheduled-intelligence-delta-report.v1",
        "baseline_migration": baseline_migration,
        "provenance_complete": provenance_complete,
        "collection_complete": collections_complete,
        "analysis_status": {
            "before": before["snapshot"].get("status"),
            "after": after["snapshot"].get("status"),
        },
        "before_engine_revision": before.get("engine_revision"),
        "after_engine_revision": after.get("engine_revision"),
        "delta": delta,
        "execution_performed": False,
        "runtime_reachability": "not_assessed",
        "exploitability": "not_assessed",
    }
