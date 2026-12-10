"""Read-only scheduled intelligence snapshot orchestration."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping

from .intelligence_graph import build_intelligence_graph
from .project_monitor import collect_python_sources
from .project_snapshots import create_project_snapshot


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
    snapshot = create_project_snapshot(graph, engine_revision=engine_revision)
    return {
        "schema": "mizan.scheduled-intelligence-report.v1",
        "engine_revision": engine_revision,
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
