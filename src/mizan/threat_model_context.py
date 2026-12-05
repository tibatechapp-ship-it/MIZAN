"""Evidence-only linkage between a repository threat model and scan findings.

Links are contextual file/line overlaps, never proof of reachability or a
vulnerability. The model is treated as untrusted project metadata.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .threat_model import DEFAULT_PATH, load_and_validate_threat_model


def _repo_relative(path_value: Any, root: Path) -> str | None:
    if not isinstance(path_value, str) or not path_value:
        return None
    candidate = Path(path_value)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        return candidate.resolve().relative_to(root).as_posix()
    except (OSError, ValueError):
        return None


def _anchor_matches(anchor: dict[str, Any], finding: dict[str, Any], root: Path) -> bool:
    anchor_path = _repo_relative(anchor.get("path"), root)
    finding_path = _repo_relative(finding.get("file"), root)
    if anchor_path is None or finding_path is None or anchor_path != finding_path:
        return False
    line = finding.get("line")
    start = anchor.get("line_start")
    end = anchor.get("line_end", start)
    if line is None or start is None:
        return True
    if not isinstance(line, int) or isinstance(line, bool):
        return False
    if not isinstance(start, int) or isinstance(start, bool):
        return False
    if end is None:
        end = start
    if not isinstance(end, int) or isinstance(end, bool):
        return False
    return start <= line <= end


def build_threat_model_context(
    repository: str | Path, findings: list[dict[str, Any]]
) -> dict[str, Any]:
    """Load an optional model and report cautious, evidence-anchor overlaps."""
    root = Path(repository).expanduser().resolve()
    model_path = root / DEFAULT_PATH
    if not model_path.exists():
        return {
            "status": "not_present",
            "path": DEFAULT_PATH,
            "scenario_links": [],
            "note": "No project threat model was supplied; no context was inferred.",
        }

    try:
        model = load_and_validate_threat_model(model_path)
    except ValueError as exc:
        return {
            "status": "invalid",
            "path": DEFAULT_PATH,
            "errors": [str(exc)],
            "scenario_links": [],
        }

    entry_points = {
        item["id"]: item for item in model.get("entry_points", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    assets = {
        item["id"]: item for item in model.get("assets", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    links = []
    for finding_index, finding in enumerate(findings):
        for scenario in model.get("scenarios", []):
            if not isinstance(scenario, dict) or scenario.get("state") == "rejected":
                continue
            anchors = list(scenario.get("evidence", []))
            entry = entry_points.get(scenario.get("entry_point_id"), {})
            asset = assets.get(scenario.get("asset_id"), {})
            anchors.extend(entry.get("evidence", []))
            anchors.extend(asset.get("evidence", []))
            matched = [
                anchor for anchor in anchors
                if isinstance(anchor, dict) and _anchor_matches(anchor, finding, root)
            ]
            if matched:
                links.append({
                    "finding_index": finding_index,
                    "scenario_id": scenario["id"],
                    "scenario_state": scenario["state"],
                    "relation": "source_anchor_overlap",
                    "matched_anchors": matched,
                    "interpretation": "context_only_not_reachability_or_validation",
                })

    return {
        "status": "loaded",
        "path": DEFAULT_PATH,
        "schema": model["schema"],
        "model_status": model["status"],
        "counts": {
            "actors": len(model.get("actors", [])),
            "assets": len(model.get("assets", [])),
            "entry_points": len(model.get("entry_points", [])),
            "scenarios": len(model.get("scenarios", [])),
        },
        "scenario_links": links,
        "note": (
            "Links indicate exact source-anchor overlap only. They do not "
            "establish a call path, runtime reachability, or a vulnerability."
        ),
    }
