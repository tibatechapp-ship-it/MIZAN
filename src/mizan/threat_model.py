"""Editable, evidence-aware project threat-model contract.

The scaffold deliberately records no inferred security facts. Operators add
assets, actors, entry points, trust boundaries and scenarios with source
anchors; scenarios remain hypotheses until independently validated.
"""
from __future__ import annotations

import json
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

SCHEMA_ID = "mizan.threat-model.v1"
DEFAULT_PATH = ".mizan/threat-model.json"
_FACT_FIELDS = (
    "actors", "assets", "entry_points", "trust_boundaries",
    "security_objectives", "assumptions", "out_of_scope",
)
_SCENARIO_STATES = {"hypothesis", "validated", "rejected", "inconclusive"}


def new_threat_model(project_root: str | Path = ".") -> dict[str, Any]:
    """Return an intentionally empty, human-editable threat-model scaffold."""
    root = Path(project_root).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"project root is not a directory: {root}")
    return {
        "schema": SCHEMA_ID,
        "version": 1,
        "status": "draft",
        "project": {"name": root.name or "unnamed-project"},
        "scope": {"include": [], "exclude": []},
        "actors": [],
        "assets": [],
        "entry_points": [],
        "trust_boundaries": [],
        "security_objectives": [],
        "scenarios": [],
        "assumptions": [],
        "out_of_scope": [],
        "notes": [
            "This scaffold contains no inferred security facts.",
            "Attach source evidence to every repository-specific claim.",
            "Threat scenarios are hypotheses until validated.",
        ],
    }


def _valid_relative_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and not PureWindowsPath(value).is_absolute() and not PureWindowsPath(value).drive and ".." not in path.parts


def validate_threat_model(payload: Any) -> list[str]:
    """Return deterministic validation errors; never repairs or guesses data."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["document must be a JSON object"]
    if payload.get("schema") != SCHEMA_ID:
        errors.append(f"schema must equal {SCHEMA_ID}")
    if type(payload.get("version")) is not int or payload.get("version") != 1:
        errors.append("version must equal 1")
    if payload.get("status") not in {"draft", "reviewed"}:
        errors.append("status must be 'draft' or 'reviewed'")

    project = payload.get("project")
    if not isinstance(project, dict) or not isinstance(project.get("name"), str) or not project["name"].strip():
        errors.append("project.name must be a non-empty string")

    scope = payload.get("scope")
    if not isinstance(scope, dict):
        errors.append("scope must be an object")
    else:
        for field in ("include", "exclude"):
            values = scope.get(field)
            if not isinstance(values, list) or any(not _valid_relative_path(x) for x in values):
                errors.append(f"scope.{field} must be a list of safe relative paths")

    ids: dict[str, set[str]] = {}
    for field in _FACT_FIELDS:
        values = payload.get(field)
        if not isinstance(values, list):
            errors.append(f"{field} must be a list")
            continue
        seen: set[str] = set()
        for index, item in enumerate(values):
            label = f"{field}[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{label} must be an object")
                continue
            item_id = item.get("id")
            if not isinstance(item_id, str) or not item_id.strip():
                errors.append(f"{label}.id must be a non-empty string")
            elif item_id in seen:
                errors.append(f"{label}.id is duplicated: {item_id}")
            else:
                seen.add(item_id)
            if not isinstance(item.get("name"), str) or not item["name"].strip():
                errors.append(f"{label}.name must be a non-empty string")
            if not isinstance(item.get("description"), str) or not item["description"].strip():
                errors.append(f"{label}.description must be a non-empty string")
            evidence = item.get("evidence")
            if not isinstance(evidence, list):
                errors.append(f"{label}.evidence must be a list")
            else:
                for e_index, anchor in enumerate(evidence):
                    if not isinstance(anchor, dict) or not _valid_relative_path(anchor.get("path")):
                        errors.append(f"{label}.evidence[{e_index}].path must be a safe relative path")
                        continue
                    start = anchor.get("line_start")
                    end = anchor.get("line_end", start)
                    if start is not None and (type(start) is not int or start < 1):
                        errors.append(f"{label}.evidence[{e_index}].line_start must be a positive integer")
                    if end is not None and (type(end) is not int or end < 1 or (type(start) is int and end < start)):
                        errors.append(f"{label}.evidence[{e_index}].line_end must be >= line_start")
        ids[field] = seen

    scenarios = payload.get("scenarios")
    if not isinstance(scenarios, list):
        errors.append("scenarios must be a list")
        scenarios = []
    scenario_ids: set[str] = set()
    for index, item in enumerate(scenarios):
        label = f"scenarios[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{label} must be an object")
            continue
        scenario_id = item.get("id")
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            errors.append(f"{label}.id must be a non-empty string")
        elif scenario_id in scenario_ids:
            errors.append(f"{label}.id is duplicated: {scenario_id}")
        else:
            scenario_ids.add(scenario_id)
        for key in ("title", "attacker", "entry_point_id", "asset_id", "security_invariant", "impact"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                errors.append(f"{label}.{key} must be a non-empty string")
        if item.get("state") not in _SCENARIO_STATES:
            errors.append(f"{label}.state must be one of: {', '.join(sorted(_SCENARIO_STATES))}")
        evidence = item.get("evidence")
        if not isinstance(evidence, list):
            errors.append(f"{label}.evidence must be a list")
        else:
            for e_index, anchor in enumerate(evidence):
                if not isinstance(anchor, dict) or not _valid_relative_path(anchor.get("path")):
                    errors.append(f"{label}.evidence[{e_index}].path must be a safe relative path")
                    continue
                start = anchor.get("line_start")
                end = anchor.get("line_end", start)
                if start is not None and (type(start) is not int or start < 1):
                    errors.append(f"{label}.evidence[{e_index}].line_start must be a positive integer")
                if end is not None and (
                    type(end) is not int or end < 1
                    or (type(start) is int and end < start)
                ):
                    errors.append(f"{label}.evidence[{e_index}].line_end must be >= line_start")
        if isinstance(item.get("entry_point_id"), str) and item["entry_point_id"] not in ids.get("entry_points", set()):
            errors.append(f"{label}.entry_point_id does not reference a declared entry point")
        if isinstance(item.get("asset_id"), str) and item["asset_id"] not in ids.get("assets", set()):
            errors.append(f"{label}.asset_id does not reference a declared asset")

    if "notes" in payload and (not isinstance(payload["notes"], list) or any(not isinstance(x, str) for x in payload["notes"])):
        errors.append("notes must be a list of strings")
    return errors


def initialize_threat_model(project_root: str | Path = ".", output: str | Path | None = None) -> Path:
    """Create a scaffold without overwriting an existing threat model."""
    root = Path(project_root).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"project root is not a directory: {root}")
    target = Path(output) if output is not None else root / DEFAULT_PATH
    if not target.is_absolute():
        target = root / target
    target = target.resolve()
    if target.exists():
        raise FileExistsError(f"refusing to overwrite existing threat model: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    document = new_threat_model(root)
    target.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target


def load_and_validate_threat_model(path: str | Path) -> dict[str, Any]:
    """Load and validate a threat model; raise ValueError on invalid input."""
    source = Path(path)
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read threat model {source}: {exc}") from exc
    errors = validate_threat_model(payload)
    if errors:
        raise ValueError("invalid threat model:\n- " + "\n- ".join(errors))
    return payload
