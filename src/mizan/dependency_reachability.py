"""Bounded dependency-to-import evidence for MAGED.

This module joins the existing offline dependency inventory to MIZAN's
existing static import collector. It reports declaration, lockfile and
import-reference evidence separately. A missing static import is never
interpreted as runtime-unreachable or safe.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from .analyzer import iter_source_files
from .reachability import _was_imported, collect_imports
from .report.redact import redact

MAX_DEPENDENCIES = 5000
_SUPPORTED_ECOSYSTEMS = {"pypi", "npm", "go", "crates.io", "packagist"}
_CANONICAL_ECOSYSTEMS = {
    "pypi": "PyPI", "npm": "npm", "go": "Go",
    "crates.io": "crates.io", "packagist": "Packagist",
}
_LOCKFILES = {
    "package-lock.json", "poetry.lock", "uv.lock", "Pipfile.lock", "Cargo.lock",
}


def _key_name(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", "-").replace(".", "-")


def _safe_text(value: Any) -> str:
    return redact(str(value))[:512]


def build_dependency_reachability(
    records: list[dict], root: str | Path, *, max_dependencies: int = MAX_DEPENDENCIES
) -> dict:
    """Summarize explicit inventory/import evidence without runtime claims."""
    if (
        not isinstance(max_dependencies, int)
        or isinstance(max_dependencies, bool)
        or max_dependencies < 1
    ):
        raise ValueError("max_dependencies must be a positive integer")
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise ValueError("dependency reachability root must be a directory")

    source_files = []
    try:
        source_files = list(iter_source_files(root_path))
    except (OSError, ValueError):
        source_files = []
    imports = collect_imports(root_path) if source_files else {
        "python": set(), "npm": set(), "go": set(), "rust": set(), "php": set()
    }

    grouped = defaultdict(list)
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, dict):
            continue
        name = record.get("name")
        ecosystem = record.get("ecosystem")
        if (
            not isinstance(name, str) or not name.strip()
            or not isinstance(ecosystem, str) or not ecosystem.strip()
        ):
            continue
        grouped[(ecosystem.strip().casefold(), _key_name(name))].append(record)

    output = []
    truncated = len(grouped) > max_dependencies
    selected = sorted(grouped.items())[:max_dependencies]
    for (ecosystem_key, normalized_name), entries in selected:
        first = entries[0]
        name = str(first.get("name", "")).strip()
        ecosystem = str(first.get("ecosystem", "")).strip()
        ecosystems_supported = ecosystem_key in _SUPPORTED_ECOSYSTEMS
        imported = (_was_imported(_CANONICAL_ECOSYSTEMS[ecosystem_key], name, imports)
                    if ecosystems_supported and source_files else False)
        if not ecosystems_supported or not source_files:
            import_status = "not-evaluable"
        elif imported:
            import_status = "import-referenced"
        else:
            import_status = "not-import-referenced"

        manifest_sources = sorted({
            str(item.get("source")) for item in entries
            if isinstance(item.get("source"), str)
            and str(item.get("source")) not in _LOCKFILES
        })
        lock_sources = sorted({
            str(item.get("source")) for item in entries
            if item.get("version_source") == "lockfile"
            and isinstance(item.get("source"), str)
        })
        versions = sorted({
            str(item.get("version")) for item in entries
            if item.get("version") is not None and str(item.get("version")).strip()
        })
        output.append({
            "name": _safe_text(name),
            "ecosystem": _safe_text(ecosystem),
            "declaration": "declared" if manifest_sources else "inventory-only",
            "manifest_sources": [_safe_text(value) for value in manifest_sources[:20]],
            "lock_status": "locked" if lock_sources else "not-confirmed-locked",
            "lock_sources": [_safe_text(value) for value in lock_sources[:20]],
            "versions": [_safe_text(value) for value in versions[:20]],
            "import_status": import_status,
            "inventory_records": len(entries),
        })

    counts = {
        "dependencies": len(grouped),
        "declared": sum(item["declaration"] == "declared" for item in output),
        "locked": sum(item["lock_status"] == "locked" for item in output),
        "import_referenced": sum(
            item["import_status"] == "import-referenced" for item in output
        ),
        "not_import_referenced": sum(
            item["import_status"] == "not-import-referenced" for item in output
        ),
        "not_evaluable": sum(
            item["import_status"] == "not-evaluable" for item in output
        ),
    }
    return {
        "schema": "mizan.dependency-reachability.v1",
        "state": "partial" if truncated else "complete",
        "items": output,
        "counts": counts,
        "source_files_considered": len(source_files),
        "dependency_limit": max_dependencies,
        "truncated": truncated,
        "runtime_reachability_claimed": False,
        "interpretation": (
            "Declared and locked are inventory provenance. import-referenced means "
            "a supported static import matched. not-import-referenced means no "
            "match in the collected source; it does not prove absence at runtime. "
            "Dynamic loading, reflection, plugins, re-exports and unsupported "
            "ecosystems are not resolved."
        ),
    }
