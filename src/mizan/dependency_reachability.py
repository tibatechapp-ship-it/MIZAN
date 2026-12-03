"""Bounded dependency-to-import evidence for MAGED.

This module joins the existing offline dependency inventory to MIZAN's
existing static import collector. It reports declaration, lockfile and
import-reference evidence separately. A missing static import is never
interpreted as runtime-unreachable or safe.
"""
from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path
from typing import Any

from .analyzer import iter_source_files
from .reachability import (
    _JS_EXT,
    _go_import_paths,
    _js_import_names,
    _php_use_paths,
    _python_import_roots,
    _rust_import_roots,
    _was_imported,
)
from .report.redact import redact

MAX_DEPENDENCIES = 5000
MAX_MATCHED_SOURCE_FILES = 50
MAX_SOURCE_FILES = 20000
MAX_IMPORT_REFERENCE_CHECKS = 1000000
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


def _python_literal_dynamic_import_roots(path: Path) -> set[str]:
    """Return roots from literal __import__/importlib.import_module calls."""
    try:
        tree = ast.parse(
            path.read_text(encoding="utf-8", errors="replace"),
            filename=str(path),
        )
    except (OSError, SyntaxError, ValueError):
        return set()
    roots = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        function = node.func
        supported = (
            isinstance(function, ast.Name) and function.id == "__import__"
        ) or (
            isinstance(function, ast.Attribute)
            and function.attr == "import_module"
            and isinstance(function.value, ast.Name)
            and function.value.id == "importlib"
        )
        argument = node.args[0]
        if (
            supported and isinstance(argument, ast.Constant)
            and isinstance(argument.value, str)
        ):
            root_name = argument.value.split(".")[0]
            roots.add(root_name.replace("-", "").replace("_", "").lower())
    return roots


def _collect_file_imports(
    root_path: Path, source_files: list[Path]
) -> list[tuple[str, dict]]:
    """Collect import roots per repository-relative source file."""
    collected = []
    for path in source_files:
        try:
            resolved = path.resolve()
            resolved.relative_to(root_path)
            relative = resolved.relative_to(root_path).as_posix()
            suffix = path.suffix.lower()
            if suffix == ".py":
                names = _python_import_roots(path)
                dynamic_names = _python_literal_dynamic_import_roots(path)
                family = "python"
            elif suffix in _JS_EXT:
                names = _js_import_names(
                    path.read_text(encoding="utf-8", errors="replace")
                )
                family = "npm"
            elif suffix == ".go":
                names = _go_import_paths(
                    path.read_text(encoding="utf-8", errors="replace")
                )
                family = "go"
            elif suffix == ".rs":
                names = _rust_import_roots(
                    path.read_text(encoding="utf-8", errors="replace")
                )
                family = "rust"
            elif suffix == ".php":
                names = _php_use_paths(
                    path.read_text(encoding="utf-8", errors="replace")
                )
                family = "php"
            else:
                continue
            if suffix != ".py":
                dynamic_names = set()
        except (OSError, ValueError):
            continue
        per_file = {
            "python": set(), "npm": set(), "go": set(),
            "rust": set(), "php": set(), "python_dynamic": set(),
        }
        per_file[family] = names
        per_file["python_dynamic"] = dynamic_names
        collected.append((relative, per_file))
    return collected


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
    source_files_truncated = False
    try:
        all_source_files = list(iter_source_files(root_path))
        source_files_truncated = len(all_source_files) > MAX_SOURCE_FILES
        source_files = all_source_files[:MAX_SOURCE_FILES]
    except (OSError, ValueError):
        source_files = []
    file_imports = _collect_file_imports(root_path, source_files)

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
    reference_checks = 0
    reference_checks_truncated = False
    truncated = len(grouped) > max_dependencies or source_files_truncated
    selected = sorted(grouped.items())[:max_dependencies]
    for (ecosystem_key, normalized_name), entries in selected:
        first = entries[0]
        name = str(first.get("name", "")).strip()
        ecosystem = str(first.get("ecosystem", "")).strip()
        ecosystems_supported = ecosystem_key in _SUPPORTED_ECOSYSTEMS
        matched_files = []
        dynamic_matched_files = []
        checks_exhausted = False
        if ecosystems_supported and source_files:
            canonical_ecosystem = _CANONICAL_ECOSYSTEMS[ecosystem_key]
            for path, file_import in file_imports:
                if reference_checks >= MAX_IMPORT_REFERENCE_CHECKS:
                    checks_exhausted = True
                    reference_checks_truncated = True
                    truncated = True
                    break
                reference_checks += 1
                if _was_imported(canonical_ecosystem, name, file_import):
                    matched_files.append(path)
                if ecosystem_key == "pypi":
                    dynamic_imports = {
                        "python": file_import["python_dynamic"],
                        "npm": set(), "go": set(), "rust": set(), "php": set(),
                    }
                    if _was_imported(canonical_ecosystem, name, dynamic_imports):
                        dynamic_matched_files.append(path)
        imported = bool(matched_files)
        if not ecosystems_supported or not source_files:
            import_status = "not-evaluable"
        elif imported:
            import_status = "import-referenced"
        elif checks_exhausted or source_files_truncated:
            import_status = "not-evaluable"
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
            "matched_source_files": [
                _safe_text(path) for path in matched_files[:MAX_MATCHED_SOURCE_FILES]
            ],
            "matched_source_files_count": len(matched_files),
            "matched_source_files_truncated": (
                len(matched_files) > MAX_MATCHED_SOURCE_FILES
            ),
            "dynamic_import_status": (
                "literal-dynamic-import-referenced" if dynamic_matched_files
                else "not-observed" if ecosystems_supported and source_files
                and not checks_exhausted and not source_files_truncated
                else "not-evaluable"
            ),
            "matched_dynamic_source_files": [
                _safe_text(path)
                for path in dynamic_matched_files[:MAX_MATCHED_SOURCE_FILES]
            ],
            "matched_dynamic_source_files_count": len(dynamic_matched_files),
            "matched_dynamic_source_files_truncated": (
                len(dynamic_matched_files) > MAX_MATCHED_SOURCE_FILES
            ),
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
        "dynamic_import_referenced": sum(
            item["dynamic_import_status"] == "literal-dynamic-import-referenced"
            for item in output
        ),
    }
    return {
        "schema": "mizan.dependency-reachability.v1",
        "state": "partial" if truncated else "complete",
        "items": output,
        "counts": counts,
        "source_files_considered": len(source_files),
        "source_file_limit": MAX_SOURCE_FILES,
        "source_files_truncated": source_files_truncated,
        "reference_checks": reference_checks,
        "reference_check_limit": MAX_IMPORT_REFERENCE_CHECKS,
        "reference_checks_truncated": reference_checks_truncated,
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
