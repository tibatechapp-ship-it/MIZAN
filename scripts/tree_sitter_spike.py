"""Isolated Tree-sitter JS/TS parser spike; never imported by the scan path.

Install the three parser packages in a disposable environment before running:
    python scripts/tree_sitter_spike.py REPOSITORY --output report.json

The report measures parser errors, elapsed wall time, Python-tracked peak
allocation, and installed distribution footprint. It does not claim native
RSS or semantic security-analysis coverage.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import time
import tracemalloc
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
EXTENSIONS = {".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
              ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx"}
DISTRIBUTIONS = ("tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript")


def discover_sources(root: Path, max_files: int) -> tuple[list[Path], bool]:
    """Return deterministic JS/TS inputs and whether the cap truncated them."""
    found: list[Path] = []
    truncated = False
    for current, dirs, filenames in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            name for name in dirs
            if name not in SKIP_DIRS and not (Path(current) / name).is_symlink()
        )
        for filename in sorted(filenames):
            path = Path(current) / filename
            if path.suffix.lower() not in EXTENSIONS or path.is_symlink():
                continue
            if len(found) >= max_files:
                truncated = True
                return found, truncated
            found.append(path)
    return found, truncated


def count_parse_errors(root_node) -> int:
    """Count ERROR and MISSING nodes without depending on Tree-sitter internals."""
    count = 0
    stack = [root_node]
    while stack:
        node = stack.pop()
        if getattr(node, "type", None) == "ERROR" or getattr(node, "is_missing", False):
            count += 1
        stack.extend(getattr(node, "children", ()) or ())
    return count


def distribution_footprint(names=DISTRIBUTIONS) -> dict:
    """Measure installed package files and expose package license metadata."""
    result = {}
    for name in names:
        try:
            dist = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            result[name] = {"installed": False}
            continue
        total = 0
        license_files = []
        for entry in dist.files or ():
            located = dist.locate_file(entry)
            try:
                total += located.stat().st_size
                if any(token in entry.name.lower()
                       for token in ("license", "copying", "notice")):
                    raw = located.read_bytes()
                    license_files.append({
                        "path": str(entry),
                        "sha256": __import__("hashlib").sha256(raw).hexdigest(),
                        "text_preview": raw[:3000].decode("utf-8", errors="replace"),
                    })
            except OSError:
                continue
        result[name] = {
            "installed": True,
            "version": dist.version,
            "installed_bytes": total,
            "license_metadata": dist.metadata.get("License"),
            "license_expression": dist.metadata.get("License-Expression"),
            "license_files": license_files,
        }
    return result


def collect_parse_error_diagnostics(root_node, source: bytes, max_items: int = 5):
    """Return total ERROR/MISSING nodes and a bounded set of source locations."""
    lines = source.splitlines()
    count = 0
    diagnostics = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        node_type = getattr(node, "type", None)
        missing = bool(getattr(node, "is_missing", False))
        if node_type == "ERROR" or missing:
            count += 1
            if len(diagnostics) < max_items:
                point = getattr(node, "start_point", None)
                row = getattr(point, "row", 0)
                column = getattr(point, "column", 0)
                try:
                    row, column = int(row), int(column)
                except (TypeError, ValueError):
                    row, column = 0, 0
                line = lines[row] if 0 <= row < len(lines) else b""
                snippet = line[column:column + 160].decode("utf-8", errors="replace")
                diagnostics.append({
                    "node_type": "MISSING" if missing else "ERROR",
                    "start_line": row + 1,
                    "start_column": column + 1,
                    "snippet": snippet,
                })
        children = getattr(node, "children", ()) or ()
        stack.extend(reversed(children))
    diagnostics.sort(
        key=lambda item: (item["start_line"], item["start_column"], item["node_type"])
    )
    return count, diagnostics, count > len(diagnostics)


def _load_parsers():
    """Load grammar wheels only inside this opt-in experiment."""
    from tree_sitter import Language, Parser
    import tree_sitter_javascript
    import tree_sitter_typescript

    grammars = {
        "javascript": Language(tree_sitter_javascript.language()),
        "typescript": Language(tree_sitter_typescript.language_typescript()),
        "tsx": Language(tree_sitter_typescript.language_tsx()),
    }
    parsers = {}
    for name, language in grammars.items():
        try:
            parsers[name] = Parser(language)
        except TypeError:  # compatibility with older tree-sitter Python APIs
            parser = Parser()
            parser.set_language(language)
            parsers[name] = parser
    return parsers


def run_spike(directory: str, max_files: int = 2000) -> dict:
    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    files, truncated = discover_sources(root, max_files)
    try:
        parsers = _load_parsers()
    except ImportError as exc:
        return {
            "schema": "mizan.tree-sitter-spike.v1",
            "status": "unavailable",
            "reason": str(exc),
            "install_hint": "Install tree-sitter, tree-sitter-javascript, "
                            "and tree-sitter-typescript in a disposable environment.",
            "files_discovered": len(files),
            "truncated": truncated,
            "distributions": distribution_footprint(),
        }

    by_language = {name: {"files": 0, "files_with_errors": 0,
                          "error_nodes": 0, "parse_seconds": 0.0}
                   for name in parsers}
    tracemalloc.start()
    started = time.perf_counter()
    error_files = []
    parse_failures = []
    for path in files:
        language = EXTENSIONS[path.suffix.lower()]
        try:
            data = path.read_bytes()
        except OSError as exc:
            parse_failures.append({
                "path": path.relative_to(root).as_posix(),
                "reason": type(exc).__name__,
            })
            continue
        before = time.perf_counter()
        tree = parsers[language].parse(data)
        elapsed = time.perf_counter() - before
        if tree is None:
            parse_failures.append({
                "path": path.relative_to(root).as_posix(),
                "reason": "parser_returned_none",
            })
            continue
        errors, diagnostics, diagnostics_truncated = collect_parse_error_diagnostics(
            tree.root_node, data, max_items=5
        )
        row = by_language[language]
        row["files"] += 1
        row["files_with_errors"] += int(errors > 0)
        row["error_nodes"] += errors
        row["parse_seconds"] += elapsed
        if errors:
            error_files.append({
                "path": path.relative_to(root).as_posix(),
                "language": language,
                "error_nodes": errors,
                "diagnostics": diagnostics,
                "diagnostics_truncated": diagnostics_truncated,
            })
    total_seconds = time.perf_counter() - started
    _, peak_python_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    for row in by_language.values():
        row["parse_seconds"] = round(row["parse_seconds"], 6)
    return {
        "schema": "mizan.tree-sitter-spike.v1",
        "status": "complete" if not truncated else "partial",
        "root": str(root),
        "files_discovered": len(files),
        "truncated": truncated,
        "total_parse_seconds": round(total_seconds, 6),
        "peak_python_traced_bytes": peak_python_bytes,
        "memory_note": "Python tracemalloc only; excludes native parser allocations.",
        "languages": by_language,
        "error_files": sorted(error_files, key=lambda item: item["path"]),
        "parse_failures": sorted(parse_failures, key=lambda item: item["path"]),
        "distributions": distribution_footprint(),
        "limits": [
            "Syntax parsing only; no security rules or taint analysis.",
            "Parser error counts are not semantic correctness scores.",
            "No native RSS measurement is claimed.",
            "License metadata is reported from installed wheels, not legal approval.",
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory")
    parser.add_argument("--max-files", type=int, default=2000)
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    if args.max_files < 1:
        parser.error("--max-files must be positive")
    try:
        report = run_spike(args.directory, args.max_files)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"tree-sitter-spike: {exc}\n")
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0 if report["status"] in {"complete", "partial"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
