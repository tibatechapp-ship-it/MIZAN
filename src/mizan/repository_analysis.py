"""Conservative in-memory repository-wide Python relationship analysis."""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Mapping

from .call_graph import analyze_python_call_graph
from .language_analysis import ParseDiagnostic, SourceSpan
from .symbols import analyze_python_symbols


@dataclass(frozen=True, slots=True)
class RepositoryImport:
    source_path: str
    local_name: str
    target_path: str | None
    target_symbol_id: str | None
    target_kind: str | None
    resolution: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class RepositoryCall:
    source_path: str
    caller_symbol_id: str | None
    target_path: str | None
    target_symbol_id: str | None
    callee_name: str
    resolution: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class RepositoryInheritance:
    source_path: str
    child_symbol_id: str
    base_path: str | None
    base_symbol_id: str | None
    base_name: str
    resolution: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class RepositoryAnalysisResult:
    status: str
    files_analyzed: int
    imports: tuple[RepositoryImport, ...]
    calls: tuple[RepositoryCall, ...]
    inheritance: tuple[RepositoryInheritance, ...]
    diagnostics: tuple[ParseDiagnostic, ...]

    @property
    def complete(self) -> bool:
        return self.status == "complete" and not self.diagnostics


def _span(node: ast.AST) -> SourceSpan | None:
    line = getattr(node, "lineno", None)
    if line is None:
        return None
    return SourceSpan(
        int(line), int(getattr(node, "col_offset", 0)),
        int(getattr(node, "end_lineno", line)),
        int(getattr(node, "end_col_offset", getattr(node, "col_offset", 0))),
    )


def _key(span: SourceSpan | None):
    return None if span is None else (
        span.start_line, span.start_column, span.end_line, span.end_column
    )


def _canonical_path(raw: str) -> str | None:
    if not isinstance(raw, str) or not raw or "\\" in raw:
        return None
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in raw.split("/")):
        return None
    return path.as_posix() if path.suffix.lower() in {".py", ".pyi"} else None


def _module(path: str) -> tuple[str, bool]:
    parts = list(PurePosixPath(path).with_suffix("").parts)
    package = parts[-1] == "__init__"
    if package:
        parts.pop()
    return ".".join(parts), package

def _regular_package_chain(path: str, source_paths: set[str]) -> bool:
    """Reject namespace-package paths; every directory must have __init__.py."""
    parents = PurePosixPath(path).parent.parts
    for index in range(1, len(parents) + 1):
        init_path = "/".join((*parents[:index], "__init__.py"))
        if init_path not in source_paths:
            return False
    return True


def _resolve_relative(current_module: str, is_package: bool, level: int, suffix: str) -> str | None:
    package = current_module if is_package else current_module.rpartition(".")[0]
    parts = package.split(".") if package else []
    if not parts:
        return None
    remove = level - 1
    if remove >= len(parts):
        return None
    if remove:
        parts = parts[:len(parts) - remove]
    if suffix:
        parts.extend(suffix.split("."))
    return ".".join(parts)


def analyze_python_repository(sources: Mapping[str, str]) -> RepositoryAnalysisResult:
    """Build a static module index from caller-supplied source strings only."""
    if not isinstance(sources, Mapping):
        raise TypeError("sources must be a mapping of relative paths to source text")

    normalized: dict[str, str] = {}
    diagnostics: list[ParseDiagnostic] = []
    for raw_path, source in sources.items():
        path = _canonical_path(raw_path)
        if path is None or not isinstance(source, str):
            diagnostics.append(ParseDiagnostic(
                "invalid-source-entry", f"Rejected source entry: {raw_path!r}"
            ))
            continue
        if path in normalized:
            diagnostics.append(ParseDiagnostic(
                "duplicate-source-path", f"Duplicate normalized path: {path}"
            ))
            continue
        normalized[path] = source

    module_paths: dict[str, list[str]] = {}
    module_meta: dict[str, tuple[str, bool]] = {}
    trees: dict[str, ast.Module] = {}
    symbols_by_path = {}
    top_symbols = {}
    graph_by_path = {}
    for path, source in sorted(normalized.items()):
        module_name, is_package = _module(path)
        module_meta[path] = (module_name, is_package)
        if _regular_package_chain(path, set(normalized)):
            module_paths.setdefault(module_name, []).append(path)
        try:
            tree = ast.parse(source, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append(ParseDiagnostic(
                "python-syntax-error", f"{path}: {exc.msg}", exc.lineno,
                max(0, (exc.offset or 1) - 1),
            ))
            continue
        symbols = analyze_python_symbols(source, path=path)
        trees[path] = tree
        symbols_by_path[path] = symbols
        module_scope = symbols.scopes[0].scope_id
        top_symbols[path] = {
            item.name: item for item in symbols.symbols
            if item.scope_id == module_scope
        }
        diagnostics.extend(ParseDiagnostic(
            d.code, f"{path}: {d.message}", d.line, d.column
        ) for d in symbols.diagnostics)
        graph = analyze_python_call_graph(source, path=path)
        graph_by_path[path] = graph
        # Preserve diagnostics emitted by downstream relationship analysis too.
        for diagnostic in graph.diagnostics:
            already_present = any(
                existing.code == diagnostic.code
                and existing.line == diagnostic.line
                and existing.column == diagnostic.column
                and (
                    existing.message == diagnostic.message
                    or existing.message.endswith(": " + diagnostic.message)
                )
                for existing in diagnostics
            )
            if not already_present:
                diagnostics.append(ParseDiagnostic(
                    diagnostic.code, f"{path}: {diagnostic.message}",
                    diagnostic.line, diagnostic.column,
                ))

    def unique_module(name: str | None):
        if not name:
            return None, "unresolved-module"
        paths = module_paths.get(name, [])
        if len(paths) == 1:
            return paths[0], "resolved"
        return (None, "ambiguous-module") if paths else (None, "unresolved-module")

    imports: list[RepositoryImport] = []
    import_by_symbol: dict[tuple[str, str], RepositoryImport] = {}
    for path, tree in trees.items():
        module_name, is_package = module_meta[path]
        symbols = symbols_by_path[path]
        module_scope = symbols.scopes[0].scope_id
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            statement_span = _span(node)
            if statement_span is None:
                continue
            base_name = (
                _resolve_relative(module_name, is_package, node.level, node.module or "")
                if node.level else (node.module or "")
            )
            for alias in node.names:
                local_name = alias.asname or alias.name
                if alias.name == "*":
                    imports.append(RepositoryImport(
                        path, "*", None, None, None, "unresolved-star-import", statement_span
                    ))
                    continue
                local_symbol = next((
                    item for item in symbols.symbols
                    if item.scope_id == module_scope and item.name == local_name
                    and any(_key(span) == _key(statement_span) for span in item.declarations)
                ), None)
                if local_symbol is None:
                    imports.append(RepositoryImport(
                        path, local_name, None, None, None, "unresolved-binding", statement_span
                    ))
                    continue
                if len(local_symbol.declarations) != 1:
                    record = RepositoryImport(
                        path, local_name, None, None, None, "ambiguous-binding", statement_span
                    )
                    imports.append(record)
                    import_by_symbol[(path, local_symbol.symbol_id)] = record
                    continue

                target_path, module_status = unique_module(base_name)
                target = None
                if module_status == "resolved":
                    target = top_symbols.get(target_path, {}).get(alias.name)
                if node.level and not (node.module or "") and module_status == "resolved":
                    # from . import child: a package export wins; otherwise try its submodule.
                    if target is None:
                        target_path, module_status = unique_module(
                            ".".join(part for part in (base_name, alias.name) if part)
                        )
                        target = None
                if module_status != "resolved":
                    resolution = module_status
                    target_path = None
                    target = None
                elif target is None:
                    resolution = "unresolved-symbol"
                elif target.kind not in {"function", "class"}:
                    resolution = "non-callable-symbol"
                elif len(target.declarations) != 1:
                    resolution = "ambiguous-target"
                    target_path = None
                    target = None
                else:
                    resolution = "resolved"
                record = RepositoryImport(
                    path, local_name, target_path,
                    target.symbol_id if resolution == "resolved" else None,
                    target.kind if resolution == "resolved" else None,
                    resolution, statement_span,
                )
                imports.append(record)
                import_by_symbol[(path, local_symbol.symbol_id)] = record

    calls: list[RepositoryCall] = []
    inheritance: list[RepositoryInheritance] = []
    for path, graph in graph_by_path.items():
        tree = trees[path]
        symbols = symbols_by_path[path]
        refs = {_key(ref.span): ref for ref in symbols.references}
        call_nodes = {
            _key(_span(node)): node for node in ast.walk(tree) if isinstance(node, ast.Call)
        }
        for edge in graph.calls:
            node = call_nodes.get(_key(edge.span))
            record = None
            if node is not None and isinstance(node.func, ast.Name):
                ref = refs.get(_key(_span(node.func)))
                if ref and ref.symbol_id:
                    record = import_by_symbol.get((path, ref.symbol_id))
            if edge.resolution == "ambiguous-rebound":
                calls.append(RepositoryCall(
                    path, edge.caller_symbol_id, None, None,
                    edge.callee_name, "ambiguous-rebound", edge.span,
                ))
            elif edge.resolution == "direct":
                calls.append(RepositoryCall(
                    path, edge.caller_symbol_id, path, edge.callee_symbol_id,
                    edge.callee_name, "direct", edge.span,
                ))
            elif record and record.resolution == "resolved":
                calls.append(RepositoryCall(
                    path, edge.caller_symbol_id, record.target_path,
                    record.target_symbol_id, edge.callee_name,
                    "cross-file-direct", edge.span,
                ))
            else:
                calls.append(RepositoryCall(
                    path, edge.caller_symbol_id, None, None, edge.callee_name,
                    record.resolution if record else edge.resolution, edge.span,
                ))

        class_bases = {
            _key(_span(base)): base
            for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
            for base in node.bases
        }
        for edge in graph.inheritance:
            base = class_bases.get(_key(edge.span))
            record = None
            if isinstance(base, ast.Name):
                ref = refs.get(_key(_span(base)))
                if ref and ref.symbol_id:
                    record = import_by_symbol.get((path, ref.symbol_id))
            if edge.resolution == "ambiguous-rebound":
                inheritance.append(RepositoryInheritance(
                    path, edge.child_symbol_id, None, None, edge.base_name,
                    "ambiguous-rebound", edge.span,
                ))
            elif edge.resolution == "direct":
                inheritance.append(RepositoryInheritance(
                    path, edge.child_symbol_id, path, edge.base_symbol_id,
                    edge.base_name, "direct", edge.span,
                ))
            elif record and record.resolution == "resolved" and record.target_kind == "class":
                inheritance.append(RepositoryInheritance(
                    path, edge.child_symbol_id, record.target_path,
                    record.target_symbol_id, edge.base_name,
                    "cross-file-direct", edge.span,
                ))
            else:
                inheritance.append(RepositoryInheritance(
                    path, edge.child_symbol_id, None, None, edge.base_name,
                    record.resolution if record else edge.resolution, edge.span,
                ))

    partial = bool(diagnostics) or any(
        result.status != "complete" for result in graph_by_path.values()
    )
    return RepositoryAnalysisResult(
        "partial" if partial else "complete", len(trees), tuple(imports),
        tuple(calls), tuple(inheritance), tuple(diagnostics),
    )
