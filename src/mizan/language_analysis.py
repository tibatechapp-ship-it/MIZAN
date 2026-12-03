"""Provider-neutral syntax analysis records and conservative language adapters.

This isolated A1 foundation does not change the production scanner, emit
security findings, or add parser dependencies.
"""
from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol


@dataclass(frozen=True, slots=True)
class SourceSpan:
    """One-based lines and zero-based UTF-8 byte columns for every adapter."""
    start_line: int
    start_column: int
    end_line: int
    end_column: int


@dataclass(frozen=True, slots=True)
class SyntaxNode:
    """Language-neutral syntax node; IDs are local to one parse."""
    node_id: str
    kind: str
    span: SourceSpan | None
    parent_id: str | None
    child_ids: tuple[str, ...]
    name: str | None = None
    call_target: str | None = None


@dataclass(frozen=True, slots=True)
class ParseDiagnostic:
    code: str
    message: str
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True, slots=True)
class ParseResult:
    language: str
    parser: str
    parser_version: str
    status: str
    nodes: tuple[SyntaxNode, ...]
    diagnostics: tuple[ParseDiagnostic, ...]
    source_sha256: str

    @property
    def complete(self) -> bool:
        return self.status == "parsed" and not self.diagnostics


class LanguageAdapter(Protocol):
    language: str
    parser_name: str
    parser_version: str
    suffixes: tuple[str, ...]

    def parse(self, source: str, *, path: str = "<memory>") -> ParseResult:
        """Parse source without executing it or mutating external state."""


class UnsupportedLanguageError(ValueError):
    """Raised rather than silently applying a parser for the wrong language."""


def _source_digest(source: str) -> str:
    import hashlib
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _span(node: ast.AST) -> SourceSpan | None:
    if not hasattr(node, "lineno"):
        return None
    return SourceSpan(
        start_line=int(node.lineno),
        start_column=int(getattr(node, "col_offset", 0)),
        end_line=int(getattr(node, "end_lineno", node.lineno)),
        end_column=int(getattr(node, "end_col_offset", getattr(node, "col_offset", 0))),
    )


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return None


def _node_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        names = [item.name for item in node.names]
        return ",".join(names) if names else None
    return None


class PythonAstAdapter:
    """Stdlib Python AST adapter. Syntax errors fail closed with no partial tree."""
    language = "python"
    parser_name = "python-ast"
    parser_version = "stdlib"
    suffixes = (".py", ".pyi")

    def __init__(self, *, max_nodes: int = 100_000) -> None:
        if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or max_nodes < 1:
            raise ValueError("max_nodes must be a positive integer")
        self.max_nodes = max_nodes

    def parse(self, source: str, *, path: str = "<memory>") -> ParseResult:
        digest = _source_digest(source)
        try:
            tree = ast.parse(source, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostic = ParseDiagnostic(
                code="python-syntax-error",
                message=exc.msg,
                line=exc.lineno,
                column=max(0, (exc.offset or 1) - 1),
            )
            return ParseResult(
                language=self.language, parser=self.parser_name,
                parser_version=self.parser_version, status="failed",
                nodes=(), diagnostics=(diagnostic,), source_sha256=digest,
            )

        # Breadth-first ordering keeps queued siblings ahead of their descendants.
        nodes: list[SyntaxNode] = []
        pending = deque([(tree, None)])
        truncated = False
        while pending:
            raw, parent_id = pending.popleft()
            node_id = f"n{len(nodes):06d}"
            children = list(ast.iter_child_nodes(raw))
            available = self.max_nodes - len(nodes) - len(pending) - 1
            child_count = max(0, min(len(children), available))
            first_child_index = len(nodes) + len(pending) + 1
            child_ids = tuple(
                f"n{first_child_index + offset:06d}" for offset in range(child_count)
            )
            nodes.append(SyntaxNode(
                node_id=node_id, kind=type(raw).__name__, span=_span(raw),
                parent_id=parent_id, child_ids=child_ids,
                name=_node_name(raw),
                call_target=_dotted_name(raw.func) if isinstance(raw, ast.Call) else None,
            ))
            for child in children[:child_count]:
                pending.append((child, node_id))
            if child_count < len(children):
                truncated = True

        diagnostics: tuple[ParseDiagnostic, ...] = ()
        status = "parsed"
        if truncated:
            status = "partial"
            diagnostics = (ParseDiagnostic(
                code="node-limit-reached",
                message=f"AST node limit ({self.max_nodes}) reached; result is incomplete",
            ),)
        return ParseResult(
            language=self.language, parser=self.parser_name,
            parser_version=self.parser_version, status=status,
            nodes=tuple(nodes), diagnostics=diagnostics, source_sha256=digest,
        )


_DEFAULT_ADAPTERS: tuple[LanguageAdapter, ...] = (PythonAstAdapter(),)


def adapter_for_path(
    path: str, adapters: tuple[LanguageAdapter, ...] | None = None
) -> LanguageAdapter:
    """Select an explicitly registered adapter; never guess from source text."""
    suffix = PurePosixPath(path.replace("\\", "/")).suffix.lower()
    available = _DEFAULT_ADAPTERS if adapters is None else adapters
    matches = [adapter for adapter in available if suffix in adapter.suffixes]
    if len(matches) > 1:
        raise ValueError(f"multiple language adapters registered for {suffix}")
    if not matches:
        raise UnsupportedLanguageError(
            f"no syntax adapter registered for {suffix or '<no extension>'}"
        )
    return matches[0]
