"""Optional Tree-sitter JavaScript/TypeScript syntax adapter.

This module is not imported by the production scanner. Install the pinned
tree-sitter-analysis extra and explicitly pass these adapters to adapter_for_path
to opt in. Parse trees are syntax evidence only: this module does not resolve
symbols, imports, types, or security data flow.
"""
from __future__ import annotations

import importlib.metadata
from collections import deque
from typing import Any

from .language_analysis import (
    ParseDiagnostic, ParseResult, SourceSpan, SyntaxNode, _source_digest,
)

_GRAMMARS = {
    "javascript": ("tree_sitter_javascript", "language", "tree-sitter-javascript"),
    "typescript": ("tree_sitter_typescript", "language_typescript", "tree-sitter-typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx", "tree-sitter-typescript"),
}
_SUFFIXES = {
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".mts", ".cts"),
    "tsx": (".tsx",),
}


def _point(value: Any) -> tuple[int, int]:
    return int(value.row), int(value.column)


def _node_text(node: Any, source: bytes, *, limit: int = 256) -> str | None:
    start = int(getattr(node, "start_byte", -1))
    end = int(getattr(node, "end_byte", -1))
    if start < 0 or end < start or end - start > limit:
        return None
    try:
        value = source[start:end].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\n" in value or "\r" in value:
        return None
    return value


def _field(node: Any, name: str) -> Any | None:
    try:
        return node.child_by_field_name(name)
    except (AttributeError, TypeError):
        return None


def _syntax_name(node: Any, source: bytes) -> str | None:
    # Names are syntactic labels only; no binding or resolution is implied.
    if node.type in {
        "function_declaration", "generator_function_declaration",
        "class_declaration", "method_definition", "interface_declaration",
        "type_alias_declaration", "enum_declaration", "internal_module",
        "type_parameter",
    }:
        named = _field(node, "name")
        return _node_text(named, source) if named is not None else None
    if node.type in {"identifier", "property_identifier", "type_identifier"}:
        return _node_text(node, source)
    return None


def _call_target(node: Any, source: bytes) -> str | None:
    if node.type == "call_expression":
        target = _field(node, "function")
    elif node.type == "new_expression":
        target = _field(node, "constructor")
    else:
        return None
    return _node_text(target, source) if target is not None else None


class TreeSitterAdapter:
    """Tree-sitter parser for one explicit JS/TS grammar.

    A partial result means the grammar returned a recoverable tree with
    ERROR/MISSING nodes or the configured node limit truncated the tree.
    """

    parser_name = "tree-sitter"

    def __init__(self, language: str, *, max_nodes: int = 100_000) -> None:
        if language not in _GRAMMARS:
            raise ValueError(f"unsupported Tree-sitter grammar: {language}")
        if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or max_nodes < 1:
            raise ValueError("max_nodes must be a positive integer")

        module_name, loader_name, distribution = _GRAMMARS[language]
        try:
            import tree_sitter
            grammar_module = __import__(module_name)
        except ImportError as exc:
            raise ImportError(
                "Tree-sitter adapters require the optional "
                "mizan-engine[tree-sitter-analysis] extra"
            ) from exc

        grammar = tree_sitter.Language(getattr(grammar_module, loader_name)())
        self._parser = tree_sitter.Parser(grammar)
        self.language = language
        self.suffixes = _SUFFIXES[language]
        self.max_nodes = max_nodes
        self.parser_version = (
            f"tree-sitter {importlib.metadata.version('tree-sitter')}; "
            f"{distribution} {importlib.metadata.version(distribution)}"
        )

    def _parse_tree(self, source: str) -> Any:
        """Return the raw optional Tree-sitter tree for internal analyzers."""
        return self._parser.parse(source.encode("utf-8"))

    def parse(self, source: str, *, path: str = "<memory>") -> ParseResult:
        if not isinstance(source, str):
            raise TypeError("source must be str")
        digest = _source_digest(source)
        raw_source = source.encode("utf-8")
        tree = self._parse_tree(source)
        root = tree.root_node

        nodes: list[SyntaxNode] = []
        diagnostics: list[ParseDiagnostic] = []
        pending = deque([(root, None)])
        truncated = False
        error_count = 0
        max_diagnostics = 25

        while pending:
            raw, parent_id = pending.popleft()
            node_id = f"n{len(nodes):06d}"
            children = list(raw.children)
            available = max(0, self.max_nodes - len(nodes) - len(pending) - 1)
            child_count = min(len(children), available)
            first_child_index = len(nodes) + len(pending) + 1
            child_ids = tuple(
                f"n{first_child_index + offset:06d}"
                for offset in range(child_count)
            )

            start_row, start_column = _point(raw.start_point)
            end_row, end_column = _point(raw.end_point)
            span = SourceSpan(
                start_line=start_row + 1,
                start_column=start_column,
                end_line=end_row + 1,
                end_column=end_column,
            )
            nodes.append(SyntaxNode(
                node_id=node_id,
                kind=str(raw.type),
                span=span,
                parent_id=parent_id,
                child_ids=child_ids,
                name=_syntax_name(raw, raw_source),
                call_target=_call_target(raw, raw_source),
            ))

            is_missing = bool(getattr(raw, "is_missing", False))
            if raw.type == "ERROR" or is_missing:
                error_count += 1
                if len(diagnostics) < max_diagnostics:
                    diagnostics.append(ParseDiagnostic(
                        code="tree-sitter-missing-node" if is_missing else "tree-sitter-error-node",
                        message=f"Missing syntax node: {raw.type}" if is_missing
                        else "Parser recovered from an ERROR node",
                        line=start_row + 1,
                        column=start_column,
                    ))

            for child in children[:child_count]:
                pending.append((child, node_id))
            if child_count < len(children):
                truncated = True

        if truncated:
            diagnostics.append(ParseDiagnostic(
                code="node-limit-reached",
                message=f"AST node limit ({self.max_nodes}) reached; syntax tree is incomplete",
            ))

        status = "parsed" if error_count == 0 and not truncated else "partial"
        return ParseResult(
            language=self.language,
            parser=self.parser_name,
            parser_version=self.parser_version,
            status=status,
            nodes=tuple(nodes),
            diagnostics=tuple(diagnostics),
            source_sha256=digest,
        )


def tree_sitter_adapters(*, max_nodes: int = 100_000) -> tuple[TreeSitterAdapter, ...]:
    """Create explicit JavaScript, TypeScript, and TSX adapters."""
    return tuple(
        TreeSitterAdapter(language, max_nodes=max_nodes)
        for language in ("javascript", "typescript", "tsx")
    )
