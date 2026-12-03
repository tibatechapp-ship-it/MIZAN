"""Conservative JS/TS declaration and lexical-scope inventory.

This module reports a conservative declaration inventory and limited same-file
lexical reference resolution. It deliberately does not resolve import targets,
overloads, module aliases, or runtime dispatch. Every result retains parser
diagnostics and source spans.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .language_analysis import ParseDiagnostic, SourceSpan
from .symbols import NameReference, ScopeRecord, SymbolRecord
from .tree_sitter_adapter import TreeSitterAdapter


@dataclass(frozen=True, slots=True)
class TreeSitterSymbolAnalysisResult:
    status: str
    language: str
    source_sha256: str
    scopes: tuple[ScopeRecord, ...]
    symbols: tuple[SymbolRecord, ...]
    references: tuple[NameReference, ...]
    diagnostics: tuple[ParseDiagnostic, ...]

    @property
    def complete(self) -> bool:
        # The current inventory intentionally covers only a conservative
        # declaration subset; it must never claim semantic completeness.
        return False

    @property
    def syntax_complete(self) -> bool:
        return self.status == "parsed" and not self.diagnostics


def _span(node: Any) -> SourceSpan | None:
    if node is None:
        return None
    start = node.start_point
    end = node.end_point
    return SourceSpan(
        start_line=int(start.row) + 1,
        start_column=int(start.column),
        end_line=int(end.row) + 1,
        end_column=int(end.column),
    )


def _text(node: Any, source: bytes) -> str | None:
    if node is None:
        return None
    start, end = int(node.start_byte), int(node.end_byte)
    if start < 0 or end < start or end - start > 512:
        return None
    try:
        return source[start:end].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _field(node: Any, name: str) -> Any | None:
    try:
        return node.child_by_field_name(name)
    except (AttributeError, TypeError):
        return None


_TYPE_ONLY = {
    "type_annotation", "type_parameters", "type_arguments",
    "accessibility_modifier", "override_modifier", "readonly",
    "optional_type",
}


def _pattern_identifiers(node: Any) -> Iterable[Any]:
    """Yield only binding positions from common JS/TS parameter patterns."""
    if node is None or node.type in _TYPE_ONLY:
        return
    if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
        yield node
        return
    if node.type == "pair_pattern":
        value = _field(node, "value")
        if value is None and node.named_children:
            value = node.named_children[-1]
        yield from _pattern_identifiers(value)
        return
    if node.type == "assignment_pattern":
        left = _field(node, "left")
        if left is None and node.named_children:
            left = node.named_children[0]
        yield from _pattern_identifiers(left)
        return
    if node.type in {"required_parameter", "optional_parameter"}:
        pattern = _field(node, "pattern") or _field(node, "name")
        if pattern is not None:
            yield from _pattern_identifiers(pattern)
        else:
            for child in node.named_children:
                if child.type not in _TYPE_ONLY and child.type != "accessibility_modifier":
                    yield from _pattern_identifiers(child)
        return
    if node.type in {
        "array_pattern", "object_pattern", "formal_parameters",
        "rest_pattern", "parameter", "public_field_definition",
    }:
        for child in node.named_children:
            if child.type not in _TYPE_ONLY:
                yield from _pattern_identifiers(child)
        return
    # A few grammar versions wrap a binding pattern in a single named child.
    if node.type.endswith("_pattern"):
        for child in node.named_children:
            if child.type not in _TYPE_ONLY:
                yield from _pattern_identifiers(child)


_FUNCTION_NODES = {
    "function_declaration", "generator_function_declaration",
    "function_expression", "generator_function",
    "arrow_function", "method_definition",
}
_CLASS_NODES = {"class_declaration", "class_expression", "abstract_class_declaration"}
_TYPE_SCOPE_NODES = {"interface_declaration", "type_alias_declaration", "enum_declaration", "internal_module"}


class _Collector:
    def __init__(self, source: bytes, language: str) -> None:
        self.source = source
        self.language = language
        self.scope_order: list[str] = ["scope000000"]
        self.scopes: dict[str, dict[str, Any]] = {
            "scope000000": {
                "kind": "module", "name": "<module>", "parent_id": None,
                "span": None, "symbols": [],
            }
        }
        self.symbol_order: list[tuple[str, str]] = []
        self.symbols: dict[tuple[str, str], dict[str, Any]] = {}
        self.declaration_spans: set[tuple[int, int]] = set()
        self.reference_candidates: list[tuple[Any, str]] = []

    def _new_scope(
        self, parent_id: str, kind: str, name: str, node: Any
    ) -> str:
        scope_id = f"scope{len(self.scope_order):06d}"
        self.scope_order.append(scope_id)
        self.scopes[scope_id] = {
            "kind": kind, "name": name, "parent_id": parent_id,
            "span": _span(node), "symbols": [],
        }
        return scope_id

    def _add_symbol(self, scope_id: str, name_node: Any, kind: str) -> None:
        name = _text(name_node, self.source)
        span = _span(name_node)
        if not name or span is None:
            return
        self.declaration_spans.add((int(name_node.start_byte), int(name_node.end_byte)))
        key = (scope_id, name)
        current = self.symbols.get(key)
        if current is None:
            symbol_id = f"symbol{len(self.symbol_order):06d}"
            current = {
                "symbol_id": symbol_id, "name": name, "kind": kind,
                "scope_id": scope_id, "declarations": [span],
            }
            self.symbols[key] = current
            self.symbol_order.append(key)
            self.scopes[scope_id]["symbols"].append(symbol_id)
        else:
            current["declarations"].append(span)

    def _add_pattern(self, scope_id: str, pattern: Any, kind: str) -> None:
        seen: set[tuple[int, int]] = set()
        for name_node in _pattern_identifiers(pattern):
            key = (int(name_node.start_byte), int(name_node.end_byte))
            if key in seen:
                continue
            seen.add(key)
            self._add_symbol(scope_id, name_node, kind)

    def _var_scope(self, current_scope: str) -> str:
        cursor: str | None = current_scope
        while cursor is not None:
            record = self.scopes[cursor]
            if record["kind"] in {"function", "module"}:
                return cursor
            cursor = record["parent_id"]
        return "scope000000"

    def _function_parameters(self, node: Any, scope_id: str) -> None:
        for field_name in ("parameters", "parameter"):
            params = _field(node, field_name)
            if params is not None:
                self._add_pattern(scope_id, params, "parameter")

    def _type_parameters(self, node: Any, scope_id: str) -> None:
        params = _field(node, "type_parameters")
        if params is None:
            return
        for item in params.named_children:
            if item.type != "type_parameter":
                continue
            name = _field(item, "name")
            if name is None:
                name = next(
                    (child for child in item.named_children
                     if child.type == "type_identifier"),
                    None,
                )
            if name is not None:
                self._add_symbol(scope_id, name, "type-parameter")

    def _record_reference_candidate(self, node: Any, scope_id: str) -> None:
        if node.type not in {"identifier", "type_identifier", "shorthand_property_identifier"}:
            return
        key = (int(node.start_byte), int(node.end_byte))
        if key in self.declaration_spans:
            return
        parent = getattr(node, "parent", None)
        while parent is not None:
            if parent.type in {
                "import_statement", "jsx_opening_element", "jsx_closing_element",
                "jsx_self_closing_element", "jsx_attribute", "jsx_namespace_name",
                "jsx_member_expression",
            }:
                return
            parent = getattr(parent, "parent", None)
        self.reference_candidates.append((node, scope_id))

    def _resolve_references(self) -> tuple[NameReference, ...]:
        by_scope = {scope_id: record for scope_id, record in self.scopes.items()}
        value_kinds = {
            "const", "let", "var", "parameter", "function", "method",
            "class", "enum", "import", "catch", "function-name",
            "class-name", "namespace",
        }
        type_kinds = {
            "type", "interface", "type-parameter", "class", "enum",
            "import", "namespace",
        }
        resolved: list[NameReference] = []
        for node, origin_scope in self.reference_candidates:
            name = _text(node, self.source)
            span = _span(node)
            if not name or span is None:
                continue
            allowed = type_kinds if node.type == "type_identifier" else value_kinds
            cursor: str | None = origin_scope
            resolution = "unresolved"
            target_id: str | None = None
            while cursor is not None:
                symbol = self.symbols.get((cursor, name))
                if symbol is not None and symbol["kind"] in allowed:
                    target_id = symbol["symbol_id"]
                    if cursor == origin_scope:
                        resolution = "local"
                    elif by_scope[cursor]["kind"] == "module":
                        resolution = "module"
                    else:
                        resolution = "enclosing"
                    break
                cursor = by_scope[cursor]["parent_id"]
            resolved.append(NameReference(
                reference_id=f"ref{len(resolved):06d}",
                name=name,
                scope_id=origin_scope,
                span=span,
                resolution=resolution,
                symbol_id=target_id,
            ))
        return tuple(resolved)

    def _imports(self, node: Any, scope_id: str) -> None:
        clause = next(
            (child for child in node.named_children if child.type == "import_clause"),
            None,
        )
        if clause is None:
            return
        for child in clause.named_children:
            if child.type == "identifier":
                self._add_symbol(scope_id, child, "import")
            elif child.type == "namespace_import":
                identifiers = [
                    item for item in child.named_children if item.type == "identifier"
                ]
                for item in identifiers[-1:]:
                    self._add_symbol(scope_id, item, "import")
            elif child.type == "named_imports":
                for specifier in child.named_children:
                    if specifier.type != "import_specifier":
                        continue
                    local = _field(specifier, "alias") or _field(specifier, "name")
                    if local is not None:
                        self._add_symbol(scope_id, local, "import")

    def visit(self, node: Any, scope_id: str = "scope000000") -> None:
        kind = node.type
        self._record_reference_candidate(node, scope_id)

        if kind == "import_statement":
            self._imports(node, scope_id)

        if kind in {"function_declaration", "generator_function_declaration"}:
            name = _field(node, "name")
            if name is not None:
                self._add_symbol(scope_id, name, "function")
        elif kind == "method_definition":
            name = _field(node, "name")
            if name is not None:
                self._add_symbol(scope_id, name, "method")
        elif kind in _CLASS_NODES:
            name = _field(node, "name")
            if kind != "class_expression" and name is not None:
                self._add_symbol(scope_id, name, "class")
        elif kind in _TYPE_SCOPE_NODES:
            name = _field(node, "name")
            if name is not None:
                symbol_kind = {
                    "interface_declaration": "interface",
                    "type_alias_declaration": "type",
                    "enum_declaration": "enum",
                    "internal_module": "namespace",
                }[kind]
                self._add_symbol(scope_id, name, symbol_kind)
        if kind == "variable_declarator":
            pattern = _field(node, "name")
            parent = getattr(node, "parent", None)
            parent_text = (_text(parent, self.source) or "").lstrip()
            if getattr(parent, "type", "") == "variable_declaration":
                declaration_kind = "var"
            elif parent_text.startswith("const"):
                declaration_kind = "const"
            elif parent_text.startswith("let"):
                declaration_kind = "let"
            else:
                declaration_kind = "variable"
            target_scope = self._var_scope(scope_id) if declaration_kind == "var" else scope_id
            self._add_pattern(target_scope, pattern, declaration_kind)

        if kind == "catch_clause":
            new_scope = self._new_scope(scope_id, "catch", "<catch>", node)
            self._add_pattern(new_scope, _field(node, "parameter"), "catch")
            for child in node.named_children:
                self.visit(child, new_scope)
            return

        if kind in _FUNCTION_NODES:
            name_node = _field(node, "name")
            function_name = _text(name_node, self.source) if name_node is not None else "<anonymous>"
            new_scope = self._new_scope(scope_id, "function", function_name, node)
            if kind in {"function_expression", "generator_function"} and name_node is not None:
                self._add_symbol(new_scope, name_node, "function-name")
            self._type_parameters(node, new_scope)
            self._function_parameters(node, new_scope)
            for child in node.named_children:
                self.visit(child, new_scope)
            return

        if kind in _CLASS_NODES:
            name_node = _field(node, "name")
            class_name = _text(name_node, self.source) if name_node is not None else "<anonymous>"
            new_scope = self._new_scope(scope_id, "class", class_name, node)
            if kind == "class_expression" and name_node is not None:
                self._add_symbol(new_scope, name_node, "class-name")
            self._type_parameters(node, new_scope)
            for child in node.named_children:
                self.visit(child, new_scope)
            return

        if kind in _TYPE_SCOPE_NODES:
            name_node = _field(node, "name")
            type_name = _text(name_node, self.source) if name_node is not None else "<anonymous>"
            scope_kind = {
                "interface_declaration": "interface",
                "type_alias_declaration": "type",
                "enum_declaration": "enum",
                "internal_module": "namespace",
            }[kind]
            new_scope = self._new_scope(scope_id, scope_kind, type_name, node)
            self._type_parameters(node, new_scope)
            for child in node.named_children:
                self.visit(child, new_scope)
            return

        if kind in {"for_statement", "for_in_statement", "for_of_statement"}:
            new_scope = self._new_scope(scope_id, "loop", "<loop>", node)
            for child in node.named_children:
                self.visit(child, new_scope)
            return

        if kind == "statement_block":
            parent = getattr(node, "parent", None)
            if parent is not None and parent.type in _FUNCTION_NODES:
                # A function's outer body block is represented by its function
                # scope; only nested blocks introduce another lexical scope.
                for child in node.named_children:
                    self.visit(child, scope_id)
                return
            new_scope = self._new_scope(scope_id, "block", "<block>", node)
            for child in node.named_children:
                self.visit(child, new_scope)
            return

        for child in node.named_children:
            self.visit(child, scope_id)

    def result(self, parse_result) -> TreeSitterSymbolAnalysisResult:
        scopes = tuple(
            ScopeRecord(
                scope_id=scope_id,
                kind=self.scopes[scope_id]["kind"],
                name=self.scopes[scope_id]["name"],
                parent_id=self.scopes[scope_id]["parent_id"],
                span=self.scopes[scope_id]["span"],
                symbol_ids=tuple(self.scopes[scope_id]["symbols"]),
            )
            for scope_id in self.scope_order
        )
        symbols = tuple(
            SymbolRecord(
                symbol_id=self.symbols[key]["symbol_id"],
                name=self.symbols[key]["name"],
                kind=self.symbols[key]["kind"],
                scope_id=self.symbols[key]["scope_id"],
                declarations=tuple(self.symbols[key]["declarations"]),
            )
            for key in self.symbol_order
        )
        return TreeSitterSymbolAnalysisResult(
            status="parsed" if parse_result.status == "parsed" else "partial",
            language=parse_result.language,
            source_sha256=parse_result.source_sha256,
            scopes=scopes,
            symbols=symbols,
            references=self._resolve_references(),
            diagnostics=parse_result.diagnostics,
        )


def analyze_js_ts_symbols(
    source: str,
    *,
    adapter: TreeSitterAdapter,
    path: str = "<memory>",
) -> TreeSitterSymbolAnalysisResult:
    """Inventory conservative JS/TS declarations and lexical scopes.

    The adapter must be explicitly selected. Same-file lexical references are
    resolved conservatively; imports are not resolved to modules or packages.
    The function never executes the supplied source.
    """
    if not isinstance(adapter, TreeSitterAdapter):
        raise TypeError("adapter must be a TreeSitterAdapter")
    parse_result = adapter.parse(source, path=path)
    tree = adapter._parse_tree(source)
    collector = _Collector(source.encode("utf-8"), adapter.language)
    collector.visit(tree.root_node)
    return collector.result(parse_result)
