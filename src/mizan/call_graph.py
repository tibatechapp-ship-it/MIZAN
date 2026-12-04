"""Conservative, single-file Python call and inheritance relationships.

Only lexically resolved bare-name calls and class-name bases are linked.
Attribute dispatch, dynamic callables, and cross-file relationships remain
unresolved rather than being guessed.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

from .language_analysis import ParseDiagnostic, SourceSpan, _source_digest
from .symbols import (
    NameReference,
    SymbolAnalysisResult,
    SymbolRecord,
    analyze_python_symbols,
)


@dataclass(frozen=True, slots=True)
class CallEdge:
    call_id: str
    caller_symbol_id: str | None
    callee_symbol_id: str | None
    callee_name: str
    callee_kind: str | None
    resolution: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class InheritanceEdge:
    edge_id: str
    child_symbol_id: str
    base_name: str
    base_symbol_id: str | None
    resolution: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class CallGraphResult:
    status: str
    source_sha256: str
    calls: tuple[CallEdge, ...]
    inheritance: tuple[InheritanceEdge, ...]
    diagnostics: tuple[ParseDiagnostic, ...]

    @property
    def complete(self) -> bool:
        return self.status == "complete" and not self.diagnostics


def _span(node: ast.AST) -> SourceSpan | None:
    line = getattr(node, "lineno", None)
    if line is None:
        return None
    column = int(getattr(node, "col_offset", 0))
    return SourceSpan(
        start_line=int(line),
        start_column=column,
        end_line=int(getattr(node, "end_lineno", line)),
        end_column=int(getattr(node, "end_col_offset", column)),
    )


def _span_key(span: SourceSpan | None) -> tuple[int, int, int, int] | None:
    if span is None:
        return None
    return (
        span.start_line,
        span.start_column,
        span.end_line,
        span.end_column,
    )


class _RelationshipCollector(ast.NodeVisitor):
    def __init__(self, symbols: SymbolAnalysisResult) -> None:
        self.symbols = symbols
        self.references: dict[tuple[int, int, int, int], NameReference] = {
            _span_key(item.span): item for item in symbols.references
        }
        self.symbol_by_id = {
            item.symbol_id: item for item in symbols.symbols
        }
        self.scope_by_key = {
            (item.kind, item.name, _span_key(item.span)): item
            for item in symbols.scopes
            if item.span is not None
        }
        self.calls: list[CallEdge] = []
        self.inheritance: list[InheritanceEdge] = []
        self.caller_stack: list[str | None] = [None]
        self.diagnostics: list[ParseDiagnostic] = []

    def _scope_symbol(
        self, kind: str, name: str, node: ast.AST
    ) -> str | None:
        scope = self.scope_by_key.get((kind, name, _span_key(_span(node))))
        if scope is None or scope.parent_id is None:
            return None
        parent_id = scope.parent_id
        # Generic function/class scopes are nested under a PEP 695 type
        # parameter scope, while the declared callable symbol remains outside.
        while (
            parent_id is not None
            and any(
                item.scope_id == parent_id and item.kind == "type_parameters"
                for item in self.symbols.scopes
            )
        ):
            parent_scope = next(
                item for item in self.symbols.scopes if item.scope_id == parent_id
            )
            parent_id = parent_scope.parent_id
        if parent_id is None:
            return None
        for symbol in self.symbols.symbols:
            if (
                symbol.scope_id == parent_id
                and symbol.name == name
                and symbol.kind == kind
                and any(
                    _span_key(declaration) == _span_key(_span(node))
                    for declaration in symbol.declarations
                )
            ):
                return symbol.symbol_id
        return None

    def _reference_for(self, node: ast.Name) -> NameReference | None:
        return self.references.get(_span_key(_span(node)))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        # Decorators, defaults, and annotations execute in the enclosing scope.
        for expression in node.decorator_list:
            self.visit(expression)
        for expression in node.args.defaults:
            self.visit(expression)
        for expression in node.args.kw_defaults:
            if expression is not None:
                self.visit(expression)
        for argument in (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + list(node.args.kwonlyargs)
        ):
            if argument.annotation is not None:
                self.visit(argument.annotation)
        if node.args.vararg and node.args.vararg.annotation:
            self.visit(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            self.visit(node.args.kwarg.annotation)
        if node.returns is not None:
            self.visit(node.returns)
        # PEP 695 bounds/defaults may contain calls and belong in the graph.
        for type_param in getattr(node, "type_params", ()):
            self.visit(type_param)

        caller = self._scope_symbol("function", node.name, node)
        self.caller_stack.append(caller)
        for statement in node.body:
            self.visit(statement)
        self.caller_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        child_id = self._scope_symbol("class", node.name, node)
        if child_id is not None:
            for base in node.bases:
                span = _span(base)
                if span is None:
                    continue
                base_name = (
                    base.id if isinstance(base, ast.Name)
                    else ast.unparse(base)
                )
                reference = (
                    self._reference_for(base)
                    if isinstance(base, ast.Name) else None
                )
                target = (
                    self.symbol_by_id.get(reference.symbol_id)
                    if reference and reference.symbol_id else None
                )
                if reference is not None and reference.resolution == "ambiguous-rebound":
                    resolution = "ambiguous-rebound"
                    base_id = None
                elif target is not None and target.kind == "class":
                    resolution = "direct"
                    base_id = target.symbol_id
                elif reference is not None and reference.resolution == "builtin":
                    resolution = "builtin"
                    base_id = None
                elif target is not None:
                    resolution = "resolved-non-class"
                    base_id = target.symbol_id
                else:
                    resolution = "unresolved"
                    base_id = None
                self.inheritance.append(InheritanceEdge(
                    edge_id=f"inh{len(self.inheritance):06d}",
                    child_symbol_id=child_id,
                    base_name=base_name,
                    base_symbol_id=base_id,
                    resolution=resolution,
                    span=span,
                ))

        for expression in node.decorator_list + node.bases:
            self.visit(expression)
        for type_param in getattr(node, "type_params", ()):
            self.visit(type_param)
        for keyword in node.keywords:
            self.visit(keyword.value)
        for statement in node.body:
            self.visit(statement)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for expression in node.args.defaults + [
            item for item in node.args.kw_defaults if item is not None
        ]:
            self.visit(expression)
        # Lambda bodies have no declared SymbolRecord caller in this slice.
        # Do not attribute their calls to the enclosing named function.
        self.caller_stack.append(None)
        self.visit(node.body)
        self.caller_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        span = _span(node)
        if span is not None:
            name = (
                node.func.id if isinstance(node.func, ast.Name)
                else ast.unparse(node.func)
            )
            reference = (
                self._reference_for(node.func)
                if isinstance(node.func, ast.Name) else None
            )
            target = (
                self.symbol_by_id.get(reference.symbol_id)
                if reference and reference.symbol_id else None
            )
            if reference is not None and reference.resolution == "ambiguous-rebound":
                resolution = "ambiguous-rebound"
                target_id = None
                target_kind = None
            elif target is not None and target.kind in {"function", "class"}:
                resolution = "direct"
                target_id = target.symbol_id
                target_kind = target.kind
            elif reference is not None and reference.resolution == "builtin":
                resolution = "builtin"
                target_id = None
                target_kind = "builtin"
            else:
                resolution = "unresolved"
                target_id = None
                target_kind = None
            self.calls.append(CallEdge(
                call_id=f"call{len(self.calls):06d}",
                caller_symbol_id=self.caller_stack[-1],
                callee_symbol_id=target_id,
                callee_name=name,
                callee_kind=target_kind,
                resolution=resolution,
                span=span,
            ))
        self.generic_visit(node)


def analyze_python_call_graph(
    source: str, *, path: str = "<memory>"
) -> CallGraphResult:
    """Resolve only conservative, same-file Python call and base relationships."""
    symbols = analyze_python_symbols(source, path=path)
    if symbols.status == "failed":
        return CallGraphResult(
            status="failed",
            source_sha256=_source_digest(source),
            calls=(),
            inheritance=(),
            diagnostics=symbols.diagnostics,
        )
    try:
        tree = ast.parse(source, filename=path, type_comments=True)
    except SyntaxError as exc:
        diagnostic = ParseDiagnostic(
            code="python-syntax-error",
            message=exc.msg,
            line=exc.lineno,
            column=max(0, (exc.offset or 1) - 1),
        )
        return CallGraphResult(
            status="failed",
            source_sha256=_source_digest(source),
            calls=(),
            inheritance=(),
            diagnostics=(diagnostic,),
        )

    collector = _RelationshipCollector(symbols)
    collector.visit(tree)
    diagnostics = tuple(symbols.diagnostics) + tuple(collector.diagnostics)
    return CallGraphResult(
        status="partial" if diagnostics else "complete",
        source_sha256=_source_digest(source),
        calls=tuple(collector.calls),
        inheritance=tuple(collector.inheritance),
        diagnostics=diagnostics,
    )
