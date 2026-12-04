"""Conservative Python symbol and lexical-scope inventory.

This module is an isolated analysis primitive. It does not execute source,
resolve imports from the environment, or claim complete Python semantics.
Unsupported dynamic-name operations are surfaced as diagnostics.
"""
from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass

from .language_analysis import ParseDiagnostic, SourceSpan, _source_digest


@dataclass(frozen=True, slots=True)
class ScopeRecord:
    scope_id: str
    kind: str
    name: str
    parent_id: str | None
    span: SourceSpan | None
    symbol_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SymbolRecord:
    symbol_id: str
    name: str
    kind: str
    scope_id: str
    declarations: tuple[SourceSpan, ...]


@dataclass(frozen=True, slots=True)
class NameReference:
    reference_id: str
    name: str
    scope_id: str
    span: SourceSpan
    resolution: str
    symbol_id: str | None = None


@dataclass(frozen=True, slots=True)
class SymbolAnalysisResult:
    status: str
    source_sha256: str
    scopes: tuple[ScopeRecord, ...]
    symbols: tuple[SymbolRecord, ...]
    references: tuple[NameReference, ...]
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


class _SymbolCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.scope_stack = ["s000000"]
        self.scopes = {
            "s000000": {
                "kind": "module",
                "name": "<module>",
                "parent_id": None,
                "span": None,
                "symbols": {},
                "globals": set(),
                "nonlocals": set(),
            }
        }
        self.symbol_order: list[tuple[str, str]] = []
        self.references: list[tuple[str, str, SourceSpan]] = []
        self.diagnostics: list[ParseDiagnostic] = []
        self.control_depth = 0

    @property
    def scope_id(self) -> str:
        return self.scope_stack[-1]

    def _new_scope(self, kind: str, name: str, node: ast.AST) -> str:
        scope_id = f"s{len(self.scopes):06d}"
        self.scopes[scope_id] = {
            "kind": kind,
            "name": name,
            "parent_id": self.scope_id,
            "span": _span(node),
            "symbols": {},
            "globals": set(),
            "nonlocals": set(),
        }
        return scope_id

    def _add_symbol(
        self, name: str, kind: str, node: ast.AST, scope_id: str | None = None
    ) -> None:
        target_scope = scope_id or self.scope_id
        table = self.scopes[target_scope]["symbols"]
        span = _span(node)
        if span is None:
            return
        existing = table.get(name)
        if existing is None:
            table[name] = {
                "kind": kind,
                "binding_kinds": {kind},
                "declarations": [span],
                "declaration_events": [(span, kind, self.control_depth > 0)],
            }
            self.symbol_order.append((target_scope, name))
        else:
            existing["declarations"].append(span)
            existing.setdefault("declaration_events", []).append(
                (span, kind, self.control_depth > 0)
            )
            existing.setdefault("binding_kinds", {existing["kind"]}).add(kind)
            # Keep the representative declaration kind stable. Temporal
            # resolution below decides which declaration is visible at each
            # reference; a later reassignment must not erase earlier bindings.
            if existing["kind"] == "variable" and kind != "variable":
                existing["kind"] = kind

    def _binding_scope(self, name: str) -> str:
        current = self.scopes[self.scope_id]
        if name in current["globals"]:
            return "s000000"
        if name in current["nonlocals"]:
            parent_id = current["parent_id"]
            while parent_id is not None:
                parent = self.scopes[parent_id]
                if parent["kind"] in {"function", "lambda"}:
                    return parent_id
                parent_id = parent["parent_id"]
        return self.scope_id

    def _visit_control_body(self, body) -> None:
        self.control_depth += 1
        try:
            for statement in body:
                self.visit(statement)
        finally:
            self.control_depth -= 1

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        self._visit_control_body(node.body)
        self._visit_control_body(node.orelse)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self.control_depth += 1
        try:
            self.visit(node.target)
            for statement in node.body:
                self.visit(statement)
            for statement in node.orelse:
                self.visit(statement)
        finally:
            self.control_depth -= 1

    visit_AsyncFor = visit_For

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        self._visit_control_body(node.body)
        self._visit_control_body(node.orelse)

    def visit_Try(self, node: ast.Try) -> None:
        self._visit_control_body(node.body)
        for handler in node.handlers:
            self._visit_control_body([handler])
        self._visit_control_body(node.orelse)
        self._visit_control_body(node.finalbody)

    # TryStar uses the same conservative branch-join treatment as Try.
    # Its handler target cleanup remains handled by visit_ExceptHandler.
    visit_TryStar = visit_Try

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        for case in node.cases:
            # A capture is definitely bound while evaluating its own guard/body.
            self.visit(case.pattern)
            if case.guard is not None:
                self._visit_control_body((case.guard,))
            self._visit_control_body(case.body)
            # After the case join, a capture is conditional: the pattern may
            # not have matched. Record a source-positioned uncertainty event.
            if case.body:
                last_span = _span(case.body[-1])
                if last_span is not None:
                    end_span = SourceSpan(
                        last_span.end_line, last_span.end_column,
                        last_span.end_line, last_span.end_column,
                    )
                    for pattern_node in ast.walk(case.pattern):
                        if isinstance(pattern_node, (ast.MatchAs, ast.MatchStar)):
                            name = getattr(pattern_node, "name", None)
                            if name:
                                symbol = self.scopes[self.scope_id]["symbols"].get(name)
                                if symbol is not None:
                                    symbol.setdefault("declaration_events", []).append(
                                        (end_span, "variable", True)
                                    )

    def _enter_scope(self, scope_id: str, body) -> None:
        self.scope_stack.append(scope_id)
        for statement in body:
            self.visit(statement)
        self.scope_stack.pop()

    def _visit_outer_function_expressions(self, node) -> None:
        """Visit decorators/defaults and annotations in their execution scopes."""
        for decorator in node.decorator_list:
            self.visit(decorator)
        for default in node.args.defaults:
            self.visit(default)
        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)
        for arg in (
            list(node.args.posonlyargs)
            + list(node.args.args)
            + list(node.args.kwonlyargs)
        ):
            if arg.annotation is not None:
                self.visit(arg.annotation)
        if node.args.vararg and node.args.vararg.annotation:
            self.visit(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            self.visit(node.args.kwarg.annotation)
        if node.returns is not None:
            self.visit(node.returns)

    def _enter_type_parameter_scope(self, node: ast.AST, type_params) -> str | None:
        """Create the lexical annotation scope required by PEP 695."""
        if not type_params:
            return None
        scope_id = self._new_scope("type_parameters", "<type-parameters>", node)
        self.scope_stack.append(scope_id)
        # Bind every parameter before visiting bounds/defaults so forward
        # references among parameters do not become accidental builtins.
        for parameter in type_params:
            name = getattr(parameter, "name", None)
            if isinstance(name, str):
                self._add_symbol(name, "type_parameter", parameter)
        for parameter in type_params:
            for field in ("bound", "default_value"):
                expression = getattr(parameter, field, None)
                if expression is not None:
                    self.visit(expression)
        return scope_id

    def _leave_type_parameter_scope(self, scope_id: str | None) -> None:
        if scope_id is not None:
            if self.scope_id != scope_id:
                raise RuntimeError("type-parameter scope stack is unbalanced")
            self.scope_stack.pop()

    def _bind_parameters(self, args: ast.arguments) -> None:
        params = (
            list(args.posonlyargs)
            + list(args.args)
            + list(args.kwonlyargs)
        )
        if args.vararg is not None:
            params.append(args.vararg)
        if args.kwarg is not None:
            params.append(args.kwarg)
        for parameter in params:
            self._add_symbol(parameter.arg, "parameter", parameter)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            span = _span(node)
            if span is not None:
                self.references.append((node.id, self.scope_id, span))
        elif isinstance(node.ctx, (ast.Store, ast.Del)):
            self._add_symbol(
                node.id, "variable", node, self._binding_scope(node.id)
            )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._add_symbol(node.name, "function", node)
        # Decorators and defaults execute in the enclosing scope.
        for decorator in node.decorator_list:
            self.visit(decorator)
        for default in node.args.defaults:
            self.visit(default)
        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)
        type_scope_id = self._enter_type_parameter_scope(
            node, getattr(node, "type_params", ())
        )
        # Annotations execute in the PEP 695 annotation scope when generic.
        self._visit_outer_function_expressions(node)
        scope_id = self._new_scope("function", node.name, node)
        self._leave_type_parameter_scope(type_scope_id)
        self.scope_stack.append(scope_id)
        outer_control_depth = self.control_depth
        self.control_depth = 0
        try:
            self._bind_parameters(node.args)
            for statement in node.body:
                self.visit(statement)
        finally:
            self.control_depth = outer_control_depth
            self.scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._add_symbol(node.name, "class", node)
        for expression in node.decorator_list:
            self.visit(expression)
        type_scope_id = self._enter_type_parameter_scope(
            node, getattr(node, "type_params", ())
        )
        for expression in node.bases:
            self.visit(expression)
        for keyword in node.keywords:
            self.visit(keyword.value)
        scope_id = self._new_scope("class", node.name, node)
        self._leave_type_parameter_scope(type_scope_id)
        outer_control_depth = self.control_depth
        self.control_depth = 0
        try:
            self._enter_scope(scope_id, node.body)
        finally:
            self.control_depth = outer_control_depth

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)
        scope_id = self._new_scope("lambda", "<lambda>", node)
        self.scope_stack.append(scope_id)
        outer_control_depth = self.control_depth
        self.control_depth = 0
        try:
            self._bind_parameters(node.args)
            self.visit(node.body)
        finally:
            self.control_depth = outer_control_depth
            self.scope_stack.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound_name = alias.asname or alias.name.split(".", 1)[0]
            self._add_symbol(bound_name, "import", node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*":
                self.diagnostics.append(ParseDiagnostic(
                    code="star-import-unresolved",
                    message="Star imports prevent a complete local symbol inventory.",
                    line=getattr(node, "lineno", None),
                    column=getattr(node, "col_offset", None),
                ))
                continue
            self._add_symbol(alias.asname or alias.name, "import", node)

    def visit_Global(self, node: ast.Global) -> None:
        self.scopes[self.scope_id]["globals"].update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.scopes[self.scope_id]["nonlocals"].update(node.names)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        if node.name:
            self._add_symbol(
                node.name, "exception", node,
                scope_id=self._binding_scope(node.name),
            )
        for statement in node.body:
            self.visit(statement)
        if node.name:
            self._record_exception_target_cleanup(node)

    def _record_exception_target_cleanup(self, node: ast.ExceptHandler) -> None:
        """Record Python's implicit deletion of an except target after its handler."""
        if node.end_lineno is None or node.end_col_offset is None:
            return
        span = SourceSpan(
            start_line=int(node.end_lineno),
            start_column=int(node.end_col_offset),
            end_line=int(node.end_lineno),
            end_column=int(node.end_col_offset),
        )
        target_scope = self._binding_scope(node.name)
        symbol = self.scopes[target_scope]["symbols"].get(node.name)
        if symbol is not None:
            symbol.setdefault("declaration_events", []).append(
                (span, "deleted", self.control_depth > 0)
            )

    def _visit_comprehension(self, node: ast.AST, values) -> None:
        generators = node.generators
        if generators:
            self.visit(generators[0].iter)
        scope_id = self._new_scope("comprehension", "<comprehension>", node)
        self.scope_stack.append(scope_id)
        for index, generator in enumerate(generators):
            if index:
                self.visit(generator.iter)
            self.visit(generator.target)
            for condition in generator.ifs:
                self.visit(condition)
        for value in values:
            if value is not None:
                self.visit(value)
        self.scope_stack.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node, (node.elt,))

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node, (node.elt,))

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node, (node.elt,))

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node, (node.key, node.value))

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            target_scope = self.scope_id
            while self.scopes[target_scope]["kind"] == "comprehension":
                parent_id = self.scopes[target_scope]["parent_id"]
                if parent_id is None:
                    break
                target_scope = parent_id
            self._add_symbol(node.target.id, "variable", node.target, target_scope)
        else:
            self.visit(node.target)

    def visit_Call(self, node: ast.Call) -> None:
        target = node.func.id if isinstance(node.func, ast.Name) else None
        if target in {"eval", "exec", "globals", "locals", "vars", "__import__"}:
            self.diagnostics.append(ParseDiagnostic(
                code="dynamic-name-resolution",
                message=f"{target}() can make static name resolution incomplete.",
                line=getattr(node, "lineno", None),
                column=getattr(node, "col_offset", None),
            ))
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.pattern is not None:
            self.visit(node.pattern)
        if node.name:
            self._add_symbol(node.name, "variable", node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self._add_symbol(node.name, "variable", node)

    @staticmethod
    def _position(span: SourceSpan) -> tuple[int, int]:
        return span.start_line, span.start_column

    def _deferred_scope_rebinds(
        self, symbol: dict, reference_scope_id: str, binding_scope_id: str
    ) -> bool:
        """Return true when deferred code may observe a later outer binding.

        Function and lambda bodies execute after their definition statement.
        A source-order lookup inside such a body cannot assume that an outer
        name still has its definition-time value when the body eventually runs.
        """
        cursor = reference_scope_id
        while cursor != binding_scope_id:
            scope = self.scopes[cursor]
            if scope["kind"] in {"function", "lambda"}:
                definition_span = scope["span"]
                if definition_span is None:
                    return True
                definition_position = self._position(definition_span)
                if any(
                    self._position(event[0]) > definition_position
                    for event in symbol.get("declaration_events", ())
                ):
                    return True
            parent_id = scope["parent_id"]
            if parent_id is None:
                return False
            cursor = parent_id
        return False

    def _resolved_binding(
        self,
        symbol: dict,
        resolution: str,
        reference_span: SourceSpan,
        reference_scope_id: str,
        binding_scope_id: str,
    ) -> tuple[str, str | None]:
        if self._deferred_scope_rebinds(
            symbol, reference_scope_id, binding_scope_id
        ):
            return "ambiguous-rebound", None
        position = self._position(reference_span)
        preceding = [
            event for event in symbol.get("declaration_events", ())
            if self._position(event[0]) < position
        ]
        if not preceding:
            return "unresolved", None
        latest = max(preceding, key=lambda event: self._position(event[0]))
        _, latest_kind, conditional = latest
        if latest_kind == "deleted":
            prior_bindings = [
                event for event in preceding
                if event[1] not in {"exception", "deleted"}
            ]
            return ("ambiguous-rebound", None) if prior_bindings else ("unresolved", None)
        if conditional:
            return "ambiguous-rebound", None
        callable_events = [e for e in preceding if e[1] in {"function", "class"}]
        if latest_kind in {"function", "class"} and len(callable_events) > 1:
            return "ambiguous-rebound", None
        if latest_kind not in {"function", "class", "import"} and any(
            e[1] in {"function", "class", "import"} for e in preceding
        ):
            return "ambiguous-rebound", None
        return resolution, symbol["symbol_id"]

    def _resolve(
        self, name: str, scope_id: str, reference_span: SourceSpan
    ) -> tuple[str, str | None]:
        current = self.scopes[scope_id]
        if name in current["globals"]:
            symbol = self.scopes["s000000"]["symbols"].get(name)
            return self._resolved_binding(symbol, "module", reference_span, scope_id, "s000000") if symbol else ("unresolved", None)
        if name in current["nonlocals"]:
            parent_id = current["parent_id"]
            while parent_id is not None:
                parent = self.scopes[parent_id]
                if parent["kind"] in {"function", "lambda"}:
                    symbol = parent["symbols"].get(name)
                    if symbol:
                        return self._resolved_binding(symbol, "enclosing", reference_span, scope_id, parent_id)
                parent_id = parent["parent_id"]
            return "unresolved", None

        cursor: str | None = scope_id
        first = True
        while cursor is not None:
            scope = self.scopes[cursor]
            if first or scope["kind"] != "class":
                symbol = scope["symbols"].get(name)
                if symbol:
                    if cursor == scope_id:
                        return self._resolved_binding(symbol, "local", reference_span, scope_id, cursor)
                    if scope["kind"] == "module":
                        return self._resolved_binding(symbol, "module", reference_span, scope_id, cursor)
                    return self._resolved_binding(symbol, "enclosing", reference_span, scope_id, cursor)
            cursor = scope["parent_id"]
            first = False

        if name in builtins.__dict__:
            return "builtin", None
        return "unresolved", None

    def result(self, source: str, tree: ast.AST) -> SymbolAnalysisResult:
        for statement in tree.body:
            self.visit(statement)

        symbols: list[SymbolRecord] = []
        symbol_ids: dict[tuple[str, str], str] = {}
        for scope_id, name in self.symbol_order:
            record = self.scopes[scope_id]["symbols"][name]
            symbol_id = f"sym{len(symbols):06d}"
            symbol_ids[(scope_id, name)] = symbol_id
            symbols.append(SymbolRecord(
                symbol_id=symbol_id,
                name=name,
                kind=record["kind"],
                scope_id=scope_id,
                declarations=tuple(record["declarations"]),
            ))
        for scope_id, scope in self.scopes.items():
            for name, record in scope["symbols"].items():
                record["symbol_id"] = symbol_ids[(scope_id, name)]

        references: list[NameReference] = []
        for name, scope_id, span in self.references:
            resolution, symbol_id = self._resolve(name, scope_id, span)
            references.append(NameReference(
                reference_id=f"ref{len(references):06d}",
                name=name,
                scope_id=scope_id,
                span=span,
                resolution=resolution,
                symbol_id=symbol_id,
            ))

        scopes = tuple(
            ScopeRecord(
                scope_id=scope_id,
                kind=scope["kind"],
                name=scope["name"],
                parent_id=scope["parent_id"],
                span=scope["span"],
                symbol_ids=tuple(
                    symbol_ids[(scope_id, name)] for name in scope["symbols"]
                ),
            )
            for scope_id, scope in self.scopes.items()
        )
        return SymbolAnalysisResult(
            status="partial" if self.diagnostics else "complete",
            source_sha256=_source_digest(source),
            scopes=scopes,
            symbols=tuple(symbols),
            references=tuple(references),
            diagnostics=tuple(self.diagnostics),
        )


def analyze_python_symbols(
    source: str, *, path: str = "<memory>"
) -> SymbolAnalysisResult:
    """Build conservative Python scopes, declarations, and name references."""
    try:
        tree = ast.parse(source, filename=path, type_comments=True)
    except SyntaxError as exc:
        diagnostic = ParseDiagnostic(
            code="python-syntax-error",
            message=exc.msg,
            line=exc.lineno,
            column=max(0, (exc.offset or 1) - 1),
        )
        return SymbolAnalysisResult(
            status="failed",
            source_sha256=_source_digest(source),
            scopes=(),
            symbols=(),
            references=(),
            diagnostics=(diagnostic,),
        )
    return _SymbolCollector().result(source, tree)
