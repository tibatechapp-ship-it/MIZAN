"""Evidence-first, single-file Python attack-path candidates.

This first slice deliberately models only straight-line statements within one
lexical scope. It does not infer function calls, cross-file flow, runtime
reachability, sanitization, or exploitability. Unsupported control-flow blocks
are reported as diagnostics instead of being flattened into a fictitious path.
"""
from __future__ import annotations

import ast
import hashlib
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath

from .taint import is_input_source, is_request_source


@dataclass(frozen=True, slots=True)
class SourceEvidence:
    family: str
    line: int
    column: int
    expression: str


@dataclass(frozen=True, slots=True)
class AttackPathCandidate:
    candidate_id: str
    source: SourceEvidence
    sink_kind: str
    sink_line: int
    sink_column: int
    sink_expression: str
    scope: str
    via_names: tuple[str, ...]
    status: str = "static_dataflow_candidate"
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"


@dataclass(frozen=True, slots=True)
class AttackPathResult:
    status: str
    path: str
    source_sha256: str
    candidates: tuple[AttackPathCandidate, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False

    def to_dict(self) -> dict:
        return {
            "schema": "mizan.attack-path-analysis.v1",
            "status": self.status,
            "path": self.path,
            "source_sha256": self.source_sha256,
            "execution_performed": self.execution_performed,
            "runtime_reachability": "not_assessed",
            "candidates": [
                {
                    **asdict(item),
                    "source": asdict(item.source),
                    "via_names": list(item.via_names),
                }
                for item in self.candidates
            ],
            "diagnostics": list(self.diagnostics),
            "limitations": [
                "python_ast_only",
                "single_file_only",
                "single_lexical_scope_only",
                "straight_line_statements_only",
                "no_interprocedural_flow",
                "no_cross_module_flow",
                "no_runtime_validation",
                "sanitizers_not_modelled",
            ],
        }


@dataclass(frozen=True, slots=True)
class _Origin:
    evidence: SourceEvidence
    via_names: tuple[str, ...] = ()


def _source_evidence(node: ast.AST, family: str, source: str) -> SourceEvidence:
    segment = ast.get_source_segment(source, node) or ast.dump(node, include_attributes=False)
    return SourceEvidence(
        family=family,
        line=int(getattr(node, "lineno", 1)),
        column=int(getattr(node, "col_offset", 0)),
        expression=segment,
    )


def _is_request_parser_constructor(
    node: ast.AST,
    reqparse_names: set[str],
    flask_restful_names: set[str],
) -> bool:
    """Recognize RequestParser only through an import-verified module binding."""
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return False
    if node.func.attr != "RequestParser":
        return False
    receiver = node.func.value
    if isinstance(receiver, ast.Name):
        return receiver.id in reqparse_names
    return (
        isinstance(receiver, ast.Attribute)
        and receiver.attr == "reqparse"
        and isinstance(receiver.value, ast.Name)
        and receiver.value.id in flask_restful_names
    )


def _is_request_parser_result(node: ast.AST, parser_names: set[str]) -> bool:
    """Recognize parse_args() only when called on a known RequestParser alias."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "parse_args"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in parser_names
    )


def _source_family(node: ast.AST, parser_names: set[str]) -> str | None:
    if is_input_source(node):
        return "input"
    if is_request_source(node) or _is_request_parser_result(node, parser_names):
        return "request"
    return None


def _expression_origins(
    node: ast.AST | None,
    environment: dict[str, tuple[_Origin, ...]],
    source: str,
    parser_names: set[str],
) -> tuple[_Origin, ...]:
    if node is None or isinstance(node, (
        ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
        ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
    )):
        return ()
    family = _source_family(node, parser_names)
    if family is not None:
        return (_Origin(_source_evidence(node, family, source)),)
    if isinstance(node, ast.Name):
        return environment.get(node.id, ())
    found: list[_Origin] = []
    for child in ast.iter_child_nodes(node):
        found.extend(_expression_origins(child, environment, source, parser_names))
    # Preserve first-seen order while removing duplicate provenance records.
    unique: dict[tuple, _Origin] = {}
    for item in found:
        key = (
            item.evidence.family, item.evidence.line, item.evidence.column,
            item.evidence.expression, item.via_names,
        )
        unique.setdefault(key, item)
    return tuple(unique.values())


def _assigned_names(target: ast.AST) -> tuple[str, ...]:
    if isinstance(target, ast.Name):
        return (target.id,)
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for item in target.elts:
            names.extend(_assigned_names(item))
        return tuple(names)
    return ()


def _module_request_parser_imports(
    body: list[ast.stmt],
) -> tuple[set[str], set[str]]:
    """Return module aliases still bound to Flask-RESTful imports."""
    reqparse_names: set[str] = set()
    flask_restful_names: set[str] = set()
    for statement in body:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name == "flask_restful":
                    flask_restful_names.add(alias.asname or "flask_restful")
                elif alias.name == "flask_restful.reqparse":
                    if alias.asname:
                        reqparse_names.add(alias.asname)
                    else:
                        flask_restful_names.add("flask_restful")
        elif isinstance(statement, ast.ImportFrom) and statement.level == 0:
            if statement.module == "flask_restful":
                for alias in statement.names:
                    if alias.name == "reqparse":
                        reqparse_names.add(alias.asname or alias.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = (
                tuple(name for target in statement.targets for name in _assigned_names(target))
                if isinstance(statement, ast.Assign)
                else _assigned_names(statement.target)
            )
            reqparse_names.difference_update(targets)
            flask_restful_names.difference_update(targets)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                names = _assigned_names(target)
                reqparse_names.difference_update(names)
                flask_restful_names.difference_update(names)
        elif isinstance(statement, (
            ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With,
            ast.AsyncWith, ast.Match,
        )):
            # A module-level branch may rebind either imported module alias.
            reqparse_names.clear()
            flask_restful_names.clear()
    return reqparse_names, flask_restful_names


def _call_sink(call: ast.Call) -> tuple[str, ast.AST] | None:
    func = call.func
    if isinstance(func, ast.Attribute):
        receiver = ast.unparse(func.value)
        if func.attr in {"execute", "executemany"} and call.args:
            return ("sql_execution", call.args[0])
        if receiver == "subprocess" and func.attr in {
            "run", "call", "Popen", "check_call", "check_output",
        } and call.args:
            return ("process_execution", call.args[0])
        if receiver == "os" and func.attr in {"system", "popen"} and call.args:
            return ("process_execution", call.args[0])
        if receiver == "builtins" and func.attr in {"eval", "exec"} and call.args:
            return ("dynamic_evaluation", call.args[0])
    elif isinstance(func, ast.Name) and func.id in {"eval", "exec"} and call.args:
        return ("dynamic_evaluation", call.args[0])
    return None


def _iter_calls(node: ast.AST):
    """Yield calls in an expression without entering nested expression scopes."""
    class CallCollector(ast.NodeVisitor):
        def __init__(self):
            self.calls = []

        def visit_Call(self, call):
            self.calls.append(call)
            self.generic_visit(call)

        def visit_Lambda(self, _node):
            return

        def visit_ListComp(self, _node):
            return

        def visit_SetComp(self, _node):
            return

        def visit_DictComp(self, _node):
            return

        def visit_GeneratorExp(self, _node):
            return

        def visit_FunctionDef(self, _node):
            return

        def visit_AsyncFunctionDef(self, _node):
            return

        def visit_ClassDef(self, _node):
            return

    collector = CallCollector()
    collector.visit(node)
    yield from collector.calls


def _scope_candidates(
    body: list[ast.stmt],
    *,
    scope: str,
    source: str,
    start_index: int,
    diagnostics: list[dict],
    initial_environment: dict[str, tuple[_Origin, ...]] | None = None,
    initial_parser_names: set[str] | None = None,
    initial_reqparse_names: set[str] | None = None,
    initial_flask_restful_names: set[str] | None = None,
    return_state: bool = False,
):
    environment = dict(initial_environment or {})
    parser_names = set(initial_parser_names or ())
    reqparse_names = set(initial_reqparse_names or ())
    flask_restful_names = set(initial_flask_restful_names or ())
    candidates: list[AttackPathCandidate] = []
    # TryStar is a distinct AST node for except* (Python 3.11+).
    unsupported = (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar,
                   ast.With, ast.AsyncWith, ast.Match)
    reachable = True

    def collect_expression(expression: ast.AST) -> None:
        for call in _iter_calls(expression):
            sink = _call_sink(call)
            if sink is None:
                continue
            sink_kind, sink_argument = sink
            origins = _expression_origins(
                sink_argument, environment, source, parser_names
            )
            for origin in origins:
                candidate_id = f"ap{start_index + len(candidates):06d}"
                candidates.append(AttackPathCandidate(
                    candidate_id=candidate_id,
                    source=origin.evidence,
                    sink_kind=sink_kind,
                    sink_line=int(getattr(call, "lineno", 1)),
                    sink_column=int(getattr(call, "col_offset", 0)),
                    sink_expression=ast.get_source_segment(source, call) or ast.unparse(call),
                    scope=scope,
                    via_names=origin.via_names,
                ))

    for statement in body:
        if not reachable:
            break
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue

        if isinstance(statement, ast.If):
            collect_expression(statement.test)
            branch_candidates, branch_environment, branch_parsers, branch_reqparse, branch_flask, branch_reachable = _scope_candidates(
                statement.body,
                scope=scope,
                source=source,
                start_index=start_index + len(candidates),
                diagnostics=diagnostics,
                initial_environment=environment,
                initial_parser_names=parser_names,
                initial_reqparse_names=reqparse_names,
                initial_flask_restful_names=flask_restful_names,
                return_state=True,
            )
            candidates.extend(branch_candidates)

            if statement.orelse:
                else_candidates, else_environment, else_parsers, else_reqparse, else_flask, else_reachable = _scope_candidates(
                    statement.orelse,
                    scope=scope,
                    source=source,
                    start_index=start_index + len(candidates),
                    diagnostics=diagnostics,
                    initial_environment=environment,
                    initial_parser_names=parser_names,
                    initial_reqparse_names=reqparse_names,
                    initial_flask_restful_names=flask_restful_names,
                    return_state=True,
                )
                candidates.extend(else_candidates)
            else:
                else_environment = dict(environment)
                else_parsers = set(parser_names)
                else_reqparse = set(reqparse_names)
                else_flask = set(flask_restful_names)
                else_reachable = True

            continuing = []
            if branch_reachable:
                continuing.append((
                    branch_environment, branch_parsers, branch_reqparse, branch_flask
                ))
            if else_reachable:
                continuing.append((
                    else_environment, else_parsers, else_reqparse, else_flask
                ))
            if not continuing:
                environment.clear()
                parser_names.clear()
                reqparse_names.clear()
                flask_restful_names.clear()
                reachable = False
                continue

            joined: dict[str, tuple[_Origin, ...]] = {}
            names = set().union(*(set(item[0]) for item in continuing))
            for name in sorted(names):
                origins = tuple(dict.fromkeys(
                    origin
                    for branch_env, _, _, _ in continuing
                    for origin in branch_env.get(name, ())
                ))
                if origins:
                    joined[name] = origins
            environment = joined
            parser_names = set.intersection(*(set(item[1]) for item in continuing))
            reqparse_names = set.intersection(*(set(item[2]) for item in continuing))
            flask_restful_names = set.intersection(*(set(item[3]) for item in continuing))
            continue

        if isinstance(statement, ast.Assign) and any(
            isinstance(target, (ast.Tuple, ast.List))
            for target in statement.targets
        ):
            diagnostics.append({
                "code": "destructuring_assignment_not_analyzed",
                "scope": scope,
                "line": int(getattr(statement, "lineno", 1)),
                "message": "Destructuring assignment is skipped to avoid assigning one source to unrelated values.",
            })
            environment.clear()
            parser_names.clear()
            reqparse_names.clear()
            flask_restful_names.clear()
            continue

        if isinstance(statement, unsupported):
            diagnostics.append({
                "code": "control_flow_not_analyzed",
                "scope": scope,
                "line": int(getattr(statement, "lineno", 1)),
                "construct": type(statement).__name__,
                "message": "This control-flow construct is not modeled; bindings are invalidated rather than flattened.",
            })
            environment.clear()
            parser_names.clear()
            reqparse_names.clear()
            flask_restful_names.clear()
            continue

        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name == "flask_restful":
                    flask_restful_names.add(alias.asname or "flask_restful")
                elif alias.name == "flask_restful.reqparse":
                    if alias.asname:
                        reqparse_names.add(alias.asname)
                    else:
                        flask_restful_names.add("flask_restful")
            continue
        if isinstance(statement, ast.ImportFrom) and statement.level == 0:
            if statement.module == "flask_restful":
                for alias in statement.names:
                    if alias.name == "reqparse":
                        reqparse_names.add(alias.asname or alias.name)
            continue

        expressions: list[ast.AST] = []
        if isinstance(statement, ast.Assign):
            expressions.append(statement.value)
            targets = tuple(name for target in statement.targets for name in _assigned_names(target))
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
            if statement.value is not None:
                expressions.append(statement.value)
            targets = _assigned_names(statement.target)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                for name in _assigned_names(target):
                    environment.pop(name, None)
                    parser_names.discard(name)
                    reqparse_names.discard(name)
                    flask_restful_names.discard(name)
            continue
        elif isinstance(statement, ast.Expr):
            expressions.append(statement.value)
            targets = ()
        elif isinstance(statement, ast.Return):
            if statement.value is not None:
                expressions.append(statement.value)
            targets = ()
        elif isinstance(statement, ast.Raise):
            if statement.exc is not None:
                expressions.append(statement.exc)
            targets = ()
        elif isinstance(statement, ast.Assert):
            expressions.append(statement.test)
            if statement.msg is not None:
                expressions.append(statement.msg)
            targets = ()
        else:
            targets = ()

        for expression in expressions:
            collect_expression(expression)

        if isinstance(statement, (ast.Return, ast.Raise)):
            reachable = False
            break

        if isinstance(statement, ast.AnnAssign) and statement.value is None:
            continue

        if targets:
            assigned_value = expressions[0] if expressions else None
            for name in targets:
                reqparse_names.discard(name)
                flask_restful_names.discard(name)
                if _is_request_parser_constructor(
                    assigned_value, reqparse_names, flask_restful_names
                ):
                    parser_names.add(name)
                else:
                    parser_names.discard(name)
            origins = _expression_origins(
                assigned_value, environment, source, parser_names
            )
            if isinstance(statement, ast.AugAssign):
                prior = _expression_origins(
                    statement.target, environment, source, parser_names
                )
                origins = tuple(dict.fromkeys(prior + origins))
            for name in targets:
                if origins:
                    environment[name] = tuple(
                        _Origin(item.evidence, item.via_names + (name,))
                        for item in origins
                    )
                else:
                    environment.pop(name, None)

    if return_state:
        return (
            candidates, environment, parser_names,
            reqparse_names, flask_restful_names, reachable,
        )
    return candidates


def _function_local_bindings(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    """Collect local bindings without descending into nested lexical scopes."""
    names: set[str] = {
        argument.arg
        for argument in (
            list(function.args.posonlyargs)
            + list(function.args.args)
            + list(function.args.kwonlyargs)
        )
    }
    if function.args.vararg:
        names.add(function.args.vararg.arg)
    if function.args.kwarg:
        names.add(function.args.kwarg.arg)

    class BindingCollector(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if node is function:
                self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node):
            if node is function:
                self.generic_visit(node)

        def visit_Lambda(self, _node):
            return

        def visit_ClassDef(self, _node):
            return

        def visit_Name(self, node):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                names.add(node.id)

        def visit_Import(self, node):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])

        def visit_ImportFrom(self, node):
            for alias in node.names:
                if alias.name != "*":
                    names.add(alias.asname or alias.name)

    BindingCollector().visit(function)
    return names


def analyze_python_attack_paths(source: str, *, path: str = "<memory>") -> AttackPathResult:
    """Find narrow same-scope Python source-to-sink candidates without execution."""
    try:
        tree = ast.parse(source, filename=path, type_comments=True)
    except SyntaxError as exc:
        return AttackPathResult(
            status="failed",
            path=str(PurePosixPath(path)),
            source_sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
            candidates=(),
            diagnostics=({
                "code": "python_syntax_error",
                "line": int(exc.lineno or 1),
                "column": max(0, (exc.offset or 1) - 1),
                "message": exc.msg,
            },),
        )

    diagnostics: list[dict] = []
    module_reqparse_names, module_flask_restful_names = (
        _module_request_parser_imports(tree.body)
    )
    candidates = _scope_candidates(
        tree.body, scope="module", source=source, start_index=0,
        diagnostics=diagnostics,
    )

    # Each function is an independent lexical scope. Nested functions are
    # analyzed separately; no caller/callee relationship is inferred.
    functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    class FunctionCollector(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            functions.append(node)
            self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node):
            functions.append(node)
            self.generic_visit(node)

    FunctionCollector().visit(tree)
    for function in functions:
        scope = f"{function.name}@{function.lineno}"
        argument_names = _function_local_bindings(function)
        candidates.extend(_scope_candidates(
            function.body, scope=scope, source=source,
            start_index=len(candidates), diagnostics=diagnostics,
            initial_reqparse_names=module_reqparse_names - argument_names,
            initial_flask_restful_names=module_flask_restful_names - argument_names,
        ))

    return AttackPathResult(
        status="partial" if diagnostics else "complete",
        path=str(PurePosixPath(path)),
        source_sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
        candidates=tuple(candidates),
        diagnostics=tuple(diagnostics),
    )
