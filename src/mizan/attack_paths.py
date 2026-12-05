"""Evidence-first, single-file Python attack-path candidates.

This slice models straight-line statements, bounded if/else branches,
argument-to-parameter flow, and single-function return summaries for unique
synchronous module-level functions. It does not compose return summaries across
helper calls or model method dispatch, cross-file flow, runtime reachability,
sanitization, or exploitability. Unsupported edges and control flow are
reported as diagnostics instead of being invented.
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
                "bounded_same_file_direct_call_flow",
                "bounded_if_else_control_flow_only",
                "single_function_return_summaries_only",
                "no_composed_return_summaries",
                "no_dynamic_dispatch",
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


def _is_request_parser_constructor(node: ast.AST) -> bool:
    """Recognize the explicit Flask-RESTful RequestParser constructor only."""
    if not isinstance(node, ast.Call):
        return False
    target = ast.unparse(node.func)
    return target in {
        "reqparse.RequestParser",
        "flask_restful.reqparse.RequestParser",
    }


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
    opaque_call_names: set[str] | None = None,
    functions_by_name: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] | None = None,
    return_summaries: dict[str, tuple[_Origin, ...]] | None = None,
) -> tuple[_Origin, ...]:
    if node is None or isinstance(node, (
        ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
        ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
    )):
        return ()
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        target_name = node.func.id
        target = (functions_by_name or {}).get(target_name)
        summary = (return_summaries or {}).get(target_name)
        if target is not None and summary is not None:
            bindings = _call_argument_bindings(node, target) if isinstance(target, ast.FunctionDef) else None
            if bindings is None:
                return ()
            returned: list[_Origin] = []
            for item in summary:
                if item.evidence.family == "parameter":
                    argument = bindings.get(item.evidence.expression)
                    if argument is None:
                        continue
                    argument_origins = _expression_origins(
                        argument, environment, source, parser_names,
                        opaque_call_names, functions_by_name, return_summaries,
                    )
                    returned.extend(
                        _Origin(
                            origin.evidence,
                            origin.via_names + item.via_names + (target_name,),
                        )
                        for origin in argument_origins
                    )
                else:
                    returned.append(_Origin(
                        item.evidence, item.via_names + (target_name,)
                    ))
            unique: dict[tuple, _Origin] = {}
            for item in returned:
                key = (
                    item.evidence.family, item.evidence.line,
                    item.evidence.column, item.evidence.expression,
                    item.via_names,
                )
                unique.setdefault(key, item)
            return tuple(unique.values())
        if target_name in (opaque_call_names or set()):
            return ()
    family = _source_family(node, parser_names)
    if family is not None:
        return (_Origin(_source_evidence(node, family, source)),)
    if isinstance(node, ast.Name):
        return environment.get(node.id, ())
    found: list[_Origin] = []
    for child in ast.iter_child_nodes(node):
        found.extend(_expression_origins(
            child, environment, source, parser_names, opaque_call_names,
            functions_by_name, return_summaries,
        ))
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


def _scope_bound_names(
    body: list[ast.stmt],
    parameters: tuple[str, ...] = (),
    *,
    nested_definitions_are_bindings: bool = False,
) -> set[str]:
    """Return names locally bound in this scope, excluding nested scopes."""
    names = set(parameters)

    class BoundNameCollector(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if nested_definitions_are_bindings:
                names.add(node.name)

        def visit_AsyncFunctionDef(self, node):
            if nested_definitions_are_bindings:
                names.add(node.name)

        def visit_ClassDef(self, node):
            if nested_definitions_are_bindings:
                names.add(node.name)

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

    collector = BoundNameCollector()
    for statement in body:
        collector.visit(statement)
    return names


def _call_argument_bindings(
    call: ast.Call,
    function: ast.FunctionDef,
) -> dict[str, ast.AST] | None:
    """Bind a simple direct call's positional and keyword arguments."""
    positional = list(function.args.posonlyargs) + list(function.args.args)
    keyword_parameters = {
        item.arg: item
        for item in list(function.args.args) + list(function.args.kwonlyargs)
    }
    if len(call.args) > len(positional) or any(
        isinstance(item, ast.Starred) for item in call.args
    ):
        return None
    if any(item.arg is None for item in call.keywords):
        return None
    bindings = {
        positional[index].arg: argument
        for index, argument in enumerate(call.args)
    }
    for keyword in call.keywords:
        if keyword.arg not in keyword_parameters or keyword.arg in bindings:
            return None
        bindings[keyword.arg] = keyword.value
    return bindings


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
    return_state: bool = False,
    functions_by_name: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] | None = None,
    ambiguous_function_names: set[str] | None = None,
    known_function_names: set[str] | None = None,
    call_contexts: list[dict] | None = None,
    call_stack: tuple[int, ...] = (),
    call_depth: int = 0,
    bound_names: set[str] | None = None,
    return_summaries: dict[str, tuple[_Origin, ...]] | None = None,
    return_origins: list[_Origin] | None = None,
):
    environment = dict(initial_environment or {})
    parser_names = set(initial_parser_names or ())
    candidates: list[AttackPathCandidate] = []
    unsupported = (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With,
                   ast.AsyncWith, ast.Match)
    functions_by_name = functions_by_name or {}
    ambiguous_function_names = ambiguous_function_names or set()
    known_function_names = known_function_names or set(functions_by_name) | ambiguous_function_names
    call_contexts = call_contexts if call_contexts is not None else []
    bound_names = bound_names if bound_names is not None else _scope_bound_names(body)
    return_summaries = return_summaries or {}
    return_origins = return_origins if return_origins is not None else []
    reachable = True

    def collect_expression(expression: ast.AST) -> None:
        for call in _iter_calls(expression):
            if isinstance(call.func, ast.Name):
                target_name = call.func.id
                target = functions_by_name.get(target_name)
                if target is not None and target_name not in bound_names:
                    target_id = id(target)
                    if target_id in call_stack:
                        diagnostics.append({
                            "code": "recursive_call_not_analyzed",
                            "scope": scope,
                            "line": int(getattr(call, "lineno", 1)),
                            "target": target_name,
                            "message": "Recursive call edges are not expanded; analysis stops at the recursion boundary.",
                        })
                    elif call_depth >= 3:
                        diagnostics.append({
                            "code": "interprocedural_depth_limit",
                            "scope": scope,
                            "line": int(getattr(call, "lineno", 1)),
                            "target": target_name,
                            "message": "Direct-call propagation is bounded to three call edges.",
                        })
                    else:
                        positional = list(target.args.posonlyargs) + list(target.args.args)
                        parameters = {
                            item.arg: item
                            for item in list(target.args.args) + list(target.args.kwonlyargs)
                        }
                        mapping: dict[str, tuple[_Origin, ...]] = {}
                        assigned_parameters: set[str] = set()
                        unsupported_binding = False
                        unmapped_tainted = False
                        if len(call.args) > len(positional):
                            unsupported_binding = True
                            unmapped_tainted = any(
                                _expression_origins(item, environment, source, parser_names, known_function_names - bound_names, functions_by_name, return_summaries)
                                for item in call.args[len(positional):]
                            )
                        for index, argument in enumerate(call.args[:len(positional)]):
                            parameter = positional[index]
                            if isinstance(argument, ast.Starred):
                                unsupported_binding = True
                                unmapped_tainted = unmapped_tainted or bool(
                                    _expression_origins(argument, environment, source, parser_names, known_function_names - bound_names, functions_by_name, return_summaries)
                                )
                                continue
                            nested_resolved_call = any(
                                isinstance(inner.func, ast.Name)
                                and inner.func.id in known_function_names
                                and inner.func.id not in return_summaries
                                for inner in _iter_calls(argument)
                            )
                            if nested_resolved_call:
                                diagnostics.append({
                                    "code": "nested_call_argument_not_analyzed",
                                    "scope": scope,
                                    "line": int(getattr(call, "lineno", 1)),
                                    "target": target_name,
                                    "message": "A direct-call result used as an argument is not summarized in this phase.",
                                })
                                continue
                            assigned_parameters.add(parameter.arg)
                            origins = _expression_origins(argument, environment, source, parser_names, known_function_names - bound_names, functions_by_name, return_summaries)
                            if origins:
                                mapping[parameter.arg] = tuple(
                                    _Origin(item.evidence, item.via_names + (parameter.arg,))
                                    for item in origins
                                )
                        for keyword in call.keywords:
                            if keyword.arg is None:
                                unsupported_binding = True
                                unmapped_tainted = unmapped_tainted or bool(
                                    _expression_origins(keyword.value, environment, source, parser_names, known_function_names - bound_names, functions_by_name, return_summaries)
                                )
                                continue
                            parameter = parameters.get(keyword.arg)
                            if parameter is None or keyword.arg in assigned_parameters:
                                unsupported_binding = True
                                unmapped_tainted = unmapped_tainted or bool(
                                    _expression_origins(keyword.value, environment, source, parser_names, known_function_names - bound_names, functions_by_name, return_summaries)
                                )
                                continue
                            assigned_parameters.add(parameter.arg)
                            origins = _expression_origins(keyword.value, environment, source, parser_names, known_function_names - bound_names, functions_by_name, return_summaries)
                            if origins:
                                mapping[parameter.arg] = tuple(
                                    _Origin(item.evidence, item.via_names + (parameter.arg,))
                                    for item in origins
                                )
                        if unsupported_binding and (mapping or unmapped_tainted):
                            diagnostics.append({
                                "code": "dynamic_call_binding_not_analyzed",
                                "scope": scope,
                                "line": int(getattr(call, "lineno", 1)),
                                "target": target_name,
                                "message": "Star arguments, excess positional arguments, or unresolved keywords prevent safe parameter binding.",
                            })
                        elif mapping:
                            call_contexts.append({
                                "target": target,
                                "environment": mapping,
                                "caller_scope": scope,
                                "call_line": int(getattr(call, "lineno", 1)),
                                "call_column": int(getattr(call, "col_offset", 0)),
                                "call_stack": call_stack + (target_id,),
                                "call_depth": call_depth + 1,
                            })
                elif target_name in ambiguous_function_names and target_name not in bound_names:
                    diagnostics.append({
                        "code": "ambiguous_call_target_not_analyzed",
                        "scope": scope,
                        "line": int(getattr(call, "lineno", 1)),
                        "target": target_name,
                        "message": "Multiple same-file functions share this name; the call target is not resolved.",
                    })
                elif target_name in known_function_names and target_name not in bound_names:
                    diagnostics.append({
                        "code": "unsupported_direct_call_target",
                        "scope": scope,
                        "line": int(getattr(call, "lineno", 1)),
                        "target": target_name,
                        "message": "Decorated or asynchronous direct-call targets are not expanded in this analysis slice.",
                    })

            sink = _call_sink(call)
            if sink is None:
                continue
            sink_kind, sink_argument = sink
            origins = _expression_origins(
                sink_argument, environment, source, parser_names,
                known_function_names - bound_names, functions_by_name, return_summaries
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
            # The condition executes before either branch and can itself
            # contain a sink. Each branch receives an isolated snapshot.
            collect_expression(statement.test)
            branch_candidates, branch_environment, branch_parsers, branch_reachable, _ = _scope_candidates(
                statement.body,
                scope=scope,
                source=source,
                start_index=start_index + len(candidates),
                diagnostics=diagnostics,
                initial_environment=environment,
                initial_parser_names=parser_names,
                return_state=True,
                functions_by_name=functions_by_name,
                ambiguous_function_names=ambiguous_function_names,
                known_function_names=known_function_names,
                call_contexts=call_contexts,
                call_stack=call_stack,
                call_depth=call_depth,
                bound_names=bound_names,
                return_summaries=return_summaries,
                return_origins=return_origins,
            )
            candidates.extend(branch_candidates)

            if statement.orelse:
                else_candidates, else_environment, else_parsers, else_reachable, _ = _scope_candidates(
                    statement.orelse,
                    scope=scope,
                    source=source,
                    start_index=start_index + len(candidates),
                    diagnostics=diagnostics,
                    initial_environment=environment,
                    initial_parser_names=parser_names,
                    return_state=True,
                    functions_by_name=functions_by_name,
                    ambiguous_function_names=ambiguous_function_names,
                    known_function_names=known_function_names,
                    call_contexts=call_contexts,
                    call_stack=call_stack,
                    call_depth=call_depth,
                    bound_names=bound_names,
                    return_summaries=return_summaries,
                    return_origins=return_origins,
                )
                candidates.extend(else_candidates)
            else:
                # An absent else is an implicit fall-through path retaining
                # the pre-branch bindings.
                else_environment = dict(environment)
                else_parsers = set(parser_names)
                else_reachable = True

            # A return/raise branch cannot reach the statement after the
            # conditional. Join only branches that can fall through.
            continuing = []
            if branch_reachable:
                continuing.append((branch_environment, branch_parsers))
            if else_reachable:
                continuing.append((else_environment, else_parsers))
            if not continuing:
                environment.clear()
                parser_names.clear()
                reachable = False
                continue

            # Conservative may-taint join across only reachable paths.
            joined: dict[str, tuple[_Origin, ...]] = {}
            names = set().union(*(set(item[0]) for item in continuing))
            for name in sorted(names):
                origins = tuple(dict.fromkeys(
                    origin
                    for branch_env, _ in continuing
                    for origin in branch_env.get(name, ())
                ))
                if origins:
                    joined[name] = origins
            environment = joined

            # Parser identity is a must-property across reachable paths.
            parser_names = set.intersection(
                *(set(items[1]) for items in continuing)
            )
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

        if isinstance(statement, ast.Return) and statement.value is not None:
            return_origins.extend(_expression_origins(
                statement.value, environment, source, parser_names,
                known_function_names - bound_names, functions_by_name,
                return_summaries,
            ))

        if isinstance(statement, (ast.Return, ast.Raise)):
            reachable = False
            break

        if isinstance(statement, ast.AnnAssign) and statement.value is None:
            continue

        if targets:
            assigned_value = expressions[0] if expressions else None
            for name in targets:
                if _is_request_parser_constructor(assigned_value):
                    parser_names.add(name)
                else:
                    parser_names.discard(name)
            origins = _expression_origins(
                assigned_value, environment, source, parser_names,
                known_function_names - bound_names, functions_by_name, return_summaries
            )
            if isinstance(statement, ast.AugAssign):
                prior = _expression_origins(
                    statement.target, environment, source, parser_names,
                    known_function_names - bound_names, functions_by_name, return_summaries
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
        return candidates, environment, parser_names, reachable, tuple(return_origins)
    return candidates

def analyze_python_attack_paths(source: str, *, path: str = "<memory>") -> AttackPathResult:
    """Find bounded same-file Python source-to-sink candidates without execution."""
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
    candidates: list[AttackPathCandidate] = []
    call_contexts: list[dict] = []

    # Only unique, undecorated module-level functions are direct-call targets.
    top_level_functions = [
        item for item in tree.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    function_counts: dict[str, int] = {}
    for function in top_level_functions:
        function_counts[function.name] = function_counts.get(function.name, 0) + 1
    known_function_names = set(function_counts)
    functions_by_name = {
        function.name: function
        for function in top_level_functions
        if isinstance(function, ast.FunctionDef)
        and function_counts[function.name] == 1
        and not function.decorator_list
    }
    ambiguous_function_names = {
        name for name, count in function_counts.items() if count > 1
    }

    # Build bounded symbolic return summaries. A summary records only
    # parameter provenance and direct request/input sources returned by a
    # function's modeled statements; unknown direct-call results stay opaque.
    return_summaries: dict[str, tuple[_Origin, ...]] = {}
    for function_name, function in functions_by_name.items():
        parameter_nodes = (
            list(function.args.posonlyargs)
            + list(function.args.args)
            + list(function.args.kwonlyargs)
        )
        symbolic_environment = {
            parameter.arg: (
                _Origin(
                    SourceEvidence(
                        family="parameter",
                        line=int(getattr(parameter, "lineno", function.lineno)),
                        column=int(getattr(parameter, "col_offset", 0)),
                        expression=parameter.arg,
                    ),
                    via_names=(parameter.arg,),
                ),
            )
            for parameter in parameter_nodes
        }
        summary_origins: list[_Origin] = []
        summary_diagnostics: list[dict] = []
        return_call_lines = {
            int(getattr(call, "lineno", 1))
            for statement in ast.walk(function)
            if isinstance(statement, ast.Return) and statement.value is not None
            for call in _iter_calls(statement.value)
            if isinstance(call.func, ast.Name)
            and call.func.id in known_function_names
        }
        _scope_candidates(
            function.body,
            scope=f"{function.name}@{function.lineno}#return-summary",
            source=source,
            start_index=0,
            diagnostics=summary_diagnostics,
            initial_environment=symbolic_environment,
            return_state=True,
            functions_by_name={},
            ambiguous_function_names=ambiguous_function_names,
            known_function_names=known_function_names,
            call_contexts=[],
            call_stack=(id(function),),
            bound_names=_scope_bound_names(
                function.body,
                tuple(item.arg for item in parameter_nodes),
                nested_definitions_are_bindings=True,
            ),
            return_origins=summary_origins,
        )
        unique_summaries: dict[tuple, _Origin] = {}
        for item in summary_origins:
            key = (
                item.evidence.family, item.evidence.line,
                item.evidence.column, item.evidence.expression,
                item.via_names,
            )
            unique_summaries.setdefault(key, item)
        return_summaries[function_name] = tuple(unique_summaries.values())
        for item in summary_diagnostics:
            if (
                item.get("code") == "unsupported_direct_call_target"
                and item.get("line") in return_call_lines
            ):
                diagnostics.append({
                    "code": "composed_return_summary_not_analyzed",
                    "scope": f"{function.name}@{function.lineno}",
                    "line": item["line"],
                    "target": item.get("target"),
                    "message": "Return values from helper calls are not composed into this function's return summary.",
                })

    candidates.extend(_scope_candidates(
        tree.body, scope="module", source=source, start_index=0,
        diagnostics=diagnostics,
        functions_by_name=functions_by_name,
        ambiguous_function_names=ambiguous_function_names,
        known_function_names=known_function_names,
        call_contexts=call_contexts,
        bound_names=_scope_bound_names(tree.body),
        return_summaries=return_summaries,
    ))

    # Analyze each lexical function independently, then analyze bounded
    # direct-call contexts with isolated parameter environments.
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
        parameter_names = tuple(
            item.arg for item in (
                list(function.args.posonlyargs)
                + list(function.args.args)
                + list(function.args.kwonlyargs)
            )
        )
        candidates.extend(_scope_candidates(
            function.body, scope=scope, source=source,
            start_index=len(candidates), diagnostics=diagnostics,
            functions_by_name=functions_by_name,
            ambiguous_function_names=ambiguous_function_names,
            known_function_names=known_function_names,
            call_contexts=call_contexts,
            call_stack=(id(function),),
            return_summaries=return_summaries,
            bound_names=_scope_bound_names(
                function.body, parameter_names, nested_definitions_are_bindings=True
            ),
        ))

    context_index = 0
    while context_index < len(call_contexts):
        context = call_contexts[context_index]
        context_index += 1
        target = context["target"]
        parameter_names = tuple(
            item.arg for item in (
                list(target.args.posonlyargs)
                + list(target.args.args)
                + list(target.args.kwonlyargs)
            )
        )
        scope = (
            f"{target.name}@{target.lineno} via "
            f"{context['caller_scope']}:{context['call_line']}"
        )
        candidates.extend(_scope_candidates(
            target.body,
            scope=scope,
            source=source,
            start_index=len(candidates),
            diagnostics=diagnostics,
            initial_environment=context["environment"],
            functions_by_name=functions_by_name,
            ambiguous_function_names=ambiguous_function_names,
            known_function_names=known_function_names,
            call_contexts=call_contexts,
            call_stack=context["call_stack"],
            return_summaries=return_summaries,
            call_depth=context["call_depth"],
            bound_names=_scope_bound_names(
                target.body, parameter_names, nested_definitions_are_bindings=True
            ),
        ))

    return AttackPathResult(
        status="partial" if diagnostics else "complete",
        path=str(PurePosixPath(path)),
        source_sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
        candidates=tuple(candidates),
        diagnostics=tuple(diagnostics),
    )
