"""Conservative one-call-boundary taint propagation for resolved local Python calls.

This is a bounded first interprocedural slice: sources are traced through
caller assignments into a resolved callee parameter, then through straight-line
callee assignments to selected sinks. Return-to-caller taint propagation,
recursion, dynamic dispatch, and control-flow joins remain unassessed.
"""
from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Mapping

from .repository_analysis import analyze_python_repository
from .symbols import analyze_python_symbols
from .taint import is_input_source, is_request_source


@dataclass(frozen=True, slots=True)
class FlowEvidence:
    path: str
    line: int
    column: int
    expression: str


@dataclass(frozen=True, slots=True)
class InterproceduralTaintCandidate:
    candidate_id: str
    kind: str
    caller_path: str
    callee_path: str
    caller_scope: str
    parameter: str
    source: FlowEvidence
    callsite: FlowEvidence
    sink: FlowEvidence
    status: str = "static_interprocedural_candidate"
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"


@dataclass(frozen=True, slots=True)
class InterproceduralTaintResult:
    schema: str
    status: str
    candidates: tuple[InterproceduralTaintCandidate, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "status": self.status,
            "candidates": [
                {
                    **asdict(item),
                    "source": asdict(item.source),
                    "callsite": asdict(item.callsite),
                    "sink": asdict(item.sink),
                }
                for item in self.candidates
            ],
            "diagnostics": list(self.diagnostics),
            "execution_performed": self.execution_performed,
            "runtime_reachability": self.runtime_reachability,
        }


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _span(node: ast.AST):
    line = getattr(node, "lineno", None)
    if line is None:
        return None
    return (
        int(line), int(getattr(node, "col_offset", 0)),
        int(getattr(node, "end_lineno", line)),
        int(getattr(node, "end_col_offset", getattr(node, "col_offset", 0))),
    )


def _evidence(path: str, node: ast.AST, source: str) -> FlowEvidence:
    line, column, _end_line, _end_column = _span(node) or (1, 0, 1, 0)
    return FlowEvidence(
        path, line, column,
        ast.get_source_segment(source, node) or ast.dump(node, include_attributes=False),
    )


def _origins(node: ast.AST | None, env: dict[str, tuple[FlowEvidence, ...]], path: str, source: str):
    if node is None:
        return ()
    if is_input_source(node) or is_request_source(node):
        return (_evidence(path, node, source),)
    if isinstance(node, ast.Name):
        return env.get(node.id, ())
    found = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        found.extend(_origins(child, env, path, source))
    unique = {}
    for item in found:
        unique[(item.path, item.line, item.column, item.expression)] = item
    return tuple(unique.values())


def _merge_origins(*groups: tuple[FlowEvidence, ...]) -> tuple[FlowEvidence, ...]:
    unique = {}
    for group in groups:
        for item in group:
            unique[(item.path, item.line, item.column, item.expression)] = item
    return tuple(unique.values())


def _targets(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(name for item in node.elts for name in _targets(item))
    return ()


def _sink(call: ast.Call):
    func = call.func
    dotted = _dotted(func).lower()
    parts = dotted.split(".")
    root = parts[0] if parts else ""
    leaf = parts[-1] if parts else ""
    if isinstance(func, ast.Name) and func.id in {"eval", "exec"} and call.args:
        return "dynamic_evaluation", call.args[0]
    if root == "subprocess" and leaf in {
        "run", "call", "popen", "check_call", "check_output",
    } and call.args:
        return "process_execution", call.args[0]
    if root == "os" and leaf in {"system", "popen"} and call.args:
        return "process_execution", call.args[0]
    if leaf in {"execute", "executemany"} and call.args:
        return "sql_execution", call.args[0]
    if leaf in {"write", "write_text"} and call.args:
        return "file_write", call.args[0]
    return None


def _parameters(function: ast.FunctionDef | ast.AsyncFunctionDef):
    return (
        list(function.args.posonlyargs)
        + list(function.args.args)
        + list(function.args.kwonlyargs)
    )


def _callee_sinks(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    *, path: str, source: str, parameter: str,
    origins: tuple[FlowEvidence, ...], caller_path: str,
    caller_scope: str, callsite: FlowEvidence,
    diagnostics: list[dict],
) -> list[InterproceduralTaintCandidate]:
    env = {parameter: origins}
    found = []
    unsupported = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With,
                   ast.AsyncWith, ast.Match)
    for statement in function.body:
        if isinstance(statement, unsupported):
            diagnostics.append({
                "code": "interprocedural_callee_control_flow_not_analyzed",
                "path": path,
                "line": int(getattr(statement, "lineno", 1)),
                "message": "Callee taint state is cleared at unsupported control-flow joins.",
            })
            env.clear()
            continue
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        value = None
        targets = ()
        if isinstance(statement, ast.Assign):
            value = statement.value
            targets = tuple(name for target in statement.targets for name in _targets(target))
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
            value = statement.value
            targets = _targets(statement.target)
        elif isinstance(statement, ast.Expr):
            value = statement.value
        elif isinstance(statement, ast.Return):
            value = statement.value
        elif isinstance(statement, ast.Raise):
            value = statement.exc

        if value is not None:
            for call in ast.walk(value):
                if not isinstance(call, ast.Call):
                    continue
                sink = _sink(call)
                if sink is None:
                    continue
                kind, argument = sink
                source_origins = _origins(argument, env, path, source)
                for origin in source_origins:
                    sink_evidence = _evidence(path, call, source)
                    raw = json.dumps(
                        [kind, caller_path, caller_scope, callsite.path,
                         callsite.line, parameter, origin.path, origin.line,
                         sink_evidence.path, sink_evidence.line],
                        separators=(",", ":"), ensure_ascii=False,
                    )
                    candidate_id = "ipt_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
                    found.append(InterproceduralTaintCandidate(
                        candidate_id, kind, caller_path, path, caller_scope,
                        parameter, origin, callsite, sink_evidence,
                    ))
        if targets:
            value_origins = _origins(value, env, path, source)
            if isinstance(statement, ast.AugAssign):
                value_origins = _merge_origins(
                    _origins(statement.target, env, path, source),
                    value_origins,
                )
            for name in targets:
                if value_origins:
                    env[name] = value_origins
                else:
                    env.pop(name, None)
    return found


def analyze_interprocedural_taint(
    sources: Mapping[str, str],
) -> InterproceduralTaintResult:
    """Trace request/input sources across one uniquely resolved local call boundary."""
    if not isinstance(sources, Mapping):
        raise TypeError("sources must be a mapping of relative paths to source text")
    normalized = {}
    for path, source in sources.items():
        if (
            not isinstance(path, str) or not path or path.startswith("/")
            or "\\" in path or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise ValueError(f"unsafe source path: {path!r}")
        if not isinstance(source, str):
            raise TypeError(f"source text for {path!r} must be str")
        if path in normalized:
            raise ValueError(f"duplicate source path: {path}")
        normalized[path] = source
    py_sources = {
        path: source for path, source in normalized.items()
        if path.endswith((".py", ".pyi"))
    }
    analysis = analyze_python_repository(py_sources)
    diagnostics = []
    trees = {}
    symbols = {}
    functions = {}
    for path, source in sorted(py_sources.items()):
        try:
            tree = ast.parse(source, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append({
                "code": "python_syntax_error", "path": path,
                "line": int(exc.lineno or 1), "message": exc.msg,
            })
            continue
        trees[path] = tree
        symbol_result = analyze_python_symbols(source, path=path)
        symbols[path] = symbol_result
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                record = next((
                    item for item in symbol_result.symbols
                    if item.name == function.name and item.kind == "function"
                    and item.declarations and item.declarations[0].start_line == function.lineno
                ), None)
                if record is not None:
                    functions[(path, record.symbol_id)] = function

    call_records = {}
    for item in analysis.calls:
        span = (
            item.span.start_line, item.span.start_column,
            item.span.end_line, item.span.end_column,
        )
        call_records.setdefault((item.source_path, span), []).append(item)

    candidates = {}
    for caller_path, tree in trees.items():
        source = py_sources[caller_path]
        symbol_result = symbols[caller_path]
        module_scope = symbol_result.scopes[0].scope_id
        scopes = [(None, "module", tree.body)]
        for symbol in symbol_result.symbols:
            if symbol.kind != "function" or not symbol.declarations:
                continue
            function = functions.get((caller_path, symbol.symbol_id))
            if function is not None:
                scopes.append((
                    symbol.symbol_id,
                    f"{function.name}@{function.lineno}",
                    function.body,
                ))
        for caller_symbol_id, scope_name, body in scopes:
            env: dict[str, tuple[FlowEvidence, ...]] = {}
            unsupported = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                           ast.With, ast.AsyncWith, ast.Match)
            for statement in body:
                if isinstance(statement, unsupported):
                    diagnostics.append({
                        "code": "interprocedural_caller_control_flow_not_analyzed",
                        "path": caller_path,
                        "line": int(getattr(statement, "lineno", 1)),
                        "scope": scope_name,
                        "message": "Caller taint state is cleared at unsupported control-flow joins.",
                    })
                    env.clear()
                    continue
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                value = None
                targets = ()
                if isinstance(statement, ast.Assign):
                    value = statement.value
                    targets = tuple(name for target in statement.targets for name in _targets(target))
                elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
                    value = statement.value
                    targets = _targets(statement.target)
                elif isinstance(statement, ast.Expr):
                    value = statement.value
                elif isinstance(statement, ast.Return):
                    value = statement.value
                elif isinstance(statement, ast.Raise):
                    value = statement.exc

                if value is not None:
                    for call in ast.walk(value):
                        if not isinstance(call, ast.Call):
                            continue
                        span = _span(call)
                        records = call_records.get((caller_path, span), []) if span else []
                        for record in records:
                            if record.caller_symbol_id != caller_symbol_id:
                                continue
                            if record.resolution not in {"direct", "cross-file-direct"} or not record.target_path or not record.target_symbol_id:
                                continue
                            target_function = functions.get((record.target_path, record.target_symbol_id))
                            if target_function is None:
                                continue
                            positional_params = (
                                list(target_function.args.posonlyargs)
                                + list(target_function.args.args)
                            )
                            keyword_params = {
                                item.arg for item in (
                                    list(target_function.args.args)
                                    + list(target_function.args.kwonlyargs)
                                )
                            }
                            mapped = []
                            bound_parameters = set()
                            unknown_positional_index = False
                            for index, argument in enumerate(call.args):
                                if isinstance(argument, ast.Starred):
                                    diagnostics.append({
                                        "code": "interprocedural_starred_argument_not_analyzed",
                                        "path": caller_path,
                                        "line": int(argument.lineno),
                                        "message": "Starred arguments are not mapped to callee parameters.",
                                    })
                                    unknown_positional_index = True
                                    continue
                                if unknown_positional_index:
                                    diagnostics.append({
                                        "code": "interprocedural_positional_after_starred_not_analyzed",
                                        "path": caller_path,
                                        "line": int(argument.lineno),
                                        "message": "Positional binding after starred expansion is ambiguous.",
                                    })
                                    continue
                                if index < len(positional_params):
                                    parameter = positional_params[index].arg
                                    mapped.append((argument, parameter))
                                    bound_parameters.add(parameter)
                                else:
                                    diagnostics.append({
                                        "code": (
                                            "interprocedural_variadic_argument_not_analyzed"
                                            if target_function.args.vararg is not None
                                            else "interprocedural_argument_arity_unmatched"
                                        ),
                                        "path": caller_path,
                                        "line": int(argument.lineno),
                                        "message": "Positional argument has no matching fixed parameter.",
                                    })
                            for keyword in call.keywords:
                                if keyword.arg is None:
                                    diagnostics.append({
                                        "code": "interprocedural_keyword_unpack_not_analyzed",
                                        "path": caller_path,
                                        "line": int(keyword.value.lineno),
                                        "message": "Keyword unpacking is not mapped to callee parameters.",
                                    })
                                elif keyword.arg not in keyword_params:
                                    diagnostics.append({
                                        "code": "interprocedural_keyword_parameter_unmatched",
                                        "path": caller_path,
                                        "line": int(keyword.value.lineno),
                                        "message": "Keyword argument does not match a keywordable parameter.",
                                    })
                                elif keyword.arg in bound_parameters:
                                    diagnostics.append({
                                        "code": "interprocedural_parameter_bound_more_than_once",
                                        "path": caller_path,
                                        "line": int(keyword.value.lineno),
                                        "message": "Parameter is already bound by a positional argument.",
                                    })
                                else:
                                    mapped.append((keyword.value, keyword.arg))
                                    bound_parameters.add(keyword.arg)
                            for argument, parameter in mapped:
                                origins = _origins(argument, env, caller_path, source)
                                if not origins:
                                    continue
                                callsite = _evidence(caller_path, call, source)
                                callee_path = record.target_path
                                callee_source = py_sources[callee_path]
                                for candidate in _callee_sinks(
                                    target_function, path=callee_path,
                                    source=callee_source, parameter=parameter,
                                    origins=origins, caller_path=caller_path,
                                    caller_scope=scope_name, callsite=callsite,
                                    diagnostics=diagnostics,
                                ):
                                    candidates[candidate.candidate_id] = candidate

                if targets:
                    origins = _origins(value, env, caller_path, source)
                    if isinstance(statement, ast.AugAssign):
                        origins = _merge_origins(
                            _origins(statement.target, env, caller_path, source),
                            origins,
                        )
                    for name in targets:
                        if origins:
                            env[name] = origins
                        else:
                            env.pop(name, None)

    ordered = tuple(sorted(candidates.values(), key=lambda item: item.candidate_id))
    return InterproceduralTaintResult(
        schema="mizan.interprocedural-taint.v1",
        status="partial" if diagnostics else "complete",
        candidates=ordered,
        diagnostics=tuple(sorted(diagnostics, key=lambda item: (
            item.get("path") or "", item.get("line") or 0, item.get("code") or ""
        ))),
    )
