"""Conservative static argument/return transfers across resolved Python calls.

This module records call-boundary relationships only when MIZAN's repository
resolver identifies one unique local target. It does not propagate taint,
execute code, resolve dynamic dispatch, or claim runtime reachability.
"""
from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Mapping

from .repository_analysis import analyze_python_repository
from .symbols import analyze_python_symbols


@dataclass(frozen=True, slots=True)
class TransferEvidence:
    evidence_id: str
    path: str
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    statement: str


@dataclass(frozen=True, slots=True)
class DataflowTransfer:
    transfer_id: str
    kind: str
    source_path: str
    target_path: str
    source_label: str
    target_label: str
    resolution: str
    evidence: tuple[TransferEvidence, ...]


@dataclass(frozen=True, slots=True)
class InterproceduralDataflowResult:
    schema: str
    status: str
    transfers: tuple[DataflowTransfer, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "status": self.status,
            "transfers": [
                {**asdict(item), "evidence": [asdict(e) for e in item.evidence]}
                for item in self.transfers
            ],
            "diagnostics": list(self.diagnostics),
            "execution_performed": self.execution_performed,
            "runtime_reachability": self.runtime_reachability,
        }


def _span(node: ast.AST) -> tuple[int, int, int, int] | None:
    line = getattr(node, "lineno", None)
    if line is None:
        return None
    return (
        int(line), int(getattr(node, "col_offset", 0)),
        int(getattr(node, "end_lineno", line)),
        int(getattr(node, "end_col_offset", getattr(node, "col_offset", 0))),
    )


def _identifier(prefix: str, *parts: object) -> str:
    raw = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return prefix + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _function_parameters(node: ast.FunctionDef | ast.AsyncFunctionDef):
    parameters = [
        (item.arg, "positional_only") for item in node.args.posonlyargs
    ]
    parameters.extend((item.arg, "positional_or_keyword") for item in node.args.args)
    parameters.extend((item.arg, "keyword_only") for item in node.args.kwonlyargs)
    return parameters


def _return_nodes(function: ast.FunctionDef | ast.AsyncFunctionDef):
    class Collector(ast.NodeVisitor):
        def __init__(self):
            self.items = []

        def visit_Return(self, node):
            self.items.append(node)

        def visit_FunctionDef(self, node):
            return

        def visit_AsyncFunctionDef(self, node):
            return

        def visit_Lambda(self, node):
            return

        def visit_ClassDef(self, node):
            return

    collector = Collector()
    for statement in function.body:
        collector.visit(statement)
    return collector.items


def _assigned_result(call: ast.Call, parents: dict[ast.AST, ast.AST]) -> str:
    # Only a direct assignment binds the call's return value to that target.
    # For nested calls/attributes/subscripts, retain a call-site label instead
    # of incorrectly attributing the outer expression's value to this call.
    parent = parents.get(call)
    if isinstance(parent, ast.Assign) and parent.value is call:
        names = []
        for target in parent.targets:
            if isinstance(target, ast.Name):
                names.append(target.id)
        if names:
            return ",".join(sorted(names))
    if isinstance(parent, ast.AnnAssign) and parent.value is call and isinstance(parent.target, ast.Name):
        return parent.target.id
    return f"call_result@{getattr(call, 'lineno', 1)}:{getattr(call, 'col_offset', 0)}"


def analyze_interprocedural_dataflow(
    sources: Mapping[str, str],
) -> InterproceduralDataflowResult:
    """Map actual arguments to formal parameters and return values to call results.

    Only uniquely resolved local Python call targets are considered. Positional
    and named keyword arguments are supported. Starred, variadic, ambiguous,
    dynamic, and external calls remain explicit coverage gaps.
    """
    if not isinstance(sources, Mapping):
        raise TypeError("sources must be a mapping of relative paths to source text")
    normalized = {}
    for path, source in sources.items():
        if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
            raise ValueError("source paths must be relative POSIX paths")
        if any(part in {"", ".", ".."} for part in path.split("/")):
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
    diagnostics = [
        {"code": item.code, "message": item.message, "line": item.line, "column": item.column}
        for item in analysis.diagnostics
    ]
    trees: dict[str, ast.Module] = {}
    symbols: dict[str, object] = {}
    functions: dict[tuple[str, str], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    parents: dict[str, dict[ast.AST, ast.AST]] = {}

    for path, source in sorted(py_sources.items()):
        try:
            tree = ast.parse(source, filename=path, type_comments=True)
        except SyntaxError:
            continue
        trees[path] = tree
        symbols[path] = analyze_python_symbols(source, path=path)
        parents[path] = {
            child: parent for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions[(path, str(node.lineno))] = node

    transfers: dict[str, DataflowTransfer] = {}
    for call_record in analysis.calls:
        if call_record.resolution not in {"direct", "cross-file-direct"} or not call_record.target_path or not call_record.target_symbol_id:
            diagnostics.append({
                "code": "call_boundary_unresolved",
                "path": call_record.source_path,
                "line": call_record.span.start_line,
                "resolution": call_record.resolution,
                "message": "Call boundary omitted because its local target is not uniquely resolved.",
            })
            continue
        caller_tree = trees.get(call_record.source_path)
        target_tree = trees.get(call_record.target_path)
        if caller_tree is None or target_tree is None:
            continue
        target_symbol = next((
            item for item in symbols[call_record.target_path].symbols
            if item.symbol_id == call_record.target_symbol_id
        ), None)
        if target_symbol is None or target_symbol.kind != "function" or not target_symbol.declarations:
            diagnostics.append({
                "code": "resolved_target_not_function",
                "path": call_record.source_path,
                "line": call_record.span.start_line,
                "message": "Resolved call target is not a supported function declaration.",
            })
            continue
        target_function = functions.get((
            call_record.target_path, str(target_symbol.declarations[0].start_line)
        ))
        if target_function is None:
            continue
        call_node = next((
            node for node in ast.walk(caller_tree)
            if isinstance(node, ast.Call) and _span(node) == (
                call_record.span.start_line, call_record.span.start_column,
                call_record.span.end_line, call_record.span.end_column,
            )
        ), None)
        if call_node is None:
            continue

        parameters = _function_parameters(target_function)
        positional_parameters = [
            name for name, kind in parameters
            if kind in {"positional_only", "positional_or_keyword"}
        ]
        parameter_by_name = {
            name for name, kind in parameters
            if kind in {"positional_or_keyword", "keyword_only"}
        }
        mapped: list[tuple[ast.AST, str]] = []
        bound_parameters: set[str] = set()
        unknown_positional_index = False
        for index, argument in enumerate(call_node.args):
            if isinstance(argument, ast.Starred):
                diagnostics.append({
                    "code": "starred_argument_not_mapped",
                    "path": call_record.source_path,
                    "line": int(argument.lineno),
                    "message": "Starred positional argument is not mapped to a formal parameter.",
                })
                unknown_positional_index = True
                continue
            if unknown_positional_index:
                diagnostics.append({
                    "code": "positional_after_starred_not_mapped",
                    "path": call_record.source_path,
                    "line": int(argument.lineno),
                    "message": "Positional binding after starred expansion is ambiguous.",
                })
                continue
            if index < len(positional_parameters):
                parameter_name = positional_parameters[index]
                mapped.append((argument, parameter_name))
                bound_parameters.add(parameter_name)
            else:
                diagnostics.append({
                    "code": (
                        "variadic_positional_argument_not_mapped"
                        if target_function.args.vararg is not None
                        else "argument_arity_unmatched"
                    ),
                    "path": call_record.source_path,
                    "line": int(argument.lineno),
                    "message": "Positional argument has no matching fixed formal parameter.",
                })
        for keyword in call_node.keywords:
            if keyword.arg is None:
                diagnostics.append({
                    "code": "keyword_unpack_not_mapped",
                    "path": call_record.source_path,
                    "line": int(keyword.value.lineno),
                    "message": "Keyword unpacking is not mapped to formal parameters.",
                })
            elif keyword.arg in parameter_by_name:
                if keyword.arg in bound_parameters:
                    diagnostics.append({
                        "code": "duplicate_argument_binding",
                        "path": call_record.source_path,
                        "line": int(keyword.value.lineno),
                        "message": "Parameter is bound by both positional and keyword arguments.",
                    })
                else:
                    mapped.append((keyword.value, keyword.arg))
                    bound_parameters.add(keyword.arg)
            else:
                diagnostics.append({
                    "code": "keyword_parameter_unmatched",
                    "path": call_record.source_path,
                    "line": int(keyword.value.lineno),
                    "message": "Keyword argument has no matching declared parameter.",
                })

        for actual, parameter_name in mapped:
            actual_span = _span(actual)
            if actual_span is None:
                continue
            param_node = next((
                item for item in ast.walk(target_function)
                if isinstance(item, ast.arg) and item.arg == parameter_name
            ), None)
            param_span = _span(param_node) if param_node is not None else None
            if param_span is None:
                continue
            actual_text = ast.get_source_segment(py_sources[call_record.source_path], actual) or ast.dump(actual, include_attributes=False)
            evidence = (
                TransferEvidence(
                    _identifier("ev_", call_record.source_path, actual_span, "actual"),
                    call_record.source_path, *actual_span, actual_text,
                ),
                TransferEvidence(
                    _identifier("ev_", call_record.target_path, param_span, "formal"),
                    call_record.target_path, *param_span, f"parameter {parameter_name}",
                ),
            )
            transfer_id = _identifier(
                "df_", call_record.source_path, call_record.span.start_line,
                call_record.span.start_column, call_record.target_path,
                parameter_name, actual_span,
            )
            transfers[transfer_id] = DataflowTransfer(
                transfer_id, "argument_to_parameter", call_record.source_path,
                call_record.target_path,
                f"argument@{call_record.source_path}:{actual_span[0]}:{actual_span[1]}",
                f"parameter@{call_record.target_path}:{parameter_name}",
                "resolved_static_call_boundary", evidence,
            )

        call_parents = parents[call_record.source_path]
        result_label = _assigned_result(call_node, call_parents)
        returns = _return_nodes(target_function)
        for returned in returns:
            if returned.value is None:
                continue
            return_span = _span(returned.value)
            call_span = _span(call_node)
            if return_span is None or call_span is None:
                continue
            return_text = ast.get_source_segment(py_sources[call_record.target_path], returned.value) or ast.dump(returned.value, include_attributes=False)
            # Preserve the concrete nested call expression as source evidence;
            # the result label is a separate semantic target, not source text.
            call_text = (
                ast.get_source_segment(
                    py_sources[call_record.source_path], call_node
                )
                or ast.dump(call_node, include_attributes=False)
            )
            evidence = (
                TransferEvidence(
                    _identifier("ev_", call_record.target_path, return_span, "return"),
                    call_record.target_path, *return_span, return_text,
                ),
                TransferEvidence(
                    _identifier("ev_", call_record.source_path, call_span, "callsite"),
                    call_record.source_path, *call_span, call_text,
                ),
            )
            # A direct return of a declared parameter is an
            # evidence-backed local parameter-to-return relation. Do not
            # infer through expressions, aliases, branches, or exceptions.
            if isinstance(returned.value, ast.Name):
                parameter_node = next((
                    item for item in ast.walk(target_function)
                    if isinstance(item, ast.arg)
                    and item.arg == returned.value.id
                ), None)
                parameter_span = _span(parameter_node) if parameter_node is not None else None
                if parameter_span is not None:
                    parameter_evidence = (
                        TransferEvidence(
                            _identifier("ev_", call_record.target_path, parameter_span, "formal"),
                            call_record.target_path, *parameter_span,
                            f"parameter {returned.value.id}",
                        ),
                        TransferEvidence(
                            _identifier("ev_", call_record.target_path, return_span, "return"),
                            call_record.target_path, *return_span, return_text,
                        ),
                    )
                    parameter_transfer_id = _identifier(
                        "df_parameter_return_", call_record.target_path,
                        parameter_span, return_span, returned.value.id,
                    )
                    transfers[parameter_transfer_id] = DataflowTransfer(
                        parameter_transfer_id,
                        "parameter_to_return",
                        call_record.target_path,
                        call_record.target_path,
                        f"parameter@{call_record.target_path}:{returned.value.id}",
                        f"return@{call_record.target_path}:{return_span[0]}:{return_span[1]}",
                        "resolved_static_parameter_return",
                        parameter_evidence,
                    )

            transfer_id = _identifier(
                "df_return_", call_record.target_path, return_span,
                call_record.source_path, call_span, result_label,
            )
            transfers[transfer_id] = DataflowTransfer(
                transfer_id, "return_to_callsite", call_record.target_path,
                call_record.source_path,
                f"return@{call_record.target_path}:{return_span[0]}:{return_span[1]}",
                f"call_result@{call_record.source_path}:{result_label}",
                "resolved_static_call_boundary", evidence,
            )

    ordered = tuple(sorted(transfers.values(), key=lambda item: item.transfer_id))
    return InterproceduralDataflowResult(
        schema="mizan.interprocedural-dataflow.v1",
        status="partial" if diagnostics else "complete",
        transfers=ordered,
        diagnostics=tuple(sorted(diagnostics, key=lambda item: (
            item.get("path", ""), item.get("line") or 0, item["code"]
        ))),
    )
