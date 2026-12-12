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
from types import SimpleNamespace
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
    call_records = list(analysis.calls)
    seen_call_spans = {
        (item.source_path, item.span.start_line, item.span.start_column,
         item.span.end_line, item.span.end_column)
        for item in call_records
    }
    # The call-graph primitive intentionally omits some nested call nodes.
    # Add only calls whose exact Name reference binds to one unique local
    # function declaration; this preserves conservative resolution.
    for path, tree in sorted(trees.items()):
        symbol_result = symbols[path]
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            span = _span(node)
            func_span = _span(node.func)
            if span is None or func_span is None:
                continue
            key = (path, *span)
            if key in seen_call_spans:
                continue
            reference = next((
                item for item in symbol_result.references
                if (
                    item.span.start_line, item.span.start_column,
                    item.span.end_line, item.span.end_column,
                ) == func_span
            ), None)
            target_symbol = next((
                item for item in symbol_result.symbols
                if reference is not None
                and item.symbol_id == reference.symbol_id
                and item.kind == "function"
                and len(item.declarations) == 1
            ), None)
            if target_symbol is None:
                continue
            call_records.append(SimpleNamespace(
                source_path=path,
                caller_symbol_id=None,
                target_path=path,
                target_symbol_id=target_symbol.symbol_id,
                callee_name=node.func.id,
                resolution="direct",
                span=SimpleNamespace(
                    start_line=span[0], start_column=span[1],
                    end_line=span[2], end_column=span[3],
                ),
            ))
            seen_call_spans.add(key)

    for call_record in call_records:
        caller_tree = trees.get(call_record.source_path)
        if caller_tree is None:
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

        target_path = call_record.target_path
        target_symbol_id = call_record.target_symbol_id
        resolution = call_record.resolution
        # Recover a same-file call only through the symbol resolver's exact
        # reference binding and a unique function declaration; never guess by name.
        if (
            resolution not in {"resolved", "cross-file-direct", "direct"}
            or not target_path or not target_symbol_id
        ):
            if isinstance(call_node.func, ast.Name):
                func_span = _span(call_node.func)
                symbol_result = symbols.get(call_record.source_path)
                reference = next((
                    item for item in symbol_result.references
                    if func_span is not None and (
                        item.span.start_line, item.span.start_column,
                        item.span.end_line, item.span.end_column,
                    ) == func_span
                ), None) if symbol_result is not None else None
                local_symbol = next((
                    item for item in symbol_result.symbols
                    if reference is not None
                    and item.symbol_id == reference.symbol_id
                    and item.kind == "function"
                    and len(item.declarations) == 1
                ), None) if symbol_result is not None else None
                if local_symbol is not None:
                    target_path = call_record.source_path
                    target_symbol_id = local_symbol.symbol_id
                    resolution = "direct"
            if resolution not in {"resolved", "cross-file-direct", "direct"} or not target_path or not target_symbol_id:
                diagnostics.append({
                    "code": "call_boundary_unresolved",
                    "path": call_record.source_path,
                    "line": call_record.span.start_line,
                    "resolution": call_record.resolution,
                    "message": "Call boundary omitted because its local target is not uniquely resolved.",
                })
                continue

        target_tree = trees.get(target_path)
        if target_tree is None:
            continue
        target_symbol = next((
            item for item in symbols[target_path].symbols
            if item.symbol_id == target_symbol_id
        ), None)
        if target_symbol is None or target_symbol.kind != "function" or len(target_symbol.declarations) != 1:
            diagnostics.append({
                "code": "resolved_target_not_function",
                "path": call_record.source_path,
                "line": call_record.span.start_line,
                "message": "Resolved call target is not a uniquely declared supported function.",
            })
            continue
        target_function = functions.get((
            target_path, str(target_symbol.declarations[0].start_line)
        ))
        if target_function is None:
            continue

        parameters = _function_parameters(target_function)
        parameter_by_name = {
            name for name, kind in parameters
            if kind in {"positional_or_keyword", "keyword_only"}
        }
        mapped: list[tuple[ast.AST, str]] = []
        for index, argument in enumerate(call_node.args):
            if isinstance(argument, ast.Starred):
                diagnostics.append({
                    "code": "starred_argument_not_mapped",
                    "path": call_record.source_path,
                    "line": int(argument.lineno),
                    "message": "Starred positional argument is not mapped to a formal parameter.",
                })
                continue
            if index < len(parameters):
                mapped.append((argument, parameters[index][0]))
            else:
                diagnostics.append({
                    "code": (
                        "variadic_positional_argument_not_mapped"
                        if target_function.args.vararg is not None
                        else "argument_arity_unmatched"
                    ),
                    "path": call_record.source_path,
                    "line": int(argument.lineno),
                    "message": "Positional argument has no matching declared parameter.",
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
                mapped.append((keyword.value, keyword.arg))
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
                    _identifier("ev_", target_path, param_span, "formal"),
                    target_path, *param_span, f"parameter {parameter_name}",
                ),
            )
            transfer_id = _identifier(
                "df_", call_record.source_path, call_record.span.start_line,
                call_record.span.start_column, target_path,
                parameter_name, actual_span,
            )
            transfers[transfer_id] = DataflowTransfer(
                transfer_id, "argument_to_parameter", call_record.source_path,
                target_path,
                f"argument@{call_record.source_path}:{actual_span[0]}:{actual_span[1]}",
                f"parameter@{target_path}:{parameter_name}",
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
            return_text = ast.get_source_segment(py_sources[target_path], returned.value) or ast.dump(returned.value, include_attributes=False)
            call_text = (
                ast.get_source_segment(py_sources[call_record.source_path], call_node)
                or ast.dump(call_node, include_attributes=False)
            )
            evidence = (
                TransferEvidence(
                    _identifier("ev_", target_path, return_span, "return"),
                    target_path, *return_span, return_text,
                ),
                TransferEvidence(
                    _identifier("ev_", call_record.source_path, call_span, "callsite"),
                    call_record.source_path, *call_span, call_text,
                ),
            )
            transfer_id = _identifier(
                "df_return_", target_path, return_span,
                call_record.source_path, call_span, result_label,
            )
            transfers[transfer_id] = DataflowTransfer(
                transfer_id, "return_to_callsite", target_path,
                call_record.source_path,
                f"return@{target_path}:{return_span[0]}:{return_span[1]}",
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
