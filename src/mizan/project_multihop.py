"""Conservative bounded multi-hop Python call/data-flow tracing.

This analyzer follows explicit, uniquely resolved module imports and direct calls.
It does not execute project code or claim runtime reachability/exploitability.
"""
from __future__ import annotations

import ast
import hashlib
from collections import deque
from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True, slots=True)
class MultiHopResult:
    status: str
    candidates: tuple[dict, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False

    def to_dict(self) -> dict:
        return {
            "schema": "mizan.project-multihop-analysis.v1",
            "status": self.status,
            "execution_performed": False,
            "runtime_reachability": "not_assessed",
            "exploitability": "not_assessed",
            "candidates": list(self.candidates),
            "diagnostics": list(self.diagnostics),
        }


def _module(path: str) -> str | None:
    path = path.replace("\\", "/")
    if not path.endswith(".py") or path.startswith("/"):
        return None
    parts = path[:-3].split("/")
    if not parts or any(p in {"", ".", ".."} for p in parts):
        return None
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) or None


def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([node.id, *reversed(parts)])


def _source(node: ast.AST) -> str | None:
    if not isinstance(node, ast.Call):
        return None
    name = _dotted(node.func) or ""
    if name in {"input", "builtins.input"}:
        return "input"
    if name in {"request.args.get", "request.form.get", "request.values.get",
                "request.json.get", "request.get_json"}:
        return "request"
    return None


def _sink(node: ast.Call):
    name = _dotted(node.func) or ""
    if name in {"eval", "exec", "builtins.eval", "builtins.exec"} and node.args:
        return "dynamic_evaluation", node.args[0]
    if name in {"os.system", "os.popen"} and node.args:
        return "process_execution", node.args[0]
    if name in {"subprocess.run", "subprocess.call", "subprocess.Popen",
                "subprocess.check_call", "subprocess.check_output"} and node.args:
        return "process_execution", node.args[0]
    if name.endswith((".execute", ".executemany")) and node.args:
        return "sql_execution", node.args[0]
    return None


def _calls(node: ast.AST):
    class Visitor(ast.NodeVisitor):
        def __init__(self):
            self.items = []
        def visit_Call(self, item):
            self.items.append(item)
            self.generic_visit(item)
        def visit_FunctionDef(self, item):
            return
        def visit_AsyncFunctionDef(self, item):
            return
        def visit_ClassDef(self, item):
            return
        def visit_Lambda(self, item):
            return
        def visit_If(self, item):
            return
        def visit_For(self, item):
            return
        def visit_AsyncFor(self, item):
            return
        def visit_While(self, item):
            return
        def visit_Try(self, item):
            return
        def visit_With(self, item):
            return
        def visit_AsyncWith(self, item):
            return
        def visit_Match(self, item):
            return
    visitor = Visitor()
    visitor.visit(node)
    return visitor.items


def _function_body(tree: ast.Module):
    result = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name not in result:
                result[node.name] = node
            else:
                result[node.name] = None
    return result


def _imports(tree: ast.Module):
    from_names, modules = {}, {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                local = item.asname or item.name.split(".")[0]
                modules[local] = item.name if item.asname else item.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for item in node.names:
                if item.name != "*":
                    from_names[item.asname or item.name] = (node.module, item.name)
    return from_names, modules


def _target(call: ast.Call, imports):
    from_names, modules = imports
    if isinstance(call.func, ast.Name):
        return from_names.get(call.func.id)
    dotted = _dotted(call.func)
    if not dotted:
        return None
    root, dot, suffix = dotted.partition(".")
    if dot and root in modules and suffix and "." not in suffix:
        return modules[root], suffix
    return None


def _bind(call: ast.Call, fn: ast.FunctionDef | ast.AsyncFunctionDef):
    if any(isinstance(a, ast.Starred) for a in call.args):
        return None
    if any(k.arg is None for k in call.keywords):
        return None
    positional = list(fn.args.posonlyargs) + list(fn.args.args)
    kwonly = list(fn.args.kwonlyargs)
    if len(call.args) > len(positional) and fn.args.vararg is None:
        return None
    bound = {p.arg: a for p, a in zip(positional, call.args)}
    posonly = {p.arg for p in fn.args.posonlyargs}
    allowed = {p.arg for p in positional[len(fn.args.posonlyargs):] + kwonly}
    for item in call.keywords:
        if item.arg in posonly or item.arg not in allowed or item.arg in bound:
            if fn.args.kwarg is None or item.arg in posonly or item.arg in bound:
                return None
            continue
        bound[item.arg] = item.value
    return bound


def _tainted_names(fn, parameter):
    tainted = {parameter}
    changed = True
    while changed:
        changed = False
        for statement in fn.body:
            value = getattr(statement, "value", None)
            if isinstance(value, ast.Name) and value.id in tainted:
                targets = statement.targets if isinstance(statement, ast.Assign) else (
                    [statement.target] if isinstance(statement, ast.AnnAssign) else []
                )
                for target in targets:
                    if isinstance(target, ast.Name) and target.id not in tainted:
                        tainted.add(target.id)
                        changed = True
    return tainted


def analyze_project_multihop(
    sources: Mapping[str, str], *, max_files: int = 500,
    max_depth: int = 8, max_nodes: int = 2000, max_candidates: int = 500,
) -> MultiHopResult:
    """Trace tainted arguments over bounded, explicit inter-module call chains."""
    limits = (max_files, max_depth, max_nodes, max_candidates)
    if (not isinstance(sources, Mapping) or not sources or
        any(isinstance(v, bool) or not isinstance(v, int) or v < 1 for v in limits)):
        return MultiHopResult("failed", (), ({"code": "invalid_input_or_limit"},))
    if len(sources) > max_files:
        return MultiHopResult("failed", (), ({"code": "file_limit_exceeded", "limit": max_files},))
    parsed, diagnostics, modules = {}, [], {}
    for path, text in sorted(sources.items()):
        if not isinstance(path, str) or not isinstance(text, str):
            diagnostics.append({"code": "invalid_source_entry"})
            continue
        try:
            tree = ast.parse(text, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append({"code": "python_syntax_error", "path": path,
                                "line": exc.lineno or 1})
            continue
        mod = _module(path)
        if mod:
            modules.setdefault(mod, []).append(path)
        parsed[path] = (text, tree, _function_body(tree), _imports(tree))
    queue = deque()
    # Seed only explicit source expressions passed into a uniquely imported function.
    for caller_path, (caller_text, tree, _, imports) in parsed.items():
        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                body = statement.body
                scope = statement.name
            else:
                body, scope = [statement], "<module>"
            unsupported = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                           ast.With, ast.AsyncWith, ast.Match)
            for st in body:
                if isinstance(st, unsupported):
                    diagnostics.append({"code": "control_flow_not_analyzed",
                                        "path": caller_path,
                                        "line": int(getattr(st, "lineno", 1)),
                                        "scope": scope})
                for call in _calls(st):
                    target = _target(call, imports)
                    if not target:
                        continue
                    bound_source = [(name, _source(arg)) for name, arg in _synthetic_bind(call).items()]
                    mod, symbol = target
                    target_paths = modules.get(mod, [])
                    if len(target_paths) != 1 or len(bound_source) == 0:
                        continue
                    callee_path = target_paths[0]
                    callee = parsed[callee_path][2].get(symbol)
                    if callee is None:
                        continue
                    bound = _bind(call, callee)
                    if bound is None:
                        diagnostics.append({"code": "call_argument_binding_not_resolved",
                                            "path": caller_path, "line": call.lineno})
                        continue
                    for parameter, argument in bound.items():
                        family = _source(argument)
                        if family:
                            queue.append((callee_path, symbol, parameter,
                                {"path": caller_path, "family": family,
                                 "line": argument.lineno, "expression": ast.unparse(argument)},
                                [{"path": caller_path, "line": call.lineno,
                                  "callee": symbol, "parameter": parameter}],
                                frozenset({(callee_path, symbol, parameter)})))
    candidates, visited = [], set()
    nodes = 0
    unsupported = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                   ast.With, ast.AsyncWith, ast.Match)
    while queue:
        path, name, parameter, source, chain, seen = queue.popleft()
        state = (path, name, parameter, tuple((x["path"], x["line"], x["callee"]) for x in chain))
        if state in visited:
            continue
        visited.add(state)
        nodes += 1
        if nodes > max_nodes:
            diagnostics.append({"code": "node_limit_reached", "limit": max_nodes})
            break
        fn = parsed[path][2].get(name)
        if fn is None:
            continue
        for statement in fn.body:
            if isinstance(statement, unsupported):
                diagnostics.append({"code": "control_flow_not_analyzed",
                                    "path": path,
                                    "line": int(getattr(statement, "lineno", 1)),
                                    "function": name})
        tainted = _tainted_names(fn, parameter)
        calls = []
        for statement in fn.body:
            calls.extend(_calls(statement))
        for call in calls:
            sink = _sink(call)
            if sink:
                kind, arg = sink
                if isinstance(arg, ast.Name) and arg.id in tainted:
                    candidates.append({
                        "candidate_id": "mh" + hashlib.sha256(
                            f"{source['path']}:{source['line']}:{path}:{call.lineno}:{parameter}".encode()
                        ).hexdigest()[:16],
                        "source": source,
                        "path": chain + [{"path": path, "line": call.lineno,
                                          "sink": kind, "expression": ast.unparse(call)}],
                        "sink": {"path": path, "line": call.lineno, "kind": kind},
                        "status": "static_multihop_dataflow_candidate",
                        "runtime_reachability": "not_assessed",
                        "exploitability": "not_assessed",
                    })
                continue
            target = _target(call, parsed[path][3])
            if not target:
                continue
            mod, symbol = target
            paths = modules.get(mod, [])
            if len(paths) != 1:
                diagnostics.append({"code": "unresolved_or_ambiguous_import_module",
                                    "path": path, "line": call.lineno, "module": mod})
                continue
            next_path = paths[0]
            next_fn = parsed[next_path][2].get(symbol)
            if next_fn is None:
                diagnostics.append({"code": "unresolved_or_ambiguous_imported_symbol",
                                    "path": path, "line": call.lineno, "symbol": symbol})
                continue
            bound = _bind(call, next_fn)
            if bound is None:
                diagnostics.append({"code": "call_argument_binding_not_resolved",
                                    "path": path, "line": call.lineno})
                continue
            for next_parameter, argument in bound.items():
                if not isinstance(argument, ast.Name) or argument.id not in tainted:
                    continue
                next_state = (next_path, symbol, next_parameter)
                if next_state in seen:
                    diagnostics.append({"code": "call_cycle_detected", "path": next_path,
                                        "function": symbol, "line": call.lineno})
                    continue
                if len(chain) >= max_depth:
                    diagnostics.append({"code": "depth_limit_reached", "limit": max_depth,
                                        "path": path, "line": call.lineno})
                    continue
                queue.append((next_path, symbol, next_parameter, source,
                    chain + [{"path": path, "line": call.lineno, "callee": symbol,
                              "parameter": next_parameter}],
                    seen | {next_state}))
            if len(candidates) > max_candidates:
                candidates.pop()
                diagnostics.append({"code": "candidate_limit_reached", "limit": max_candidates})
                break
        if len(candidates) > max_candidates:
            break
    status = "partial" if diagnostics else "complete"
    return MultiHopResult(status, tuple(candidates), tuple(diagnostics))


def _synthetic_bind(call: ast.Call):
    # Used only to avoid treating a call without explicit arguments as a source seed.
    return {str(i): arg for i, arg in enumerate(call.args)} | {
        item.arg: item.value for item in call.keywords if item.arg is not None
    }
