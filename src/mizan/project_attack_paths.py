"""Conservative, bounded multi-hop cross-module Python attack-path analysis.

The analyzer follows uniquely resolved imported calls and explicit
argument-to-parameter bindings through straight-line function bodies. It does
not execute imports, resolve dynamic dispatch, or claim runtime reachability.
"""
from __future__ import annotations

import ast
import hashlib
import math
import time
from dataclasses import dataclass
from typing import Callable, Mapping

from .taint import is_input_source, is_request_source


@dataclass(frozen=True, slots=True)
class ProjectAttackPathResult:
    status: str
    candidates: tuple[dict, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False

    def to_dict(self) -> dict:
        return {
            "schema": "mizan.project-attack-path-analysis.v1",
            "status": self.status,
            "execution_performed": False,
            "runtime_reachability": "not_assessed",
            "exploitability": "not_assessed",
            "candidates": list(self.candidates),
            "diagnostics": list(self.diagnostics),
            "limitations": [
                "python_ast_only",
                "direct_calls_only",
                "bounded_multi_hop_call_tracing",
                "bounded_interprocedural_return_flow",
                "bounded_nested_call_return_flow",
                "control_flow_joins_not_modelled",
                "unique_function_name_resolution_only",
                "straight_line_callee_body_only",
                "no_dynamic_dispatch_or_import_execution",
                "no_runtime_validation",
                "sanitizers_not_modelled",
            ],
        }


def _source_family(node: ast.AST) -> str | None:
    if is_input_source(node):
        return "input"
    if is_request_source(node):
        return "request"
    return None


def _sink(call: ast.Call) -> tuple[str, ast.AST] | None:
    fn = call.func
    if isinstance(fn, ast.Attribute):
        receiver = ast.unparse(fn.value)
        if fn.attr in {"execute", "executemany"} and call.args:
            return "sql_execution", call.args[0]
        if receiver == "subprocess" and fn.attr in {
            "run", "call", "Popen", "check_call", "check_output"
        } and call.args:
            return "process_execution", call.args[0]
        if receiver == "os" and fn.attr in {"system", "popen"} and call.args:
            return "process_execution", call.args[0]
    if isinstance(fn, ast.Name) and fn.id in {"eval", "exec"} and call.args:
        return "dynamic_evaluation", call.args[0]
    return None


def _scope_statements(tree: ast.Module):
    """Yield module and function bodies without mixing lexical scopes."""
    yield "<module>", tree.body, set()

    class LocalBindings(ast.NodeVisitor):
        def __init__(self, arguments):
            self.names = {arg.arg for arg in arguments}
            self.global_names = set()
            self.nonlocal_names = set()

        def visit_Global(self, node):
            self.global_names.update(node.names)

        def visit_Nonlocal(self, node):
            self.nonlocal_names.update(node.names)

        def visit_Name(self, node):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                self.names.add(node.id)

        def visit_Import(self, node):
            for alias in node.names:
                self.names.add(alias.asname or alias.name.split(".")[0])

        def visit_ImportFrom(self, node):
            for alias in node.names:
                if alias.name != "*":
                    self.names.add(alias.asname or alias.name)

        def visit_FunctionDef(self, node):
            self.names.add(node.name)

        def visit_AsyncFunctionDef(self, node):
            self.names.add(node.name)

        def visit_ClassDef(self, node):
            self.names.add(node.name)

        def visit_Lambda(self, node):
            return

        def _visit_comprehension(self, node, values):
            # Comprehension targets live in their own implicit scope.
            for generator in node.generators:
                self.visit(generator.iter)
                for condition in generator.ifs:
                    self.visit(condition)
            for value in values:
                self.visit(value)

        def visit_ListComp(self, node):
            self._visit_comprehension(node, [node.elt])

        def visit_SetComp(self, node):
            self._visit_comprehension(node, [node.elt])

        def visit_GeneratorExp(self, node):
            self._visit_comprehension(node, [node.elt])

        def visit_DictComp(self, node):
            self._visit_comprehension(node, [node.key, node.value])

    class Collector(ast.NodeVisitor):
        def __init__(self):
            self.items = []

        def _add_function(self, node):
            args = (list(node.args.posonlyargs) + list(node.args.args)
                    + list(node.args.kwonlyargs))
            if node.args.vararg:
                args.append(node.args.vararg)
            if node.args.kwarg:
                args.append(node.args.kwarg)
            bindings = LocalBindings(args)
            for statement in node.body:
                bindings.visit(statement)
            # A global declaration may resolve the module import; a nonlocal
            # declaration resolves an enclosing function binding, not the module.
            bindings.names.difference_update(bindings.global_names)
            bindings.names.update(bindings.nonlocal_names)
            self.items.append((node.name, node.body, bindings.names))
            self.generic_visit(node)

        def visit_FunctionDef(self, node):
            self._add_function(node)

        def visit_AsyncFunctionDef(self, node):
            self._add_function(node)

    collector = Collector()
    collector.visit(tree)
    yield from collector.items


def _calls_in_statement(statement: ast.stmt):
    class Calls(ast.NodeVisitor):
        def __init__(self):
            self.items = []

        def visit_Call(self, node):
            self.items.append(node)
            self.generic_visit(node)

        def visit_Lambda(self, node):
            return

        def visit_FunctionDef(self, node):
            return

        def visit_AsyncFunctionDef(self, node):
            return

        def visit_ClassDef(self, node):
            return

    visitor = Calls()
    visitor.visit(statement)
    return visitor.items


def _module_name(path: str) -> str | None:
    """Convert a repository-relative Python path to its importable module name."""
    normalized = path.replace(chr(92), "/")
    if not normalized.endswith(".py") or normalized.startswith("/"):
        return None
    parts = normalized[:-3].split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return None
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) if parts else None


def _dotted_name(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def _import_bindings(tree: ast.Module, path: str):
    """Return line-aware module-scope imports; nested imports remain unresolved."""
    module_aliases: dict[str, list[tuple[int, str]]] = {}
    from_aliases: dict[str, list[tuple[int, str, str]]] = {}
    shadowed: dict[str, list[int]] = {}
    diagnostics = []
    top_level_import_ids = {
        id(node) for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))
    }
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)) and id(node) not in top_level_import_ids:
            diagnostics.append({
                "code": "scoped_import_not_resolved",
                "path": path,
                "line": int(getattr(node, "lineno", 1)),
            })
    for node in tree.body:
        line = int(getattr(node, "lineno", 1))
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imported_module = alias.name if alias.asname else alias.name.split(".")[0]
                module_aliases.setdefault(local, []).append((line, imported_module))
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                diagnostics.append({
                    "code": "relative_import_not_resolved",
                    "path": path,
                    "line": line,
                    "module": node.module,
                    "level": node.level,
                })
                continue
            if not node.module:
                continue
            for alias in node.names:
                if alias.name == "*":
                    diagnostics.append({
                        "code": "star_import_not_resolved",
                        "path": path,
                        "line": line,
                    })
                    continue
                local = alias.asname or alias.name
                from_aliases.setdefault(local, []).append((line, node.module, alias.name))
        else:
            names = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    names.extend(item.id for item in ast.walk(target) if isinstance(item, ast.Name))
            elif isinstance(node, ast.Delete):
                names.extend(item.id for item in ast.walk(node) if isinstance(item, ast.Name))
            for name in names:
                shadowed.setdefault(name, []).append(line)
    return module_aliases, from_aliases, shadowed, diagnostics


def _scope_shadowed(statements: list[ast.stmt]) -> dict[str, list[int]]:
    """Collect direct lexical-scope rebinding that can invalidate an imported name."""
    result: dict[str, list[int]] = {}
    for statement in statements:
        line = int(getattr(statement, "lineno", 1))
        names = []
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(statement.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                names.extend(item.id for item in ast.walk(target) if isinstance(item, ast.Name))
        elif isinstance(statement, ast.Delete):
            names.extend(item.id for item in ast.walk(statement) if isinstance(item, ast.Name))
        for name in names:
            result.setdefault(name, []).append(line)
    return result


def _latest_import(
    bindings, line: int, shadowed: list[int] | None = None,
    control_flow_lines: list[int] | None = None,
):
    eligible = [item for item in bindings if item[0] <= line]
    if not eligible:
        return None
    selected = max(eligible, key=lambda item: item[0])
    if shadowed and any(selected[0] < shadow_line <= line for shadow_line in shadowed):
        return None
    if control_flow_lines and any(selected[0] < flow_line <= line for flow_line in control_flow_lines):
        return None
    return selected


def _resolve_call_target(
    func: ast.AST,
    module_aliases: dict[str, list[tuple[int, str]]],
    from_aliases: dict[str, list[tuple[int, str, str]]],
    line: int,
    shadowed: dict[str, list[int]],
    control_flow_lines: list[int],
    local_names: set[str] | None = None,
):
    """Resolve a call only through a preceding, unshadowed explicit import."""
    local_names = local_names or set()
    if isinstance(func, ast.Name):
        if func.id in local_names:
            return None
        selected = _latest_import(
            from_aliases.get(func.id, []), line, shadowed.get(func.id),
            control_flow_lines
        )
        return (selected[1], selected[2]) if selected else None
    dotted = _dotted_name(func)
    if not dotted:
        return None
    root_name = dotted.split(".", 1)[0]
    if root_name in local_names:
        return None
    for alias in sorted(module_aliases, key=len, reverse=True):
        prefix = alias + "."
        if not dotted.startswith(prefix):
            continue
        selected = _latest_import(
            module_aliases[alias], line, shadowed.get(alias), control_flow_lines
        )
        if selected is None:
            return None
        module = selected[1]
        suffix = dotted[len(prefix):].split(".")
        if len(suffix) == 1:
            return module, suffix[0]
        return ".".join([module, *suffix[:-1]]), suffix[-1]
    return None

def _bind_call_arguments(
    call: ast.Call, function: ast.FunctionDef | ast.AsyncFunctionDef
) -> dict[str, ast.AST] | None:
    """Bind explicit positional/keyword arguments; reject uncertain star calls."""
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return None
    if any(keyword.arg is None for keyword in call.keywords):
        return None
    positional = list(function.args.posonlyargs) + list(function.args.args)
    keyword_only = list(function.args.kwonlyargs)
    if len(call.args) > len(positional) and function.args.vararg is None:
        return None
    bound: dict[str, ast.AST] = {}
    for index, argument in enumerate(call.args[:len(positional)]):
        bound[positional[index].arg] = argument
    positional_only_names = {arg.arg for arg in function.args.posonlyargs}
    keyword_names = {
        arg.arg for arg in positional[len(function.args.posonlyargs):] + keyword_only
    }
    for keyword in call.keywords:
        if keyword.arg in positional_only_names:
            return None
        if keyword.arg in keyword_names:
            if keyword.arg in bound:
                return None
            bound[keyword.arg] = keyword.value
        elif function.args.kwarg is None:
            return None
    return bound


def _callee_sinks(function: ast.FunctionDef | ast.AsyncFunctionDef):
    """Return (parameter names, sink, parameter) for straight-line sinks."""
    positional = list(function.args.posonlyargs) + list(function.args.args)
    parameters = [arg.arg for arg in positional] + [arg.arg for arg in function.args.kwonlyargs]
    env = {name: name for name in parameters}
    findings = []
    skipped_control_flow = []
    unsupported = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                   ast.With, ast.AsyncWith, ast.Match, ast.TryStar)
    for statement in function.body:
        if isinstance(statement, unsupported):
            # Do not inspect nested control flow or infer through its joins.
            skipped_control_flow.append(int(getattr(statement, 'lineno', 1)))
            continue
        for call in _calls_in_statement(statement):
            sink = _sink(call)
            if sink is None:
                continue
            kind, argument = sink
            if isinstance(argument, ast.Name) and argument.id in env:
                findings.append((kind, env[argument.id], call))
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            value = statement.value
            origin = value.id if isinstance(value, ast.Name) else None
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    if origin in env:
                        env[target.id] = env[origin]
                    else:
                        env.pop(target.id, None)
    return parameters, findings, skipped_control_flow


def _direct_return_parameter(function: ast.FunctionDef | ast.AsyncFunctionDef):
    """Resolve straight-line returns that alias one explicit parameter.

    Branches, loops, try blocks, computed expressions, and mixed return
    parameters are deliberately unresolved; no control-flow join is inferred.
    """
    parameter_names = {
        arg.arg for arg in (
            list(function.args.posonlyargs) + list(function.args.args)
            + list(function.args.kwonlyargs)
        )
    }
    unsupported = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                   ast.With, ast.AsyncWith, ast.Match, ast.TryStar)
    nested_returns = []
    for statement in function.body:
        if isinstance(statement, unsupported):
            nested_returns.extend(
                node for node in ast.walk(statement) if isinstance(node, ast.Return)
            )
    if nested_returns:
        return None, "control_flow_return_not_resolved", nested_returns

    aliases = {name: name for name in parameter_names}
    returned_parameters = []
    return_nodes = []
    for statement in function.body:
        if isinstance(statement, ast.Return):
            return_nodes.append(statement)
            if not isinstance(statement.value, ast.Name) or statement.value.id not in aliases:
                return None, "non_parameter_return_not_resolved", return_nodes
            returned_parameters.append(aliases[statement.value.id])
            continue
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            value = statement.value
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    if isinstance(value, ast.Name) and value.id in aliases:
                        aliases[target.id] = aliases[value.id]
                    else:
                        aliases.pop(target.id, None)
        elif isinstance(statement, ast.AugAssign):
            # In-place updates change the value; the prior alias is no longer
            # a sound representation of the returned object/value.
            if isinstance(statement.target, ast.Name):
                aliases.pop(statement.target.id, None)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    aliases.pop(target.id, None)
    if not return_nodes:
        return None, None, []
    if len(set(returned_parameters)) != 1:
        return None, "ambiguous_return_parameters", return_nodes
    return returned_parameters[0], None, return_nodes


def analyze_project_attack_paths(
    sources: Mapping[str, str], *,
    max_files: int = 500,
    max_candidates: int = 1000,
    max_call_depth: int = 8,
    max_nodes: int = 10000,
    max_paths: int = 1000,
    max_source_bytes: int = 10_000_000,
    max_analysis_seconds: float = 30.0,
    cancel_check: Callable[[], bool] | None = None,
) -> ProjectAttackPathResult:
    """Analyze imported-call dataflow under explicit, fail-closed work budgets."""
    diagnostics: list[dict] = []
    if not isinstance(sources, Mapping) or not sources:
        return ProjectAttackPathResult("failed", (), ({
            "code": "empty_project_sources",
            "message": "Provide a non-empty mapping of relative paths to source text.",
        },))
    integer_limits = (
        max_files, max_candidates, max_call_depth, max_nodes, max_paths,
        max_source_bytes,
    )
    if any(
        isinstance(limit, bool) or not isinstance(limit, int) or limit < 1
        for limit in integer_limits
    ) or (
        isinstance(max_analysis_seconds, bool)
        or not isinstance(max_analysis_seconds, (int, float))
        or not math.isfinite(max_analysis_seconds)
        or max_analysis_seconds <= 0
    ) or (cancel_check is not None and not callable(cancel_check)):
        return ProjectAttackPathResult("failed", (), ({
            "code": "invalid_analysis_limit",
            "message": "All integer budgets and max_analysis_seconds must be positive; cancel_check must be callable.",
        },))
    if len(sources) > max_files:
        return ProjectAttackPathResult("failed", (), ({
            "code": "file_limit_exceeded", "limit": max_files,
        },))
    source_bytes = sum(
        len(text.encode("utf-8", errors="surrogatepass"))
        for text in sources.values()
        if isinstance(text, str)
    )
    if source_bytes > max_source_bytes:
        return ProjectAttackPathResult("failed", (), ({
            "code": "source_byte_budget_reached",
            "limit": max_source_bytes,
            "observed": source_bytes,
        },))
    analysis_started = time.monotonic()
    parsed = {}
    functions: dict[str, list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]] = {}
    for path, text in sorted(sources.items()):
        if not isinstance(path, str) or not isinstance(text, str):
            diagnostics.append({"code": "invalid_source_entry"})
            continue
        try:
            tree = ast.parse(text, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append({
                "code": "python_syntax_error", "path": path,
                "line": int(exc.lineno or 1), "message": exc.msg,
            })
            continue
        parsed[path] = (text, tree)
        # Only definitions that are direct children of the module body are
        # unconditional module-scope exports. A generic AST walk also reaches
        # definitions nested in module-level control flow (if/try/loops), which
        # are conditional and must not be treated as certain import targets.
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.setdefault(node.name, []).append((path, node))

        class ConditionalModuleDefinitions(ast.NodeVisitor):
            def __init__(self):
                self.items = []

            def visit_FunctionDef(self, node):
                self.items.append(node)
                # Do not classify definitions nested inside a function body.
                return

            def visit_AsyncFunctionDef(self, node):
                self.items.append(node)
                return

            def visit_ClassDef(self, node):
                # Class methods are not module-level function exports.
                return

        module_control_flow = (ast.If, ast.For, ast.AsyncFor, ast.While,
                               ast.Try, ast.With, ast.AsyncWith, ast.Match)
        for statement in tree.body:
            if isinstance(statement, module_control_flow):
                visitor = ConditionalModuleDefinitions()
                visitor.visit(statement)
                for definition in visitor.items:
                    diagnostics.append({
                        "code": "conditional_module_function_not_exported",
                        "path": path,
                        "line": int(getattr(definition, "lineno", 1)),
                        "name": definition.name,
                    })

    module_paths: dict[str, list[str]] = {}
    for path in parsed:
        module = _module_name(path)
        if module:
            module_paths.setdefault(module, []).append(path)

    known_module_roots = {name.split(".", 1)[0] for name in module_paths}

    work_nodes = 0
    expanded_paths = 0
    stop_analysis = False

    def budget_checkpoint(path, line, *, count_path=False):
        nonlocal work_nodes, expanded_paths, stop_analysis
        if stop_analysis:
            return False
        if cancel_check is not None:
            try:
                if cancel_check():
                    diagnostics.append({
                        "code": "analysis_cancelled",
                        "path": path,
                        "line": line,
                    })
                    stop_analysis = True
                    return False
            except Exception:
                diagnostics.append({
                    "code": "cancellation_check_failed",
                    "path": path,
                    "line": line,
                })
                stop_analysis = True
                return False
        if time.monotonic() - analysis_started > max_analysis_seconds:
            diagnostics.append({
                "code": "analysis_timeout",
                "path": path,
                "line": line,
                "limit_seconds": max_analysis_seconds,
            })
            stop_analysis = True
            return False
        work_nodes += 1
        if work_nodes > max_nodes:
            diagnostics.append({
                "code": "max_nodes_reached",
                "path": path,
                "line": line,
                "limit": max_nodes,
            })
            stop_analysis = True
            return False
        if count_path:
            expanded_paths += 1
            if expanded_paths > max_paths:
                diagnostics.append({
                    "code": "max_paths_reached",
                    "path": path,
                    "line": line,
                    "limit": max_paths,
                })
                stop_analysis = True
                return False
        return True

    # D4-D: resolve only explicit, uniquely imported nested return calls.
    # The returned parameter name is expressed in the current function's scope.
    def resolve_return_parameter(path, function, tainted_parameters, stack=()):
        state = (path, function.name)
        if state in stack:
            diagnostics.append({
                "code": "return_flow_cycle_detected",
                "path": path,
                "line": int(getattr(function, "lineno", 1)),
                "callee": function.name,
            })
            return None, "return_flow_cycle_detected", [], []
        if len(stack) >= max_call_depth:
            diagnostics.append({
                "code": "max_depth_reached",
                "path": path,
                "line": int(getattr(function, "lineno", 1)),
                "limit": max_call_depth,
                "phase": "return_flow",
            })
            return None, "max_depth_reached", [], []
        if not budget_checkpoint(path, int(getattr(function, "lineno", 1)), count_path=True):
            return None, "return_flow_budget_exhausted", [], []

        unsupported_returns = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                               ast.With, ast.AsyncWith, ast.Match, ast.TryStar)
        for statement in function.body:
            if isinstance(statement, unsupported_returns):
                return_nodes = [node for node in ast.walk(statement) if isinstance(node, ast.Return)]
                if return_nodes:
                    diagnostics.append({
                        "code": "control_flow_return_not_resolved",
                        "path": path,
                        "line": int(getattr(statement, "lineno", 1)),
                        "callee": function.name,
                    })
                    return None, "control_flow_return_not_resolved", return_nodes, []

        # Preserve caller-scope parameter identities when descending into a
        # nested return call; top-level provenance tuples start at this function.
        aliases = {
            name: value if isinstance(value, str) else name
            for name, value in tainted_parameters.items()
        }
        returned = []
        return_nodes = []
        nested_steps = []
        module_aliases, from_aliases, shadowed, import_diagnostics = _import_bindings(
            parsed[path][1], path
        )
        diagnostics.extend(import_diagnostics)
        local_names = _scope_shadowed(function.body)
        local_name_set = set(local_names)
        local_name_set.update(
            arg.arg for arg in (
                list(function.args.posonlyargs) + list(function.args.args)
                + list(function.args.kwonlyargs)
            )
        )

        for statement in function.body:
            if stop_analysis:
                return None, "return_flow_budget_exhausted", return_nodes, nested_steps
            if not budget_checkpoint(path, int(getattr(statement, "lineno", 1))):
                return None, "return_flow_budget_exhausted", return_nodes, nested_steps
            if isinstance(statement, ast.Return):
                return_nodes.append(statement)
                value = statement.value
                if isinstance(value, ast.Name) and value.id in aliases:
                    returned.append(aliases[value.id])
                    continue
                if isinstance(value, ast.Call):
                    resolved = _resolve_call_target(
                        value.func, module_aliases, from_aliases, value.lineno,
                        shadowed, [], local_name_set,
                    )
                    if resolved is None:
                        diagnostics.append({
                            "code": "return_call_target_not_resolved",
                            "path": path,
                            "line": value.lineno,
                            "callee": function.name,
                        })
                        return None, "return_call_target_not_resolved", return_nodes, nested_steps
                    nested_module, nested_symbol = resolved
                    nested_paths = module_paths.get(nested_module, [])
                    if len(nested_paths) != 1:
                        diagnostics.append({
                            "code": "return_call_module_not_unique",
                            "path": path,
                            "line": value.lineno,
                            "module": nested_module,
                            "matches": len(nested_paths),
                        })
                        return None, "return_call_module_not_unique", return_nodes, nested_steps
                    nested_path = nested_paths[0]
                    nested_targets = [
                        node for candidate_path, node in functions.get(nested_symbol, [])
                        if candidate_path == nested_path
                    ]
                    if len(nested_targets) != 1:
                        diagnostics.append({
                            "code": "return_call_symbol_not_unique",
                            "path": path,
                            "line": value.lineno,
                            "module": nested_module,
                            "symbol": nested_symbol,
                            "definitions": len(nested_targets),
                        })
                        return None, "return_call_symbol_not_unique", return_nodes, nested_steps
                    nested_function = nested_targets[0]
                    bindings = _bind_call_arguments(value, nested_function)
                    if bindings is None:
                        diagnostics.append({
                            "code": "return_call_argument_binding_not_resolved",
                            "path": path,
                            "line": value.lineno,
                            "callee": nested_symbol,
                        })
                        return None, "return_call_argument_binding_not_resolved", return_nodes, nested_steps
                    nested_tainted = {}
                    for parameter, argument in bindings.items():
                        if isinstance(argument, ast.Name) and argument.id in aliases:
                            nested_tainted[parameter] = aliases[argument.id]
                    if not nested_tainted:
                        diagnostics.append({
                            "code": "return_call_has_no_proven_tainted_argument",
                            "path": path,
                            "line": value.lineno,
                            "callee": nested_symbol,
                        })
                        return None, "return_call_has_no_proven_tainted_argument", return_nodes, nested_steps
                    nested_parameter, nested_error, nested_returns, deeper_steps = resolve_return_parameter(
                        nested_path, nested_function, nested_tainted, stack + (state,)
                    )
                    if nested_error:
                        return None, nested_error, return_nodes + nested_returns, nested_steps + deeper_steps
                    returned.append(nested_parameter)
                    nested_steps.append({
                        "kind": "nested_return",
                        "caller_path": path,
                        "caller": function.name,
                        "call_line": value.lineno,
                        "callee_path": nested_path,
                        "callee": nested_symbol,
                        "return_parameter": nested_parameter,
                        "return_lines": [int(getattr(node, "lineno", 1)) for node in nested_returns],
                        "bindings": [
                            {
                                "parameter": parameter,
                                "argument": ast.get_source_segment(parsed[path][0], argument) or ast.unparse(argument),
                                "tainted": parameter in nested_tainted,
                            }
                            for parameter, argument in bindings.items()
                        ],
                        "resolution_status": "resolved",
                        "evidence_status": "static_nested_call_return",
                    })
                    nested_steps.extend(deeper_steps)
                    continue
                diagnostics.append({
                    "code": "non_parameter_return_not_resolved",
                    "path": path,
                    "line": int(getattr(statement, "lineno", 1)),
                    "callee": function.name,
                })
                return None, "non_parameter_return_not_resolved", return_nodes, nested_steps

            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                value = statement.value
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                origin = aliases.get(value.id) if isinstance(value, ast.Name) else None
                for target in targets:
                    if isinstance(target, ast.Name):
                        if origin is not None:
                            aliases[target.id] = origin
                        else:
                            aliases.pop(target.id, None)
            elif isinstance(statement, ast.AugAssign) and isinstance(statement.target, ast.Name):
                aliases.pop(statement.target.id, None)
            elif isinstance(statement, ast.Delete):
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        aliases.pop(target.id, None)

        if not return_nodes:
            return None, None, [], nested_steps
        if len(set(returned)) != 1:
            diagnostics.append({
                "code": "ambiguous_return_parameters",
                "path": path,
                "line": int(getattr(return_nodes[0], "lineno", 1)),
                "callee": function.name,
            })
            return None, "ambiguous_return_parameters", return_nodes, nested_steps
        return returned[0], None, return_nodes, nested_steps

    # D4-B: bounded interprocedural propagation. Each tainted parameter carries
    # the original source evidence; only explicit argument-to-parameter bindings
    # transfer that evidence to the next function.
    unsupported_flow = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try,
                        ast.With, ast.AsyncWith, ast.Match)

    def trace_callee(
        callee_path, callee, tainted_parameters, first_call,
        call_path, visited,
    ):
        state_key = (callee_path, callee.name, tuple(sorted(tainted_parameters)))
        if state_key in visited:
            diagnostics.append({
                "code": "interprocedural_cycle_detected",
                "path": callee_path,
                "line": int(getattr(callee, "lineno", 1)),
                "callee": callee.name,
            })
            return
        if len(call_path) > max_call_depth:
            diagnostics.append({
                "code": "max_depth_reached",
                "path": callee_path,
                "line": int(getattr(callee, "lineno", 1)),
                "limit": max_call_depth,
            })
            return
        if not budget_checkpoint(
            callee_path, int(getattr(callee, "lineno", 1)), count_path=True
        ):
            return
        visited = set(visited)
        visited.add(state_key)
        tainted_env = dict(tainted_parameters)
        callee_tree = parsed[callee_path][1]
        (callee_module_aliases, callee_from_aliases,
         callee_shadowed, import_diagnostics) = _import_bindings(
            callee_tree, callee_path
        )
        diagnostics.extend(import_diagnostics)
        local_names = {
            argument.arg
            for argument in (
                list(callee.args.posonlyargs) + list(callee.args.args)
                + list(callee.args.kwonlyargs)
            )
        }
        if callee.args.vararg:
            local_names.add(callee.args.vararg.arg)
        if callee.args.kwarg:
            local_names.add(callee.args.kwarg.arg)
        local_names.update(_scope_shadowed(callee.body))
        for statement in callee.body:
            if isinstance(statement, unsupported_flow):
                for nested_node in ast.walk(statement):
                    if (
                        isinstance(nested_node, ast.Name)
                        and isinstance(nested_node.ctx, (ast.Store, ast.Del))
                    ):
                        local_names.add(nested_node.id)
        for statement in callee.body:
            if not budget_checkpoint(
                callee_path, int(getattr(statement, "lineno", 1))
            ):
                return
            if isinstance(statement, unsupported_flow):
                line = int(getattr(statement, "lineno", 1))
                diagnostics.append({
                    "code": "callee_control_flow_not_analyzed",
                    "path": callee_path,
                    "line": line,
                    "callee": callee.name,
                })
                continue

            for nested_call in _calls_in_statement(statement):
                if not budget_checkpoint(callee_path, nested_call.lineno):
                    return
                sink = _sink(nested_call)
                if sink is not None:
                    sink_kind, sink_argument = sink
                    if isinstance(sink_argument, ast.Name):
                        origin = tainted_env.get(sink_argument.id)
                        if origin is not None:
                            family, source_path, source_text, source_node = origin
                            source_expression = (
                                ast.get_source_segment(source_text, source_node)
                                or ast.unparse(source_node)
                            )
                            path_fingerprint = "->".join(
                                f"{step['caller_path']}:{step['line']}:{step['callee_path']}:{step['callee']}"
                                for step in call_path
                            )
                            candidates.append({
                                "candidate_id": "apx" + hashlib.sha256(
                                    f"{path_fingerprint}:{callee_path}:{nested_call.lineno}:{sink_argument.id}".encode()
                                ).hexdigest()[:16],
                                "source": {
                                    "path": source_path,
                                    "family": family,
                                    "line": int(getattr(source_node, "lineno", 1)),
                                    "column": int(getattr(source_node, "col_offset", 0)),
                                    "expression": source_expression,
                                },
                                "call": first_call,
                                "call_path": list(call_path),
                                "sink": {
                                    "path": callee_path,
                                    "kind": sink_kind,
                                    "line": nested_call.lineno,
                                    "expression": (
                                        ast.get_source_segment(parsed[callee_path][0], nested_call)
                                        or ast.unparse(nested_call)
                                    ),
                                },
                                "parameter": sink_argument.id,
                                "trace_depth": len(call_path),
                                "status": "static_cross_module_dataflow_candidate",
                                "runtime_reachability": "not_assessed",
                                "exploitability": "not_assessed",
                            })

                resolved_nested = _resolve_call_target(
                    nested_call.func, callee_module_aliases, callee_from_aliases,
                    nested_call.lineno, callee_shadowed, [], local_names,
                )
                if resolved_nested is None:
                    continue
                nested_module, nested_symbol = resolved_nested
                nested_paths = module_paths.get(nested_module, [])
                if len(nested_paths) != 1:
                    if nested_paths:
                        diagnostics.append({
                            "code": "unresolved_or_ambiguous_import_module",
                            "path": callee_path,
                            "line": nested_call.lineno,
                            "module": nested_module,
                            "matches": len(nested_paths),
                        })
                    elif nested_module.split(".", 1)[0] in known_module_roots:
                        diagnostics.append({
                            "code": "internal_module_not_in_snapshot",
                            "path": callee_path,
                            "line": nested_call.lineno,
                            "module": nested_module,
                        })
                    continue
                nested_path = nested_paths[0]
                nested_targets = [
                    node for path, node in functions.get(nested_symbol, [])
                    if path == nested_path
                ]
                if len(nested_targets) != 1:
                    diagnostics.append({
                        "code": "unresolved_or_ambiguous_imported_symbol",
                        "path": callee_path,
                        "line": nested_call.lineno,
                        "module": nested_module,
                        "symbol": nested_symbol,
                        "definitions": len(nested_targets),
                    })
                    continue
                nested_callee = nested_targets[0]
                nested_bindings = _bind_call_arguments(nested_call, nested_callee)
                if nested_bindings is None:
                    diagnostics.append({
                        "code": "call_argument_binding_not_resolved",
                        "path": callee_path,
                        "line": nested_call.lineno,
                        "module": nested_module,
                        "symbol": nested_symbol,
                    })
                    continue
                next_tainted = {}
                for parameter_name, argument_node in nested_bindings.items():
                    if isinstance(argument_node, ast.Name):
                        origin = tainted_env.get(argument_node.id)
                        if origin is not None:
                            next_tainted[parameter_name] = origin
                if not next_tainted:
                    continue
                next_step = {
                    "caller_path": callee_path,
                    "caller": callee.name,
                    "line": nested_call.lineno,
                    "callee_path": nested_path,
                    "callee": nested_symbol,
                    "bindings": [
                        {
                            "parameter": parameter_name,
                            "argument": (
                                ast.get_source_segment(parsed[callee_path][0], argument_node)
                                or ast.unparse(argument_node)
                            ),
                            "tainted": parameter_name in next_tainted,
                        }
                        for parameter_name, argument_node in nested_bindings.items()
                    ],
                    "resolution_status": "resolved",
                }
                trace_callee(
                    nested_path, nested_callee, next_tainted, first_call,
                    call_path + [next_step], visited,
                )

            value = getattr(statement, "value", None)
            targets = statement.targets if isinstance(statement, ast.Assign) else (
                [statement.target] if isinstance(statement, ast.AnnAssign) else []
            )
            if value is not None:
                origin = tainted_env.get(value.id) if isinstance(value, ast.Name) else None
                for target in targets:
                    if isinstance(target, ast.Name):
                        if origin is not None:
                            tainted_env[target.id] = origin
                        else:
                            tainted_env.pop(target.id, None)
    candidates = []
    for caller_path, (caller_text, tree) in parsed.items():
        module_aliases, from_aliases, shadowed_import_names, import_diagnostics = _import_bindings(
            tree, caller_path
        )
        diagnostics.extend(import_diagnostics)
        for caller_scope, statements, function_local_names in _scope_statements(tree):
            scope_shadowed = dict(shadowed_import_names)
            for shadow_name, shadow_lines in _scope_shadowed(statements).items():
                scope_shadowed.setdefault(shadow_name, []).extend(shadow_lines)
            env: dict[str, tuple[str, ast.AST]] = {}
            return_lineage: dict[str, list[dict]] = {}
            control_flow_lines: list[int] = []
            for statement in statements:
                if stop_analysis:
                    break
                if not budget_checkpoint(
                    caller_path, int(getattr(statement, "lineno", 1))
                ):
                    break
                # Unsupported joins invalidate caller bindings conservatively.
                if isinstance(statement, (ast.If, ast.For, ast.AsyncFor, ast.While,
                                          ast.Try, ast.With, ast.AsyncWith, ast.Match)):
                    env.clear()
                    control_flow_lines.append(int(getattr(statement, "lineno", 1)))
                    diagnostics.append({
                        "code": "caller_control_flow_not_analyzed",
                        "path": caller_path,
                        "line": int(getattr(statement, "lineno", 1)),
                        "scope": caller_scope,
                    })
                    continue
                for call in _calls_in_statement(statement):
                    if not budget_checkpoint(caller_path, call.lineno):
                        break
                    direct_sink = _sink(call)
                    if direct_sink is not None:
                        sink_kind, sink_argument = direct_sink
                        if isinstance(sink_argument, ast.Name) and sink_argument.id in env:
                            family, source_node = env[sink_argument.id]
                            source_expression = (
                                ast.get_source_segment(caller_text, source_node)
                                or ast.unparse(source_node)
                            )
                            return_steps = list(return_lineage.get(sink_argument.id, []))
                            candidates.append({
                                "candidate_id": "apx" + hashlib.sha256(
                                    f"{caller_path}:{call.lineno}:{sink_argument.id}:{source_expression}".encode()
                                ).hexdigest()[:16],
                                "source": {
                                    "path": caller_path,
                                    "family": family,
                                    "line": int(getattr(source_node, "lineno", 1)),
                                    "column": int(getattr(source_node, "col_offset", 0)),
                                    "expression": source_expression,
                                },
                                "call": {
                                    "path": caller_path,
                                    "line": call.lineno,
                                    "callee": ast.unparse(call.func),
                                    "scope": caller_scope,
                                },
                                "call_path": return_steps,
                                "return_flow": return_steps,
                                "sink": {
                                    "path": caller_path,
                                    "kind": sink_kind,
                                    "line": call.lineno,
                                    "expression": (
                                        ast.get_source_segment(caller_text, call)
                                        or ast.unparse(call)
                                    ),
                                },
                                "parameter": sink_argument.id,
                                "trace_depth": len(return_steps),
                                "status": "static_return_flow_candidate",
                                "runtime_reachability": "not_assessed",
                                "exploitability": "not_assessed",
                            })
                    resolved = _resolve_call_target(
                        call.func, module_aliases, from_aliases, call.lineno,
                        scope_shadowed, control_flow_lines, function_local_names
                    )
                    if resolved is None:
                        continue
                    module, symbol = resolved
                    target_paths = module_paths.get(module, [])
                    if not target_paths:
                        # A missing submodule under a package present in the snapshot
                        # is an internal blind spot, unlike an external dependency.
                        if module.split(".", 1)[0] in known_module_roots:
                            diagnostics.append({
                                "code": "internal_module_not_in_snapshot",
                                "path": caller_path,
                                "line": call.lineno,
                                "module": module,
                            })
                        continue
                    if len(target_paths) != 1:
                        diagnostics.append({
                            "code": "unresolved_or_ambiguous_import_module",
                            "path": caller_path,
                            "line": call.lineno,
                            "module": module,
                            "matches": len(target_paths),
                        })
                        continue
                    callee_path = target_paths[0]
                    targets = [
                        (path, node) for path, node in functions.get(symbol, [])
                        if path == callee_path
                    ]
                    if len(targets) != 1:
                        diagnostics.append({
                            "code": "unresolved_or_ambiguous_imported_symbol",
                            "path": caller_path,
                            "line": call.lineno,
                            "module": module,
                            "symbol": symbol,
                            "definitions": len(targets),
                        })
                        continue
                    _, callee = targets[0]
                    if callee_path == caller_path:
                        continue
                    parameter_values = _bind_call_arguments(call, callee)
                    if parameter_values is None:
                        diagnostics.append({
                            "code": "call_argument_binding_not_resolved",
                            "path": caller_path,
                            "line": call.lineno,
                            "module": module,
                            "symbol": symbol,
                        })
                        continue
                    first_call = {
                        "path": caller_path,
                        "line": call.lineno,
                        "callee": symbol,
                        "scope": caller_scope,
                    }
                    tainted_parameters = {}
                    for parameter_name, argument_node in parameter_values.items():
                        family = _source_family(argument_node)
                        source_node = argument_node
                        if isinstance(argument_node, ast.Name) and argument_node.id in env:
                            family, source_node = env[argument_node.id]
                        if family is not None:
                            tainted_parameters[parameter_name] = (
                                family, caller_path, caller_text, source_node
                            )
                    if tainted_parameters:
                        first_step = {
                            "caller_path": caller_path,
                            "caller": caller_scope,
                            "line": call.lineno,
                            "callee_path": callee_path,
                            "callee": symbol,
                            "bindings": [
                                {
                                    "parameter": parameter_name,
                                    "argument": (
                                        ast.get_source_segment(caller_text, argument_node)
                                        or ast.unparse(argument_node)
                                    ),
                                    "tainted": parameter_name in tainted_parameters,
                                }
                                for parameter_name, argument_node in parameter_values.items()
                            ],
                            "resolution_status": "resolved",
                        }
                        trace_callee(
                            callee_path, callee, tainted_parameters, first_call,
                            [first_step], set(),
                        )
                        # D4-D: propagate only a direct, unambiguous return of
                        # one tainted parameter into the caller's assigned name.
                        return_parameter, return_error, return_nodes, nested_return_steps = resolve_return_parameter(
                            callee_path, callee, tainted_parameters
                        )
                        if return_error:
                            diagnostics.append({
                                "code": return_error,
                                "path": callee_path,
                                "line": int(getattr(return_nodes[0], "lineno", 1)) if return_nodes else int(getattr(callee, "lineno", 1)),
                                "callee": callee.name,
                            })
                        elif return_parameter in tainted_parameters:
                            assigned_targets = (
                                statement.targets if isinstance(statement, ast.Assign)
                                else [statement.target] if isinstance(statement, ast.AnnAssign)
                                else []
                            )
                            if getattr(statement, "value", None) is call:
                                origin = tainted_parameters[return_parameter]
                                return_step = {
                                    "kind": "return",
                                    "caller_path": caller_path,
                                    "caller": caller_scope,
                                    "call_line": call.lineno,
                                    "callee_path": callee_path,
                                    "callee": symbol,
                                    "return_parameter": return_parameter,
                                    "return_lines": [
                                        int(getattr(node, "lineno", 1)) for node in return_nodes
                                    ],
                                    "assigned_names": [
                                        target.id for target in assigned_targets
                                        if isinstance(target, ast.Name)
                                    ],
                                    "resolution_status": "resolved",
                                    "evidence_status": "static_direct_parameter_return",
                                }
                                for target in assigned_targets:
                                    if isinstance(target, ast.Name):
                                        env[target.id] = (origin[0], origin[3])
                                        return_lineage[target.id] = [return_step] + list(nested_return_steps)
                        if stop_analysis:
                            break
                        if len(candidates) > max_candidates:
                            del candidates[max_candidates:]
                            diagnostics.append({
                                "code": "candidate_limit_reached",
                                "limit": max_candidates,
                            })
                            return ProjectAttackPathResult(
                                "partial", tuple(candidates), tuple(diagnostics)
                            )
                # Track simple source assignments in the caller scope.
                value = getattr(statement, "value", None)
                targets = statement.targets if isinstance(statement, ast.Assign) else (
                    [statement.target] if isinstance(statement, ast.AnnAssign) else []
                )
                if value is not None:
                    family = _source_family(value)
                    if isinstance(value, ast.Name) and value.id in env:
                        family, source_node = env[value.id]
                    else:
                        source_node = value
                    for target in targets:
                        if isinstance(target, ast.Name):
                            if family:
                                env[target.id] = (family, source_node)
                                if isinstance(value, ast.Name) and value.id in return_lineage:
                                    return_lineage[target.id] = list(return_lineage[value.id])
                                elif not (isinstance(value, ast.Call) and target.id in return_lineage):
                                    return_lineage.pop(target.id, None)
                            elif not (
                                isinstance(value, ast.Call)
                                and target.id in return_lineage
                            ):
                                env.pop(target.id, None)
                                return_lineage.pop(target.id, None)

    status = "partial" if diagnostics else "complete"
    return ProjectAttackPathResult(status, tuple(candidates), tuple(diagnostics))
