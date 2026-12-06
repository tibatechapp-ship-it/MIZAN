"""Bounded, read-only cross-module Python attack-path analysis.

This module follows explicit imports and statically resolved class factories.
It models only simple assignments, dictionaries, direct positional/keyword
arguments, and bounded synchronous calls. It never imports or executes target
code. Dynamic dispatch and unsupported control flow remain unassessed.
"""
from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass

from .attack_paths import AttackPathCandidate, SourceEvidence, _Origin
from .taint import is_input_source, is_request_source
from .python_module_index import (
    ModuleSymbol,
    build_python_module_index,
    infer_factory_return_types,
)


@dataclass(frozen=True, slots=True)
class ProjectAttackPathResult:
    status: str
    source_sha256: str
    file_count: int
    candidates: tuple[AttackPathCandidate, ...]
    diagnostics: tuple[dict, ...]
    execution_performed: bool = False

    def to_dict(self) -> dict:
        from dataclasses import asdict

        return {
            "schema": "mizan.python-project-attack-path.v1",
            "status": self.status,
            "source_sha256": self.source_sha256,
            "file_count": self.file_count,
            "execution_performed": self.execution_performed,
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
                "explicit_imports_only",
                "bounded_synchronous_call_depth",
                "simple_positional_and_keyword_binding_only",
                "simple_dictionary_value_propagation",
                "no_dynamic_dispatch",
                "no_general_control_flow_join",
                "no_runtime_validation",
                "sanitizers_not_modelled",
                "static_candidate_not_exploitability_proof",
            ],
        }


def _function_nodes(tree: ast.Module) -> dict[tuple[str | None, str, int], ast.AST]:
    found: dict[tuple[str | None, str, int], ast.AST] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found[(None, node.name, int(node.lineno))] = node
        elif isinstance(node, ast.ClassDef):
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    found[(node.name, member.name, int(member.lineno))] = member
    return found


def _local_bound_names(function: ast.AST) -> set[str]:
    names = {
        item.arg for item in (
            list(function.args.posonlyargs)
            + list(function.args.args)
            + list(function.args.kwonlyargs)
        )
    }

    class Collector(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if node is function:
                for statement in node.body:
                    self.visit(statement)
            else:
                names.add(node.name)

        def visit_AsyncFunctionDef(self, node):
            if node is function:
                for statement in node.body:
                    self.visit(statement)
            else:
                names.add(node.name)

        def visit_ClassDef(self, node):
            names.add(node.name)

        def visit_Lambda(self, _node):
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

    Collector().visit(function)
    return names


def _request_parser_aliases(tree: ast.Module) -> tuple[set[str], set[str]]:
    reqparse_modules: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "flask_restful":
            for alias in node.names:
                if alias.name == "reqparse":
                    reqparse_modules.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "flask_restful":
                    reqparse_modules.add(alias.asname or "flask_restful")
    return reqparse_modules, {
        node.name for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }


def _is_parser_constructor(node: ast.AST | None, aliases: set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "RequestParser":
        value = func.value
        if isinstance(value, ast.Name) and value.id in aliases:
            return True
        if (
            isinstance(value, ast.Attribute)
            and value.attr == "reqparse"
            and isinstance(value.value, ast.Name)
            and value.value.id in aliases
        ):
            return True
    return False


def _request_source(
    node: ast.AST,
    parser_names: set[str],
    source: str,
) -> _Origin | None:
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "parse_args"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in parser_names
    ):
        segment = ast.get_source_segment(source, node) or ast.unparse(node)
        return _Origin(SourceEvidence(
            family="request",
            line=int(getattr(node, "lineno", 1)),
            column=int(getattr(node, "col_offset", 0)),
            expression=segment,
        ))
    return None


def _expression_origins(
    node: ast.AST | None,
    environment: dict[str, tuple[_Origin, ...]],
    parser_names: set[str],
    source: str,
) -> tuple[_Origin, ...]:
    if node is None:
        return ()
    direct = _request_source(node, parser_names, source)
    if direct is not None:
        return (direct,)
    if is_input_source(node) or is_request_source(node):
        family = "input" if is_input_source(node) else "request"
        segment = ast.get_source_segment(source, node) or ast.unparse(node)
        return (_Origin(SourceEvidence(
            family=family,
            line=int(getattr(node, "lineno", 1)),
            column=int(getattr(node, "col_offset", 0)),
            expression=segment,
        )),)
    if isinstance(node, ast.Name):
        return environment.get(node.id, ())
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
        return ()
    found: list[_Origin] = []
    for child in ast.iter_child_nodes(node):
        found.extend(_expression_origins(child, environment, parser_names, source))
    unique: dict[tuple, _Origin] = {}
    for item in found:
        key = (
            item.evidence.family, item.evidence.line, item.evidence.column,
            item.evidence.expression, item.via_names,
        )
        unique.setdefault(key, item)
    return tuple(unique.values())


def _target_names(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(name for item in node.elts for name in _target_names(item))
    return ()


def _written_names(statements: list[ast.stmt]) -> set[str]:
    names: set[str] = set()

    class Collector(ast.NodeVisitor):
        def visit_FunctionDef(self, _node):
            return

        def visit_AsyncFunctionDef(self, _node):
            return

        def visit_ClassDef(self, _node):
            return

        def visit_Name(self, node):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                names.add(node.id)

    for statement in statements:
        Collector().visit(statement)
    return names


def _sink(call: ast.Call) -> tuple[str, ast.AST] | None:
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr in {
        "execute", "executemany", "exec_driver_sql", "raw",
    } and call.args:
        # Django QuerySet/Manager.raw and SQLAlchemy Connection.exec_driver_sql
        # take SQL text as their first argument. Bound values in later
        # parameters must not taint the SQL-text expression.
        return "sql_execution", call.args[0]
    if isinstance(func, ast.Attribute) and func.attr in {
        "run", "call", "Popen", "check_call", "check_output",
    } and isinstance(func.value, ast.Name) and func.value.id == "subprocess" and call.args:
        return "process_execution", call.args[0]
    if isinstance(func, ast.Attribute) and func.attr in {"system", "popen"} and isinstance(func.value, ast.Name) and func.value.id == "os" and call.args:
        return "process_execution", call.args[0]
    if isinstance(func, ast.Name) and func.id in {"eval", "exec"} and call.args:
        return "dynamic_evaluation", call.args[0]
    return None


def _bind_arguments(
    call: ast.Call,
    target: ast.AST,
    symbol: ModuleSymbol,
    caller_environment: dict[str, tuple[_Origin, ...]],
    caller_parser_names: set[str],
    caller_source: str,
    diagnostics: list[dict],
) -> dict[str, tuple[_Origin, ...]]:
    positional = list(target.args.posonlyargs) + list(target.args.args)
    keyword_parameters = {
        item.arg: item
        for item in list(target.args.args) + list(target.args.kwonlyargs)
    }
    if symbol.kind == "method" and positional:
        positional = positional[1:]
        keyword_parameters.pop("self", None)
    if len(call.args) > len(positional) or any(isinstance(arg, ast.Starred) for arg in call.args):
        diagnostics.append({
            "code": "project_call_binding_not_analyzed",
            "path": symbol.path,
            "line": int(getattr(call, "lineno", 1)),
            "target": f"{symbol.module}.{symbol.owner + '.' if symbol.owner else ''}{symbol.name}",
            "message": "Variadic or excess positional arguments are outside the project-flow model.",
        })
        return {}
    bindings: dict[str, ast.AST] = {
        positional[index].arg: argument
        for index, argument in enumerate(call.args)
    }
    for keyword in call.keywords:
        if keyword.arg is None or keyword.arg not in keyword_parameters or keyword.arg in bindings:
            diagnostics.append({
                "code": "project_call_binding_not_analyzed",
                "path": symbol.path,
                "line": int(getattr(call, "lineno", 1)),
                "target": f"{symbol.module}.{symbol.owner + '.' if symbol.owner else ''}{symbol.name}",
                "message": "Expanded, unknown, or duplicate keyword arguments are not modeled.",
            })
            return {}
        bindings[keyword.arg] = keyword.value
    result: dict[str, tuple[_Origin, ...]] = {}
    for parameter, expression in bindings.items():
        origins = _expression_origins(
            expression, caller_environment, caller_parser_names, caller_source
        )
        if origins:
            result[parameter] = tuple(
                _Origin(item.evidence, item.via_names + (parameter, symbol.name))
                for item in origins
            )
    return result


def analyze_python_project_attack_paths(
    sources: dict[str, str],
    *,
    max_call_depth: int = 6,
    max_files: int = 256,
    max_total_bytes: int = 5_000_000,
    max_candidates: int = 1_000,
) -> ProjectAttackPathResult:
    """Analyze bounded source-to-sink flows across explicitly indexed Python files.

    Source files are strings supplied by the caller. No filesystem traversal,
    imports, subprocesses, or execution of analyzed code are performed. Input
    size, file count, call depth, and emitted candidate count are bounded.
    """
    if min(max_call_depth, max_files, max_total_bytes, max_candidates) < 1:
        raise ValueError("project-flow resource limits must all be positive")

    diagnostics: list[dict] = []
    sources_by_path: dict[str, str] = {}
    accepted_bytes = 0
    for index, path in enumerate(sorted(sources)):
        normalized_path = str(path)
        if index >= max_files:
            diagnostics.append({
                "code": "project_file_count_limit",
                "path": normalized_path,
                "limit": max_files,
                "message": "Project file-count limit reached; remaining files were not analyzed.",
            })
            break
        content = sources[path]
        remaining_bytes = max_total_bytes - accepted_bytes
        # UTF-8 uses at least one byte per code point. Reject obviously oversized
        # strings before allocating their encoded representation.
        if len(content) > remaining_bytes:
            diagnostics.append({
                "code": "project_source_byte_limit",
                "path": normalized_path,
                "limit": max_total_bytes,
                "message": "Project source-byte budget would be exceeded; this file was not analyzed.",
            })
            continue
        encoded = content.encode("utf-8")
        if len(encoded) > remaining_bytes:
            diagnostics.append({
                "code": "project_source_byte_limit",
                "path": normalized_path,
                "limit": max_total_bytes,
                "message": "Project source-byte budget would be exceeded; this file was not analyzed.",
            })
            continue
        sources_by_path[normalized_path] = content
        accepted_bytes += len(encoded)

    # The digest identifies exactly the bounded source set that is analyzed.
    # NUL separators retain the stable v1 path/content framing.
    digest = hashlib.sha256()
    for path, content in sorted(sources_by_path.items()):
        digest.update(path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(content.encode("utf-8"))
        digest.update(b"\0")
    project_sha = digest.hexdigest()

    trees: dict[str, ast.Module] = {}
    for path, content in sources_by_path.items():
        try:
            trees[path] = ast.parse(content, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append({
                "code": "project_python_syntax_error",
                "path": path,
                "line": int(exc.lineno or 1),
                "message": exc.msg,
            })

    index = build_python_module_index(sources_by_path)
    diagnostics.extend(dict(item) for item in index.diagnostics)
    nodes: dict[tuple[str, str | None, str, int], ast.AST] = {}
    for path, tree in trees.items():
        for (owner, name, line), node in _function_nodes(tree).items():
            nodes[(path, owner, name, line)] = node

    receiver_types: dict[str, tuple[ModuleSymbol, ...]] = {}
    app_factory_type_sets: set[tuple[tuple[str, str], ...]] = set()
    for path, tree in trees.items():
        for statement in ast.walk(tree):
            if not isinstance(statement, ast.Assign):
                continue
            for target in statement.targets:
                if not (
                    isinstance(target, ast.Attribute)
                    and target.attr == "postgraas_backend"
                    and isinstance(target.value, ast.Name)
                    and isinstance(statement.value, ast.Call)
                ):
                    continue
                factory = index.resolve_call(path, statement.value, bound_names=set())
                if factory is None or factory.kind != "function":
                    continue
                factory_source = sources_by_path.get(factory.path)
                if factory_source is None:
                    continue
                classes = infer_factory_return_types(
                    factory.path, factory_source, factory.name, index
                )
                if classes:
                    app_factory_type_sets.add(tuple(
                        sorted((item.module, item.name) for item in classes)
                    ))
    if len(app_factory_type_sets) == 1:
        app_type_keys = next(iter(app_factory_type_sets))
        app_types = tuple(
            index.modules[module].classes[name]
            for module, name in app_type_keys
        )
        for path, tree in trees.items():
            current_app_aliases = {
                alias.asname or alias.name
                for node in tree.body
                if isinstance(node, ast.ImportFrom) and node.module == "flask"
                for alias in node.names
                if alias.name == "current_app"
            }
            for alias in current_app_aliases:
                receiver_types[f"{alias}.postgraas_backend"] = app_types
    elif len(app_factory_type_sets) > 1:
        diagnostics.append({
            "code": "project_backend_factory_ambiguous",
            "path": "<project>",
            "line": 1,
            "message": (
                "Multiple distinct explicit backend factory result sets exist; "
                "current_app backend dispatch is not resolved."
            ),
        })

    candidates: list[AttackPathCandidate] = []
    candidate_keys: set[tuple] = set()
    active_calls: set[tuple[str, str | None, str, int]] = set()
    reqparse_cache: dict[str, set[str]] = {}

    def module_parser_aliases(path: str) -> set[str]:
        if path not in reqparse_cache:
            aliases, _ = _request_parser_aliases(trees[path])
            reqparse_cache[path] = aliases
        return reqparse_cache[path]

    def valid_parser_aliases(path: str, function: ast.AST) -> set[str]:
        aliases = module_parser_aliases(path)
        module_name = index.path_to_module.get(path)
        module_info = index.modules.get(module_name) if module_name else None
        valid_aliases = set()
        if module_info is not None:
            for alias in aliases:
                binding = module_info.imports.get(alias)
                if binding is None or binding.module_name != "flask_restful":
                    continue
                if binding.symbol_name in {None, "reqparse"}:
                    valid_aliases.add(alias)
        if valid_aliases & _local_bound_names(function):
            return set()
        return valid_aliases

    def has_modeled_source(path: str, function: ast.AST) -> bool:
        aliases = valid_parser_aliases(path, function)
        parser_names = set()
        for node in ast.walk(function):
            if isinstance(node, ast.Assign) and _is_parser_constructor(node.value, aliases):
                for target in node.targets:
                    parser_names.update(_target_names(target))
            elif isinstance(node, ast.AnnAssign) and _is_parser_constructor(node.value, aliases):
                parser_names.update(_target_names(node.target))
        for node in ast.walk(function):
            if isinstance(node, ast.Call):
                if is_input_source(node) or is_request_source(node):
                    return True
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "parse_args"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in parser_names
                ):
                    return True
        return False

    def analyze_symbol(
        symbol: ModuleSymbol,
        seed_environment: dict[str, tuple[_Origin, ...]],
        call_stack: tuple[tuple[str, str | None, str, int], ...],
        depth: int,
        caller_line: int | None = None,
    ) -> None:
        key = (symbol.path, symbol.owner, symbol.name, symbol.line)
        function = nodes.get(key)
        if function is None or not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            diagnostics.append({
                "code": "project_symbol_body_unavailable",
                "path": symbol.path,
                "line": symbol.line,
                "symbol": symbol.name,
                "message": "The indexed function body is unavailable in the supplied source set.",
            })
            return
        if isinstance(function, ast.AsyncFunctionDef):
            diagnostics.append({
                "code": "project_async_call_not_analyzed",
                "path": symbol.path,
                "line": symbol.line,
                "symbol": symbol.name,
                "message": "Async call propagation is not modeled.",
            })
            return
        if key in call_stack:
            diagnostics.append({
                "code": "project_recursive_call_not_analyzed",
                "path": symbol.path,
                "line": caller_line or symbol.line,
                "symbol": symbol.name,
                "message": "Recursive project call edge was not expanded.",
            })
            return
        if depth > max_call_depth:
            diagnostics.append({
                "code": "project_call_depth_limit",
                "path": symbol.path,
                "line": caller_line or symbol.line,
                "symbol": symbol.name,
                "message": f"Project call expansion is bounded to {max_call_depth} edges.",
            })
            return

        aliases = valid_parser_aliases(symbol.path, function)
        bound_names = _local_bound_names(function)
        environment = dict(seed_environment)
        parser_names: set[str] = set()
        next_stack = call_stack + (key,)

        def process_call(call: ast.Call) -> None:
            sink = _sink(call)
            if sink is not None:
                sink_kind, argument = sink
                origins = _expression_origins(argument, environment, parser_names, sources_by_path[symbol.path])
                for origin in origins:
                    candidate_key = (
                        origin.evidence.family, origin.evidence.line,
                        origin.evidence.column, symbol.path,
                        int(getattr(call, "lineno", 1)), sink_kind,
                        origin.via_names,
                    )
                    if candidate_key in candidate_keys:
                        continue
                    candidate_keys.add(candidate_key)
                    if len(candidates) >= max_candidates:
                        if not any(
                            item.get("code") == "project_candidate_limit"
                            for item in diagnostics
                        ):
                            diagnostics.append({
                                "code": "project_candidate_limit",
                                "path": symbol.path,
                                "line": int(getattr(call, "lineno", 1)),
                                "limit": max_candidates,
                                "message": "Project candidate limit reached; additional candidates were suppressed.",
                            })
                        continue
                    candidates.append(AttackPathCandidate(
                        candidate_id=f"pap{len(candidates):06d}",
                        source=origin.evidence,
                        sink_kind=sink_kind,
                        sink_line=int(getattr(call, "lineno", 1)),
                        sink_column=int(getattr(call, "col_offset", 0)),
                        sink_expression=ast.get_source_segment(
                            sources_by_path[symbol.path], call
                        ) or ast.unparse(call),
                        scope=(
                            f"{symbol.module}.{symbol.owner + '.' if symbol.owner else ''}"
                            f"{symbol.name}@{symbol.line}"
                        ),
                        via_names=(
                            origin.via_names
                            if origin.via_names and origin.via_names[-1] == symbol.name
                            else origin.via_names + (symbol.name,)
                        ),
                    ))
                return

            active_receiver_types = {
                receiver_name: receiver_symbols
                for receiver_name, receiver_symbols in receiver_types.items()
                if receiver_name.split(".", 1)[0] not in bound_names
            }
            targets = index.resolve_call_targets(
                symbol.path, call, bound_names=bound_names,
                receiver_types=active_receiver_types,
            )
            if targets:
                for target_symbol in targets:
                    target_key = (
                        target_symbol.path, target_symbol.owner,
                        target_symbol.name, target_symbol.line,
                    )
                    target_node = nodes.get(target_key)
                    if target_node is None:
                        continue
                    if target_node.decorator_list:
                        diagnostics.append({
                            "code": "project_decorated_call_not_analyzed",
                            "path": target_symbol.path,
                            "line": int(getattr(call, "lineno", 1)),
                            "target": target_symbol.name,
                            "message": "Decorated functions and methods are not expanded because decorator behavior is not modeled.",
                        })
                        continue
                    parameter_environment = _bind_arguments(
                        call, target_node, target_symbol, environment,
                        parser_names, sources_by_path[symbol.path], diagnostics,
                    )
                    if parameter_environment:
                        analyze_symbol(
                            target_symbol, parameter_environment,
                            next_stack, depth + 1,
                            int(getattr(call, "lineno", 1)),
                        )

            for argument in call.args:
                process_expression(argument)
            for keyword in call.keywords:
                process_expression(keyword.value)

        def process_expression(expression: ast.AST) -> None:
            if isinstance(expression, ast.Call):
                process_call(expression)
                return
            if isinstance(expression, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                return
            for child in ast.iter_child_nodes(expression):
                process_expression(child)

        def block_may_complete_normally(statements: list[ast.stmt]) -> bool:
            if not statements:
                return True
            last = statements[-1]
            if isinstance(last, (ast.Raise, ast.Return, ast.Break, ast.Continue)):
                return False
            if isinstance(last, ast.If) and last.orelse:
                return (
                    block_may_complete_normally(last.body)
                    or block_may_complete_normally(last.orelse)
                )
            return True

        def process_statements(statements: list[ast.stmt]) -> bool:
            for statement in statements:
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(statement, ast.If):
                    process_expression(statement.test)
                    before_environment = dict(environment)
                    before_parsers = set(parser_names)

                    body_completes = process_statements(statement.body)
                    body_environment = dict(environment)
                    body_parsers = set(parser_names)

                    environment.clear()
                    environment.update(before_environment)
                    parser_names.clear()
                    parser_names.update(before_parsers)
                    if statement.orelse:
                        else_completes = process_statements(statement.orelse)
                        else_environment = dict(environment)
                        else_parsers = set(parser_names)
                    else:
                        else_completes = True
                        else_environment = dict(before_environment)
                        else_parsers = set(before_parsers)

                    completing_environments = []
                    completing_parsers = []
                    if body_completes:
                        completing_environments.append(body_environment)
                        completing_parsers.append(body_parsers)
                    if else_completes:
                        completing_environments.append(else_environment)
                        completing_parsers.append(else_parsers)
                    joined: dict[str, tuple[_Origin, ...]] = {}
                    names = set().union(*(set(item) for item in completing_environments)) if completing_environments else set()
                    for name in names:
                        origins = tuple(dict.fromkeys(
                            origin
                            for branch_environment in completing_environments
                            for origin in branch_environment.get(name, ())
                        ))
                        if origins:
                            joined[name] = origins
                    environment.clear()
                    environment.update(joined)
                    parser_names.clear()
                    parser_names.update(set.intersection(*completing_parsers) if completing_parsers else set())
                    if not completing_environments:
                        return False
                    continue
                if isinstance(statement, ast.Try):
                    before_environment = dict(environment)
                    before_parsers = set(parser_names)
                    branch_environments = []
                    branch_parsers = []

                    # An exception may occur between any two statements in
                    # the try suite. Preserve each statement-boundary state,
                    # not just the final state after later assignments.
                    exception_states = [
                        (dict(before_environment), set(before_parsers))
                    ]
                    body_completes = True
                    for try_statement in statement.body:
                        if not body_completes:
                            break
                        body_completes = process_statements([try_statement])
                        exception_states.append(
                            (dict(environment), set(parser_names))
                        )

                    exception_environment = {}
                    for state_environment, _ in exception_states:
                        for name, origins in state_environment.items():
                            exception_environment[name] = tuple(dict.fromkeys(
                                exception_environment.get(name, ()) + origins
                            ))
                    exception_parsers = (
                        set.intersection(*(state_parsers for _, state_parsers in exception_states))
                        if exception_states else set()
                    )
                    normal_environment = dict(environment)
                    normal_parsers = set(parser_names)
                    if body_completes and statement.orelse:
                        body_completes = process_statements(statement.orelse)
                        normal_environment = dict(environment)
                        normal_parsers = set(parser_names)
                    if body_completes:
                        branch_environments.append(normal_environment)
                        branch_parsers.append(normal_parsers)

                    # Exception handlers may be entered after any statement in
                    # the try suite. Join pre-try and post-suite states to avoid
                    # losing taint assigned before a later exception.
                    handler_entry = {}
                    for name in set(before_environment) | set(exception_environment):
                        origins = tuple(dict.fromkeys(
                            before_environment.get(name, ())
                            + exception_environment.get(name, ())
                        ))
                        if origins:
                            handler_entry[name] = origins
                    handler_parser_entry = before_parsers & exception_parsers
                    handler_abrupt = False
                    for handler in statement.handlers:
                        environment.clear()
                        environment.update(handler_entry)
                        parser_names.clear()
                        parser_names.update(handler_parser_entry)
                        handler_completes = process_statements(handler.body)
                        handler_abrupt = handler_abrupt or not handler_completes
                        if handler.name:
                            environment.pop(handler.name, None)
                            parser_names.discard(handler.name)
                        if handler_completes:
                            branch_environments.append(dict(environment))
                            branch_parsers.append(set(parser_names))

                    abrupt_path_with_finally = (
                        (not body_completes or handler_abrupt)
                        and bool(statement.finalbody)
                    )
                    joined: dict[str, tuple[_Origin, ...]] = {}
                    names = set().union(*(set(item) for item in branch_environments)) if branch_environments else set()
                    for name in names:
                        origins = tuple(dict.fromkeys(
                            origin
                            for branch_environment in branch_environments
                            for origin in branch_environment.get(name, ())
                        ))
                        if origins:
                            joined[name] = origins

                    # finally also runs for abrupt exits. This bounded model
                    # cannot preserve each pending completion independently;
                    # widen its entry state and emit an explicit diagnostic.
                    if abrupt_path_with_finally:
                        for name in set(before_environment) | set(exception_environment):
                            origins = tuple(dict.fromkeys(
                                before_environment.get(name, ())
                                + exception_environment.get(name, ())
                                + joined.get(name, ())
                            ))
                            if origins:
                                joined[name] = origins
                        diagnostics.append({
                            "code": "project_finally_abrupt_completion_not_fully_modeled",
                            "path": symbol.path,
                            "line": int(getattr(statement, "lineno", 1)),
                            "construct": "TryFinally",
                            "message": "A try/handler path exits abruptly; finally is analyzed with a widened state, but pending completion override semantics are not modeled.",
                        })

                    environment.clear()
                    environment.update(joined)
                    parser_sets = branch_parsers or [before_parsers]
                    parser_names.clear()
                    parser_names.update(set.intersection(*parser_sets))
                    if statement.finalbody:
                        if not process_statements(statement.finalbody):
                            return False
                    if not branch_environments:
                        # A normal finally suite does not cancel a pending
                        # return/raise/break/continue from the try or handler.
                        return False
                    continue
                if isinstance(statement, (ast.For, ast.While)):
                    # A bounded may-analysis: include the zero-iteration path
                    # and iterate the loop body to a small fixed point. Reject
                    # abrupt/nested control flow rather than guessing its join.
                    class LoopBoundaryVisitor(ast.NodeVisitor):
                        unsupported = False

                        def visit_FunctionDef(self, _node):
                            return

                        def visit_AsyncFunctionDef(self, _node):
                            return

                        def visit_Lambda(self, _node):
                            return

                        def visit_ClassDef(self, _node):
                            return

                        def visit_For(self, node):
                            if node is not statement:
                                self.unsupported = True
                            self.generic_visit(node)

                        def visit_AsyncFor(self, _node):
                            self.unsupported = True

                        def visit_While(self, node):
                            if node is not statement:
                                self.unsupported = True
                            self.generic_visit(node)

                        def visit_Break(self, _node):
                            self.unsupported = True

                        def visit_Continue(self, _node):
                            self.unsupported = True

                        def visit_Return(self, _node):
                            self.unsupported = True

                        def visit_Raise(self, _node):
                            self.unsupported = True

                        def visit_Try(self, _node):
                            self.unsupported = True

                        def visit_With(self, _node):
                            self.unsupported = True

                        def visit_AsyncWith(self, _node):
                            self.unsupported = True

                        def visit_Match(self, _node):
                            self.unsupported = True

                    boundary = LoopBoundaryVisitor()
                    for child in statement.body:
                        boundary.visit(child)
                    unsupported = (
                        boundary.unsupported
                        or bool(statement.orelse)
                        or isinstance(statement, ast.AsyncFor)
                    )
                    if unsupported:
                        diagnostics.append({
                            "code": "project_control_flow_not_analyzed",
                            "path": symbol.path,
                            "line": int(getattr(statement, "lineno", 1)),
                            "construct": type(statement).__name__,
                            "message": "Loop contains else/abrupt/nested control flow outside the bounded loop model; affected bindings are invalidated.",
                        })
                        for name in _written_names([statement]):
                            environment.pop(name, None)
                            parser_names.discard(name)
                        continue

                    iterable_origins = ()
                    if isinstance(statement, ast.For):
                        process_expression(statement.iter)
                        iterable_origins = _expression_origins(
                            statement.iter, environment, parser_names,
                            sources_by_path[symbol.path],
                        )
                    else:
                        process_expression(statement.test)

                    before_environment = dict(environment)
                    before_parsers = set(parser_names)
                    loop_targets = (
                        set(_target_names(statement.target))
                        if isinstance(statement, ast.For) else set()
                    )
                    invalidated_parser_targets = loop_targets & before_parsers
                    if invalidated_parser_targets:
                        diagnostics.append({
                            "code": "project_loop_binding_not_analyzed",
                            "path": symbol.path,
                            "line": int(getattr(statement, "lineno", 1)),
                            "names": sorted(invalidated_parser_targets),
                            "message": "A loop target may rebind a recognized request-parser variable; parser identity is invalidated.",
                        })
                    for name in loop_targets:
                        environment.pop(name, None)
                        parser_names.discard(name)
                        if iterable_origins:
                            environment[name] = tuple(
                                _Origin(item.evidence, item.via_names + (name,))
                                for item in iterable_origins
                            )

                    current_environment = dict(environment)
                    current_parsers = set(parser_names)
                    converged = False
                    for _iteration in range(4):
                        environment.clear()
                        environment.update(current_environment)
                        parser_names.clear()
                        parser_names.update(current_parsers)
                        process_statements(statement.body)
                        body_environment = dict(environment)
                        body_parsers = set(parser_names)

                        joined_environment = {}
                        for name in set(before_environment) | set(body_environment):
                            origins = tuple(dict.fromkeys(
                                before_environment.get(name, ()) + body_environment.get(name, ())
                            ))
                            if origins:
                                joined_environment[name] = origins
                        joined_parsers = before_parsers & body_parsers
                        if (
                            joined_environment == current_environment
                            and joined_parsers == current_parsers
                        ):
                            converged = True
                            current_environment = joined_environment
                            current_parsers = joined_parsers
                            break
                        current_environment = joined_environment
                        current_parsers = joined_parsers

                    environment.clear()
                    environment.update(current_environment)
                    parser_names.clear()
                    parser_names.update(current_parsers)
                    if not converged:
                        diagnostics.append({
                            "code": "project_loop_fixed_point_limit",
                            "path": symbol.path,
                            "line": int(getattr(statement, "lineno", 1)),
                            "construct": type(statement).__name__,
                            "iterations": 4,
                            "message": "Loop analysis reached its iteration bound; joined origins are retained conservatively.",
                        })
                    continue

                if isinstance(statement, (ast.AsyncFor, ast.With, ast.AsyncWith, ast.Match)):
                    diagnostics.append({
                        "code": "project_control_flow_not_analyzed",
                        "path": symbol.path,
                        "line": int(getattr(statement, "lineno", 1)),
                        "construct": type(statement).__name__,
                        "message": "This project-flow construct is not modeled; affected bindings are invalidated.",
                    })
                    for name in _written_names([statement]):
                        environment.pop(name, None)
                        parser_names.discard(name)
                    continue

                if isinstance(statement, ast.Assign):
                    process_expression(statement.value)
                    if any(isinstance(target, (ast.Tuple, ast.List)) for target in statement.targets):
                        for target in statement.targets:
                            for name in _target_names(target):
                                environment.pop(name, None)
                                parser_names.discard(name)
                        continue
                    origins = _expression_origins(
                        statement.value, environment, parser_names,
                        sources_by_path[symbol.path],
                    )
                    for target in statement.targets:
                        for name in _target_names(target):
                            if _is_parser_constructor(statement.value, aliases):
                                parser_names.add(name)
                                environment.pop(name, None)
                            else:
                                parser_names.discard(name)
                                if origins:
                                    environment[name] = tuple(
                                        _Origin(item.evidence, item.via_names + (name,))
                                        for item in origins
                                    )
                                else:
                                    environment.pop(name, None)
                    continue
                if isinstance(statement, ast.AnnAssign):
                    if statement.value is not None:
                        process_expression(statement.value)
                        origins = _expression_origins(
                            statement.value, environment, parser_names,
                            sources_by_path[symbol.path],
                        )
                        for name in _target_names(statement.target):
                            if _is_parser_constructor(statement.value, aliases):
                                parser_names.add(name)
                                environment.pop(name, None)
                            else:
                                parser_names.discard(name)
                                if origins:
                                    environment[name] = origins
                                else:
                                    environment.pop(name, None)
                    continue
                if isinstance(statement, ast.AugAssign):
                    process_expression(statement.value)
                    origins = tuple(dict.fromkeys(
                        _expression_origins(statement.target, environment, parser_names, sources_by_path[symbol.path])
                        + _expression_origins(statement.value, environment, parser_names, sources_by_path[symbol.path])
                    ))
                    for name in _target_names(statement.target):
                        parser_names.discard(name)
                        if origins:
                            environment[name] = origins
                        else:
                            environment.pop(name, None)
                    continue
                if isinstance(statement, ast.Delete):
                    for target in statement.targets:
                        for name in _target_names(target):
                            environment.pop(name, None)
                            parser_names.discard(name)
                    continue
                if isinstance(statement, ast.Expr):
                    process_expression(statement.value)
                elif isinstance(statement, ast.Return):
                    if statement.value is not None:
                        process_expression(statement.value)
                    return False
                elif isinstance(statement, ast.Raise):
                    if statement.exc is not None:
                        process_expression(statement.exc)
                    return False
                elif isinstance(statement, (ast.Break, ast.Continue)):
                    return False
                elif isinstance(statement, ast.Assert):
                    process_expression(statement.test)
                    if statement.msg is not None:
                        process_expression(statement.msg)
            return True

        process_statements(function.body)

    for path, tree in trees.items():
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)) and has_modeled_source(path, member):
                    symbol = ModuleSymbol(
                        module=index.path_to_module[path], name=member.name,
                        kind="method", path=path, line=int(member.lineno),
                        owner=node.name,
                    )
                    analyze_symbol(symbol, {}, (), 0)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and has_modeled_source(path, node):
                symbol = ModuleSymbol(
                    module=index.path_to_module[path], name=node.name,
                    kind="function", path=path, line=int(node.lineno),
                )
                analyze_symbol(symbol, {}, (), 0)

    return ProjectAttackPathResult(
        status="partial" if diagnostics else "complete",
        source_sha256=project_sha,
        file_count=len(sources_by_path),
        candidates=tuple(candidates),
        diagnostics=tuple(diagnostics),
    )
