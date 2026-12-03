"""Bounded Python cross-file import and symbol reference evidence.

This is a static index only. It does not execute project code, infer runtime
reachability, or construct causal/attack paths. Only exact in-repository
module paths are resolved; ambiguous and unsupported references stay unresolved.
"""
from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any

MAX_FILES = 5000
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_SOURCE_BYTES = 50_000_000
MAX_AST_NODES = 500000
MAX_REFERENCES = 50000


def _module_name(root: Path, path: Path) -> str | None:
    try:
        rel = path.relative_to(root).with_suffix("")
    except ValueError:
        return None
    parts = list(rel.parts)
    # src-layout repositories import from src/<package>, not src.<package>.
    if parts and parts[0] == "src":
        parts = parts[1:]
    if not parts:
        return None
    if parts[-1] == "__init__":
        parts.pop()
    if not parts or any(not p.isidentifier() for p in parts):
        return None
    return ".".join(parts)


def _module_path(root: Path, module: str) -> Path | None:
    if not module or any(not p.isidentifier() for p in module.split(".")):
        return None
    search_roots = [root]
    source_root = root / "src"
    if source_root.is_dir():
        search_roots.append(source_root)
    found = set()
    for import_root in search_roots:
        base = import_root.joinpath(*module.split("."))
        candidates = (
            base.parent / f"{base.name}.py",
            base / "__init__.py",
        )
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
                resolved.relative_to(root)
            except (OSError, ValueError):
                continue
            if resolved.is_file():
                found.add(resolved)
    return next(iter(found)) if len(found) == 1 else None


def _package_context(path: Path, root: Path) -> tuple[str, ...]:
    module = _module_name(root, path)
    if module is None:
        return ()
    parts = module.split(".")
    if path.name == "__init__.py":
        return tuple(parts)
    return tuple(parts[:-1])


def _resolve_from(current: Path, root: Path, node: ast.ImportFrom) -> str | None:
    if node.level == 0:
        return node.module or None
    package = _package_context(current, root)
    # level=1 means current package; level=2 means its parent.
    keep = len(package) - node.level + 1
    if keep < 0:
        return None
    prefix = list(package[:keep])
    if node.module:
        prefix.extend(node.module.split("."))
    return ".".join(prefix) if prefix else None


def _defined_symbols(tree: ast.AST) -> set[str]:
    names = set()
    for node in getattr(tree, "body", []):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
    return names


def _defined_class_methods(tree: ast.AST) -> dict[str, dict[str, int]]:
    """Return direct methods of top-level classes, without guessing inheritance."""
    result = {}
    for node in getattr(tree, "body", []):
        if not isinstance(node, ast.ClassDef):
            continue
        methods = {
            child.name: child.lineno
            for child in node.body
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        result[node.name] = methods
    return result


def _class_method_kinds(tree: ast.AST) -> dict[str, dict[str, str]]:
    """Classify only methods whose descriptor semantics are syntactically clear."""
    result = {}
    for node in getattr(tree, "body", []):
        if not isinstance(node, ast.ClassDef):
            continue
        methods = {}
        for child in node.body:
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            decorators = {
                decorator.id if isinstance(decorator, ast.Name) else ""
                for decorator in child.decorator_list
            }
            if not decorators:
                kind = "instance"
            elif decorators == {"classmethod"}:
                kind = "class"
            elif decorators == {"staticmethod"}:
                kind = "static"
            else:
                kind = "unknown"
            methods[child.name] = kind
        result[node.name] = methods
    return result


def _defined_functions(tree: ast.AST) -> set[str]:
    """Return only top-level callable definitions; do not treat constants as calls."""
    return {
        node.name for node in getattr(tree, "body", [])
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _function_local_bindings(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Conservatively collect names that may shadow imported module bindings."""
    names = {
        arg.arg for arg in (
            list(function.args.posonlyargs) + list(function.args.args)
            + list(function.args.kwonlyargs)
            + ([function.args.vararg] if function.args.vararg else [])
            + ([function.args.kwarg] if function.args.kwarg else [])
        )
    }
    for node in ast.walk(function):
        if node is function:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Import):
            names.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(
                alias.asname or alias.name
                for alias in node.names if alias.name != "*"
            )
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
    return names


def _module_rebound_names(tree: ast.AST) -> set[str]:
    """Find top-level bindings that can overwrite imported aliases."""
    names = set()
    for statement in getattr(tree, "body", []):
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(statement.name)
            continue
        for node in ast.walk(statement):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
                continue
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                names.add(node.id)
    return names


def _module_assigned_names(tree: ast.AST) -> set[str]:
    """Return module-level names rebound by statements other than definitions.

    Top-level class definitions are valid local inheritance targets; assignments
    or imports that subsequently replace those names are not.
    """
    names = set()
    for statement in getattr(tree, "body", []):
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(statement, ast.Import):
            names.update(alias.asname or alias.name.split(".")[0] for alias in statement.names)
        elif isinstance(statement, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in statement.names if alias.name != "*")
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                names.add(node.id)
    return names


def _id(kind: str, *parts: str) -> str:
    return hashlib.sha256((kind + "|" + "|".join(parts)).encode()).hexdigest()[:20]



MAX_CALL_CHAIN_DEPTH = 8
MAX_CALL_CHAIN_PATHS = 1000
MAX_CALL_CHAIN_EXPANSIONS = 100000


def _build_call_chains(call_references: list[dict]) -> tuple[list[dict], bool]:
    """Compose bounded static call-site references into candidate function chains.

    A chain is emitted only from explicit resolved call-site records. It is a
    static reference composition, not proof that any call executes.
    """
    adjacency: dict[str, list[dict]] = {}
    function_data: dict[str, dict] = {}

    for row in call_references:
        if not isinstance(row, dict) or row.get("status") != "resolved-in-repo":
            continue
        if row.get("caller_scope") != "function":
            continue
        source_module = row.get("source_module")
        caller = row.get("caller_function")
        caller_line = row.get("caller_definition_line")
        target_module = row.get("target_module")
        target = row.get("symbol")
        target_class = row.get("target_class")
        target_line = row.get("target_definition_line")
        call_id = row.get("id")
        call_line = row.get("line")
        if not all(isinstance(value, str) and value for value in (
            source_module, caller, target_module, target, call_id
        )):
            continue
        if not all(
            isinstance(value, int) and not isinstance(value, bool) and value > 0
            for value in (caller_line, target_line, call_line)
        ):
            continue
        source_id = f"{source_module}|{caller}|{caller_line}"
        target_symbol = f"{target_class}.{target}" if isinstance(target_class, str) else target
        target_id = f"{target_module}|{target_symbol}|{target_line}"
        function_data[source_id] = {
            "module": source_module, "symbol": caller,
            "definition_line": caller_line,
        }
        function_data[target_id] = {
            "module": target_module, "symbol": target_symbol,
            "definition_line": target_line,
        }
        adjacency.setdefault(source_id, []).append({
            "target": target_id, "call_site_id": call_id, "line": call_line,
        })

    for edges in adjacency.values():
        edges.sort(key=lambda item: (item["target"], item["line"], item["call_site_id"]))

    paths: dict[str, dict] = {}
    expansions = 0
    truncated = False

    def walk(current: str, visited: tuple[str, ...], chain_edges: tuple[dict, ...]) -> None:
        nonlocal expansions, truncated
        if truncated:
            return
        if len(chain_edges) >= MAX_CALL_CHAIN_DEPTH:
            if adjacency.get(current):
                truncated = True
            return
        for edge in adjacency.get(current, []):
            expansions += 1
            if expansions > MAX_CALL_CHAIN_EXPANSIONS:
                truncated = True
                return
            target = edge["target"]
            next_edges = chain_edges + (edge,)
            is_cycle = target in visited
            if len(next_edges) >= 2:
                identity = "|".join(item["call_site_id"] for item in next_edges)
                path_id = hashlib.sha256(
                    ("call-chain|" + identity).encode("utf-8")
                ).hexdigest()[:20]
                if path_id not in paths and len(paths) >= MAX_CALL_CHAIN_PATHS:
                    truncated = True
                    return
                paths[path_id] = {
                    "id": path_id,
                    "status": "static-candidate",
                    "functions": [
                        {"id": function_id, **function_data[function_id]}
                        for function_id in (*visited, target)
                    ],
                    "call_site_ids": [item["call_site_id"] for item in next_edges],
                    "call_lines": [item["line"] for item in next_edges],
                    "depth": len(next_edges),
                    "cycle_detected": is_cycle,
                }
            if not is_cycle:
                walk(target, (*visited, target), next_edges)
            if truncated:
                return

    for start in sorted(adjacency):
        walk(start, (start,), ())
        if truncated:
            break
    return [paths[key] for key in sorted(paths)], truncated


def build_cross_file_references(root: str | Path) -> dict[str, Any]:
    """Index resolvable local Python imports, imported symbols, and call sites."""
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise ValueError("cross-file reference root must be a directory")

    candidates = []
    for path in root_path.rglob("*.py"):
        try:
            resolved = path.resolve()
            resolved.relative_to(root_path)
        except (OSError, ValueError):
            continue
        if resolved.is_file() and not any(
            part in {".git", ".venv", "venv", "__pycache__", "site-packages"}
            for part in path.parts
        ):
            candidates.append(resolved)
    candidates = sorted(set(candidates))
    files_truncated = len(candidates) > MAX_FILES
    candidates = candidates[:MAX_FILES]

    modules: dict[str, Path] = {}
    trees: dict[str, ast.AST] = {}
    parse_errors = []
    ast_nodes = 0
    ast_truncated = False
    source_bytes = 0
    skipped_large_files = []
    for path in candidates:
        module = _module_name(root_path, path)
        if not module or module in modules:
            continue
        try:
            file_bytes = path.stat().st_size
            if (
                file_bytes > MAX_FILE_BYTES
                or source_bytes + file_bytes > MAX_TOTAL_SOURCE_BYTES
            ):
                skipped_large_files.append(path.relative_to(root_path).as_posix())
                files_truncated = True
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            source_bytes += file_bytes
            tree = ast.parse(source)
        except (OSError, SyntaxError, ValueError):
            parse_errors.append(path.relative_to(root_path).as_posix())
            continue
        count = sum(1 for _ in ast.walk(tree))
        if ast_nodes + count > MAX_AST_NODES:
            ast_truncated = True
            break
        ast_nodes += count
        modules[module] = path
        trees[module] = tree

    module_refs = []
    symbol_refs = []
    call_refs = []
    functions = {name: _defined_functions(tree) for name, tree in trees.items()}
    class_methods = {
        name: _defined_class_methods(tree) for name, tree in trees.items()
    }
    class_method_kinds = {
        name: _class_method_kinds(tree) for name, tree in trees.items()
    }
    class_definitions = {
        name: {
            node.name: node for node in getattr(tree, "body", [])
            if isinstance(node, ast.ClassDef)
        }
        for name, tree in trees.items()
    }
    function_lines = {
        name: {
            node.name: node.lineno for node in getattr(tree, "body", [])
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        for name, tree in trees.items()
    }
    unresolved = []
    refs_truncated = False

    def emit(target: list, row: dict) -> None:
        nonlocal refs_truncated
        if len(module_refs) + len(symbol_refs) + len(call_refs) + len(unresolved) >= MAX_REFERENCES:
            refs_truncated = True
            return
        target.append(row)

    for module in sorted(trees):
        tree = trees[module]
        source_path = modules[module]
        source_file = source_path.relative_to(root_path).as_posix()
        definitions = {name: _defined_symbols(t) for name, t in trees.items()}
        aliases: dict[str, tuple[str, str | None]] = {}

        # Only module-scope imports are promoted to module aliases. Function-local
        # imports need their own scope model and are deliberately not guessed.
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target_module = alias.name
                    target_path = _module_path(root_path, target_module)
                    resolved_target = _module_name(root_path, target_path) if target_path else None
                    if resolved_target in trees:
                        emit(module_refs, {
                            "id": _id("module", module, str(node.lineno), target_module),
                            "kind": "module-import-reference",
                            "source_module": module, "source_file": source_file,
                            "target_module": resolved_target,
                            "target_file": target_path.relative_to(root_path).as_posix(),
                            "line": node.lineno, "status": "resolved-in-repo",
                        })
                        bound = alias.asname or alias.name.split(".")[0]
                        bound_target = resolved_target
                        if not alias.asname and "." in alias.name:
                            top_level_path = _module_path(root_path, alias.name.split(".")[0])
                            bound_target = (
                                _module_name(root_path, top_level_path)
                                if top_level_path else None
                            )
                        if bound_target in trees and (alias.asname or "." not in alias.name):
                            aliases[bound] = (bound_target, None)
                    else:
                        emit(unresolved, {
                            "kind": "module-import-reference", "source_module": module,
                            "source_file": source_file, "target": target_module,
                            "line": node.lineno, "status": "unresolved",
                        })
            elif isinstance(node, ast.ImportFrom):
                base = _resolve_from(source_path, root_path, node)
                base_path = _module_path(root_path, base) if base else None
                base_module = _module_name(root_path, base_path) if base_path else None
                if base_module not in trees:
                    emit(unresolved, {
                        "kind": "module-import-reference", "source_module": module,
                        "source_file": source_file, "target": base or "",
                        "line": node.lineno, "status": "unresolved",
                    })
                    continue
                emit(module_refs, {
                    "id": _id("module", module, str(node.lineno), base_module),
                    "kind": "module-import-reference", "source_module": module,
                    "source_file": source_file, "target_module": base_module,
                    "target_file": base_path.relative_to(root_path).as_posix(),
                    "line": node.lineno, "status": "resolved-in-repo",
                })
                for alias in node.names:
                    if alias.name == "*":
                        emit(unresolved, {
                            "kind": "star-import", "source_module": module,
                            "source_file": source_file, "target_module": base_module,
                            "line": node.lineno, "status": "unresolved",
                        })
                        continue
                    submodule = f"{base_module}.{alias.name}"
                    subpath = _module_path(root_path, submodule)
                    subresolved = _module_name(root_path, subpath) if subpath else None
                    base_defines_name = alias.name in definitions.get(base_module, set())
                    if subresolved in trees and base_defines_name:
                        emit(unresolved, {
                            "kind": "ambiguous-from-import", "source_module": module,
                            "source_file": source_file, "target_module": base_module,
                            "target": alias.name, "line": node.lineno,
                            "status": "unresolved",
                        })
                    elif subresolved in trees:
                        aliases[alias.asname or alias.name] = (subresolved, None)
                        emit(module_refs, {
                            "id": _id("module", module, str(node.lineno), subresolved),
                            "kind": "module-import-reference", "source_module": module,
                            "source_file": source_file, "target_module": subresolved,
                            "target_file": subpath.relative_to(root_path).as_posix(),
                            "line": node.lineno, "status": "resolved-in-repo",
                        })
                    elif base_defines_name:
                        aliases[alias.asname or alias.name] = (base_module, alias.name)
                        emit(symbol_refs, {
                            "id": _id("symbol", module, str(node.lineno), base_module, alias.name),
                            "kind": "symbol-reference", "source_module": module,
                            "source_file": source_file, "target_module": base_module,
                            "target_file": base_path.relative_to(root_path).as_posix(),
                            "symbol": alias.name, "alias": alias.asname or alias.name,
                            "line": node.lineno, "status": "resolved-in-repo",
                        })
                    else:
                        emit(unresolved, {
                            "kind": "symbol-reference", "source_module": module,
                            "source_file": source_file, "target_module": base_module,
                            "symbol": alias.name, "line": node.lineno,
                            "status": "unresolved",
                        })

        parent_nodes = {
            child: parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }
        module_rebound = _module_rebound_names(tree)
        module_assigned = _module_assigned_names(tree)
        function_bindings = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            bound = None
            symbol = None
            call_form = None
            resolution_kind = None
            if isinstance(func, ast.Name):
                bound = func.id
                call_form = "direct-imported-symbol"
                resolution_kind = "imported-symbol"
            elif (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
            ):
                bound = func.value.id
                symbol = func.attr
                call_form = "module-qualified-symbol"
                resolution_kind = "module-qualified-symbol"
            if not bound or (bound not in aliases and bound not in {"self", "cls"}):
                continue
            scope = parent_nodes.get(node)
            while scope is not None and not isinstance(
                scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            ):
                scope = parent_nodes.get(scope)
            if isinstance(scope, ast.Lambda):
                continue
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local_names = function_bindings.get(scope)
                if local_names is None:
                    local_names = _function_local_bindings(scope)
                    function_bindings[scope] = local_names
                if bound in local_names:
                    if bound not in {"self", "cls"}:
                        continue
                    # The receiver parameter itself is a local binding; permit
                    # it only when it is the exact first method parameter and
                    # has not been rebound anywhere in this lexical function.
                    positional = list(scope.args.posonlyargs) + list(scope.args.args)
                    if not positional or positional[0].arg != bound:
                        continue
                    if any(
                        isinstance(child, ast.Name)
                        and child.id == bound
                        and isinstance(child.ctx, (ast.Store, ast.Del))
                        for child in ast.walk(scope)
                    ):
                        continue
            elif scope is None and bound in module_rebound:
                continue
            elif isinstance(scope, ast.ClassDef):
                continue
            scope_parts = []
            scope_cursor = scope
            while scope_cursor is not None:
                if isinstance(
                    scope_cursor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    scope_parts.append(scope_cursor.name)
                scope_cursor = parent_nodes.get(scope_cursor)
            caller_function = ".".join(reversed(scope_parts))
            caller_scope = "function" if caller_function else "module"
            caller_definition_line = (
                scope.lineno
                if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
                else 0
            )
            target_class = None
            target_method_kind = None
            receiver_kind = None
            inheritance_depth = 0
            if bound in {"self", "cls"}:
                # Resolve only the lexical receiver of a method directly declared
                # in a top-level class. Never infer a receiver type from a variable
                # name, assignment, annotation, or runtime value.
                if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                owner = parent_nodes.get(scope)
                if not isinstance(owner, ast.ClassDef) or not symbol:
                    continue
                positional = list(scope.args.posonlyargs) + list(scope.args.args)
                if not positional or positional[0].arg != bound:
                    continue
                decorator_names = {
                    decorator.id if isinstance(decorator, ast.Name) else ""
                    for decorator in scope.decorator_list
                }
                if (
                    "staticmethod" in decorator_names
                    or (bound == "cls" and "classmethod" not in decorator_names)
                    or (bound == "self" and "classmethod" in decorator_names)
                ):
                    continue
                owner_name = owner.name
                owner_methods = class_methods.get(module, {}).get(owner_name, {})
                target_module = module
                target_class = owner_name
                if symbol not in owner_methods:
                    # Support a single, statically named direct base only.
                    # Multiple inheritance and unresolved/external bases remain
                    # unresolved rather than guessing Python's runtime MRO.
                    if len(owner.bases) != 1:
                        continue
                    base_expr = owner.bases[0]
                    if isinstance(base_expr, ast.Name):
                        base_name = base_expr.id
                        if base_name in class_definitions.get(module, {}):
                            if base_name in module_assigned:
                                continue
                            target_module = module
                            target_class = base_name
                        elif base_name in aliases and aliases[base_name][1]:
                            if base_name in module_rebound:
                                continue
                            target_module, target_class = aliases[base_name]
                        else:
                            continue
                    elif (
                        isinstance(base_expr, ast.Attribute)
                        and isinstance(base_expr.value, ast.Name)
                    ):
                        module_alias = base_expr.value.id
                        if module_alias in module_rebound or module_alias not in aliases:
                            continue
                        base_module, imported_symbol = aliases[module_alias]
                        if imported_symbol is not None:
                            continue
                        if base_expr.attr not in class_definitions.get(base_module, {}):
                            continue
                        target_module, target_class = base_module, base_expr.attr
                    else:
                        continue
                    if symbol not in class_methods.get(target_module, {}).get(target_class, {}):
                        continue
                    inheritance_depth = 1
                target_definition_line = class_methods[target_module][target_class][symbol]
                target_method_kind = class_method_kinds[target_module][target_class][symbol]
                if target_method_kind == "unknown":
                    continue
                if bound == "cls" and target_method_kind not in {"class", "static"}:
                    continue
                receiver_kind = bound
                resolution_kind = "inherited-method" if inheritance_depth else "lexical-receiver-method"
                call_form = "self-method" if bound == "self" else "cls-method"
            else:
                target_module, imported_symbol = aliases[bound]
                if imported_symbol:
                    if symbol is not None:
                        method_line = class_methods.get(target_module, {}).get(
                            imported_symbol, {}
                        ).get(symbol)
                        if method_line is None:
                            continue
                        target_class = imported_symbol
                        target_method_kind = class_method_kinds.get(
                            target_module, {}
                        ).get(imported_symbol, {}).get(symbol)
                        if target_method_kind in {None, "unknown"}:
                            continue
                        resolution_kind = "imported-class-method"
                        call_form = "imported-class-method"
                    else:
                        symbol = imported_symbol
                        resolution_kind = "imported-symbol"
                if target_class is None:
                    if not symbol or symbol not in functions.get(target_module, set()):
                        continue
                    target_definition_line = function_lines[target_module][symbol]
                else:
                    target_definition_line = class_methods[target_module][target_class][symbol]
            emit(call_refs, {
                "id": _id(
                    "call", module, str(node.lineno), str(node.col_offset),
                    target_module, target_class or "", symbol, call_form or "",
                ),
                "kind": "call-site-reference", "source_module": module,
                "source_file": source_file, "target_module": target_module,
                "target_file": modules[target_module].relative_to(root_path).as_posix(),
                "symbol": symbol, "target_class": target_class,
                "target_method_kind": target_method_kind, "line": node.lineno,
                "column": node.col_offset, "call_form": call_form,
                "resolution_kind": resolution_kind,
                "caller_scope": caller_scope,
                "caller_function": caller_function,
                "caller_definition_line": caller_definition_line,
                "caller_class": (
                    parent_nodes[scope].name
                    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and isinstance(parent_nodes.get(scope), ast.ClassDef)
                    else None
                ),
                "caller_method": (
                    scope.name
                    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and isinstance(parent_nodes.get(scope), ast.ClassDef)
                    else None
                ),
                "receiver_kind": receiver_kind,
                "inheritance_depth": inheritance_depth,
                "target_definition_line": target_definition_line,
                "status": "resolved-in-repo",
            })

    call_chains, call_chains_truncated = _build_call_chains(call_refs)
    partial = (
        files_truncated or ast_truncated or refs_truncated or call_chains_truncated
        or bool(parse_errors)
    )
    return {
        "schema": "mizan.cross-file-references.v1",
        "state": "partial" if partial else "complete",
        "modules_indexed": len(trees),
        "source_files_considered": len(candidates),
        "file_limit": MAX_FILES,
        "source_bytes": source_bytes,
        "file_byte_limit": MAX_FILE_BYTES,
        "total_source_byte_limit": MAX_TOTAL_SOURCE_BYTES,
        "skipped_large_files": skipped_large_files[:100],
        "ast_nodes": ast_nodes,
        "ast_node_limit": MAX_AST_NODES,
        "references_limit": MAX_REFERENCES,
        "module_imports": module_refs,
        "symbol_references": symbol_refs,
        "call_site_references": call_refs,
        "call_chains": call_chains,
        "call_chain_depth_limit": MAX_CALL_CHAIN_DEPTH,
        "call_chain_path_limit": MAX_CALL_CHAIN_PATHS,
        "call_chain_expansion_limit": MAX_CALL_CHAIN_EXPANSIONS,
        "call_chains_truncated": call_chains_truncated,
        "unresolved_references": unresolved,
        "parse_errors": parse_errors[:100],
        "file_truncated": files_truncated,
        "ast_truncated": ast_truncated,
        "references_truncated": refs_truncated,
        "truncated": partial,
        "runtime_reachability_claimed": False,
        "causal_edges_claimed": 0,
        "interpretation": (
            "Exact static Python import and symbol evidence only. Unresolved "
            "imports, star imports, external modules, dynamic loading, reflection, "
            "and runtime execution are not resolved. Parse errors and every "
            "file/AST/reference/call-chain cap make the report partial. Call-site references apply "
            "only to imported top-level Python functions and one-level module-qualified "
            "function calls. Bounded call chains compose these references to a "
            "maximum depth of eight; they are static candidates, not execution paths. "
            "Instance-variable type inference, multiple/deep inheritance, dynamic "
            "dispatch, and lexically ambiguous bindings remain unresolved. Direct "
            "receiver calls support one explicit local or exactly imported base; "
            "module-qualified imported bases require an exact module alias. "
            "Class receivers resolve only known class/static descriptors."
        ),
    }
