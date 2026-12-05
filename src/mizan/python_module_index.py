"""Read-only AST index for explicit Python imports and module symbols.

The index resolves names only when a pinned source file and import statement
provide an unambiguous static relationship. It does not import or execute code.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass(frozen=True, slots=True)
class ModuleSymbol:
    module: str
    name: str
    kind: str
    path: str
    line: int
    owner: str | None = None


@dataclass(frozen=True, slots=True)
class ImportBinding:
    local_name: str
    module_name: str
    symbol_name: str | None = None


@dataclass(frozen=True, slots=True)
class PythonModule:
    name: str
    path: str
    package: str
    functions: dict[str, ModuleSymbol]
    classes: dict[str, ModuleSymbol]
    methods: dict[str, dict[str, ModuleSymbol]]
    imports: dict[str, ImportBinding]


@dataclass(frozen=True, slots=True)
class PythonModuleIndex:
    modules: dict[str, PythonModule]
    path_to_module: dict[str, str]
    diagnostics: tuple[dict, ...]

    def resolve_call(
        self,
        module_path: str,
        call: ast.Call,
        *,
        bound_names: set[str],
        receiver_types: dict[
            str, ModuleSymbol | tuple[ModuleSymbol, ...]
        ] | None = None,
    ) -> ModuleSymbol | None:
        """Resolve only when exactly one explicit call target is supported."""
        targets = self.resolve_call_targets(
            module_path, call, bound_names=bound_names,
            receiver_types=receiver_types,
        )
        return targets[0] if len(targets) == 1 else None

    def resolve_call_targets(
        self,
        module_path: str,
        call: ast.Call,
        *,
        bound_names: set[str],
        receiver_types: dict[
            str, ModuleSymbol | tuple[ModuleSymbol, ...]
        ] | None = None,
    ) -> tuple[ModuleSymbol, ...]:
        """Resolve a direct import or a bounded union of explicit receiver methods."""
        module_name = self.path_to_module.get(_normalise_path(module_path))
        if module_name is None:
            return ()
        current = self.modules.get(module_name)
        if current is None:
            return ()

        parts = _attribute_parts(call.func)
        if not parts:
            return ()

        receiver_name = ".".join(parts[:-1]) if len(parts) > 1 else ""
        receiver_value = (receiver_types or {}).get(receiver_name)
        if receiver_value is not None and len(parts) > 1:
            receiver_symbols = (
                receiver_value
                if isinstance(receiver_value, tuple)
                else (receiver_value,)
            )
            targets: dict[tuple[str, str, str], ModuleSymbol] = {}
            for receiver_symbol in receiver_symbols:
                if receiver_symbol.kind != "class":
                    continue
                receiver_module = self.modules.get(receiver_symbol.module)
                if receiver_module is None:
                    continue
                method = receiver_module.methods.get(
                    receiver_symbol.name, {}
                ).get(parts[-1])
                if method is not None:
                    targets[(method.module, method.owner or "", method.name)] = method
            return tuple(targets.values())

        if parts[0] in bound_names:
            return ()
        if len(parts) == 1:
            local_symbol = (
                current.functions.get(parts[0])
                or current.classes.get(parts[0])
            )
            if local_symbol is not None:
                return (local_symbol,)
        if len(parts) == 2 and parts[0] in current.classes:
            local_method = current.methods.get(parts[0], {}).get(parts[1])
            if local_method is not None:
                return (local_method,)
        binding = current.imports.get(parts[0])
        if binding is None:
            return ()

        if binding.symbol_name is not None:
            target_module = self.modules.get(binding.module_name)
            if target_module is None:
                return ()
            if len(parts) == 1:
                symbol = (
                    target_module.functions.get(binding.symbol_name)
                    or target_module.classes.get(binding.symbol_name)
                )
                return (symbol,) if symbol is not None else ()
            class_symbol = target_module.classes.get(binding.symbol_name)
            if class_symbol is not None and len(parts) == 2:
                method = target_module.methods.get(
                    binding.symbol_name, {}
                ).get(parts[1])
                return (method,) if method is not None else ()
            return ()

        target_module_name = binding.module_name
        if len(parts) > 1:
            intermediate = parts[1:-1]
            if intermediate:
                target_module_name += "." + ".".join(intermediate)
            target_name = parts[-1]
        else:
            return ()
        target_module = self.modules.get(target_module_name)
        if target_module is None:
            return ()
        symbol = (
            target_module.functions.get(target_name)
            or target_module.classes.get(target_name)
        )
        return (symbol,) if symbol is not None else ()


def _normalise_path(path: str) -> str:
    return str(PurePosixPath(path))


def _module_parts(path: str) -> tuple[str, str]:
    pure = PurePosixPath(path)
    if pure.suffix != ".py" or pure.is_absolute() or ".." in pure.parts:
        raise ValueError(f"expected a relative Python source path: {path}")
    parts = list(pure.parts)
    if parts[-1] == "__init__.py":
        parts.pop()
        module_parts = parts
        package_parts = parts
    else:
        parts[-1] = pure.stem
        module_parts = parts
        package_parts = parts[:-1]
    return ".".join(module_parts), ".".join(package_parts)


def _resolve_relative_module(package: str, level: int, module: str | None) -> str:
    if level == 0:
        return module or ""
    parts = package.split(".") if package else []
    keep = max(0, len(parts) - (level - 1))
    resolved = parts[:keep]
    if module:
        resolved.extend(module.split("."))
    return ".".join(resolved)


def _attribute_parts(node: ast.AST) -> tuple[str, ...]:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return ()
    parts.append(current.id)
    return tuple(reversed(parts))



def _assignment_target_names(target: ast.AST) -> tuple[str, ...]:
    if isinstance(target, ast.Name):
        return (target.id,)
    if isinstance(target, ast.Attribute):
        parts = _attribute_parts(target)
        return (".".join(parts),) if parts else ()
    if isinstance(target, (ast.Tuple, ast.List)):
        return tuple(
            name for item in target.elts
            for name in _assignment_target_names(item)
        )
    return ()


def _assignment_target_names_for_factory(
    targets: tuple[ast.expr, ...] | list[ast.expr],
) -> tuple[str, ...]:
    names: list[str] = []
    for target in targets:
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            names.extend(_assignment_target_names_for_factory(target.elts))
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            names.append(target.value.id)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            names.append(target.value.id)
    return tuple(names)


def _factory_function_bound_names(
    function: ast.FunctionDef,
) -> set[str]:
    names = {
        item.arg for item in (
            list(function.args.posonlyargs)
            + list(function.args.args)
            + list(function.args.kwonlyargs)
        )
    }

    class BoundNameCollector(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if node is not function:
                names.add(node.name)
                return
            for statement in node.body:
                self.visit(statement)

        def visit_AsyncFunctionDef(self, node):
            names.add(node.name)

        def visit_ClassDef(self, node):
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

        def visit_Call(self, node):
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.attr in {
                    "clear", "pop", "popitem", "setdefault", "update"
                }
            ):
                names.add(node.func.value.id)
            self.generic_visit(node)

    BoundNameCollector().visit(function)
    return names


def infer_factory_return_types(
    module_path: str,
    source: str,
    function_name: str,
    index: PythonModuleIndex,
) -> tuple[ModuleSymbol, ...]:
    """Infer the complete class set returned by a simple factory function.

    Supported forms are direct imported-class construction and construction
    from a module-scope dictionary whose values are all explicit imported
    class symbols. A dynamic dictionary key yields the complete value union.
    Any unresolved mapping value makes the factory result unresolved.
    """
    path = _normalise_path(module_path)
    try:
        tree = ast.parse(source, filename=path, type_comments=True)
    except SyntaxError:
        return ()

    class_maps: dict[str, dict[object, ModuleSymbol]] = {}
    for statement in tree.body:
        if isinstance(statement, ast.Assign):
            if any(
                not isinstance(target, ast.Name) for target in statement.targets
            ):
                for target_name in _assignment_target_names_for_factory(
                    statement.targets
                ):
                    class_maps.pop(target_name, None)
                continue
            targets = _assignment_target_names_for_factory(statement.targets)
            if not isinstance(statement.value, ast.Dict):
                for target_name in targets:
                    class_maps.pop(target_name, None)
                continue
            mapping: dict[object, ModuleSymbol] = {}
            complete = True
            for key_node, value_node in zip(
                statement.value.keys, statement.value.values
            ):
                if key_node is None:
                    complete = False
                    break
                symbol = None
                if isinstance(value_node, (ast.Name, ast.Attribute)):
                    constructor = ast.Call(func=value_node, args=[], keywords=[])
                    symbol = index.resolve_call(
                        path, constructor, bound_names=set()
                    )
                if symbol is None or symbol.kind != "class":
                    complete = False
                    break
                key = key_node.value if isinstance(key_node, ast.Constant) else None
                if key in mapping:
                    complete = False
                    break
                mapping[key] = symbol
            for target_name in targets:
                if complete and mapping:
                    class_maps[target_name] = mapping
                else:
                    class_maps.pop(target_name, None)
        elif isinstance(statement, ast.AnnAssign):
            if isinstance(statement.target, ast.Name):
                class_maps.pop(statement.target.id, None)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                for target_name in _assignment_target_names_for_factory((target,)):
                    class_maps.pop(target_name, None)
        elif isinstance(statement, ast.AugAssign):
            for target_name in _assignment_target_names_for_factory(
                (statement.target,)
            ):
                class_maps.pop(target_name, None)
        elif isinstance(statement, (ast.If, ast.For, ast.AsyncFor, ast.While,
                                    ast.Try, ast.With, ast.AsyncWith, ast.Match)):
            class_maps.clear()
        elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            call_func = statement.value.func
            if (
                isinstance(call_func, ast.Attribute)
                and isinstance(call_func.value, ast.Name)
                and call_func.value.id in class_maps
            ):
                class_maps.pop(call_func.value.id, None)

    functions = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == function_name
    ]
    if len(functions) != 1 or functions[0].decorator_list:
        return ()
    function = functions[0]
    function_bound_names = _factory_function_bound_names(function)

    return_nodes: list[ast.Return] = []

    class ReturnCollector(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if node is function:
                for statement in node.body:
                    self.visit(statement)

        def visit_AsyncFunctionDef(self, _node):
            return

        def visit_ClassDef(self, _node):
            return

        def visit_Return(self, node):
            return_nodes.append(node)

    ReturnCollector().visit(function)
    if not return_nodes:
        return ()

    found: dict[tuple[str, str], ModuleSymbol] = {}
    for return_node in return_nodes:
        value = return_node.value
        if not isinstance(value, ast.Call):
            return ()
        if (
            isinstance(value.func, ast.Subscript)
            and isinstance(value.func.value, ast.Name)
        ):
            if value.func.value.id in function_bound_names:
                return ()
            mapping = class_maps.get(value.func.value.id)
            if not mapping:
                return ()
            key_node = value.func.slice
            if isinstance(key_node, ast.Constant):
                symbol = mapping.get(key_node.value)
                if symbol is None:
                    return ()
                found[(symbol.module, symbol.name)] = symbol
            else:
                for symbol in mapping.values():
                    found[(symbol.module, symbol.name)] = symbol
            continue
        symbol = index.resolve_call(
            path, value, bound_names=function_bound_names
        )
        if symbol is None or symbol.kind != "class":
            return ()
        found[(symbol.module, symbol.name)] = symbol

    return tuple(found[key] for key in sorted(found))


def infer_explicit_instance_types(
    module_path: str,
    source: str,
    index: PythonModuleIndex,
) -> dict[str, ModuleSymbol]:
    """Infer module-scope receiver types from explicit class construction.

    Only straight-line assignments are followed. Reassignments to unknown
    values and assignments inside unsupported control-flow blocks invalidate
    the affected receiver binding.
    """
    path = _normalise_path(module_path)
    try:
        tree = ast.parse(source, filename=path, type_comments=True)
    except SyntaxError:
        return {}

    inferred: dict[str, ModuleSymbol] = {}

    def assigned_class(value: ast.AST | None) -> ModuleSymbol | None:
        if isinstance(value, ast.Name):
            return inferred.get(value.id)
        if isinstance(value, ast.Attribute):
            parts = _attribute_parts(value)
            return inferred.get(".".join(parts)) if parts else None
        if isinstance(value, ast.Call):
            symbol = index.resolve_call(
                path, value, bound_names=set(), receiver_types=inferred
            )
            if symbol is not None and symbol.kind == "class":
                return symbol
        return None

    unsupported = (
        ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With,
        ast.AsyncWith, ast.Match,
    )
    for statement in tree.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(statement, unsupported):
            # Branch/loop/exception joins are not modeled by this receiver
            # index; invalidate every receiver type rather than guess.
            inferred.clear()
            continue
        if isinstance(statement, ast.Delete):
            for target in statement.targets:
                for name in _assignment_target_names(target):
                    inferred.pop(name, None)
            continue
        if isinstance(statement, ast.Assign):
            if any(
                isinstance(target, (ast.Tuple, ast.List))
                for target in statement.targets
            ):
                for target in statement.targets:
                    for name in _assignment_target_names(target):
                        inferred.pop(name, None)
                continue
            targets = tuple(
                name for target in statement.targets
                for name in _assignment_target_names(target)
            )
            symbol = assigned_class(statement.value)
            for name in targets:
                if symbol is None:
                    inferred.pop(name, None)
                else:
                    inferred[name] = symbol
            continue
        if isinstance(statement, ast.AnnAssign):
            targets = _assignment_target_names(statement.target)
            symbol = assigned_class(statement.value)
            for name in targets:
                if symbol is None:
                    inferred.pop(name, None)
                else:
                    inferred[name] = symbol
            continue
        if isinstance(statement, ast.AugAssign):
            for name in _assignment_target_names(statement.target):
                inferred.pop(name, None)

    return inferred


def build_python_module_index(sources: dict[str, str]) -> PythonModuleIndex:
    """Index explicit imports and top-level functions/classes in source files."""
    parsed: dict[str, tuple[str, str, ast.Module]] = {}
    path_to_module: dict[str, str] = {}
    diagnostics: list[dict] = []

    for raw_path, source in sorted(sources.items()):
        path = _normalise_path(raw_path)
        try:
            module_name, package = _module_parts(path)
        except ValueError as exc:
            diagnostics.append({
                "code": "invalid_python_module_path",
                "path": path,
                "message": str(exc),
            })
            continue
        if module_name in parsed:
            diagnostics.append({
                "code": "duplicate_module_name",
                "path": path,
                "module": module_name,
                "message": (
                    "More than one source path maps to the same Python module name."
                ),
            })
            continue
        try:
            tree = ast.parse(source, filename=path, type_comments=True)
        except SyntaxError as exc:
            diagnostics.append({
                "code": "python_module_syntax_error",
                "path": path,
                "line": int(exc.lineno or 1),
                "column": max(0, (exc.offset or 1) - 1),
                "message": exc.msg,
            })
            continue
        parsed[module_name] = (path, package, tree)
        path_to_module[path] = module_name

    modules: dict[str, PythonModule] = {}
    module_names = set(parsed)
    for module_name, (path, package, tree) in parsed.items():
        functions: dict[str, ModuleSymbol] = {}
        classes: dict[str, ModuleSymbol] = {}
        methods: dict[str, dict[str, ModuleSymbol]] = {}
        imports: dict[str, ImportBinding] = {}

        ambiguous_functions: set[str] = set()
        ambiguous_classes: set[str] = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in functions:
                    functions.pop(node.name, None)
                    ambiguous_functions.add(node.name)
                    diagnostics.append({
                        "code": "ambiguous_module_symbol",
                        "path": path,
                        "module": module_name,
                        "symbol": node.name,
                        "message": "Duplicate top-level function name is not resolved.",
                    })
                elif node.name not in ambiguous_functions:
                    functions[node.name] = ModuleSymbol(
                        module=module_name, name=node.name,
                        kind="function", path=path,
                        line=int(getattr(node, "lineno", 1)),
                    )
            elif isinstance(node, ast.ClassDef):
                if node.name in classes:
                    classes.pop(node.name, None)
                    methods.pop(node.name, None)
                    ambiguous_classes.add(node.name)
                    diagnostics.append({
                        "code": "ambiguous_module_symbol",
                        "path": path,
                        "module": module_name,
                        "symbol": node.name,
                        "message": "Duplicate top-level class name is not resolved.",
                    })
                    continue
                if node.name in ambiguous_classes:
                    continue
                classes[node.name] = ModuleSymbol(
                    module=module_name, name=node.name,
                    kind="class", path=path,
                    line=int(getattr(node, "lineno", 1)),
                )
                class_methods: dict[str, ModuleSymbol] = {}
                ambiguous_methods: set[str] = set()
                for member in node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if member.name in class_methods:
                            class_methods.pop(member.name, None)
                            ambiguous_methods.add(member.name)
                            diagnostics.append({
                                "code": "ambiguous_module_symbol",
                                "path": path,
                                "module": module_name,
                                "symbol": f"{node.name}.{member.name}",
                                "message": "Duplicate method name is not resolved.",
                            })
                            continue
                        if member.name in ambiguous_methods:
                            continue
                        class_methods[member.name] = ModuleSymbol(
                            module=module_name, name=member.name,
                            kind="method", path=path,
                            line=int(getattr(member, "lineno", 1)),
                            owner=node.name,
                        )
                methods[node.name] = class_methods

        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        local_name = alias.asname
                        imported_module = alias.name
                    else:
                        local_name = alias.name.split(".")[0]
                        imported_module = local_name
                    imports[local_name] = ImportBinding(
                        local_name=local_name, module_name=imported_module
                    )
            elif isinstance(node, ast.ImportFrom):
                base_module = _resolve_relative_module(
                    package, int(node.level), node.module
                )
                for alias in node.names:
                    if alias.name == "*":
                        diagnostics.append({
                            "code": "star_import_not_indexed",
                            "path": path,
                            "line": int(getattr(node, "lineno", 1)),
                            "message": "Star imports are not expanded.",
                        })
                        continue
                    imported_submodule = (
                        f"{base_module}.{alias.name}" if base_module else alias.name
                    )
                    if node.module is None and imported_submodule in module_names:
                        imports[alias.asname or alias.name] = ImportBinding(
                            local_name=alias.asname or alias.name,
                            module_name=imported_submodule,
                        )
                    else:
                        imports[alias.asname or alias.name] = ImportBinding(
                            local_name=alias.asname or alias.name,
                            module_name=base_module,
                            symbol_name=alias.name,
                        )

        class ModuleRebindingCollector(ast.NodeVisitor):
            def __init__(self):
                self.names: set[str] = set()

            def visit_FunctionDef(self, node):
                self.names.add(node.name)

            def visit_AsyncFunctionDef(self, node):
                self.names.add(node.name)

            def visit_ClassDef(self, node):
                self.names.add(node.name)

            def visit_Name(self, node):
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    self.names.add(node.id)

        rebinding_collector = ModuleRebindingCollector()
        for statement in tree.body:
            rebinding_collector.visit(statement)
        for local_name in set(imports) & rebinding_collector.names:
            imports.pop(local_name, None)
            diagnostics.append({
                "code": "import_binding_shadowed",
                "path": path,
                "module": module_name,
                "symbol": local_name,
                "message": (
                    "An import alias is rebound in this module; it is not resolved."
                ),
            })

        modules[module_name] = PythonModule(
            name=module_name,
            path=path,
            package=package,
            functions=functions,
            classes=classes,
            methods=methods,
            imports=imports,
        )

    return PythonModuleIndex(
        modules=modules,
        path_to_module=path_to_module,
        diagnostics=tuple(diagnostics),
    )
