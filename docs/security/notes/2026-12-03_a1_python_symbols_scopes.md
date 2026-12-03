# A1 — Python Symbols and Scopes (isolated prototype)

This increment extends the provider-neutral syntax foundation with a
conservative Python-only lexical symbol inventory.

## Delivered

- Scope records for module, function, class, lambda, and comprehension scopes.
- Symbol records for variables, parameters, functions, classes, imports, and
  exception bindings.
- Name-reference records with source spans and resolution outcomes:
  local, enclosing, module, builtin, or unresolved.
- Explicit handling for global and nonlocal declarations, including searching
  past intermediate function scopes that do not bind a nonlocal name.
- Class namespace is not treated as an enclosing closure for methods.
- Comprehension iteration variables receive a separate scope.
- Star imports and dynamic name-resolution operations produce partial-analysis
  diagnostics; they are not silently treated as complete.
- Syntax errors fail closed with no partial symbol graph.
- Stable source digest and deterministic parse-local IDs.

## Boundaries

This is a static lexical inventory, not a full Python compiler symbol table.
It does not resolve imported modules, infer runtime values, model descriptor
lookup, execute decorators, or prove that a reference is safe. Dynamic
operations such as eval/exec/globals/locals/vars and star imports explicitly
reduce completeness. Pattern matching bindings are only partially modeled.
The result is not connected to production findings or the default scan path.

The resolver is intentionally conservative. In particular, class namespaces
are skipped when resolving free names from method scopes, matching Python's
lexical lookup behavior rather than treating class attributes as closures.

## Tests

The focused suite covers module/function bindings, imports, parameters,
enclosing-function resolution, method/class-scope separation, global and
nonlocal declarations, comprehension scopes, partial diagnostics, and
fail-closed syntax errors.

## Next

Use these records as the input to a separately tested intra-module call graph.
Do not enable taint propagation or production security rules from this
prototype until resolution ambiguity and false-positive behavior are measured.
