# A2 — JavaScript/TypeScript symbols and scopes (conservative inventory)

## Scope

The optional Tree-sitter adapter now feeds a first declaration-and-scope
inventory for JavaScript, JSX, TypeScript, and TSX. It reuses the common
ScopeRecord and SymbolRecord shapes.

## Currently inventoried

- Module scope.
- Function scopes for declarations, expressions, arrows, and methods.
- Class scopes, plus interface, enum, namespace, block, loop, and catch scopes.
- Function parameters, including common rest, object, and array binding patterns.
- Variable declarations with const/let/var distinction; var is conservatively
  assigned to the nearest function or module scope.
- Class, method, interface, type alias, enum, and namespace declarations.
- Default, named, aliased, and namespace import bindings as declarations only.
- Deterministic scope/symbol IDs and source spans.

## Deliberate limitations

- This is a declaration inventory, not a complete ECMAScript/TypeScript binder.
- Result status reports parser completeness only; the semantic complete property remains false by design until broader binding and reference semantics exist.
- Supported same-file lexical references are resolved conservatively to local, enclosing, or module declarations.
- Type identifiers are resolved against the limited type-symbol inventory; generic type parameters are recorded in their owning scope.
- Unresolved globals remain unresolved; property names and import source strings are not treated as lexical references.
- Imports are recorded and references may bind to the import declaration, but import targets are not resolved to local modules or package exports.
- No TypeScript type checking, overload/signature merging, declaration merging,
  ambient/global augmentation, namespace merging, decorators, macros, JSX
  framework semantics, dynamic scope, eval/with modeling, or module resolution.
- Lexical edge cases and advanced binding patterns may remain incomplete;
  parser recovery is surfaced as partial status rather than treated as complete.
- No security findings, taint propagation, production scanner integration,
  or source execution.

## Tests and acceptance

The optional parser CI job runs the complete suite with the exact-pinned
Tree-sitter extra installed. New fixtures cover declarations, parameter
patterns, block/var scope distinctions, classes/methods, TypeScript declarations,
imports, destructuring, catch bindings, malformed syntax, and deterministic IDs.
The inventory is not approved for production security decisions until reference
resolution, module binding, adversarial fixtures, and measured precision/recall
are implemented.
