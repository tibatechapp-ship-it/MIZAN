# A1 — repository-level Python import and relationship index

The caller supplies an in-memory mapping of relative paths to source strings.
The analyzer performs no filesystem reads, import loading, network access, or
code execution.

## Implemented scope

- Deterministic module index for .py and .pyi files; dotted package paths are accepted only when every package directory contains __init__.py. Namespace-package paths are deliberately unresolved.
- Explicit from-import resolution, aliases, and relative imports.
- Cross-file direct calls to uniquely resolved top-level functions/classes.
- Cross-file inheritance for uniquely resolved imported classes.
- Ambiguous, external, shadowed, star-import, and unresolved cases remain
  explicit non-edges.
- Invalid paths and syntax errors are reported without aborting valid files.

## Deliberate exclusions

No import-module attribute dispatch, namespace packages, dynamic imports,
sys.path emulation, third-party environment resolution, wildcard expansion,
arbitrary re-export evaluation, type inference, MRO, virtual dispatch, or
taint propagation. This is not connected to the production scanner and emits
no security findings. Static edges do not prove runtime reachability.

## Validation

Fixtures cover relative imports, aliases, imported inheritance, external
modules, duplicate module names, shadowed bindings, star imports, invalid
paths, and syntax errors.
