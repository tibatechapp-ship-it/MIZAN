# Python module/import symbol index

## Purpose

`mizan.python_module_index` builds a read-only index over an explicit mapping
of relative Python source paths to source text. It parses AST only; it does not
import, execute, install, or fetch project code.

The index is a preparatory component for bounded project-level analysis. It
does not itself perform taint propagation or report vulnerabilities.

## Resolved evidence

- Source path to Python module/package names, including `__init__.py`.
- Unique top-level functions and classes.
- Class method declarations and bounded module-scope receiver types from explicit
  constructor assignments and simple aliases.
- Explicit `import package.module as alias` bindings.
- Explicit `from module import symbol as alias` bindings.
- Relative imports when the referenced module is present in the supplied file
  set.
- Direct same-module and imported function calls, explicit imported-class
  method syntax such as `Backend.create(...)`, and receiver method target sets
  when explicit type evidence is supplied. Call resolution requires the caller
  to supply names bound in the current lexical scope; shadowed aliases are not
  resolved.

## Conservative boundaries

- No star-import expansion.
- No dynamic imports, `getattr`, monkey-patching, re-exports, namespace-package
  discovery, or runtime import hooks.
- Instance receiver inference is limited to module-scope direct assignments
  from explicit imported class constructors, simple aliases, and complete
  class unions returned by a supported factory summary. Reassignment to an
  unknown value and unsupported control-flow blocks invalidate receiver
  evidence. The Flask proxy expression
  `current_app.postgraas_backend` is not yet connected to the factory summary.
- No overload/decorator dispatch or call graph construction.
- Missing, ambiguous, invalid, or syntactically broken modules are reported as
  diagnostics or left unresolved; the index does not guess.

## Factory return inference

A separate bounded helper can inspect a module-scope dictionary of explicit
imported class symbols and a factory function that constructs from that mapping.
A dynamic key returns the complete possible class union; a constant key selects
one class. If any mapping value is unresolved, the helper returns no partial
union. `resolve_call_targets` can then return all matching method symbols for
an explicit receiver-type union. This does not determine which backend is
selected at runtime.

## Postgraas relevance

The pinned Postgraas backend factory maps `docker` and `pg_cluster` to the
`DockerBackend` and `PGClusterBackend` classes. The index can report both as
possible factory return types, but cannot select one without the runtime config.
It also resolves the explicit relative driver import from
`postgraas_server.backends.postgres_cluster` to
`postgres_cluster_driver`, which this index can resolve. It does not resolve
the dynamic `current_app.postgraas_backend` receiver, select the configured
backend implementation, or establish the complete request-to-SQL path. The
CVE-2018-25088 sample therefore remains out of scope and unscored.

## Safety

The input is caller-supplied source text. Analysis is AST-only and
`execution_performed=false`. This index is not integrated into `mizan scan`.
