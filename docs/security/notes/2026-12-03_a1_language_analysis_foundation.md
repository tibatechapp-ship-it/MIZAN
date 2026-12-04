# A1 — Language Analysis Foundation (first isolated slice)

Status: implementation prototype; not production scanner integration.

## Scope delivered

- Adds provider-neutral syntax records: SourceSpan, SyntaxNode,
  ParseDiagnostic, and ParseResult, including source digest and parse state.
- Adds a standard-library Python AST adapter with bounded node collection.
- Preserves parent/child relationships, node kinds, selected identifiers,
  dotted call targets, and source spans.
- Syntax errors fail closed: no partial tree is returned.
- Node-limit exhaustion is visible as partial, never as a complete parse.
- Adapter selection is explicit. Unsupported languages raise
  UnsupportedLanguageError; source is never guessed or parsed as Python.
- Custom adapters can be injected without adding a runtime dependency.

## Coordinate contract

Line numbers are one-based. Columns are zero-based. Python AST col_offset
and end_col_offset are UTF-8 byte offsets, not Unicode code-point offsets.
Consumers must preserve that distinction when rendering source excerpts.

Node IDs are deterministic for the same source and adapter version, but are
parse-local identifiers. They are not stable across edits and must not be
used as persistent cross-revision identities.

## Explicit non-claims

This slice does not:
- modify analyzer.py or the production scan path;
- add or alter any security rule or finding;
- implement JavaScript, TypeScript, Go, Java, or PHP parsing;
- perform symbol resolution, call-graph construction, inheritance analysis,
  taint propagation, or cross-file analysis;
- prove semantic correctness or security properties.

The Tree-sitter spike remains experimental. Its pinned TypeScript grammar was
not accepted against the measured corpus. JavaScript and TypeScript therefore
require separately adjudicated adapters before security-rule work is enabled.

## Acceptance tests

tests/test_language_analysis.py checks parse success/failure, explicit
unsupported-language behavior, source coordinates, bounded traversal,
parent/child consistency, call-target extraction, deterministic parse-local
IDs, and adapter injection.

This is a foundation milestone, not completion of A1. The next increment is
a TypeScript compiler-backed adapter spike and an independently evaluated
JavaScript parser candidate, followed by symbol/scope records. Production
integration remains blocked until parser quality and regression gates pass.
