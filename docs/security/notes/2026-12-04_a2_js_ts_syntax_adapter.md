# A2 — JavaScript/TypeScript syntax adapter (first vertical slice)

## Scope

This increment adds an opt-in structural parser adapter for JavaScript, JSX,
TypeScript, and TSX to the provider-neutral syntax records introduced by A1.
It does not connect the adapter to the production scanner or emit security
findings.

## Dependency boundary

The three parser distributions are exact-pinned in the optional
tree-sitter-analysis extra only:

- tree-sitter==0.27.0
- tree-sitter-javascript==0.25.0
- tree-sitter-typescript==0.23.2

The normal installation remains unchanged. Importing
mizan.language_analysis does not import Tree-sitter. Call
tree_sitter_adapters() explicitly to load the optional grammars, then pass
the returned adapter tuple to adapter_for_path(path, adapters).

## Supported suffixes

| Grammar | Suffixes |
|---|---|
| JavaScript (including JSX grammar) | .js, .jsx, .mjs, .cjs |
| TypeScript | .ts, .mts, .cts |
| TSX | .tsx |

The extension chooses a grammar; it does not prove that the source conforms
to the project's build configuration or module settings.

## Parse contract

- Produces the existing ParseResult and SyntaxNode records.
- Node IDs are deterministic within a parse and parent/child references are retained.
- Source coordinates use one-based lines and zero-based UTF-8 byte columns.
- Function/class/type declaration names are syntax labels only.
- Call/new expressions expose the source spelling of the callee/constructor
  when it is a bounded single-line fragment. This is not symbol resolution.
- ERROR/MISSING nodes and node-limit truncation produce status='partial'
  with explicit diagnostics; a recovered tree is never labelled complete.
- Source is parsed in memory and never executed or written to disk.

## Explicit non-goals

A separate declaration/scope inventory is being developed in the next A2 increment.
This parser adapter itself does not resolve JavaScript/TypeScript Symbols/Scopes,
imports/modules, call graph, inheritance graph, types, framework semantics, taint,
security rules, production scanner integration, or runtime execution.
A successful parse is not evidence of security correctness or vulnerability
coverage.

## Tests

The optional CI job installs the extra and runs the dedicated adapter tests.
The normal Python matrix also discovers these tests but skips them when the
optional parser packages are absent. The ordinary MIZAN install has no new
runtime dependency.
