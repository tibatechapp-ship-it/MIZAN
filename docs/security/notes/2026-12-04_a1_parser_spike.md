# A1 JavaScript / TypeScript parser evaluation spike — 2026-12-04

## Decision boundary

The A1 foundation currently provides a Python standard-library AST adapter.
It explicitly rejects JavaScript and TypeScript paths and makes no production
scanner integration claim. The next documented increment is parser evaluation,
not enabling new language security rules.

This change adds an isolated Node-based fixture harness under
`experiments/a1-parser-spike/`. It is not imported by MIZAN and adds no Python
runtime dependency.

## Candidates selected for the first smoke slice

- TypeScript compiler parser: `@typescript/typescript6@6.0.2`, the published compatibility package that
  re-exports the TypeScript 6 compiler API, used for JS, TS, and TSX syntax-tree
  construction and parser diagnostics.
- Acorn: `acorn@8.19.0`, used as an independent ECMAScript parser for the
  JavaScript fixtures.

The versions are exact and asserted at runtime. An initial CI run against
`typescript@7.0.2` failed because the expected JavaScript compiler API enums
were not exposed by that package. The experiment was corrected to use the
explicit TypeScript 6 compatibility package rather than assuming the legacy
API exists in the TypeScript 7 package. TypeScript's compiler API guide
warns that the 7.1 API differs; the 6.0.2 compatibility package exposes the
legacy API needed for this isolated evaluation.
Acorn is a small ECMAScript parser with no runtime dependencies and supports
ESM / CommonJS parsing. These facts justify evaluating them, not selecting
them for production.

## Corpus in this slice

Five hand-authored fixtures:
- modern JavaScript valid / invalid;
- TypeScript valid / invalid;
- TSX valid.

The harness records parser versions, Node runtime, parse status, diagnostics,
AST node counts, and elapsed time. It asserts expected parse status and
cross-parser agreement for the JavaScript fixtures. CI runs in a separate
read-only workflow and uploads a 14-day JSON artifact.

## What this does not establish

- No real-repository coverage or independent accuracy rate.
- No support for decorators, Flow, JSX variants beyond the included TSX
  sample, import attributes, proposal syntax, or every compiler option.
- No symbol resolution, call graph, taint analysis, or security-rule support
  for JS / TS.
- No production dependency approval.
- No claim that parser error recovery is safe for security decisions.

## Acceptance gates before any production adapter

1. Expand to a pinned, license-reviewed corpus of real JS / TS / TSX files.
2. Have syntax-validity labels adjudicated independently; include malformed,
   ambiguous, generated, and edge syntax.
3. Measure false accepts, false rejects, parser disagreement, and time / memory
   under explicit file and node budgets.
4. Compare source coordinates and Unicode offsets against the A1
   `SourceSpan` contract.
5. Require incomplete / partial status on parser errors or budget exhaustion;
   never treat a recovered partial tree as a complete parse.
6. Keep all adapters opt-in until the corpus and regression gates pass.

## External references checked 2026-12-04

- TypeScript compiler API guide:
  https://github.com/microsoft/TypeScript/wiki/Using-the-Compiler-API
- TypeScript 6 compatibility package:
  https://www.npmjs.com/package/@typescript/typescript6
- Acorn 8.19.0 package and API:
  https://www.npmjs.com/package/acorn

The references establish candidate identity and documented API shape only.
All performance and parse outcomes must come from the committed CI artifact.
