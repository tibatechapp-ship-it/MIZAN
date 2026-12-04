# A1 JavaScript / TypeScript parser spike

This directory is an isolated evaluation harness. It is **not** imported by
MIZAN, is not a production scanner dependency, and emits no security findings.

## Run

Requires Node.js 24 and npm:

```sh
npm install --no-save --ignore-scripts --no-audit --no-fund --package-lock=false @typescript/typescript6@6.0.2 acorn@8.19.0
node evaluate.mjs --output results.json
```

The workflow installs exact direct versions and records the actual runtime and
parser versions in the JSON artifact. It does not change the Python package's
runtime dependency set.

## What it measures

- Acorn and TypeScript parser agreement on one valid and one invalid modern
  JavaScript fixture.
- TypeScript parser handling of TypeScript and TSX syntax.
- Parse diagnostics, AST node counts, and per-fixture elapsed time.
- Exact parser-version guard and deterministic expected-status assertions.

The fixture set is deliberately small and hand-authored. A passing run is only
a smoke check that the candidate APIs can represent these syntax shapes. It is
**not** a parser accuracy benchmark, real-repository evaluation, semantic
analysis result, security finding, or approval for production integration.

## Acceptance boundary

No adapter is added to `src/mizan/language_analysis.py` by this spike.
Production acceptance still requires a larger adjudicated corpus of pinned
real-world JavaScript / TypeScript / TSX files, malformed and edge syntax,
source-span parity checks, bounded traversal, deterministic IDs, parser
failure behavior, and an explicit dependency / license / maintenance review.

A parser may recover and retain AST nodes even when it reports syntax diagnostics
(the TypeScript candidate does so for the invalid fixtures). The harness treats
any non-empty parse-diagnostic list as `failed`; the reported node count is
diagnostic context only and must never be consumed as a complete syntax tree.
