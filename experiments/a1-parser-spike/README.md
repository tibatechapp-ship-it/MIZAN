# A1 JavaScript / TypeScript parser evaluation

This directory is an isolated evaluation harness. It is **not** imported by
MIZAN, is not a production scanner dependency, and emits no security findings.

## Current corpus

Seven source files are copied from three public repositories, pinned to
immutable commits and accompanied by exact upstream LICENSE texts:

| Repository | Commit | License | Files |
|---|---|---|---:|
| expressjs/express | `43fca52d28a422c8be48fd489cbd4f2d6152bab6` | MIT | 2 JavaScript |
| vuejs/core | `ad81e5497830228a152df858a5b0516a2e7fc42b` | MIT | 2 TypeScript + 1 TSX |
| vitejs/vite | `c126c33a8bf9d7b7ad0adce2a37d8b434c6a76c3` | MIT | 1 TSX + 1 JSX |

Every vendored source is linked to its upstream path and Git blob SHA in
`corpus/manifest.json`. The evaluator recomputes Git's blob SHA-1 over each
vendored file and checks it against the pinned upstream value. Exact upstream
license texts are retained under `corpus/licenses/` and checked the same way.
Original source headers are preserved.

The seven upstream files are positive syntax examples. Six hand-authored
controls remain separate: valid JS/TS/TSX and malformed JS/TS/TSX. Labels are
recorded in the manifest before parser output is evaluated. This is a manually
reviewed bounded reference set, not a statistically representative sample.

## Run

Requires Node.js 24 and npm:

```sh
npm install --no-save --ignore-scripts --no-audit --no-fund --package-lock=false @typescript/typescript6@6.0.2 acorn@8.19.0
node --max-old-space-size=512 evaluate.mjs --output results.json
```

The harness asserts exact parser API versions, checks source and license
provenance, and applies explicit corpus/file/AST-node budgets. It reports
per-parser true accepts, true rejects, false accepts, false rejects, parser
diagnostics, node counts, and elapsed time. Acorn is evaluated only on
JavaScript samples; TypeScript is evaluated on JS, JSX, TS, and TSX syntax.

## Interpretation limits

- Passing this corpus does not establish field accuracy or production readiness.
- Seven real-world files are a first provenance slice, not a broad ecosystem sample.
- Labels describe syntax validity, not type correctness, build success, runtime
  behavior, or semantic completeness.
- TypeScript may recover nodes after syntax errors. Any parse diagnostic means
  failed; recovered nodes are diagnostic context only, never a complete tree.
- Acorn does not parse JSX; JSX/TSX cases are assigned to TypeScript.
- Timings on these small files are smoke measurements, not benchmarks.

## Acceptance boundary

No adapter is added to `src/mizan/language_analysis.py`. Production acceptance
still requires a larger stratified corpus, independently reviewed labels,
malformed and edge syntax, source-span parity including Unicode, parser
disagreement analysis, deterministic behavior, bounded CPU/memory on hostile
inputs, and explicit dependency/license/maintenance review.
