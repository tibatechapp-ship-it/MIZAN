# A1 JavaScript / TypeScript parser evaluation — 2026-12-04

## Decision boundary

A1 remains a Python standard-library AST prototype. This experiment adds no
production JS/TS adapter, scanner integration, security findings, or Python
runtime dependencies.

## Pinned real-repository corpus

Seven upstream source files are copied without editing. Each file is pinned to
an immutable repository commit and verified by its upstream Git blob SHA-1 at
evaluation time. Exact upstream LICENSE files are included and verified too.

| Repository | Commit | SPDX | Files |
|---|---|---|---:|
| expressjs/express | `43fca52d28a422c8be48fd489cbd4f2d6152bab6` | MIT | 2 |
| vuejs/core | `ad81e5497830228a152df858a5b0516a2e7fc42b` | MIT | 3 |
| vitejs/vite | `c126c33a8bf9d7b7ad0adce2a37d8b434c6a76c3` | MIT | 2 |

Source paths, blob hashes, repository commits, license provenance, and
adjudication notes are recorded in
`experiments/a1-parser-spike/corpus/manifest.json`. The corpus covers
JavaScript, JSX, TypeScript, and TSX. Original source headers are preserved.

The upstream files are positive syntax samples because they are tracked at the
pinned commits and were manually reviewed for syntax validity before candidate
parser execution. This is a small reference set, not an ecosystem-wide sample.
Six hand-authored controls are kept separate: valid JS/TS/TSX and deliberately
malformed JS/TS/TSX. Their labels are declared in the manifest, not inferred
from parser output.

## Evaluation behavior

- TypeScript compatibility package: `@typescript/typescript6@6.0.2`; API asserted as `6.0.3`.
- Acorn: `8.19.0`; applied only to JavaScript samples.
- Node.js: major version 24.
- Source and license Git blob hashes are recomputed and checked.
- Budgets: 32 files, 64 KiB per file, 256 KiB total input, 100,000 AST nodes per parser.
- Node heap capped at 512 MiB; workflow timeout is five minutes.
- Report includes true accepts/rejects, false accepts/rejects, diagnostics,
  AST node counts, and elapsed time.

A parser-recovered tree with syntax diagnostics remains a failed parse. Node
counts are diagnostic context only and are not treated as complete trees.

## What this does not establish

- No type checking, symbol resolution, call graph, taint analysis, or security findings.
- No support claim for every decorator, import attribute, proposal syntax, or compiler configuration.
- No ecosystem-wide accuracy rate from this small corpus.
- No production dependency approval or runtime integration.
- No Unicode source-span parity claim yet; that remains a separate gate.

## Next evidence gate

Expand the sample across more independent repositories and language features;
add adversarial/malformed cases with separately reviewed labels; compare source
coordinates and Unicode offsets; then measure parser disagreements and bounded
CPU/memory behavior. Do not merge this experiment or add a production adapter
until those gates are met.
