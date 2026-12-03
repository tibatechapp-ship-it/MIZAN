# Tree-sitter JS/TS parser spike — 2026-12-03

## Purpose and isolation

This branch adds an opt-in measurement harness only. It does not import Tree-sitter
from the product scan path, add a runtime dependency, change findings, or claim
JavaScript/TypeScript security analysis.

## Run in a disposable environment

```sh
python -m pip install tree-sitter tree-sitter-javascript tree-sitter-typescript
python scripts/tree_sitter_spike.py /path/to/repository --output tree-sitter-report.json
python -m unittest tests.test_tree_sitter_spike -v
```

The three parser distributions are loaded only by the experiment. The report
records installed versions, wheel-installed file bytes, license metadata exposed
by package metadata, per-language file counts, parse-error nodes, wall time,
and Python-tracked peak allocation. It explicitly does not call that allocation
native RSS, and it does not treat parse success as security-analysis accuracy.

## Acceptance gates before any product adoption

1. Run on the same frozen JS/TS corpus and retain exact repository SHAs.
2. Publish JS, TS and TSX file counts, parser-error counts, wall time, peak
   Python allocation, and installed distribution footprint.
3. Inspect the actual license files for the parser and each grammar wheel;
   metadata strings alone are not legal clearance.
4. Compare parse-tree behavior on malformed syntax and JSX/TSX fixtures.
5. Keep Tree-sitter out of the product dependency set until the evidence and
   human adoption decision are recorded.

## Measured result — GitHub Actions run 47167832070

Pinned experiment-only distributions:
- `tree-sitter==0.27.0`
- `tree-sitter-javascript==0.25.0`
- `tree-sitter-typescript==0.23.2`

On the MIZAN repository snapshot at this PR head (31 discovered files):
- JavaScript: 20 files, 2 files with parse errors (3 ERROR/MISSING nodes).
- TypeScript: 9 files, zero parse-error files.
- TSX: 2 files, zero parse-error files.
- Total parse time: 0.002203 seconds.
- Peak Python-traced allocation: 26,387 bytes; native parser allocations are excluded.
- No truncation and no file-read/parser-return failures.

The two JavaScript-labelled error fixtures contain TypeScript parameter annotations
(`x: string`, `storedPassword: string`), which are not valid JavaScript grammar:
- `tests/rules/fixtures/nonpython/negative/dynamic-execution/04_comment_mention_js.js`
- `tests/rules/fixtures/nonpython/negative/hardcoded-secret-candidate/05_comparison_shape_js.js`

This is a fixture-extension mismatch, not evidence of a Tree-sitter grammar defect.
The parser correctly surfaces it; the fixture files were not silently excluded.

Installed distribution footprints measured from wheel files:
- tree-sitter 0.27.0: 2,233,670 bytes
- tree-sitter-javascript 0.25.0: 575,710 bytes
- tree-sitter-typescript 0.23.2: 3,138,470 bytes
- Combined: 5,947,850 bytes (about 5.95 MB decimal)

The three installed wheel LICENSE files were inspected and each contains the MIT
License. SHA-256 of the installed license files:
- tree-sitter: `1af0790543fffac99dd3bd290bf83ca963f4f8029065eb6f35638f4df863ae8e`
- tree-sitter-javascript: `2e0110e07abef7c2548b26ec9d6969775617ca539a0dc8dbeeb14d6452c711d1`
- tree-sitter-typescript: `49bf33cf78ef5897e4e161ce1517df7de1ae5042a65b6bcfd44401e0fc606559`

## Frozen external corpus added to CI

The PR-only external-corpus job fetches these repositories at immutable commit
SHAs (not moving branches or tags), checks out each exact SHA, and runs the same
pinned parser harness with a 10,000-file cap:

| Repository | Pinned commit |
|---|---|
| expressjs/express | `43fca52d28a422c8be48fd489cbd4f2d6152bab6` |
| honojs/hono | `717dc17cb80bff270ddc557614fe3c3e1b916a1f` |
| vitest-dev/vitest | `fe3a7b275625b7eac1916274726d0a8f3ca98095` |

The job prints the complete JSON report for each repository into its workflow
log. It measures syntax parser compatibility and cost only. It does not label
parse-error ratios as precision/recall, because no independently adjudicated
ground-truth syntax corpus or security-rule labels are supplied. A truncated
report is explicitly marked partial by the harness.

The first successful external run was MIZAN CI #674 (before the later
bounded source-location diagnostic enhancement):

| Repository | JS | TS | TSX | Total | Files with errors | Error nodes | Parse time | Peak Python-traced memory |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Express | 142 | 0 | 0 | 142 | 0 | 0 | 0.307 s | 2.61 MB |
| Hono | 2 | 394 | 31 | 427 | 8 | 499 | 1.619 s | 11.31 MB |
| Vitest | 269 | 2,249 | 8 | 2,526 | 9 | 48 | 2.935 s | 6.43 MB |
| **Total** | **413** | **2,643** | **39** | **3,095** | **17** | **547** | **4.861 s** | per-repository |

All three reports were complete and untruncated. Peak memory is Python
`tracemalloc` only and excludes native Tree-sitter allocations.

The Hono error-node distribution was dominated by `src/types.ts` (460 of 499
nodes); the remaining flagged files were `src/context.ts`,
`src/helper/factory/index.ts`, `src/helper/ssg/middleware.ts`,
`src/jsx/dom/index.ts`, `src/jsx/hooks/index.ts`, `src/jsx/index.ts`,
and `src/utils/body.ts`. These are not classified as invalid source without
independent TypeScript compiler confirmation.

Vitest's flagged files included two deliberately malformed fixtures:
`test/e2e/fixtures/list-parse-error/broken.test.ts` and
`test/e2e/fixtures/reporters/with-syntax-error.test.js`. The remaining
flagged files include advanced type declarations and runtime sources; they
remain unadjudicated. The diagnostics enhancement now records bounded line,
column, and source snippets to make this follow-up concrete.

A second successful run after adding bounded line/column/snippet diagnostics
is MIZAN CI #711 on the same frozen corpus and parser versions. This is a new
measurement under a later CI runner load; use it to inspect diagnostics, not
as a controlled benchmark against #674:

| Repository | JS | TS | TSX | Total | Files with errors | Error nodes | Wall time | Peak Python-traced memory |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Express | 142 | 0 | 0 | 142 | 0 | 0 | 0.891 s | 2.68 MB |
| Hono | 2 | 394 | 31 | 427 | 8 | 499 | 4.524 s | 11.57 MB |
| Vitest | 269 | 2,249 | 8 | 2,526 | 9 | 48 | 8.392 s | 6.63 MB |
| **Total** | **413** | **2,643** | **39** | **3,095** | **17** | **547** | **13.807 s** | per-repository |

The latest diagnostic sample confirms that Hono's dominant error cluster is
`src/types.ts` (460 nodes); reported snippets include generic type declarations
and overload signatures. Vitest diagnostics include advanced type declarations
in runtime/type files, alongside the two deliberately malformed fixtures.
Until a pinned TypeScript compiler independently adjudicates these files, the
counts are parser compatibility warnings—not proven invalid source and not a
basis for silently excluding those files.

## TypeScript compiler parser cross-check — MIZAN CI #726

A follow-up read-only syntax-parser comparison ran against the same frozen
Hono and Vitest commits. The comparator used TypeScript 6.0.3, which is pinned
in both repositories' lockfiles (Hono's compiler version; a locked compiler
version in Vitest's dependency graph). This is a parser-only check, not a
type-check or module-resolution run.

| Repository | Tree-sitter flagged TS/TSX files | TypeScript 6.0.3 flagged files | Intersection | Tree-sitter-only |
|---|---:|---:|---:|---:|
| Hono | 8 | 0 | 0 | 8 |
| Vitest | 7 | 1 | 1 | 6 |

For Hono, TypeScript 6.0.3 reported no parse diagnostics in the eight files
flagged by Tree-sitter. This is strong evidence that the current Tree-sitter
TypeScript grammar/version combination rejects valid syntax used by this
snapshot; it is not evidence that Hono itself has eight syntax defects.

For Vitest, the one file flagged by both parsers is the intentionally broken
`test/e2e/fixtures/list-parse-error/broken.test.ts` (TypeScript diagnostic
1005: missing closing brace). The other six Tree-sitter-only files produced
no parse diagnostics under TypeScript 6.0.3.

**Version caveat:** Vitest's workspace root declares TypeScript 7.0.2, while
the cross-check uses the TypeScript 6.0.3 compiler package also present in its
lockfile. TypeScript 7's package surface no longer exposes the legacy
`ScriptTarget`/`ScriptKind` compiler API used by this small comparator.
Therefore the Vitest result is a locked TypeScript 6 reference comparison,
not yet an adjudication against its TypeScript 7 root compiler. No type
checking or project build was run.



## Latest exact-head measurement and TypeScript 7 adjudication

MIZAN CI #727 reran the same frozen commits after bounded diagnostics were
added. This is a separate hosted-run measurement, not a controlled benchmark
against #711:

| Repository | Files | Files with parser errors | Error nodes | Parse time | Peak Python-traced memory |
|---|---:|---:|---:|---:|---:|
| Express | 142 | 0 | 0 | 1.023 s | 2.68 MB |
| Hono | 427 | 8 | 499 | 5.321 s | 11.57 MB |
| Vitest | 2,526 | 9 | 48 | 9.704 s | 6.63 MB |
| **Total** | **3,095** | **17** | **547** | **16.048 s** | per-repository |

The difference from earlier 4.861 s / 13.807 s measurements demonstrates
substantial CI-run variance; these values are not a stable throughput benchmark.
Memory is Python `tracemalloc`, not native RSS.

The TypeScript 6.0.3 comparison found eight Hono files and six Vitest files
flagged only by Tree-sitter; TypeScript reported no parse diagnostics in those
files. The one Vitest file flagged by both parsers is a deliberately malformed
fixture. However, the Vitest workspace declares TypeScript `^7.0.2`, so a
version-matched check is required.

The TypeScript 7.0.2 package API attempt failed because that package no
longer exposes the legacy `ScriptTarget` API. The replacement CLI-only
adjudicator passed on MIZAN CI #733 using TypeScript 7.0.2 with `--noCheck`,
`--noResolve`, and `--noLib`, retaining only TS1xxx syntax diagnostics:
7 Tree-sitter-flagged Vitest files, 1 TypeScript CLI syntax-error file, and
the sole intersection is the intentionally malformed
`test/e2e/fixtures/list-parse-error/broken.test.ts`. The other six files
flagged by Tree-sitter had no TypeScript 7.0.2 syntax diagnostics. This
confirms the mismatch against Vitest's declared compiler line; it does not
prove type correctness or security.

## Interpretation and decision

The frozen external corpus gate has now been executed successfully at the
workflow level: 3,095 files across Express, Hono, and Vitest were processed
without truncation or parser process failures. Seventeen files (0.55%) were
flagged with 547 ERROR/MISSING nodes. This is a parser-warning rate only, not
precision/recall or a security-quality score.

The distribution is highly uneven: Express had no flagged files; Hono had
eight flagged TypeScript files (499 nodes, dominated by `src/types.ts`); Vitest
had nine flagged files (48 nodes), including two intentionally malformed
fixtures and advanced TypeScript declarations. The Hono/Vitest findings need
independent compiler adjudication before any parser-backed security rule is
designed. The current evidence is not sufficient to claim TypeScript grammar
compatibility at the desired quality threshold.

The installed grammar/runtime footprint remains about 5.95 MB. The measured
wall time varied materially between CI runs, so it is not treated as a stable
throughput benchmark. Python `tracemalloc` still excludes native allocations.
This does not measure security-rule precision/recall, native RSS, incremental
parsing, or Android packaging.

**Decision:** keep Tree-sitter experimental and out of runtime dependencies.
JavaScript results on the frozen Express corpus are encouraging. The compiler
cross-check shows that all eight Hono TS files and six of seven Vitest TS files
flagged by Tree-sitter parse without diagnostics under TypeScript 6.0.3; the
remaining Vitest file is an intentionally malformed fixture. The TypeScript 7.0.2 root compiler has now been exercised through its CLI
with `--noCheck`, `--noResolve`, and `--noLib`; six of the seven
Tree-sitter-only Vitest files had no TypeScript 7.0.2 syntax diagnostics, and
the shared flagged file is the intentionally malformed fixture. This is
syntax-parser adjudication only; it does not establish type correctness,
module-resolution correctness, or security-analysis quality.

The harness now routes `.jsx` files through the JavaScript grammar and
`.tsx` files through the TypeScript TSX grammar. This avoids treating plain
JavaScript JSX as TypeScript TSX by extension alone. The mapping is covered by
a unit test.

**Decision remains unchanged:** keep Tree-sitter experimental and out of
runtime dependencies. The next gate is explicit positive/negative syntax
fixtures plus a security-rule corpus with adjudicated ground truth. Only after
those gates should we design the unified AST adapter and JS/TS security rules.

No scanner integration and no multilingual capability claim is made by this PR.
