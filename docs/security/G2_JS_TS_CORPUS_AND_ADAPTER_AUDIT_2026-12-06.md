# G2 JavaScript / TypeScript Corpus & Adapter Audit

**Date:** 2026-12-06  
**Current base inherited from:** `main@a634d46f2a859657b6e68fcc91fcadb83ebb501f`  
**Implementation branch:** `fix/g2-js-module-suffix-discovery`

## Executive decision

The A1 language-analysis foundation is merged, but JavaScript/TypeScript security analysis is not production-ready. The current main tree has Python syntax/symbol/call-graph/repository-analysis primitives; it has no production JS/TS parser, symbol resolver, taint engine, or JS/TS security adapter.

The Tree-sitter work remains opt-in and experimental. External corpus adjudication found substantial TypeScript parser disagreement with the TypeScript compiler. Do not merge the stale parser branches or enable JS/TS security rules from these results.

This branch makes one narrow, safe discovery correction: `.mjs` and `.cjs` files become visible to the existing read-only source discovery and generic custom-regex rules. This does not add semantic JS/TS analysis.

## 1. Current main and earlier PRs

### PR #48 — A1 language-analysis foundation

PR #48 is merged into main. The current tree includes `language_analysis.py`, `symbols.py`, `call_graph.py`, and `repository_analysis.py`. These provide provider-neutral parse records and conservative Python AST symbol/call/inheritance/repository analysis. The modules explicitly remain isolated from the production scanner and do not establish JS/TS support.

### PR #53 and PR #54 — optional Tree-sitter JS/TS adapter

Both remain open/Draft and target an old main SHA `fda16520ae9b90641e8c059e7fee02cc23c64e8b`. Relative to current main, both branches are diverged and 74 commits behind. PR #53 is 7 commits ahead; PR #54 is 9 commits ahead and exactly 2 commits ahead of #53. Their recorded CI runs passed on their historical heads, but that does not validate either branch against current main.

The proposed adapter is optional and not imported by the production scan path. Its symbol inventory explicitly reports semantic completeness as false, does not resolve module targets, and does not implement security taint or production findings. Do not merge both overlapping branches or treat their successful parser tests as production acceptance.

### PR #45 — Tree-sitter parser spike and external corpus

PR #45 is an experiment branch, not a production adapter. Its recorded CI on head `29d2af7f7f7f4e662745008da6d86c4bb9c9f38d` completed successfully, including the frozen external corpus and compiler adjudication jobs. The branch itself is diverged from current main (31 commits ahead, 89 behind), so use its measurements as evidence, not as a merge candidate.

### PR #50 — `.mjs` / `.cjs` discovery

PR #50 is open/Draft, diverged, and 85 commits behind current main. Its narrow source-discovery change is reimplemented in this branch against current main plus the G1 branch. It is not being merged as-is.

## 2. External corpus: exact recorded run

The PR #45 workflow fetched immutable commits and verified each checkout:

| Repository | Commit | JS | TS | TSX | Total |
|---|---|---:|---:|---:|---:|
| expressjs/express | `43fca52d28a422c8be48fd489cbd4f2d6152bab6` | 142 | 0 | 0 | 142 |
| honojs/hono | `717dc17cb80bff270ddc557614fe3c3e1b916a1f` | 2 | 394 | 31 | 427 |
| vitest-dev/vitest | `fe3a7b275625b7eac1916274726d0a8f3ca98095` | 271 | 2,249 | 6 | 2,526 |
| **Total** | | **415** | **2,643** | **37** | **3,095** |

The exact workflow run `47178112863` reported:

| Repository | Files with Tree-sitter errors | Error nodes | Total parser time |
|---|---:|---:|---:|
| Express | 0 | 0 | 1.138 s |
| Hono | 8 | 499 | 5.785 s |
| Vitest | 9 | 48 | 10.696 s |

All reports were complete and untruncated. These are syntax-parser diagnostics only, not security findings, precision/recall, or proof that source files are invalid. Python `tracemalloc` excludes native Tree-sitter memory; wall-time measurements varied across hosted runs.

## 3. TypeScript compiler adjudication

The same workflow compared parser-flagged TS/TSX files against pinned TypeScript compiler parsers:

| Repository | TS/TSX files checked | Tree-sitter flagged | Compiler flagged | Both | Tree-sitter-only |
|---|---:|---:|---:|---:|---:|
| Hono (TypeScript 6.0.3) | 425 | 8 | 0 | 0 | 8 |
| Vitest (TypeScript CLI 7.0.2) | 2,255 | 7 | 1 | 1 | 6 |

- Hono: all eight Tree-sitter-flagged files had no parse diagnostics under TypeScript 6.0.3.
- Vitest: the one shared file is the intentionally malformed `test/e2e/fixtures/list-parse-error/broken.test.ts`; TypeScript reports a missing closing brace. The other six Tree-sitter-only TS files had no TypeScript 7.0.2 syntax diagnostics.
- Vitest also had two JavaScript files with parser errors; the TypeScript compiler comparison does not adjudicate JavaScript files.

This is sufficient to reject the current Tree-sitter TypeScript grammar/version combination as a production parser without further correction. It is not a claim that the TypeScript compiler parser alone proves semantic or security correctness.

## 4. Narrow discovery fix in this branch

Current main's `SOURCE_EXTENSIONS` included `.js` and `.jsx`, but omitted `.mjs` and `.cjs`. The custom-rule language suffix contract already listed these module extensions. That mismatch meant normal repository scans could not discover these files for generic custom regex rules.

This branch:
- adds `.mjs` and `.cjs` to source discovery;
- adds a regression proving a generic custom rule reaches both file types;
- adds no parser or runtime dependency;
- does not claim JS syntax, symbol, module, taint, or semantic analysis.

## 5. G2 acceptance gates

Before JS/TS security rules or production adapters are enabled:

1. Keep immutable corpus manifests, source licenses, and SHA-256 digests for every retained fixture.
2. Separate JS, JSX, MJS, CJS, TS, TSX, MTS, and CTS acceptance results.
3. Adjudicate parser diagnostics against version-matched language compilers/references; do not treat grammar ERROR nodes as proof of invalid source.
4. Build an independent truth set for declarations, shadowing, hoisting, lexical scopes, imports/exports, aliases, re-exports, circular imports, destructuring, generics, overloads, declaration merging, decorators, JSX, dynamic imports, and malformed syntax.
5. Measure parser coverage, symbol/reference resolution, false-positive and false-negative behavior separately.
6. Keep unsupported constructs explicit as partial/unknown/coverage_gap; never silently call them analyzed.
7. Keep all JS/TS analysis opt-in and outside production security decisions until independent review and exact-head CI pass.

## 6. Current status

- A1 foundation: merged; Python-oriented and isolated from production scanner.
- JS/TS syntax adapter: experimental PR work only.
- JS/TS symbol/scope inventory: experimental and semantically incomplete.
- Tree-sitter TypeScript parser: blocked by compiler disagreement.
- `.mjs` / `.cjs` source discovery: narrow fix implemented and covered by regression tests. On the implementation predecessor head `b1b30118566b93ee42c93e9da0c202fb3e81d32a`, MIZAN CI and MIZAN Security Scan passed for both `pull_request` and `push`; MIZAN Automated Scan passed on `push` and was not present in the `pull_request` run list. This is historical evidence for that exact head, not a claim about later documentation-only revisions. These checks validate the narrow discovery change only, not JS/TS semantic analysis or production security support.
- JS/TS production security rules: not authorized by current evidence.

**Conclusion:** advance JS/TS through reproducible corpus and independent adjudication first. Do not convert parser success or parser disagreement into vulnerability evidence.
