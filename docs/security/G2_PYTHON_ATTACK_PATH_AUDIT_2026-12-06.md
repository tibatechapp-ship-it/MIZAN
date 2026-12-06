# G2 Python Attack-Path & Module-Index Audit

**Date:** 2026-12-06  
**Current stack base:** G1–G5 review branches; no changes merged to main  
**Purpose:** port the staged Python analyzer work safely and preserve its measured boundaries.

## Executive result

This branch ports the final work from the old stacked PR #73–#78 chain onto the current review stack. It expands the isolated Python attack-path API and adds a read-only module/import index. It does not integrate these candidates into the production scanner or change finding severity.

The work is not general interprocedural or cross-module taint analysis. The attack-path analyzer supports a narrow same-file direct-call argument flow and bounded direct-call return summaries, while the module index resolves explicit symbols and receiver-type evidence. It does not compose arbitrary call chains or propagate taint across modules.

## 1. Earlier PR stack and port decision

PRs #73, #74, #75, #76, and #78 were incremental Draft work on feature branches, not a sequence merged to main. The final branch `feature/python-factory-return-types` was 191 commits ahead and 3 behind current main and targeted another feature branch. Its recorded CI passed, but it was not a safe direct merge candidate.

This branch ports the final source/test/docs/benchmark pieces selectively:
- expanded `src/mizan/attack_paths.py`;
- new `src/mizan/python_module_index.py`;
- 46 attack-path tests and 23 module-index tests (the current main already had 21 attack-path tests, so the net suite increase is 48);
- pinned synthetic and real-world corpus fixtures, provenance manifests, licenses, and a CI artifact-producing benchmark job.

## 2. Implemented analysis scope

### Attack-path candidate analysis

- Straight-line statements and bounded `if/else` branch-local environments with conservative may-taint joins.
- Direct synchronous same-file call argument-to-parameter flow for unique module-level functions.
- Single-function return summaries for bounded parameter aliases and recognized source expressions.
- Explicit diagnostics for unsupported loops, exception handlers, match statements, context managers, recursive/ambiguous calls, and unsupported expressions.
- Static evidence only; no runtime reachability, sanitizer semantics, exploitability, or cross-file taint proof.

### Python module index

- AST-only module/package path mapping, top-level functions/classes, class methods, explicit absolute/relative imports, and alias bindings.
- Direct same-module/imported symbol resolution when lexical bindings are supplied.
- Bounded receiver-type evidence from explicit class construction and aliases.
- Complete class unions from supported factory mappings; ambiguity is preserved rather than guessed.
- No star imports, dynamic imports, re-exports, namespace packages, monkey-patching, runtime import hooks, or dynamic backend selection.

The module index is preparatory metadata. It does not itself propagate taint or report vulnerabilities.

## 3. Current exact-head benchmark artifact — exact limitations

The current PR #86 pull-request CI uploads `python-attack-path-corpus-report`. The acceptance check requires the artifact's `engine_revision` to equal the exact PR head; the result is not accepted when those revisions differ.

Synthetic boundary corpus:
- 10 supported cases: 7 TP, 3 TN, 0 FP, 0 FN (precision=1.0 and recall=1.0 on this synthetic subset only).
- 1 unsupported case and 2 out-of-scope cases excluded from metrics.
- 0 failed cases.
- One former out-of-scope fixture was reclassified as supported after verifying that its `get_value() -> input()` return summary is now modeled and the sink receives that direct call return.
- The current manifest SHA-256 is recorded in the exact-head CI artifact.

This is a small synthetic boundary corpus, not representative field precision/recall.

Real-world observations:
- 8 pinned/licensed excerpts across 8 independent repositories.
- 0 expectation failures in the observations that had explicit expectations.
- These observations are not included in synthetic precision/recall.
- One confirmed historical SQL-injection CVE, Postgraas Server CVE-2018-25088, remains undetected and explicitly out of scope because its source-to-sink path crosses helper calls and modules.
- ORM-based examples remain out of scope; parameterized SQL examples are retained as negative observations.
- The report explicitly states that unsupported/out-of-scope cases are excluded from metrics and that static candidates are not runtime or exploitability proofs.

The exact-head artifact is the current branch's measurement. Metrics remain limited to the 10 supported synthetic cases and are not field precision/recall.

## 4. Production boundary

The API remains isolated. This branch does not:
- add findings to `mizan scan`;
- claim cross-file taint, method dispatch, ORM coverage, or runtime reachability;
- infer that no candidate means safe;
- automatically install, execute, or import code from analyzed repositories;
- mark the confirmed Postgraas CVE sample as a negative.

Every out-of-scope or unsupported path remains explicitly unscored.

## 5. Required next gates

1. Pass exact-head CI and the independent corpus artifact job.
2. Review the new artifact against the pinned manifest and ensure its engine revision equals the PR head.
3. Add independently adjudicated interprocedural and cross-module cases before implementing those flows.
4. Model ORM sources/sinks and framework wrappers only with positive and negative evidence.
5. Keep this analyzer isolated until field precision, false-positive rate, and coverage denominators are independently measured.

**Decision:** this is a useful Python analysis expansion, not proof of broad Python vulnerability coverage. The confirmed CVE miss and explicit unsupported cases remain visible.
