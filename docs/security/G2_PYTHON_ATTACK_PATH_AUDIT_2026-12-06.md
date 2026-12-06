> **Current-state correction — 2026-12-06 (supersedes stale statements below):** PR #87 adds the bounded project-level analyzer and emits a static Postgraas source-to-SQL candidate across six pinned files. PR #88 hardens parser/backend source bindings with six regression tests. Therefore, statements below saying that Postgraas remains undetected/out-of-scope or that no cross-module path is implemented describe the earlier PR #86 baseline, not the current #87/#88 stack. Runtime reachability and exploitability remain `not_assessed`. PR #88 now includes bounded `for`/`while` may-analysis; exact-head CI/Security passed at `3697192d43deae459d3b87ca66cfbb92f15173f2`. Subsequent changes on the current PR #88 head `c11aa68b36feefc488e5df411843a4d3dafcb13a` add explicit normal-completion propagation: `return`/`raise`/`break`/`continue` stop the current block, and `if` joins only branches that can continue. Try handlers and `else` use the completion result; `finally` emits `project_finally_abrupt_completion_not_fully_modeled` when pending abrupt exits cannot be represented. ORM fixtures now also cover `text(dynamic_sql)` and structured Django `filter` / SQLAlchemy `filter_by` negative boundaries. Security Scan passed on `c11aa68`; MIZAN CI was still running at documentation time. The intermediate head `c11aa68b36feefc488e5df411843a4d3dafcb13a` exposed two regressions: bare `return` and `raise` were still handled by legacy expression branches and therefore did not terminate the enclosing block. The code now returns `False` for bare/valued return and raise as well as break/continue on head `641be2774e94e3e88c7a50511b973258b23aa4da`; exact-head CI and Security Scan are running, so the fix remains unverified until those runs complete. This remains a bounded static model, not full Python semantics. Independent human adjudication, remaining ORM framework identity/API coverage, performance/resource measurement, and production integration gates remain open. See Issue #70 and the 2026-12-06 roadmap reconciliation.

# G2 Python Attack-Path & Module-Index Audit

**Date:** 2026-12-06  
**Current stack base:** G1–G5 review branches; no changes merged to main  
**Purpose:** port the staged Python analyzer work safely and preserve its measured boundaries.

## Executive result

This branch ports the final work from the old stacked PR #73–#78 chain onto the current review stack. It expands the isolated Python attack-path API and adds a read-only module/import index. It does not integrate these candidates into the production scanner or change finding severity.

The original `analyze_python_attack_paths` API remains a bounded single-file analyzer. A separate `analyze_python_project_attack_paths` API now follows a constrained set of explicit cross-module call edges, imported symbols, factory-resolved receiver classes, simple argument bindings, and dictionary-value provenance. Neither API provides general interprocedural taint analysis or dynamic dispatch.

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


## 6. Bounded project-flow extension — current branch

A separate project analyzer was added on branch
`feat/g2-bounded-project-python-flow`. It accepts an explicit mapping of
relative Python paths to source strings and performs AST-only analysis without
repository traversal, imports, or execution.

The analyzer models:
- Explicit import resolution through the existing module index.
- A complete class union returned by a statically indexed factory mapping.
- The Flask `current_app.postgraas_backend` receiver only when an explicit
  `app.postgraas_backend = get_backend(...)` assignment and imported
  `current_app` binding are present.
- Bounded synchronous direct calls, simple positional/keyword parameter
  binding, and dictionary/subscript provenance.
- RequestParser source identity only when `reqparse` is imported from
  `flask_restful` and is not shadowed in the analyzed function.

The Postgraas CVE-2018-25088 corpus observation now uses six complete pinned
upstream source files: `management_resources.py`, `create_app.py`, backend
factory, Docker backend, PostgreSQL-cluster backend, and PostgreSQL driver.
The expected static path is RequestParser input → credential mapping → Flask
backend factory/receiver → PostgreSQL backend method → imported driver helper
→ formatted SQL → `cursor.execute`.

This is a confirmed-positive historical sample. A matching static candidate
does not prove runtime reachability or exploitability, and it does not replace
independent review. The project-flow report is kept separate from synthetic
precision/recall. The analyzer does not claim coverage for ORM queries,
dynamic imports, dynamic dispatch outside the explicit factory union, arbitrary
control-flow joins, or sanitizers.


### Exact-head project-flow validation

Validated on PR #87 head
`0cd59c0acd9a9aa0a00ef4ac683d52d9be303cfa`:

- The pinned Postgraas CVE-2018-25088 project observation emitted a static SQL source-to-sink candidate.
- The evidence trace includes both
  `db_credentials -> connection_info -> PGClusterBackend.create ->
  connection_dict -> create_postgres_db -> check_db_or_user_exists ->
  cursor.execute` and the earlier `exists -> check_db_or_user_exists` route.
- The project result status is `complete` for the modeled path with no project diagnostics on this exact corpus run. This does not imply all control flow in the full upstream project is modeled.
- The real-world expectation passed. It remains a single pinned confirmed-positive observation, not a field accuracy metric or independent human sign-off.
- The synthetic boundary corpus remains unchanged: 10 supported cases (TP=7, TN=3, FP=0, FN=0), 1 unsupported, 2 out of scope, and 0 failed cases.
- Exact-head PR CI passed on Python 3.11–3.15, wheel/installed-CLI smoke, and the independent corpus job. The test log reports 1,397 tests.
- MIZAN Security Scan and MIZAN Automated Scan passed on the same head.

No target code was executed. Runtime reachability and exploitability remain `not_assessed`.
