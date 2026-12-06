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
- This section describes the original single-file analyzer: its unsupported loops/exception handlers remain explicit diagnostics. The separate project-flow extension and its narrower bounded `for`/`while` and `try/except` support are documented in Section 6.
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
- At the earlier single-file analyzer stage, Postgraas Server CVE-2018-25088 was out of scope because its path crossed helper calls and modules. That is historical and is superseded by the bounded project-flow extension in Section 6, which emits a static source-to-sink candidate from the six-file pinned project fixture.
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

- Simple synchronous `for`/`while` may-analysis with a zero-iteration join and a four-iteration fixed-point cap. Provenance from a tainted iterable is conservatively assigned to each simple or destructured loop target.
- Bounded `try/except` joins preserve the pre-try state and snapshots after each top-level statement in the try suite, so a later safe reassignment does not erase an earlier state that may reach a handler. This is not a full Python exception model or typed-handler reachability proof.
- Async functions/methods with a modeled source are detected as unsupported entry points; the result becomes `partial` with `project_async_call_not_analyzed`. Async propagation is not implemented.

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


### Earlier exact-head project-flow validation — PR #87 pre-final head

Validated on the pre-fix PR #87 head
`0f481bd1a4721e3cf8499ef0eb44f8ee3694edd7`:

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


## 7. Final cumulative validation snapshot — PR #89

The latest exact-head cumulative PR #89 code snapshot `bb4468df385c533d595a4d387e0f31baef4e9c0c` completed MIZAN CI run `47694147108`. Its Independent Python attack-path corpus job passed and uploaded artifact `16005314373`; the artifact reports `engine_revision` equal to that exact PR #89 code snapshot. The later documentation synchronization does not change analyzer source, tests, or corpus inputs.

Results:
- Synthetic boundary corpus: 10 supported cases, TP=7, TN=3, FP=0, FN=0; one unsupported, two out of scope, zero failures. These figures apply only to the small authored synthetic subset, not field precision/recall.
- Real-world corpus: eight pinned/licensed observations across eight repositories; zero declared expectation failures. The Postgraas CVE-2018-25088 sample produced ten static source-to-sink candidate records.
- Postgraas runtime reachability and exploitability remain `not_assessed`; independent human adjudication of trace provenance and candidate multiplicity is still pending. No exploit was executed.
- Python 3.14 test job: 1,430 tests, 6 skipped, `OK`; Python 3.11–3.15 matrix passed. Independent corpus and wheel/installed-CLI smoke passed.
- MIZAN Security Scan and MIZAN Automated Scan passed on both push and pull-request events. CycloneDX 1.6 schema validation was skipped by workflow condition and is not counted as a pass.

This snapshot supersedes the older pre-final PR #87 evidence above for current cumulative status. The analyzer remains an isolated static-analysis API; the evidence does not establish runtime reachability, exploitability, or broad Python framework coverage.

## 8. Follow-on precision corrections — PR #88 and SARIF interoperability

The review found and corrected three project-flow reporting/dataflow gaps: iterable provenance is now transferred conservatively to loop targets; `try/except` handler entry joins retain states at each top-level try-suite statement boundary; and async entry points containing modeled sources produce a `partial` diagnostic rather than being silently skipped. Regression tests cover ordinary loops, destructured loop targets, the intermediate tainted try state, and async entry detection. The handler model remains bounded and does not implement typed exception reachability or exact `finally` completion semantics.

The SARIF importer also resolves a missing `ruleId` from inline `result.rule.id` or `result.ruleIndex` into `tool.driver.rules`, and wraps invalid UTF-8 as `SarifImportError` so the CLI keeps its incomplete/fail-loud contract. Regression tests exercise both reference forms and invalid encoding.

These corrections require exact-head CI and a refreshed independent corpus artifact before any metrics are carried forward. The historical numbers in Section 7 belong to the earlier exact code snapshot only; they are not validation of these follow-on commits.
