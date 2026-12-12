# D5–D9 Integration and Competitive Benchmark Evidence Audit

**Audit date:** 2026-12-12  
**Audited engine revision:** `bb62c3e36bda93e97857bb49ec29ec9f50250c36`  
**Audit scope:** D5–D9 chain and the competitive-benchmark evidence present at the audited revision.  
**Status:** evidence audit only; this document does not claim a completed competitive benchmark.

## Executive finding

D5–D9 have passing CI and security workflows on their individually verified PR heads. That establishes build/test/security-gate status for those revisions. It does not establish end-to-end semantic integration across all five stages, nor comparative detection accuracy against competing scanners.

The benchmark assets currently in the repository are at different maturity levels:

- The intelligence benchmark evaluator computes case-level TP/FP/TN/FN, precision, recall, F1 and denominator-aware rates. It requires immutable engine/corpus provenance and an item-bound rights-review manifest before a report can be marked publishable.
- The Semgrep reference runner executes a real Semgrep binary, imports SARIF, and checks repeatability. Its checked-in local rule configuration intentionally contains only two narrow rules. The measurement documentation explicitly says this proves the integration pipeline, not rule accuracy parity.
- The checked-in five-repository SARIF parity record is an agreement observation, not a labeled accuracy benchmark. Its own method note says the corpus has no ground truth.
- The historical Bandit comparison is explicitly dated to MIZAN 0.13.0 and says it must be re-measured against the current engine.

## Evidence observed

### 1. Semgrep reference pipeline

The local configuration at `tests/benchmark/fixtures/semgrep_local_rules.yaml` contains two rules:

- `local-eval-call`
- `local-hardcoded-password`

The measurement notes describe these as deliberately minimal rules to prove the path from a real Semgrep run through SARIF into MIZAN's importer. They are not a representative Semgrep ruleset and must not be used to compare scanner accuracy.

### 2. Five-repository SARIF parity record

The checked-in `tests/benchmark/results/sarif_parity_corpus_run.json` records five repositories and reports:

| Observation | Count |
|---|---:|
| MIZAN findings | 54 |
| Semgrep findings | 8 |
| Same-site agreement | 0 |
| MIZAN-only observations | 54 |
| Semgrep-only observations | 8 |

These counts are derived by summing the five recorded per-repository entries. They are not TP/FP/FN/TN. The record's method note explicitly states that the repositories have no ground truth and that overlap is not a TP/FP claim. Given the two-rule Semgrep configuration, the zero overlap cannot be interpreted as MIZAN superiority or Semgrep weakness.

### 3. Historical Bandit comparison

`docs/COMPARISON.md` records a measured MIZAN 0.13.0 versus Bandit 1.9.4 comparison dated 2026-11-08. Its own status note says that it predates later parity waves and that a current-engine re-measurement is scheduled, not claimed. It is useful historical evidence, not a current D5–D9 benchmark.

### 4. Benchmark report contract

`src/mizan/intelligence_benchmark.py` currently validates case provenance, immutable commit identifiers, file digests, boolean labels, duplicate case IDs, comparator versions/rulesets, repeated-run output digests, and item-bound rights-review records. It reports metrics by rule and language.

The strategy document also calls for fields not fully represented by this evaluator's current output, including explicit file totals/assessed/skipped counts, unsupported-construct counts, and a complete execution profile (command, exclusions, timeout and environment). Treat the report contract as partially implemented until those fields have schema validation and contract tests.

## Integration audit result

| Gate | Evidence | Assessment |
|---|---|---|
| Individual D5–D9 CI/security | Successful runs tied to each audited PR head | Passed |
| D5–D9 cross-stage behavioral integration | No single end-to-end integration report was found in the audited evidence | Not demonstrated |
| Rights-gated labeled benchmark evaluator | Evaluator and contract tests exist | Implemented, not equivalent to a populated independent benchmark |
| Real Semgrep-to-SARIF integration | Reference runner and recorded run exist | Demonstrated for two local rules |
| Semgrep comparative accuracy | No equivalent ruleset plus independently adjudicated labels | Not measured |
| Current Bandit comparison | Existing report is for MIZAN 0.13.0 | Stale for current engine |
| CodeQL comparison | No current run artifact found in the audited benchmark records | Not measured |
| Performance and memory comparison under a common protocol | No cross-tool current-engine artifact found | Not measured |

## Required work before a publishable competitive benchmark

1. Freeze a corpus manifest with immutable source commits, retrieval dates, per-file SHA-256, license and redistribution decisions, language/runtime metadata, and exclusions.
2. Define a common scope per tool. Pin MIZAN revision, Semgrep binary and ruleset revision, Bandit version/configuration, and CodeQL CLI/query-pack versions where supported. Record unsupported scope instead of treating it as a negative finding.
3. Use an independently reviewed truth set for labeled fixtures and adjudicate repository-level disagreements. Comparator agreement must remain an observation, never ground truth.
4. Execute all tools against identical immutable inputs and equivalent file/exclusion boundaries. Record complete/partial status, command profile, timeouts, exit status, file counts, unsupported constructs, wall time, peak memory, and output digests.
5. Repeat each run at least twice and verify deterministic normalized outputs. Explain any non-determinism.
6. Publish per-rule and per-language confusion matrices with denominators, plus separately labeled field observations. Do not merge unrelated scanner families into one accuracy score.
7. Add a cross-stage integration test/report proving that D5 AI/MCP evidence, D6 remediation verification contracts, D7 contextual risk, D8 snapshots/diffs, and D9 benchmark ingestion preserve provenance and uncertainty end-to-end.
8. Re-measure the historical Bandit comparison against the exact current engine revision. Add Semgrep and CodeQL only where comparable semantics and scope can be documented.

## Publication rule

Until the gates above are satisfied, publish only the facts that have been measured and label all other outcomes `not_measured`, `not_assessed`, or `unsupported`. Do not claim that MIZAN outperforms Semgrep, CodeQL, Snyk, SonarQube, or Bandit based on CI status, raw finding counts, or agreement overlap.

This audit is read-only with respect to scanned projects. It does not authorize code execution, automatic remediation, PR approval, or merge.
