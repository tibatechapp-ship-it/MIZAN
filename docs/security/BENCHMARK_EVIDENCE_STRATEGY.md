# MIZAN Benchmark & Evidence Strategy

**Version:** 1.0  
**Baseline reference:** main@a634d46f2a859657b6e68fcc91fcadb83ebb501f  
**Status:** measurement protocol; values must be refreshed from the exact tested revision.

## 1. Purpose

Measure detection quality, completeness, performance, and reproducibility without confusing corpus accuracy with arbitrary real-world security guarantees.

## 2. Benchmark layers

| Layer | Purpose | Ground truth |
|---|---|---|
| Rule unit corpus | Positive, negative, boundary cases per rule | Hand-reviewed expected outcomes |
| Language corpus | Parser, scope, imports, types, dataflow | Independently labeled fixtures |
| Repository corpus | Field behavior on pinned repositories | Site-level adjudication and provenance |
| Differential tools | Compare CodeQL/Semgrep/Bandit/etc. | Agreement is not ground truth |
| External benchmark | OWASP Benchmark, NIST SARD/Juliet | Published labels and license |
| Reliability corpus | Missing tools, malformed output, timeouts | Expected fail-closed behavior |

## 3. Dataset governance

Every corpus entry records source URL/repository, immutable commit or release, retrieval date, license and redistribution decision, file path and SHA-256, language/runtime/framework version, expected rule/CWE and outcome, rationale and reviewer, sample type, exclusions, and limitations.

Never commit real credentials, personal data, production secrets, malware payloads, or unreviewed third-party source. If a license does not permit redistribution, store only a reference and lawful retrieval manifest.

## 4. Metrics and denominators

For a defined rule and corpus:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- FPR = FP / (FP + TN)
- FNR = FN / (FN + TP)

Publish raw counts and denominators. If a denominator is zero, report not_applicable, not 0% or 100%.

Report separately by rule ID/version, language/runtime version, framework/context, fixture class, repository/source, scanner mode, and complete/partial scan state. Do not aggregate unrelated rules into one accuracy score.

## 5. Differential evaluation

Run tools on identical immutable inputs where licenses permit. Record tool version, ruleset version, command profile, exclusions, timeouts, and output digests.

Classify disagreements as MIZAN-only, comparator-only, same-site/equivalent, scope mismatch, unsupported syntax, exclusion mismatch, or unresolved. A tool's silence is not proof MIZAN is wrong; tool agreement is not proof a finding is true. Contested cases require source-level adjudication.

## 6. JS/TS/TSX acceptance protocol

Before declaring production semantic support:
1. Pin corpus repositories and commits; include .js, .jsx, .mjs, .cjs, .ts, and .tsx.
2. Record licenses and SHA-256 for every retained sample.
3. Include positive and negative cases for imports/exports, aliases, re-exports, circular imports, shadowing, closures, branch joins, async/await, JSX, TypeScript types, generics, overloads, dynamic imports, and unsupported syntax.
4. Maintain a truth set independent from implementation tests.
5. Compare against a semantic reference (CodeQL where supported) and a pattern-based reference (Semgrep), with versions pinned.
6. Publish unsupported constructs and unresolved counts.
7. Measure precision/recall by rule and language, plus parse coverage and semantic completeness.
8. Fail the gate if unsupported cases are silently treated as analyzed.

Tree-sitter may provide resilient syntax parsing; it does not itself prove semantic binding, taint, reachability, or vulnerability.

## 7. Python acceptance protocol

Preserve the existing golden rule corpus and add targeted tests for cross-function/module propagation, receiver/type inference, import aliases/re-exports, branch/exception/loop joins, sanitizers and source/sink models, dynamic dispatch, unresolved references, and conservative unknown outcomes.

Every analyzer expansion includes negative tests for benign idioms and regressions for prior false positives.

## 8. Field sample protocol

- Use a pinned repository list and immutable commits.
- Run twice and compare deterministic outputs.
- Record all files considered, skipped, unsupported, and excluded.
- Hand-review sampled disagreements and proposed high/critical findings.
- Do not infer general field precision from a small convenience sample.
- Keep the harness separate from production scanning and prevent fixtures from executing.

## 9. Required report fields

The benchmark run record must include:
- schema identifier and immutable engine revision;
- tool and ruleset versions;
- corpus ID/revision and license-review state;
- languages, rules, files_total, files_assessed, files_skipped, unsupported_constructs;
- TP, FP, TN, FN and calculated metrics;
- run count, determinism result, output SHA-256 values;
- limitations and unresolved adjudications.

These contracts are implemented in `mizan.intelligence_benchmark`: comparator outputs are scored against the same independently reviewed case IDs, every comparator must cover the exact case set, tool/ruleset versions and corpus revision must be pinned, scan-configuration SHA-256 must match the declared profile, and repeated comparator output digests must be stable. Comparator agreement is recorded as an observation, never as ground truth. The harness is implemented; no competitor result is publishable until an approved licensed corpus and independently reviewed labels are actually run.

## 10. Release criteria

A result is publishable only if corpus provenance/license are reviewed, engine/tools are pinned, labels are independently reviewed, denominators/exclusions are visible, repeated runs are deterministic or differences explained, and incomplete conditions are visible.

No universal 95% threshold is adopted. A target may be set per rule family only after baseline measurement and a documented risk decision.
