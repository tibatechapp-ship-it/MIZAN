# Python attack-path corpus — independent adjudication packet

**Status:** prepared for independent review; no independent human sign-off is recorded by this document.

## 1. Review objective

Adjudicate whether the eight pinned Python excerpts are correctly sourced, licensed, classified, and interpreted; verify that the benchmark does not overstate production detection, precision, recall, runtime reachability, or exploitability.

This packet is evidence organization only. It does not change analyzer behavior, security rules, scan integration, or the benchmark labels.

## 2. Frozen corpus inventory

The current corpus contains eight excerpts from eight independent repositories:

| Sample | Classification | Expected / observed interpretation |
|---|---|---|
| DSVPWA | out of scope | `handler.params` request wrapper is not modelled; not scored |
| Flask tutorial | negative | fixed SQL placeholder with request values bound separately; expected no candidate |
| Sentry | out of scope | request data reaches Django ORM query construction; ORM sink family is not modelled |
| GHAS-Pack | positive | intentionally vulnerable Flask training example; static candidate observed |
| Freesound Explorer | out of scope | request data reaches SQLAlchemy ORM; ORM sink is not modelled; partial analysis with control-flow diagnostics |
| Simple Chat API | negative | request token is bound separately to a fixed SQL placeholder; expected no candidate |
| Blue Yonder postgraas_server | out of scope | confirmed CVE-2018-25088; MIZAN did not find a candidate; partial analysis |
| Parsl patched endpoint | negative | fixed SQL text with named bind parameter; value passed separately; expected no candidate |

The four out-of-scope samples are not safe negatives and are excluded from precision/recall. The three negative samples are observations about the cited excerpts only; they do not prove the whole projects are vulnerability-free. GHAS-Pack is a deliberately vulnerable training example, not production prevalence evidence.

## 3. Critical confirmed-positive limitation

Blue Yonder `postgraas_server` has confirmed ground truth **CVE-2018-25088 / CWE-89**. The vulnerable snapshot is pinned to `6789dbbd1ad71398176885dc7edf9667f236602f`; the upstream fix is `7cd8d016edc74a78af0d81c948bfafbcc93c937c` (fixed release 2.0.0).

The observed MIZAN corpus result after the RequestParser source-model and if/else analysis updates is:
- `label: out_of_scope`
- `ground_truth: confirmed_positive_cve`
- `candidate_found: false`
- `analyzer_status: complete` for the currently supported slice
- no diagnostic in this latest run
- expectation not scored

The upstream request path uses Flask-RESTful `reqparse.RequestParser.parse_args()`, which the newer isolated analyzer now recognizes as a request source. The excerpt then carries values through a credential mapping and multiple method/function calls across modules before reaching formatted SQL in `cursor.execute()`.

The remaining missed path is not evidence that the source is still unknown. It is evidence that the current analyzer does not resolve the required interprocedural and cross-module call edges. The case remains out of scope and unscored; do not claim detection.

The corpus result is therefore a **missed confirmed-positive example outside the currently supported analysis envelope**, not a successful detection and not a safe negative. No runtime exploit was executed.

## 4. Metric interpretation

The latest CI corpus report for PR head `8c9cf899b91b15be5e76d6bd6bce9a0ded87e76a` (report engine revision `e1c52a3e571c792c1a1b6cc4ebca7d41806b30fd`) reports TP=6, TN=3, FP=0, FN=0 (precision=1.0, recall=1.0) for the synthetic supported boundary corpus. These metrics apply **only** to the synthetic supported corpus.

They must not be presented as:
- real-world precision or recall;
- production CVE detection performance;
- parity or superiority over another scanner;
- proof that all eight real-world excerpts were successfully analyzed.

The real-world report's zero expectation failures is not a statement that all eight expectations were checked: out-of-scope rows are intentionally unscored. The Postgraas case is not detected.

## 5. Required independent reviewer checks

The reviewer should independently inspect the upstream source at each pinned commit and verify:

- [ ] Repository, commit SHA, file path, line range, and Git blob identity for every sample.
- [ ] Applicable license and retained license notice for each copied excerpt.
- [ ] Positive/negative/out-of-scope classification and the rationale for each sample.
- [ ] The Flask, Simple Chat API, and patched Parsl parameter-binding observations are limited to the cited excerpts.
- [ ] GHAS-Pack is described as a deliberately vulnerable training example, not production evidence.
- [ ] CVE-2018-25088 and its upstream fix are independently confirmed.
- [ ] The Postgraas report is correctly described as no candidate, partial, and unscored.
- [ ] Synthetic metrics are not conflated with real-world results.
- [ ] The corpus runner parses fixtures only and does not execute project code.
- [ ] No statement implies runtime reachability, exploitability, or a reproduced exploit.

### Reviewer record

| Field | Reviewer completion |
|---|---|
| Reviewer identity / affiliation | Pending independent reviewer |
| Review date | Pending |
| Upstream provenance verified | Pending |
| License review complete | Pending |
| Classification review complete | Pending |
| Metric interpretation accepted | Pending |
| Findings / requested corrections | Pending |
| Final disposition | Pending |

A reviewer must fill this record after performing the checks. CI success, author self-review, and this packet are not substitutes for independent review.

## 6. Engineering follow-up gates (separate changes)

No analyzer implementation is included in this documentation change. Any future implementation must be isolated in its own Draft PR and include:

1. Focused positive and negative tests for Flask-RESTful `RequestParser.parse_args()`, including unrelated `parse_args()` methods that must not be treated as request sources.
2. Branch/loop/exception tests that prove safe joins and invalidate stale taint rather than flattening control flow.
3. Function and cross-module call-chain tests covering argument-to-parameter propagation and return summaries, with unresolved dynamic dispatch explicitly reported.
4. Regression tests proving parameterized SQL stays clean and that taint does not leak between unrelated lexical scopes.
5. Re-run of the pinned corpus with per-sample source/sink evidence and diagnostics; the Postgraas result may be reclassified as detected only if a reproducible candidate links the confirmed source to the SQL sink.
6. Independent adjudication of any changed classification and all new candidate paths.

Until these gates pass, keep the Postgraas case out of scope and keep the feature out of the production `mizan scan` path. No automatic fixes, runtime execution, merge, or approval are authorized by this packet.
