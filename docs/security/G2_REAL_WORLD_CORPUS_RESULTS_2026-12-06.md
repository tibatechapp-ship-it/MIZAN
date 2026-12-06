# G2 Real-World Attack-Path Corpus Results — 2026-12-06

## Evidence identity

- Repository: `tibatechapp-ship-it/MIZAN`
- Analyzer revision used for this report: `bb4468df385c533d595a4d387e0f31baef4e9c0c` (PR #89 exact code head; subsequent update is documentation-only)
- Workflow run: `47694147108` (PR #89 exact-head MIZAN CI; Independent Python attack-path corpus job)
- Artifact: `python-attack-path-corpus-report`, artifact ID `16005314373`
- Artifact SHA-256: `dd9ce42af034e5a3859aad27b0e710552b00bb969a4d948d1153cc39bc7197d4`
- Report schema: `mizan.attack-path-corpus-report.v1`
- Corpus manifest: eight pinned/licensed observations from eight repositories.
- Fixtures are parsed as text and never executed.

## Synthetic boundary suite (separate from real-world observations)

| Measure | Result |
|---|---:|
| Supported | 10 |
| TP | 7 |
| TN | 3 |
| FP | 0 |
| FN | 0 |
| Unsupported | 1 |
| Out of scope | 2 |
| Failed cases | 0 |

These figures apply only to the authored synthetic supported subset. Unsupported and out-of-scope cases are excluded from precision/recall and are not treated as safe negatives.

## Eight real-world observations

| Sample | Corpus label | Candidate | Expectation | Interpretation |
|---|---|---:|---|---|
| DSVPWA SQL injection | Out of scope | No | Not checked | Request source `handler.params` is not modelled |
| Flask tutorial parameterized SQL | Negative | No | Passed | Fixed SQL text; request values are separately bound |
| Sentry request-to-ORM | Out of scope | No | Passed (no candidate) | Django ORM query path remains outside sink model |
| GHAS-Pack vulnerable Flask SQL | Positive | Yes | Passed | Request value interpolated into SQL and reaches `cursor.execute` |
| Freesound Explorer request-to-ORM | Out of scope | No | Not checked | SQLAlchemy ORM `filter_by` path remains outside sink model |
| Chat API parameterized SQL | Negative | No | Passed | Fixed SQL text; token is separately bound |
| Blue Yonder postgraas_server CVE-2018-25088 | Positive | Yes | Passed | Bounded six-file project analysis emits static source-to-SQL candidates |
| Parsl patched parameterized SQL | Negative | No | Passed | Fixed SQL template with separately bound route value |

There were **zero declared real-world expectation failures**. Two scope-boundary observations (DSVPWA and Freesound) do not declare a candidate expectation and remain unassessed, not negative.

## Postgraas finding detail

The pinned six-file project fixture produced ten candidate records across these SQL operations:

- `postgres_cluster_driver.py:22` — formatted SQL checking `pg_database`.
- `postgres_cluster_driver.py:24` — formatted SQL checking `pg_roles`.
- `postgres_cluster_driver.py:43,44,50,52` — dynamically constructed role/database SQL passed to `cursor.execute()`.

The source evidence is Flask-RESTful `RequestParser.parse_args()` at `management_resources.py:137`; the trace traverses request argument mapping, backend selection/factory, and helper calls. Repeated candidate records represent distinct source-to-sink provenance paths, not ten independently verified vulnerabilities.

**Inference boundary:** this is a reproducible static source-to-sink candidate on a pinned, historically CVE-confirmed vulnerable version. Runtime reachability and exploitability remain `not_assessed`. No runtime exploit was executed. Independent reviewer adjudication of the trace, provenance, and candidate multiplicity is still required.

## Scope interpretation and remaining work

- The three safe parameterized-query examples remain negative controls: tainted values passed separately as bind parameters do not taint the SQL text argument.
- The three ORM/source scope boundaries are not evidence of safety or analyzer false negatives; they are explicit unsupported coverage.
- The current ORM implementation adds experimental first-argument recognition for Django-style `raw()` and SQLAlchemy `exec_driver_sql()`; this does not yet cover all Django/SQLAlchemy query APIs.
- Next gates: independently adjudicate the eight labels and Postgraas trace; expand ORM APIs with framework identity and alias/wrapper fixtures; measure performance/resource bounds; retain the production integration gate.

## Reproduction

Run `python benchmarks/attack_paths/run.py` at the evidence revision above. The generated JSON report includes fixture SHA-256 values, upstream commit/blob provenance, project-file hashes, source/sink evidence, diagnostics, analyzer status, and per-sample expectations.
