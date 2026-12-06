# G2 ORM Sink Inventory — 2026-12-06

## Status

Design inventory only. No Django ORM or SQLAlchemy sink-coverage claim is made by this document. The current project analyzer is AST-only and experimental; it does not execute target code. Runtime reachability and exploitability remain `not_assessed`.

## Detection principle

Classify the SQL *construction boundary*, not merely a method name:

1. **Structured ORM expression with bound values** — not an injection sink by itself. Examples include Django `filter()` / `exclude()` / `get()` with values supplied as arguments, and SQLAlchemy `select(...).where(Model.field == value)`.
2. **Textual SQL constructor** — inspect the SQL text argument separately from its bind parameters. A static SQL template plus separately bound values is a negative control; f-string, concatenation, `format()`, or interpolation into the SQL text is a candidate.
3. **Raw execution boundary** — report only when the SQL text argument is tainted or dynamically constructed from a modeled source. Bound parameter arguments must not taint the SQL text.
4. **Identifier / expression construction** — field names, table names, ordering expressions, and SQL fragments are not ordinary value parameters. Require explicit allowlist/constant evidence; do not classify a dynamic identifier as safe merely because the API accepts a separate params argument.
5. **Unknown wrappers / aliases / dynamic dispatch** — emit an unsupported or unresolved diagnostic; do not silently treat them as safe or as confirmed findings.

## Django API inventory

| API family | Candidate entry points | Initial classification | Required boundary |
|---|---|---|---|
| Structured QuerySet filters | `filter`, `exclude`, `get`, `update`, `create` | Not raw SQL sinks by default | Values are ORM-bound; separately review dynamic lookup/field-name construction |
| Raw QuerySet execution | `QuerySet.raw(sql, params)`, `Manager.raw(sql, params)) | Raw SQL boundary | Analyze `sql` only; `params` are bound values |
| Raw SQL expressions | `RawSQL(sql, params)` | Textual SQL constructor | Analyze `sql`; preserve safe bound-parameter negative cases |
| Legacy extra clauses | `QuerySet.extra(select, where, tables, order_by, params)` | Mixed raw-fragment boundary | Analyze SQL fragments independently; `params` do not sanitize interpolated fragments |
| Low-level cursor | `connection.cursor().execute(sql, params)`, `executemany` | Existing generic SQL boundary | Preserve query/parameter argument distinction |

## SQLAlchemy API inventory

| API family | Candidate entry points | Initial classification | Required boundary |
|---|---|---|---|
| Structured Core/ORM statements | `select`, `where`, `filter`, `filter_by`, `update`, `insert`, `delete` | Not raw SQL sinks by default | Values represented as expression/bind parameters are negative controls |
| Textual SQL | `text(sql)` | Textual SQL constructor | Analyze SQL text construction; bound `:name` parameters remain safe controls |
| ORM / Session execution | `Session.execute(statement, params)`, `Connection.execute(statement, params)` | Conditional execution boundary | Only textual/dynamic SQL statement inputs are candidates; structured statements are not |
| Driver-level execution | `Connection.exec_driver_sql(sql, parameters)` | Raw SQL boundary | Analyze `sql`; keep driver parameters separate |
| Literal SQL fragments | `literal_column(text)`, `text(...)`, `Query.from_statement(...)` | Textual expression / raw statement boundary | Dynamic SQL fragment is a candidate; static literal is a negative control |
| Bound parameter construction | `bindparam` | Not a sink | Confirm that tainted values bound separately do not taint SQL text |

## Required fixtures before implementation claims

For each supported API family, add paired positive/negative fixtures:

- Static SQL text + tainted bound parameter: **no SQL-text taint candidate**.
- Tainted f-string / concatenation / `format()` in SQL text: **candidate**.
- Static SQL text + untrusted value bound via API params: **no candidate**.
- Tainted dynamic table/column/order fragment: **candidate only under a separately defined identifier rule**, not ordinary value interpolation.
- Safe structured ORM predicate with tainted value: **no raw-SQL candidate**.
- Wrapper function forwarding SQL text and params separately: preserve argument position and provenance.
- Aliased imports and receiver methods: resolve only when identity is statically established.
- Unknown/dynamic dispatch and unsupported query builders: diagnostic, not a pass.

## Acceptance gates

- [ ] Confirm exact supported framework/API versions from pinned dependency fixtures.
- [ ] Implement a framework-aware registry; do not broaden the generic `.execute()` heuristic to all ORM methods.
- [ ] Preserve SQL-text versus bound-parameter positions through wrappers.
- [ ] Positive and negative tests for every enabled API family.
- [ ] Re-run the full eight-sample corpus and report unsupported/out-of-scope samples separately.
- [ ] Independent review of false-positive boundaries and source provenance.
- [ ] Performance/resource bounds measured.
- [ ] No integration into `mizan scan` before explicit human approval and all evidence gates.

## Experimental analyzer support added on PR #88

The current PR #88 branch adds first-argument SQL-text recognition for:

- Django-style `QuerySet.raw(sql, params)` / `Manager.raw(sql, params)` calls, based on the `raw` method name.
- SQLAlchemy `Connection.exec_driver_sql(sql, parameters)`.
- Existing generic `.execute(statement, params)` handling continues to inspect only the first argument, so a static SQLAlchemy `text(...)` statement with separately supplied bound parameters is a negative control.

Seven regression fixtures now cover: dynamic SQL text through Django `raw`, tainted bound values with static Django SQL, dynamic SQL through `exec_driver_sql`, static SQLAlchemy `text()` with separately bound values, dynamic SQL nested inside SQLAlchemy `text()`, and structured Django `filter()` / SQLAlchemy `filter_by()` calls as non-raw-SQL boundaries.

**Limitations:** this is an experimental method-name heuristic, not verified framework identity or broad ORM support. It does not yet cover Django `RawSQL` / `extra()`, dynamic identifiers, SQLAlchemy textual composition through `bindparams()`, wrappers/aliases, or query-builder semantics. PR #88 head `3697192d43deae459d3b87ca66cfbb92f15173f2` passed MIZAN CI and Security Scan: Python 3.11–3.15, 1,415 tests (8 skipped), independent corpus, and wheel/installed-CLI smoke. Newer head `c11aa68b36feefc488e5df411843a4d3dafcb13a` includes seven ORM boundary fixtures plus abrupt-completion changes; Security Scan passed, while exact-head MIZAN CI failed on the intermediate head because two abrupt-completion regression tests exposed a return/raise termination bug; the bug was fixed on `641be2774e94e3e88c7a50511b973258b23aa4da`; exact-head MIZAN CI and Security Scan passed, covering 1,422 tests (8 skipped), Python 3.11–3.15, independent corpus, and wheel/CLI smoke. CycloneDX validation was skipped by workflow condition, not passed.

### Final cumulative validation snapshot — PR #89

The latest exact-head MIZAN CI run on PR #89 code head `bb4468df385c533d595a4d387e0f31baef4e9c0c` completed the independent Python attack-path corpus job and uploaded artifact `16005314373` (run `47694147108`). The artifact's `engine_revision` matches that exact code head. The following synchronization commit changes documentation only; analyzer source, test code, and corpus fixtures are unchanged. Python 3.14 reported **1,430 tests, 6 skipped, OK**; the Python 3.11–3.15 matrix, independent corpus job, and wheel/installed-CLI smoke passed. The CycloneDX 1.6 schema-validation job was skipped, not passed.

The earlier 1,415- and 1,422-test counts above are historical intermediate heads. The current exact-head corpus report records 10 supported synthetic cases (TP=7, TN=3, FP=0, FN=0), one unsupported case, two out-of-scope cases, zero failures, and eight pinned real-world observations with zero declared expectation failures. Postgraas CVE-2018-25088 emits ten static source-to-sink candidate records; runtime reachability and exploitability remain `not_assessed`, and independent human adjudication remains pending.

## Current exclusions

This inventory does not assert full Django or SQLAlchemy coverage. It does not model database-driver-specific placeholder syntax, custom compilers, arbitrary SQL builders, dynamic identifier allowlists, runtime ORM behavior, stored procedures, or dialect-specific execution semantics. These require separate fixtures and explicit support decisions.
