<div align="center">

# ⚖️ MIZAN Security

**The read-only security engine that fits one command.**

Code · Secrets · Dependencies · CI · Documentation — inspected in a single
pass, explained in plain language, never executed.

[![MIZAN CI](https://github.com/tibatechapp-ship-it/MIZAN/actions/workflows/tests.yml/badge.svg)](https://github.com/tibatechapp-ship-it/MIZAN/actions/workflows/tests.yml)
[![MIZAN Security Scan](https://github.com/tibatechapp-ship-it/MIZAN/actions/workflows/mizan.yml/badge.svg)](https://github.com/tibatechapp-ship-it/MIZAN/actions/workflows/mizan.yml)
[![Python](https://img.shields.io/badge/python-3.11%E2%80%933.15-blue)](https://github.com/tibatechapp-ship-it/MIZAN/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/tibatechapp-ship-it/MIZAN)](https://github.com/tibatechapp-ship-it/MIZAN/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Self-scan](https://img.shields.io/badge/self--scan-0%20actionable%20findings-brightgreen)](CHANGELOG.md)

[Quickstart](#quickstart) · [The engine](#the-engine-one-pass-ten-scanners) · [Measured](#measured-not-marketed) · [The gate](#the-gate-honest-exit-codes) · [Policies](#custom-policies) · [GitHub Action](#github-action) · [Docs](#documentation)

</div>

## Why MIZAN

Security tooling usually forces a trade: heavyweight platforms that own your
workflow, or noisy linters that teach your team to ignore alerts. MIZAN is the
third option — a precision-first engine you run locally, in your pipeline, on
your terms.

- **One command, the whole surface** — `mizan full-scan .` covers static
  analysis, secret patterns, dependency manifests, vulnerability feeds, CI
  configuration, change risk and documentation health in a single report.
- **Read-only by design** — MIZAN never executes the code it inspects. Every
  scanner is read-only; the only commands that can modify files are `fix` and
  `verify-repair`, both dry-run by default behind an isolated worktree and an
  explicit `--approve` gate.
- **Precision is a feature, not a hope** — a measured **−93.6% false-positive
  reduction** across 20 real repositories (v0.9.0); on the latest field wave,
  **20/20 sampled findings verified true positives, zero security false
  positives** (v0.12.0).
- **Fail loud, never fake green** — MIZAN distinguishes *clean* (exit 0),
  *blocking findings* (exit 1) and *could not verify* (exit 2). A scan that
  could not load its policies never certifies a pass.
- **SARIF-native** — SARIF 2.1.0 output wired directly into GitHub code
  scanning, plus JSON and self-contained HTML reports.
- **Works offline** — code, secrets, CI and quality analysis (including
  `sbom`) never touch the network. Exactly two outbound calls exist, both
  in the dependency-intelligence path: batched queries to OSV.dev with a
  local cache (24h TTL, `MIZAN_OSV_CACHE_TTL`-configurable), and — only
  when findings need enrichment — a download-only GET of the CISA KEV
  feed. The OSV request carries a package **name, version and ecosystem,
  nothing else** — no source code, no file contents, no paths, no
  repository identity; the KEV request sends nothing beyond the fetch
  itself. `MIZAN_OFFLINE=1` disables both (offline cache misses are then
  reported as unchecked — never as "checked, clean"), and a scan with
  unverifiable dependencies never presents itself as complete.
- **Your policies, declaratively** — custom rules in `.mizan/rules.json`
  (plain regex per line, no new query language). Invalid rules are rejected
  loudly, not silently dropped.
- **Accountable** — an engineering ledger records every decision, and the
  severity gate only fails builds on what you told it to fail on.

## The engine: one pass, eleven scanners

| Scanner | Command | What it inspects |
|---|---|---|
| Static Analyzer | `mizan analyze` | AST-based source analysis — injection vectors, unsafe calls, dangerous patterns, plus explicit AndroidManifest debug, cleartext, backup, and exported-component checks |
| Secrets & Patterns | `mizan scan` | curated detection rules for keys, tokens and credentials, plus code-quality checks |
| Git Hygiene | `mizan git-scan` | repository-level risk in history and configuration — read-only |
| CI Auditor | `mizan ci-scan` | workflow hardening gaps, including untrusted GitHub event expressions interpolated directly into shell `run:` scripts |
| Container Security | `mizan container-scan` | Dockerfile, Compose, and Kubernetes risks — privileged mode, Docker socket/hostPath, host namespaces, root user, capabilities, floating tags, remote downloads |
| Infrastructure as Code | `mizan iac-scan` | CloudFormation IAM wildcard grants, public S3 access, public SSH/RDP ingress, and public RDS settings |
| Dependency Scanner | `mizan dependency-scan` | manifests and lockfiles per ecosystem — npm, crates.io, Go, Packagist, PyPI (including `uv.lock`) |
| SBOM Export | `mizan sbom` | CycloneDX 1.5 inventory from the same dependency walk — deterministic, version_source provenance, unresolved ranges flagged, zero network (wave 7-D) |
| Vulnerability Feed | `mizan vuln-scan` | known vulnerabilities via OSV.dev — batched, cached, offline-capable |
| Change Risk | `mizan risk-scan` | risk assessment of pending changes without modifying files |
| Doc Intelligence | `mizan doc-scan` | do the docs still match reality? broken links, stale references, undocumented endpoints, README command validity |

Run everything at once — eleven read-only scanners in parallel, wall time is
the slowest pass, not the sum:

```bash
mizan full-scan . --jobs 4
```

## Measured, not marketed

Every number below is reproducible from the project's own changelog and CI —
not aspirational marketing.

| Metric | Result | Where it was measured |
|---|---|---|
| Full-scan wall time — requests, axios, cobra, fd, chalk | **0.5–1.6 s** per repository | v0.12.0 field notes |
| False-positive reduction vs prior wave, 20 real repositories | **−93.6%** | v0.9.0 precision wave |
| Sampled findings verified true positives | **20/20**, zero security FPs | v0.12.0 field notes |
| MIZAN scanning its own repository | **0 actionable findings** across all scanners | v0.12.1+, strict `--gate` |
| Field benchmark — 100 real open-source repos (zai-org first, Nov 2026) | **median 1.04 s / repo**, 0 crashes, 0 timeouts | v0.12.2 field wave |
| Test suite | **1414 tests discovered** (Python 3.11–3.15) | CI, every push |
| Trusted CI steps that can hide a failure | **0** (`continue-on-error` removed) | v0.12.1 |

## Measured accuracy — scope and limits (E-02, 2026-11-17 review)

Numbers mean different things at different scopes. What MIZAN publishes
is separated below so a corpus result is never mistaken for a blanket
field guarantee:

- **Frozen static-analysis golden corpus** — 29 security rules × (5 positive + 5
  negative) = 270 samples, plus 19 edge cases: **145/145 true
  positives, 0 false positives, 0 false negatives** (precision and
  recall 100% on this fixed corpus; `docs/MEASUREMENT.md`, deterministic
  counter enforced by CI). This is performance on a fixed, versioned
  sample set — it proves the rules behave as designed on that corpus,
  nothing more.
- **Separate scanner contracts** — AndroidManifest explicit debug/cleartext/
  backup/exported-component checks have dedicated positive/negative tests plus
  malformed/oversized-file guards; CI workflow-expression injection has
  inline/block positives and a safe `env:` indirection negative; Dockerfile/
  Compose/Kubernetes checks cover workload security contexts, host namespaces/
  and volumes, service-account tokens, build stages, digest pins, and invalid-
  YAML fail-closed behavior. These are separate from the Python AST 29-rule
  accuracy corpus and are not counted as extra rules in that table.
- **Field evidence** — 20 real repositories: **−93.6% false positives**
  vs the prior wave (v0.9.0) and 20/20 sampled findings verified true
  positives (v0.12.0); a 100-repo field benchmark (median 1.04 s/repo,
  0 crashes, 0 timeouts — v0.12.2) measured stability, not accuracy.
- **Not yet measured** — Python is the only language with a golden
  corpus; **JS/TS and other language rules have no equivalent published
  precision/recall numbers yet** (roadmap item). Do not extrapolate the
  100/100 to those languages or to arbitrary repositories.

`verify-repair` isolation wording, kept deliberately precise (F-07,
2026-11-26 live audit): a coding agent's patch is **untrusted by
default** — an untrusted patch's tests never run on the host; pass
`--container-image` (docker, `--network none`, worktree bind-mounted
read-write) for hard isolation, or declare `--patch-provenance
trusted` to accept host execution explicitly. On the trusted host
path a repair verification runs in a **temporary git worktree with a
secret-stripped environment** — still **not a container sandbox**;
test code executes as the invoking user and network is off by default
only by proxy/variable scrubbing (`--allow-network` restores it). In
the container path the test command runs with no network and NO host
environment variables; the isolation is as strong as the image and
docker configuration (recipe in `docs/CLI.md`).

## Quickstart

```bash
python -m pip install -e .
```

```bash
# Look around — project structure, technologies, entry points
mizan inspect .
mizan detect .

# Static analysis with a JSON report
mizan analyze . --output reports/analysis.json

# Unified scan with the severity gate — exit 1 only on critical/high
mizan scan . --gate critical,high

# The whole surface, one report, one gate
mizan full-scan . --gate critical,high

# MAGED: evidence-preserving synthesis across every MIZAN scanner
mizan maged . --gate critical,high

# Do the docs still match the code?
mizan doc-scan . --format text
```

## The gate: honest exit codes

The difference between *clean* and *could not verify* is the difference
between a green build and a false one:

| Exit code | Meaning |
|---|---|
| `0` | complete scan — no blocking findings |
| `1` | complete scan — blocking findings present, with all sources verified |
| `2` | **incomplete** — a scanner failed, OSV verification was impossible, a dependency stayed unresolved, OR file collection was truncated/hit unreadable paths; this takes precedence even when findings exist, which remain in the report |

Every successfully emitted `vuln-scan` JSON payload carries one of
three scan states: `complete-clean`, `complete-with-findings`, or
`incomplete` (with the named `incomplete_sources` list — `osv`,
`osv-offline`, `deps-unresolved`, `file-collection`). Incompleteness
takes precedence even when findings exist; those findings remain in the
report, but the command exits 2. A process-level run failure also exits 2
with a stderr reason and may not produce a JSON payload. SARIF run properties
report `completed` only when coverage is complete; otherwise they report
`incomplete`.

### Baseline (delta) scanning — kill alert fatigue, not signal

```bash
mizan baseline . --save .mizan/baseline.json
mizan scan . --gate --baseline .mizan/baseline.json
```

Known findings are absorbed; the gate alerts on what is *new*. Regressions
are never hidden — they are the whole point.

## Custom policies

Write rules in plain JSON — no new query language to learn:

```json
{
  "version": 1,
  "rules": [
    {"id": "custom-no-eval", "severity": "high",
     "languages": ["python"], "pattern": "\\beval\\s*\\(",
     "message": "eval() is forbidden by policy"}
  ]
}
```

Custom findings flow through the same gate and baseline pipeline as built-in
ones. A broken rules file makes the gate return exit 2 (incomplete) — a scan
that could not load its policies never certifies a clean pass.

## GitHub Action

Drop MIZAN into any workflow — SARIF lands in GitHub code scanning
automatically:

```yaml
- uses: tibatechapp-ship-it/MIZAN/action@v0.16.0
  with:
    fail-on-findings: 'true'
    sarif-output: mizan-results.sarif
```

Optional inputs: `auto-fix` (apply safe dependency upgrades that pass your
tests) and `create-pr` (open a PR with the fixes). See
[`action/README.md`](action/README.md) for the full reference.

## Portfolio: one report for many repositories

```bash
mizan portfolio ./repos/* --output portfolio.html
```

Aggregates full-scan results for multiple repositories into **one
self-contained HTML report** with gate-fingerprint deduplication — a local
display layer for governance visibility, explicitly not a GRC platform.

## Documentation

| Document | Purpose |
|---|---|
| [`docs/MAGED.md`](docs/MAGED.md) | MAGED unified meta-scanner: evidence, provenance, coverage and limits |
| [`docs/ARCHITECTURE_MIZAN.md`](docs/ARCHITECTURE_MIZAN.md) | target architecture for the unified MIZAN security platform — specification, not a claim of implementation |
| [`docs/ARCHITECTURE_GAP_ANALYSIS.md`](docs/ARCHITECTURE_GAP_ANALYSIS.md) | source-based status matrix: implemented, partial, and not yet evidenced |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | how the engine is built |
| [`docs/features.md`](docs/features.md) | full capability reference (عربي) |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | honest gap analysis and the P2 plan |
| [`docs/SECURITY_COVERAGE.md`](docs/SECURITY_COVERAGE.md) | evidence-backed coverage matrix and remaining security gaps |
| [`docs/schemas/README.md`](docs/schemas/README.md) | versioned machine-readable scan, finding, evidence and remediation contracts |
| [`docs/AI_COLLABORATION.md`](docs/AI_COLLABORATION.md) | how AI agents contribute to this repo |
| [`docs/BANDIT_PARITY.md`](docs/BANDIT_PARITY.md) | adopt/reject/defer contract vs Bandit |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | measured MIZAN vs Bandit comparison — including the gaps |
| [`SECURITY.md`](SECURITY.md) | disclosure policy |
| [`CHANGELOG.md`](CHANGELOG.md) | every release, measured and documented |

## Project status

**Current release: Version 0.17.0-dev (in development — latest stable: 0.16.0)** — planned for this cycle: measured precision fixes for the false-positive classes the nexus-core evidence scan and the 100-repo rerun exposed (compile-only dynamic execution, whitelist-guarded SQL building, ellipsis placeholder secrets). At the v0.16.0 tag: the isolated repair-verification wave on top of the integrations cycle: `verify-repair` applies the agent's patch ONLY inside an isolated git worktree (detached HEAD), tests it with a secret-stripped environment and no network by default (`--allow-network` is the declared exception), re-measures the changed files with the same deterministic fingerprint format before and after, and reports `mizan.repair-verification.v1` — the changed files, the tests that ran and those that did not, whether the original finding's fingerprint still fires, and the declared isolation limits — transfer with explicit approval (`--approve`) or delete, nothing else, and an undocumented patch is never transferred. 727 tests green. Read-only, offline, as always. At the v0.15.0 tag: the integrations and measurement cycle on top of the field-hardening wave: a unified external-findings contract (`import-sarif` — SARIF 2.1.0 in, `mizan.finding.v1` out, provenance preserved verbatim, failures are loud), merge/triage/external gate (link, never erase; documented decisions only), a published measurement methodology (`docs/MEASUREMENT.md` — precision 100/100, recall 100/100 on the frozen 20-rule corpus, enforced by a docs gate), an optional Semgrep connector with a measured reference run (Semgrep OSS 1.185.0), and the structured `repair-request.v1` handoff for coding agents (evidence first, human review always required). 691 tests green at the v0.15.0 tag. At the v0.14.0 tag: the field-hardening wave on top of
the measurement toolkit: a 50-repo `scan-remote` campaign (2026-11-08,
Python/TypeScript AI repos) measured the engine end-to-end and fixed what
it broke: internal tarball symlinks now materialize safely (out-of-tree
targets still rejected — 15/50 pre-fix aborts → 0), oversize assets skip
and record instead of aborting, `owner/repo` validation accepts exactly
GitHub's name rules, the dynamic IN-clause placeholder idiom no longer
fires sql-injection, and test-fixture secrets/dynamic-exec findings (89% /
70% of those rules' field populations) downgrade to `low` — nothing is
dropped. Golden rule-accuracy suite: 22 security rules × (5 positive + 5
negative) + 17 edge cases — 100/100 + 100/100; 471 tests green at the v0.14.0 tag. Read-only,
offline, as always.

**Suppression policy (please read before CI integration): MIZAN does not
honor `# nosec` comments.** A finding is never silently buried by a comment
next to the flagged line — that is a measured, deliberate design decision
(fail-loud). To accept known findings, use explicit, versioned, reviewable
delta scanning instead:

```bash
mizan baseline . --save .mizan/baseline.json --note "reviewed & accepted set"
mizan full-scan . --baseline .mizan/baseline.json
```

Only findings whose fingerprint is not in the baseline reach the gate.
Baselines saved by MIZAN 0.17.0-dev+ are **content-anchored** (F-03,
2026-11-26 live audit): a code finding's fingerprint anchors on the
offending line's TEXT, so pure line shifts (insert/delete above the
finding) no longer re-fire a suppressed finding — the text itself
changing re-fires honestly. Historical `mizan-baseline/1` files keep
working unchanged; regenerate to opt into content anchoring.

**Path-level exclusions (dated disclosure, W-1 wave 2026-12-01): some
paths are never scanned at all.** Files under `tests/`, `__tests__/`,
`e2e/`, any `conftest.py`, `vendor/`, `node_modules/`, `dist/`, `build/`,
i18n trees, `*.d.ts` type declarations and bundled JS under the
`static/assets/` build tree are rule-intent exclusions (documented in
`docs/MEASUREMENT.md` §17 and
the v0.9.0 P0 note) — not severity downgrades — so a real credential
committed under those paths is invisible to every MIZAN scanner. This is
the same build-artifact/test-fixture doctrine measured since v0.9.0,
stated here plainly so it is a read trade-off, not a silent one; where
committable secrets in test trees are a live risk for you, pair MIZAN
with a history-scanning backstop for the excluded trees. Everything the
engine does scan keeps the fail-loud exit contract unchanged.

## Evolution

- **v0.16.0** — isolated repair verification (2026-11-14): `mizan verify-repair` — the agent's patch applied only inside an isolated git worktree (detached HEAD), secret-stripped test environment, no network unless `--allow-network` is passed explicitly, before/after fingerprint re-measurement on the changed files only, `mizan.repair-verification.v1` report with a published JSON schema (`docs/schemas/repair-verification.v1.json`) and a drift test, exit contract 0/1/2 (documented patch / measured failure / refusal naming path and reason), transfer only with explicit `--approve` of a documented patch, the worktree disposed after the report unless `--keep` — 36 new tests, 727 green at the tag; plus the CI-honesty fix measured on push: `unittest discover` on Python 3.10/3.11 exits 0 on a zero-test collection (exit 5 was 3.12-only), so the honest signal is the `Ran 0 tests` output and the new `tests.zero_tests_detected` field — 727 green across 3.10/3.11/3.12.
- **v0.15.0** — integrations and measurement cycle (2026-11-14): wave 0 unified external-findings contract (`mizan import-sarif`, `mizan.finding.v1`, no silent severity mapping, incomplete-never-clean exit 2), wave 1 merge/triage/external gate (link-never-erase with a regression test proving report removal cannot erase evidence), wave 2 published measurement (deterministic frozen-corpus counter, byte-identical reruns, `docs/MEASUREMENT.md` gated by CI, optional Semgrep connector — 10 contract tests, real reference run recorded rerun-stable, precision/recall 100/100), and wave 3 `repair-request.v1` (evidence-first refusal names what must be measured, published JSON schema with drift test, live CLI smoke) — 691 tests green at the tag, README count enforced by the docs gate.
- **v0.14.0** — field-hardening wave (50-repo scan-remote campaign,
  2026-11-08): scan-remote safe materialization of INTERNAL tarball
  symlinks + skip-and-record oversize assets (15 pre-fix aborts on real
  repos → 0), GitHub-exact owner/repo validation, sql-injection FP fix
  for the dynamic IN-clause placeholder idiom, and a measured test-path
  severity downgrade for the two line-regex rules — plus everything from
  the dev wave: taint-analysis PoC with fixpoint propagation
  (`request-to-sql`, `input-to-subprocess` — dataflow, not shape),
  `mizan scan-remote` (Tarball API + strict extraction filters),
  `mizan report` (triage-gated local disclosure drafts, three
  secret-safety layers, no publish command), and a golden rule-accuracy
  suite (`tests/rules/`) that measured every rule before changing any:
  93→100 recall, the duplicate-finding bug it caught in the field, and
  a 10-repo hand-classified run (`tests/rules/results/RULE_ACCURACY.md`).
- **v0.13.0** — Bandit-parity wave 1: nine rules adopted by reimplementation
  (no Bandit code copied; Bandit is Apache-2.0, MIZAN is MIT), five
  rejected as noise, every deviation asserted as a negative test, and a
  live parity tracker (`docs/BANDIT_PARITY.md`) documenting the gap
  instead of denying it.
- **v0.12.3** — dynamic-execution bare-call boundary extended to the
  Python AST path: receiver calls (`Module.eval()`, `cursor.exec(...)`)
  are object methods, not the `eval()`/`exec()` builtins. Found by the
  manual audit of the 100-repo field wave (PyTorch inference mode flagged
  as dynamic code execution); verified fixed on the real repository.
- **v0.12.2** — Field calibration on 100 real repositories (zai-org first):
  median 1.04 s per scan, zero crashes. Fixed: OSV `querybatch` now chunks
  (≤100 queries), retries transient errors, and degrades per-chunk — a
  1024-dependency monorepo used to fail the whole dependency scan with HTTP
  400; and the 0/1/2 exit contract holds without `--gate` (an incomplete
  scan can no longer exit 0).
- **v0.12.1** — Fail-loud CI: the three trusted-workflow steps no longer
  swallow real failures (`continue-on-error` removed; the email reporter
  exits 1 on a real send failure). Self-scan reports zero actionable
  findings across every scanner.
- **v0.12.0** — Portfolio: one local, self-contained HTML report across many
  repositories with gate-fingerprint deduplication. Plus OSV cache-key
  hardening (`usedforsecurity=False`) found by MIZAN's own self-scan.
- **v0.11.0** — Dependency precision & custom policies: correct OSV
  ecosystems per manifest, honest dev-dependency severity cap, shallow
  reachability metadata, and `.mizan/rules.json` declarative custom rules
  with the fail-loud contract.
- **v0.10.0** — Documentation Intelligence: MIZAN audits the docs that
  explain the code, not just the code itself.
- **v0.9.0** — Precision wave: −93.6% false positives on 20 real
  repositories, 5 new detection rules with positive/negative tests.
- **v0.8.x** — Severity gate, baseline delta scanning, parallel full-scan.
- **v0.7.0** — Security hardening wave: safe scan/publish CI pipeline,
  verified isolated repair gate, disclosure policy.
- **v0.2.0** — Verified-fix engine, OSV vulnerability feeds, SARIF output,
  accountability ledger.

## License

[MIT](LICENSE) — free and open source, forever. See
[`docs/FREE_AND_OPEN_SOURCE_POLICY.md`](docs/FREE_AND_OPEN_SOURCE_POLICY.md)
for the full policy.
