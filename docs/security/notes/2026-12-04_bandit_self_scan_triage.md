# Bandit self-scan triage — 2026-12-04

## Scope and evidence

The automated self-scan now installs Bandit's optional SARIF formatter extra and
runs Bandit against the repository root. The scan excludes only virtual
environments, Node dependencies, and `tests/`. The test tree contains
intentionally vulnerable rule fixtures and test harness code; it is not the
application source scope for this report. The test suite remains exercised by
MIZAN CI, but this Bandit report does not claim to audit test code.

At head `b8ac4a31d7d70fb3f1b8d626facc8c2ac902a02d`, Bandit produced 64
results: 48 under `src/` and 16 under `scripts/`. All 54 LOW-severity
results were generic subprocess API warnings (B404/B603/B607); the remaining
10 MEDIUM results were 8 B108, one B104, and one B608. The result count is
not a count of confirmed vulnerabilities.

## Reviewed medium findings

- `src/mizan/analyzer.py` B104: the literal `0.0.0.0` is a detector signature
  used to identify bind-all-interface values. It is not passed to a socket
  bind call. The exact signature line carries a rule-specific `nosec B104`
  rationale.
- `src/mizan/analyzer.py` B108: `/tmp` and `/var/tmp` are string signatures
  used by the hardcoded-temp-path detector. The detector does not open or
  create those paths. Only the two signature lines carry `nosec B108`
  rationales.
- `src/mizan/report/timeline.py` B608: the dynamic SQL fragment contains
  only a count of `?` placeholders derived from the fixed `TERMINAL`
  constant. The timestamp and every status value are passed separately as
  SQLite parameters. The exact query line carries a `nosec B608` rationale.
- The B108 findings in the three measurement scripts were not suppressed:
  predictable `/tmp` output paths were replaced with working-directory
  artifact paths.

## Remaining low-severity results

B404/B603/B607 remain visible. They identify use of subprocess APIs and
PATH-resolved executables; they do not by themselves prove shell injection.
The reviewed call sites use argument arrays rather than `shell=True`, but
each command boundary still needs context-specific review. No blanket
Bandit rule is disabled and these low-severity results are not suppressed.

## Semgrep

The four `HTTPSConnection` API-pattern warnings remain visible and
unsuppressed. Their endpoint restrictions and explicit
`ssl.create_default_context()` usage were reviewed in
`2026-12-02_semgrep_httpsconnection_triage.md`. They are reviewed API-pattern
warnings, not confirmed TLS certificate-verification vulnerabilities.

## Decision

This is a completed scan with findings, not a clean security result. The
remaining low-severity subprocess findings require human review; this note
does not waive them or authorize merging PR #59.

## Follow-up scan at `bc47b9930c076d994865cd2d988c30b07f25aa54`

After excluding the test harness from the application-source Bandit pass,
moving benchmark outputs away from predictable `/tmp` names, and documenting
the three exact detector/SQL false positives, the artifact contained:

- Bandit: 54 results, all LOW severity / SARIF `note`; B404: 13, B603: 24,
  B607: 17. No MEDIUM or HIGH Bandit results remained.
- Scope: 42 results under `src/`, 12 under `scripts/`.
- Semgrep: 4 results, all the previously documented HTTPSConnection API
  pattern; they remain unsuppressed.
- ESLint: no findings in its maintained JavaScript scope.
- The automated job still exits non-zero because findings remain. This is a
  findings result, not a missing-tool or incomplete-coverage result.

These are exact results for the cited head only. Later commits still require
their own CI and scanner evidence; this note does not claim the current branch
is clean or ready to merge.

## Call-site review at `e91b551a070ec9e02952e4cfb1761f710ab04b85`

All 54 remaining Bandit locations were inspected. They are B404/B603/B607
subprocess API advisories: the reviewed invocations pass argument arrays,
not shell command strings; no B602/B605 shell-execution finding was reported.
The executable names are still resolved through `PATH`, which is why B607
remains visible rather than being blanket-suppressed. The test-runner boundary
in `fix.py` now requires explicit `--trust-tests`; the repair-verification
path separately distinguishes trusted host execution from containerized
untrusted execution. Benchmark scripts intentionally invoke fixed Git/Python
commands. These call sites were not marked as zero-risk; the 54 low advisories
remain in SARIF for ongoing review.

## Artifact revalidation at PR #59 head `82316e0a6d1efd69838909cf50f53e91e573251a`

The GitHub Actions artifact for run
`47385748903` (artifact `15869185774`, SHA-256
`396c9717b96f1afaa665b706b52f2456a3e1ff6487128923646bfc6ddeab7e3c`)
was downloaded and its SARIF files inspected directly.

- Bandit: 54 results, every result has SARIF level `note`; rule counts:
  B404 = 13, B603 = 24, B607 = 17.
- Semgrep: 4 results, all `HTTPSConnection` API-pattern warnings at the
  previously reviewed call sites.
- The 54 Bandit results are not 54 proven vulnerabilities. B404 flags use
  of the subprocess module; B603 flags subprocess calls requiring argument
  provenance review; B607 flags executable lookup through `PATH`. The latter
  remains a real environment-trust consideration even when argv is an array.
- No Bandit B602/B605 result appears in this artifact. This is only a statement
  about this tool output, not proof that no shell-execution path exists.
- No finding was suppressed to obtain this result. The automated job remains
  non-zero because findings remain visible.

This exact artifact is evidence for the stated head only. It does not replace
review of future commits, and it does not authorize merging the Draft PR.
