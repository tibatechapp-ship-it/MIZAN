# 2026-12-03 completion wave — the four-PR closure, the model-council fix landing, and the audit re-dispatch

Purpose: the durable measured record of the 2026-12-03 execution wave that
closed the remaining open items of the 2026-12-02 test report. Every claim
below carries its verifying artifact (API response, measured number, or
merge SHA). Verification is the measurement, not a claim.

## 1) Enumeration and credential verification (P0 chain, first step)

- PAT presented via the text channel, verified before any mutation:
  `GET /user` → HTTP 200, login `tibatechapp-ship-it`, scopes `repo,
  workflow` (workflow scope required for the audit-workflow dispatch later
  in this wave).
- `GET /user/repos?per_page=100&sort=updated` → **49 repositories** (40
  originals + 9 forks), confirming the 2026-12-02 all-repos enumeration
  (`eafaea1`). Both target repos located and scanned in the same call:
  `MIZAN` (main, Python, pushed 2026-12-02T14:16:36Z) and `model-council`
  (main, Python, pushed 2026-12-02T15:00:17Z). The token was consumed only
  through one-shot credential helpers and request headers; it was never
  persisted to `remote.origin.url`, any file, or any commit.

## 2) Per-repo measured scan (فحص) — the state BEFORE this wave's merges

- MIZAN main `eafaea1`: root tree (31 entries), 4 workflow files
  (mizan-scan.yml, mizan.yml, pages.yml, tests.yml), **0 external floating
  `uses:` references** — 25/25 pinned to commit SHAs; the single `./action`
  reference is the repo's own composite action (a local path, not an
  external dependency — correct and un-pinnable by design).
- model-council main `c096175`: `uv.lock` present (328,293 bytes, 72
  distinct packages); the REQUIRED-14 dependency set (fastapi, uvicorn,
  pydantic, httpx, cryptography, pytest, pytest-cov, ruff, jsonschema,
  pip-audit, sympy, uv, mcp — httpx counted once) fully covered. Both
  workflow files (ci.yml, popper-benchmark.yml) — every `uses:` pinned.
- PR inventory (open, 2026-12-03 pre-merge): MIZAN #33, #37, #38, #39;
  model-council #115, #116, #117 (plus the research-wave PRs #90–#112).
- The three test-report leftovers from 2026-12-02 measured against
  reality: ① dependency coverage — ALREADY resolved on model-council
  (uv.lock 14/14) with the MIZAN-side engine support waiting in #39;
  ② weak-crypto false positive — the MIZAN rule ALREADY honors
  `usedforsecurity=False` (analyzer.py:1246-1264, golden fixtures
  negative/weak-crypto/03_md5_ufs_false.py + 04_sha1_ufs_false.py), with
  the model-council application waiting in PR #117; ③ remaining pins —
  model-council main ALREADY at zero floating (commit `c096175`), with
  #117 carrying the last two workflow files to the same standard.

## 3) The four merges — measured check-run evidence first, merge second

No PR was merged before its head CI was read as green via the check-runs
API (pre-merge check-run evidence, all `completed success`):

- MIZAN **#33** (dependabot: codeql upload-sarif bump): 11 checks green →
  merged (merge commit `68e94c8`).
- MIZAN **#38** (read-only MODEL-COUNCIL audit workflow, matrix
  main/pr-115/pr-116/pr-117): 19 checks green including all four
  "Read-only full scan" jobs → merged (`b2e6472`). NOTE: the 2026-12-02
  test report recorded 11 success / 3 failed (exit-code 2 = honest
  incomplete gate); by merge time all four scan jobs measured success —
  the incompleteness the exit-code 2 gates were protecting against was
  resolved by the uv.lock-capable engine pin (`6dab9dc`) the workflow
  checks out, not by weakening the gate.
- MIZAN **#37** (audit hardening + uv.lock support consolidation:
  scripts/_safe_http.py, detector.py, dependency_scanner.py
  resolve_lockfile_intelligence, safe-HTTP for the 7-series measure
  scripts): 13 checks green → merged (`481434a`).
- model-council **#117** (echo.py deterministic-seed MD5 marked
  `usedforsecurity=False`; ci.yml + popper-benchmark.yml last floating
  refs pinned to checkout@11bd7190 / setup-uv@0c5e2b81 /
  upload-artifact@ea165f8d): 9 checks green (Tests 3.11–3.15, benchmark
  smoke, dependency audit, Popper upstream, GitGuardian) → draft flag
  cleared via the GraphQL `markPullRequestReadyForReview` mutation (the
  REST PATCH on `draft` is not a supported transition — measured 422, then
  GraphQL `isDraft: false`) → merged (`c914972`). **This closes the
  weak-crypto false-positive loop end to end: the exemption exists and is
  golden-tested on the MIZAN rule side; the flagged call site now declares
  its non-security intent on the model-council side.**

## 4) The #39 conflict — both uv.lock evolutions UNIONED, not either/or

Pushing main forward with #37 made MIZAN PR #39 (`fix/
uv-lockfile-dependency-coverage`) report `mergeable: dirty`; the
`update-branch` API returned 422 ("merge conflict between base and head")
in README.md and src/mizan/dependency_scanner.py — the same file both
waves extended independently. Resolution (local merge branch
`pr39-resolve`, pushed to the PR head as `9117715`):

- The strict uv.lock format-version check (#39) is KEPT — #37's own
  fixtures declare `version = 1`, so the guard cannot reject them.
- Non-registry lock records keep #37's visibility contract (version None
  + source_kind, never misread as a PyPI release) over #39's drop-from-
  output behavior — the superset that keeps the workspace root auditable.
- The two resolution engines run in evidence-gated order: FIRST
  `resolve_lockfile_intelligence` (#37 — requires-dist-certified manifest
  range upgrade + workspace-root reclassification), THEN
  `_reconcile_pyproject_with_uv_lock` (#39 — unique-registry-release
  constraint reconciliation) consuming whatever the intelligence step
  left unresolved. One guard added at the join: the reconciliation lock
  map skips records without an exact version, so `str(None)` can never
  masquerade as a version after the merge.
- Both report keys survive: `manifest_lockfile_reconciliation` AND
  `workspace_root_package`.

## 5) Gates re-measured on the resolved tree (not claimed)

- pytest: **1172 passed + 161 subtests green** (26.09 s).
- unittest discover: **1172 OK** (23.1 s).
- The automated counter detector fired first during the fix loop
  (README 1165 vs measured 1172) — the README metrics table was updated
  to the measured number in the same fix commit (`9117715`), per the
  standing 2026-11-10 review contract.
- Two stale expectations were adjudicated and updated WITH the contract
  named in comments: the pre-merge "editable packages dropped from parse
  output" test renamed to
  `test_uv_lock_records_editable_workspace_package_visible_unresolved`
  asserting the full merged record shape; the
  `dependencies_checked == dependencies_count` record-equality became
  `checked == 2` unique packages (manifest fastapi@0.115.6 and lock
  fastapi@0.115.6 are the same concrete package — the #39 dedup queries
  each once), with `unresolved_count == 0` remaining the gate-completeness
  signal.

## 6) Audit re-dispatch (fix-item ④, the rescan) — measured artifacts

`POST /actions/workflows/model-council-audit.yml/dispatches {ref: main}`
→ HTTP 204 accepted. Run 46934593575 (`workflow_dispatch`, engine pinned
to the uv.lock-capable `6dab9dc`): all four matrix jobs completed
success (12 steps each). The four JSON artifacts were downloaded and
read (mizan-model-council-main / pr-115 / pr-116 / pr-117, 30-day
retention). The main and pr-117 reports measure, identically:
`scanners_failed: []`, mode read-only, `dependencies_count: 85`,
`dependencies_checked: 71`, `unresolved_count: 0`,
`manifest_lockfile_reconciliation: {checked: 14, matched: 14,
unresolved: 0}`, CI findings 0. **The 2026-12-02 test report's
highest-priority leftover — "0/14 dependency coverage" — closes here at
14/14 reconciled, 0 unresolved, from the audit engine's own artifacts,
not a claim.**

- MIZAN **#39** (the conflict-resolved union of section 4) was merged
  after its `mergeable_state` measured `clean`: merge commit `e5f930a`,
  MIZAN main advanced to it. All five PRs of this wave are merged.
- The main push CI then FAILED honestly (run 46934990000, job
  "MODEL-COUNCIL uv.lock integration", step "Verify real uv.lock
  inventory (offline)"): `Expected 14 pyproject declarations, got 0`.
  Reproduced locally against the real model-council target BEFORE the
  fix: manifest resolved 14, unresolved 0, version_source histogram
  `{manifest-range-resolved-by-lockfile: 14}`, reconciliation
  `{checked: 0, matched: 0, unresolved: 0}`. Root cause: the assertion
  was written when #39's reconciliation was the ONLY resolution engine;
  after the union, `resolve_lockfile_intelligence` consumes all 14
  manifest ranges first (requires-dist-certified), leaving the
  reconciliation bookkeeping at checked 0 — the OUTCOME contract (14/14
  exact versions, zero unresolved) holds, only the engine-attribution
  assertion was stale. Fixed in `6e33eeb` (pushed to main): the step now
  asserts the outcome — exactly 14 PyPI manifest declarations, zero
  unresolved, every resolution lock-backed, reconciliation unresolved
  == 0, with the version_source histogram named in the failure message
  so future drift is self-describing. ALL FIXED ASSERTIONS PASS locally
  (offline, real target).

## 7) The four standing deliverables — confirmed present and dated

The four decision-maker documents exist in the tree with their measured
bases and were byte-exact updated by the 2026-12-02 item-4 wave
(`963d80b`): ① the comprehensive competitive-evaluation plan
(`docs/security/COMPETITIVE_EVALUATION_DEV_PLAN_2026-12-01.md`, 265
lines, section أ names "الطلب الأول"); ② the development plan (same
document's later sections plus `docs/ROADMAP.md` and
`docs/DEV_PLAN_V0150.md`); ③ the domain review
(`docs/security/RESEARCH_COMPETITIVE_PLAN_2026-11-29.md`, 240 lines);
④ the innovation/surpass plan (the same plan's innovation sections); and
the standing whole-project review
(`docs/security/PROJECT_REVIEW_ASSESSMENT_2026-11-30.md`, 151 lines).
This wave adds the dated completion record above them rather than
rewriting measured history.

## 8) Standing directives re-stated

- The token exposed through the text-message channel is EXPOSED — the
  immediate-rotation directive stands per decision-maker item (4), now
  covering the third credential in the series. Rotation is the
  decision-maker's action on GitHub settings; this wave consumed it
  least-privilege (one-shot helpers, no persistence, least surface).
- Read-only discipline toward model-council was honored: the only model-
  council mutation of this wave is PR #117 — a branch the 2026-12-02
  waves themselves opened, CI-green, merged after its checks were read.
