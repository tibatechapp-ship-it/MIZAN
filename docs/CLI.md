# CLI surface — measured, not claimed

Snapshot of `mizan --help` at 0.17.0-dev (2026-12-06), 26 subcommands.
Purpose strings are verbatim from each command's own `--help` output (or from
the README table where a command exposes no one-liner). The Network/Token
columns come from an import audit of the implementing modules: `urllib`
appears only in `vulnerabilities.py` (OSV.dev client) and `remote_scan.py`
(GitHub tarball API). The writes column reflects the read-only scanning
contract; write-capable flows are explicit, user-driven commands.

| Command | Purpose (verbatim from --help / README) | Network | Token | Writes |
|---|---|---|---|---|
| `threat-model` | Create or validate an evidence-aware project threat model; local/offline; init refuses overwrite | no | no | `.mizan/threat-model.json` on explicit init |
| `inspect` | repository structure discovery (README table) | no | no | no |
| `analyze` | read-only static source analysis, optional JSON output (README) | no | no | no |
| `detect` | Detect project technologies | no | no | no |
| `plugins` | Manage built-in scanner plugins (`list`, `info`) | no | no | plugin config |
| `scan` | Run unified read-only repository scanning | no | no | no |
| `scan-remote` | Scan a GitHub repository via the Tarball API with strict safe-extraction filters (see docs/REMOTE_SCAN.md); the extracted tree is deleted immediately after the scan | yes | yes — user-supplied | no (temp tree deleted) |
| `report` | Local disclosure-report toolkit (docs/REPORT_SECURITY.md): triage-gated draft generation, local view, 90-day overdue tracking, SARIF export. No network; no publish command. | no | no | report files |
| `git-scan` | Inspect Git repository without modifying it | no | no | no |
| `ci-scan` | Inspect CI/CD configuration files + wave 7-F repository health: ten fixed Scorecard-style checks (token permissions, SHA pinning, dangerous checkout, tests, SAST, security policy, dependabot, CODEOWNERS, license) — read-only, decision-neutral (measured states, never gating) | no | no | no |
| `full-scan` | Run all MIZAN repository scanners | via vuln-scan pass (OSV.dev) | no | no |
| `dependency-scan` | Inspect dependency manifests offline | no | no | no |
| `risk-scan` | Assess Git change risk without modifying files | no | no | no |
| `doc-scan` | Documentation Intelligence: verify docs match reality (links, stale references, coverage, endpoints, README) | no | no | no |
| `ledger` | engineering ledger record — `mizan ledger --actor {human,chatgpt,joint} "message"` | no | no | ledger file |
| `vuln-scan` | Scan dependencies for known vulnerabilities via OSV.dev | yes — OSV.dev, batched + cached | no | cache dir |
| `approve` | Report PR eligibility measured from a scan report — report-only: MIZAN never approves or merges PRs (F-01); findings are counted from a mandatory report file, never from a flag (F-02) | no (local git, read-only gh) | no | no |
| `intel-verify` | Wave 7-C verify-before-everything gate: check quoted advisory ids (CVE/GHSA/PYSEC) live against OSV and the GitHub Advisory Database; verdicts `verified-present` / `coverage-gap` / `not-found-anywhere` / `unknown` — never guessed; extraction mode verifies every id found in a text/JSON/MD file (the corpus-intake gate) | yes — api.osv.dev + api.github.com (read-only GETs) | no | `.mizan/` cache dir (beside `osv-cache.json`) |
| `sbom` | Wave 7-D: export a CycloneDX 1.5 SBOM from the same offline 7.1 dependency inventory the scanner reads — deterministic (byte-identical for an identical tree), read-only, version_source travels on every component; unresolved ranges are exported versionless and flagged, never guessed (schema: docs/schemas/mizan-sbom.v1.json) | no — inventory only, zero network | no | no (output file only if `--output`) |
| `ai-assets` | Inventory local model-weight candidates without loading/deserializing; bounded SHA-256, partial-state reporting, optional CycloneDX 1.6 BOM with operator-supplied model manifest and optional offline Ed25519 verification | no — local only | no | explicit JSON/BOM output paths only |
| `fix` | Apply safe dependency upgrades with test-based validation | no — runs your tests locally | no | yes (explicit) |
| `baseline` | Save current findings as a gate baseline (delta scanning) | no | no | `.mizan/baseline.json` |
| `import-sarif` | Import an external SARIF 2.1.0 report (Semgrep, Gitleaks, Trivy, Bandit, ...) into MIZAN's normalized finding schema — read-only, provenance preserved, failures are loud | no | no | no (output file only if `--output`) |
| `merge-findings` | Merge several SARIF reports into grouped findings — link, never erase: every occurrence keeps its tool and evidence | no | no | no (output file only if `--output`) |
| `triage` | Apply documented review decisions to imported findings — decisions referencing unknown fingerprints are rejected | no | no | no (output file only if `--output`) |
| `repair-request` | Build a structured `repair-request.v1` handoff for a coding agent — evidence first, no guessing, human review always required | no | no | no (output file only if `--output`) |
| `verify-repair` | Verify one repair request's patch inside an isolated git worktree — apply, test with no secrets and no network by default, measure the diff and the result; transfer with explicit approval (`--approve`) or delete — the user's tree is never written. F-07: untrusted patches (the default provenance) refuse to run tests on the host — pass `--container-image` (docker, network-off) or declare `--patch-provenance trusted` | no (local git + test subprocess; container surface needs docker) | no | git worktree under the system temp dir (disposed unless `--keep`), review branch only with explicit approval |
| `portfolio` | Aggregate full-scan results for MULTIPLE repositories into one self-contained HTML report (display layer) | no | no | HTML output |

### `repair-request` — structured handoff to a coding agent (wave 3)

```bash
mizan analyze src/ --output findings.json
mizan repair-request findings.json --output requests.json
```

Builds a `repair-request.v1` batch: for every finding, `finding_id`
(the stable fingerprint), the evidence (tool, rule, file, line, message,
`tool_level` verbatim), a review suggestion per rule family,
constraints, verification steps, `confidence`, and
`human_review_required=true` — always. MIZAN never writes into the
user's tree in this wave: the agent works in an isolated branch or
worktree, presents the diff plus test results, and a human approves the
merge. `auto_appliable` is always `false`.

Insufficient evidence is refused with exit **2** naming exactly what
must be measured ("don't guess; explain what is needed to verify") — a
finding without a usable location, rule identity, or evidence message
never becomes a request. Inputs: a `mizan.finding.v1` list, an
`mizan.import.v1` summary, an `mizan.merged.v1` summary, or MIZAN's raw
analyzer findings (1:1 field adapter, documented). The published JSON
Schema lives at `docs/schemas/repair-request.v1.json`; a consistency
test keeps schema and validator from drifting.

### `merge-findings` and `triage` — link, never erase (wave 1)

```bash
mizan merge-findings semgrep.sarif gitleaks.sarif trivy.sarif --output merged.json
mizan triage merged.json --decisions review.json --output triaged.json
```

`merge-findings` imports every report (same contract as `import-sarif`)
and groups the findings by their stable fingerprint into
`mizan.merged.v1`. Groups keep every occurrence verbatim with its own
tool, rule, and evidence — a finding is never dropped because another
tool disagreed, and removing one report from the merge can never erase
another tool's findings.

`triage` applies documented review decisions from a JSON object
(`{fingerprint: accepted|false_positive}`). Decisions referencing
fingerprints absent from the findings fail loudly with exit **2** —
suppression is only possible against a documented, imported finding
(MIZAN does not honor blind `# nosec`-style suppression). Every applied
decision stamps `triage_source: review-file` for auditability.

`mizan.external_gate.v1` (module `mizan.integrations.merge`) gates the
merged findings on the verbatim severity carried from the source tool:
`unknown` never blocks, triaged findings never block, and blocking is an
exact match — no case-folding, no silent severity-ladder normalization.

### `import-sarif` — unified external-report contract (wave 0)

```bash
mizan import-sarif semgrep.sarif                # normalized findings to stdout
mizan import-sarif trivy.sarif --output out.json
```

Reads a SARIF 2.1.0 report produced by any external scanner and emits
`mizan.import.v1`: every finding keeps its originating tool
(`tool.driver.name`), rule id, location, original SARIF `tool_level`, and a
stable fingerprint (SARIF `partialFingerprints` win; otherwise a
deterministic SHA-256). SARIF levels are deliberately NOT mapped to MIZAN
severities — that judgment belongs to documented triage. No tool is
executed and no dependency is required; MIZAN only parses the report.

No-silent-clean: a missing, unreadable, or structurally invalid report
fails with the path in the message and exits **2** (incomplete) — a failed
import is never certified as an empty result set. Strictness is
intentional: a malformed result entry fails the import instead of being
silently skipped.

### `verify-repair` — isolated repair verification (wave 4)

```bash
mizan verify-repair request.json \
  --patch agent-fix.diff --repo . \
  [--tests "python -m unittest discover -q"] \
  [--output verification.json]
```

Takes ONE `repair-request.v1` (or a one-request batch) plus the coding
agent's unified diff, and verifies the patch in an isolated `git
worktree` (detached HEAD) — the user's tree is never written. The test
run gets an environment with NO secrets (every variable whose name
carries a secret marker — `TOKEN`, `SECRET`, `PASSWORD`, `CREDENTIAL`,
`AWS_`, `GIT_`, ... — is removed) and NO network by default (proxy
variables stripped; `--allow-network` keeps them). The report
(`mizan.repair-verification.v1`, schema at
`docs/schemas/repair-verification.v1.json`) records: the changed files,
whether the original finding's fingerprint still fires, findings the
patch introduced, the tests that ran and their output tail, the
scrubbed variables by name, and the declared isolation limits — what
is enforced and what only declared, never oversold.

**Isolation is NOT a sandbox (E-05, 2026-11-17 review).** `verify-repair`
gives you a temporary git worktree plus an environment scrub — that is
its whole isolation surface, and the module says so itself. The code
under test still executes on your machine as your user: with
`--allow-network` it can open arbitrary network connections, and even
without it it can reach local files, sockets, and resources available
to the runner user. Never present `verify-repair` as "sandboxed" or
"fully isolated". For hard isolation, run the whole command inside a
container with explicit network, CPU, memory, and time limits — for
example:

```bash
docker run --rm --network none --cpus 2 --memory 1g \
  --pids-limit 128 --read-only --tmpfs /tmp \
  -v "$PWD:/src:rw" -w /src \
  mizan-image mizan verify-repair request.json
```

Exit contract: **0** = the patch verified (finding gone, no new
findings, tests passed); **1** = verification measured a failure —
stated in the report, never silent (a timed-out or empty test run
never counts as a pass); **2** = refusal naming the path and the
reason (invalid request, patch that does not apply,
`--transfer-branch` without `--approve`, existing branch). An
unverified patch is never transferred; without `--keep` the worktree
is disposed after the report — transfer or delete, nothing else. A
transferred branch carries `human_review_required=true` in its commit
message; MIZAN never merges it.

#### F-07: the patch is untrusted by default (2026-11-26 live audit)

The audit demonstrated what the old isolation wording only implied:
a git worktree plus an environment scrub is **not** a sandbox, so a
coding agent's patch ran arbitrary test code on the host by default.
The capability is now gated, not softened:

- **Default = untrusted.** Without one of the two declared escape
  hatches, `verify-repair` refuses with exit **2** before ANY side
  effect (no worktree is created for a refused run):

  ```
  F-07: an untrusted patch refuses to run its tests on the host —
  pass --container-image IMAGE (docker, network-off) for hard
  isolation, or declare --patch-provenance trusted to accept host
  execution explicitly
  ```

- **`--container-image IMAGE`** — the hard-isolation path. The test
  command runs inside the image as
  `docker run --rm --name mizan-verify-<id> --network none -v
  <worktree>:/src:rw -w /src IMAGE <tests>` — no network, the
  worktree bind-mounted read-write, and **no host environment
  variables** (stricter than the host-path secret scrubbing: the
  image's own env applies). Docker must be usable (`docker info` is
  probed first) — a container surface that cannot exist refuses with
  exit **2**, never a silent fallback to the host. A timed-out run's
  named container is force-removed and recorded.
- **`--patch-provenance trusted`** — the explicit host-execution
  declaration. The worktree + env scrub are then the only guards,
  and the report's isolation limits say so in one added sentence.
- **Report fields** (`mizan.repair-verification.v1`, schema updated
  in the same wave): `patch_provenance` (untrusted | trusted),
  `execution_surface` (host | container), and `container` — null on
  the host path, otherwise the exact measured contract (image, name,
  `network: none`, mount, workdir, the full `docker run` command,
  `container_receives_host_env: false`). The isolation limits grow
  one surface-specific entry so the report never oversells.
- The 0/1/2 exit contract above is unchanged; exit **2** now also
  covers the F-07 refusal and the unusable-docker refusal.

### `approve` — eligibility report, nothing else (F-01/F-02, 2026-11-26 live audit)

```bash
mizan vuln-scan . --format sarif -o report.sarif
mizan approve --pr 42 --report report.sarif
```

The 2026-11-26 live audit (F-01, high) demonstrated that the old
`--approve` / `--merge` executive path could emit `gh` review/merge
calls — contradicting the project's own "final merge is human" policy.
The capability is **deleted**: `approve` is now a READ-ONLY eligibility
report (gh `view`/`checks` only), and the human decides.

Findings are **measured, never trusted** (F-02): the old `--findings N`
flag — whose default of 0 let any caller claim a clean scan — is gone.
The report file is mandatory:

| Report input | Behaviour |
|---|---|
| SARIF (`runs[].results[]`) | measured count = sum of `results[]` lengths |
| MIZAN JSON (`findings[]`) | measured count = `len(findings[])`; a stale declared `findings_count` is reported as a mismatch |
| missing / unreadable / malformed / unrecognized | **exit 2 refusal** — never counted as "0 findings" (RW-205 doctrine) |

Exit contract: **0** = ELIGIBLE (report-only — no action taken, the
measured basis is printed); **1** = BLOCKED (reason stated); **2** =
refusal (report cannot be measured). Every finding in the measured
report blocks eligibility (conservative by design).

### Dependency intelligence is honest by provenance (wave 7-A, 2026-11-29)

The OSV dependency paths (`vuln-scan`/`scan` OSV pass, `full-scan`'s
`dependencies` section) were live-audited on 2026-11-29 and two silent
failures were measured, then fixed and guarded by tests:

- **The querybatch protocol bug**: the client parsed a non-existent
  `vuln_ids` key while the real OSV API returns minimal records under
  `vulns` — every batched answer, including vulnerable packages,
  collapsed to zero findings (live-measured: OSV returns 12 advisories
  for `requests@2.3.0`; the client returned 0). Results were even
  cached as clean. The cache format was invalidated (version 3) —
  old `osv-cache.json` files are never trusted again.
- **Versionless queries manufacture findings**: OSV answers a query
  with an empty/missing version with the UNION of every affected
  version (live-measured: 16 for `requests@""` vs 12 for the real pin).
  Versionless dependencies are now never queried — they are NAMED in
  the report and force the honest incomplete decision.

Version provenance (`version_source`, item 7.1) — every dependency
record now states HOW its version was established:

| `version_source` | Meaning | Confidence |
|---|---|---|
| `lockfile` | exact version read from a true lock file (`Cargo.lock`, `package-lock.json`, `poetry.lock`, `Pipfile.lock`) | high |
| `manifest-pin` | exact pin inside a manifest (`==` in requirements/pyproject, bare semver in package.json/composer.json, `vX.Y.Z` in go.mod, `=X.Y.Z` in Cargo.toml — Cargo's bare `X.Y.Z` is caret semantics, NOT a pin) | medium |
| `manifest-range-unresolved` | a range the scanner refuses to guess — named in `unresolved_dependencies`, never OSV-queried | — (no finding possible) |
| `manifest-range-resolved` | a range resolved from the SCANNER's own environment — opt-in only via `MIZAN_RESOLVE_FROM_ENV=1` (self-inspection); previously this was silently applied to every scanned repository, reporting the scanner's versions as the target's | low |

`go.sum` is deliberately NOT read as a lock: it lists checksums for
every version the build graph may touch without encoding selection
(that is go.mod + MVS). Its versions are recorded as a named candidate
inventory (`go_sum_candidates`) — visible, never OSV-queried, never
claimed as locked.

Every OSV finding carries the unified advisory object (item 7.2/7.6,
schema `docs/schemas/dependency-advisory.v1.json` with a two-direction
drift test): `advisory_id` + `aliases`, `ecosystem`,
`detected_version`, `fixed_versions` (extracted from the OSV record),
`advisory_source` ("OSV") + `advisory_url`, `severity_source`,
`intel_updated_at` (the OSV record's own timestamp), `kev_status` and
`kev_evidence`, and `confidence` derived from the version provenance.
The CISA KEV feed (`known_exploited_vulnerabilities.json`, pinned HTTPS
host, cached beside `osv-cache.json` in the `.mizan/` cache
directory) is consulted lazily — only
when a finding exists to enrich — and `kev_status` is honest:
**known** = listed in the consulted catalog (evidence carries the
feed's own metadata); **not-listed** = the catalog WAS consulted and
the CVE is absent; **unknown** = no CVE alias, or the feed could not
be consulted (offline/fetch failure) — never guessed.

Gate consequences (`full-scan`/`scan --gate`, item 7.3): two new
incomplete sources join the exit-2 contract — `deps-unresolved`
(dependencies without an exact version were never OSV-checked) and
`go-sum-candidates` (recorded inventory that was deliberately not
queried). An unchecked set never certifies a clean pass.

### `intel-verify` — the verify-before-everything gate (wave 7-C, 2026-11-29)

Founding lesson measured in this repository on 2026-11-29: an advisory
id quoted in an internal intel document (`GHSA-f56c-v883-vx8r`, the
claimed "FastAPI request-parameter DoS") returned **HTTP 404 from BOTH
authoritative databases** — OSV and the GitHub Global Advisory API —
while zero fastapi advisories existed across the cited affected range.
AI-assembled intel content carries unverified claims whatever its size
or source. `intel-verify` enforces the doctrine: every quoted advisory
id is checked live BEFORE it may anchor docs, rules, corpora or
reference tests.

```bash
mizan intel-verify GHSA-j8r2-6x86-q33q CVE-2023-32681
mizan intel-verify --from-file dataset-card.md        # extraction mode
```

Verdict vocabulary (never guessed):

| Verdict | Meaning |
|---|---|
| `verified-present` | present in every applicable source (evidence carries each source's own metadata: modified, withdrawn, severity, aliases) |
| `coverage-gap` | present in exactly one applicable source — the evidence names which source has it and which lacks it |
| `not-found-anywhere` | not-found in every applicable source (the measured 404-both case) |
| `unknown` | a source could not be consulted (offline without cache, network/auth failure) — never inferred from a failed check |

Source rules: GHSA ids are checked against OSV (`/v1/vulns/<id>`) AND
the GitHub Advisory API (`/advisories/<ghsa>`); CVE ids use the GitHub
`cve_id` list endpoint (an empty list = not-found, never an error);
PYSEC/GMS/MAL/OSV namespaces are OSV-only and the GitHub side is
recorded as `not-applicable` — never as `not-found`. Requests go only
to the two pinned HTTPS hosts with whitelisted paths; a configured
`GITHUB_TOKEN`/`GH_TOKEN` raises the rate limit and is never logged.
A request without a `User-Agent` is rejected by GitHub with HTTP 403 —
measured live with the identical token — so the header is always sent.

Extraction mode (`--from-file`) verifies every recognized id found in
a text/JSON/Markdown file, deduped in first-seen order — this is the
corpus-intake gate of the research plan: run it over any training
corpus BEFORE adopting it, and publish the measured real/fabricated
ratio. The report follows the published schema
`docs/schemas/intel-verification.v1.json` with a two-direction drift
test. The cache (in the `.mizan/` cache directory beside
`osv-cache.json`, TTL-shared with the OSV cache) is ON by default for
audit reproducibility; `--no-cache` forces
fresh lookups; an offline run without a cache yields `unknown` — and
exit **2**, never a silent pass.

Exit contract: **0** = every id verified-present (a `coverage-gap`
does NOT fail: the id exists in a named source; the gap is reported
inline); **1** = at least one id not-found-anywhere (a quoted
reference failed verification — the contamination signal); **2** =
refusal or unknown (missing/unreadable input file, invalid inline ids
named explicitly — RW-205 doctrine: an empty or unmeasurable
verification is never counted as "zero problems").

### `sbom` — CycloneDX 1.5 export over the 7.1 inventory (wave 7-D, 2026-11-29)

```bash
mizan sbom .                          # prints the CycloneDX JSON to stdout
mizan sbom path/to/repo --output sbom.json
```

The SBOM is built from `collect_dependency_inventory` — the SAME offline
walk the vulnerability scanner uses (one inventory, two consumers, zero
drift). No network is contacted (inventory, not detection: no OSV/KEV
round-trip and no advisory claim inside the document — asserted by
tests). Honesty decisions pinned in the emitted document:

- `mizan:version_source` (item 7.1) travels on every component:
  `lockfile` > `manifest-pin` > range states; the lockfile record wins
  over manifest records for the same package.
- A manifest range WITHOUT an exact version is exported as a
  VERSIONLESS component (CycloneDX makes `version` optional exactly for
  this) flagged `mizan:unresolved=true` with the raw constraint kept in
  `mizan:constraint` — never guessed, never dropped.
- go.sum candidate versions are exported with
  `mizan:version_source=go-sum-candidate` and the honest note — never
  merged into the locked set.
- Deterministic: `serialNumber` is a UUIDv5 derived from the SHA-256 of
  the canonical component set and `metadata.timestamp` is omitted
  (policy recorded in `mizan:timestamp_policy`) — two scans of an
  identical tree are byte-identical and diffable in audit.
- Conformance is measured, not claimed: the export validates against
  the OFFICIAL vendored CycloneDX 1.5 schema
  (`docs/schemas/vendor/cyclonedx/`, fetched live 2026-11-29, checksums
  in its NOTICE.md) and against the MIZAN profile
  `docs/schemas/mizan-sbom.v1.json` via a two-direction drift guard;
  the measured lockfile-coverage comparison against osv-scanner's
  published list (3 reference repos, named `uv.lock` gap) is published
  in `docs/MEASUREMENT.md` §5.

Exit contract: **0** = the SBOM was built and passed the profile self
check; **2** = refusal (invalid path, zero dependency files — an empty
inventory is never a silent pass — or a self-check failure); nothing
partial is ever emitted.

## Exit contract (enforced, documented in README §The gate)

- **0** — clean, verified.
- **1** — blocking findings under the configured `--gate`.
- **2** — incomplete: a scan that could not load its policies or lost a
  scanner never certifies a clean pass (the return-2 paths are enforced in
  `cli.py` and commented in-code).

MIZAN does not honor `# nosec`; accepted findings go through versioned
baselines (`mizan baseline`), per README §Suppression policy.
