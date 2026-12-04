# MIZAN source-security rule catalog

**Scope:** the 34 security rule identities emitted by the source-code analyzer
path on the reviewed repository state. This is not a count of every security
signal produced by MIZAN: CI scanning, repository-health checks, dependency
advisories, and SBOM/inventory findings have separate vocabularies and are
explicitly outside this first catalog slice.

## Inventory

The canonical machine-readable registry is
`src/mizan/rule_catalog.py`. The security plugin, the two non-plugin emitters,
and the frozen golden-measurement harness consume its identifiers rather than
maintaining independent lists.

- **34** source-security rule identities: **32** in the `security` plugin and
  **2** emitted outside that plugin.
- **25** rules in the frozen golden corpus: **23** plugin rules plus the two
  non-plugin rules.
- **9** plugin rules have focused tests but are not members of the 25-rule
  golden benchmark.
- The published benchmark currently records 125 positive samples, 125 negative
  samples, 125 true positives, zero false positives, zero false negatives, and
  19 edge samples. These figures describe that fixed corpus only; they are not
  a field-wide accuracy guarantee.

| Rule ID | Family | Emitter | Benchmark / test evidence |
|---|---|---|---|
| dynamic-execution | Dynamic code execution | security plugin | Golden 25; JS/TS golden tests |
| process-execution | Command execution | security plugin | Golden 25 |
| shell-true | Command execution | security plugin | Golden 25 |
| hardcoded-secret-candidate | Secrets | security plugin | Golden 25; JS/TS golden tests |
| unsafe-deserialization | Unsafe deserialization | security plugin | Golden 25 |
| yaml-unsafe-load | Unsafe deserialization | security plugin | Golden 25 |
| sql-injection | Injection | security plugin | Golden 25 |
| path-traversal | Filesystem boundary | security plugin | Golden 25 |
| weak-crypto | Cryptography | security plugin | Golden 25 |
| tls-verification-disabled | Transport security | security plugin | Golden 25 |
| ssl-unverified-context | Transport security | security plugin | Golden 25 |
| request-without-timeout | Network resilience | security plugin | Golden 25 |
| torch-unsafe-load | Unsafe deserialization | security plugin | Golden 25 |
| hf-trust-remote-code | AI supply chain | security plugin | Golden 25 |
| jinja2-autoescape-false | Output encoding | security plugin | Golden 25 |
| django-mark-safe | Output encoding | security plugin | Golden 25 |
| tarfile-extractall | Archive extraction | security plugin | Golden 25 |
| hardcoded-tmp-path | Filesystem boundary | security plugin | Golden 25 |
| hardcoded-bind-all-interfaces | Network exposure | security plugin | Focused Bandit-parity tests |
| flask-debug-enabled | Unsafe configuration | security plugin | Focused Bandit-parity tests |
| paramiko-exec-command | Remote command execution | security plugin | Focused Bandit-parity tests |
| telnetlib-import | Insecure protocol | security plugin | Focused Bandit-parity tests |
| ftplib-import | Insecure protocol | security plugin | Focused Bandit-parity tests |
| ssl-insecure-version | Transport security | security plugin | Focused Bandit-parity tests |
| hf-unpinned-download | AI supply chain | security plugin | Focused Bandit-parity tests |
| weak-crypto-key-size | Cryptography | security plugin | Focused Bandit-parity tests |
| bidi-override-chars | Source integrity | security plugin | Focused Bandit-parity + JS/TS golden tests |
| xml-external-entity-parser | XML security | security plugin | Golden 25 |
| xml-parser-dangerous-settings | XML security | security plugin | Golden 25 |
| untrusted-proxy-header-trust | Trust boundary | security plugin | Golden 25 |
| request-to-sql | Injection / taint flow | security plugin | Golden 25 |
| input-to-subprocess | Command execution / taint flow | security plugin | Golden 25 |
| ai-dangerous-deserialization | AI supply chain / deserialization | analyzer AST emitter | Golden 25 |
| unauthorized-object-access-candidate | Authorization boundary | authorization AST emitter | Golden 25 + authorization gate |

The JS/TS golden suite contains 39 focused tests over three rules
(`dynamic-execution`, `hardcoded-secret-candidate`, and
`bidi-override-chars`). It is separate from the 25-rule Python golden
measurement and must not be added to its denominators.

## Metadata intentionally not fabricated

This first registry records identity, emitter, implementation location, family,
and test/measurement provenance. It does **not** duplicate or guess:

- CWE/CVE mappings that have not been audited against their authoritative
  references;
- severity values where the detector remains the source of truth;
- calibrated confidence values (no calibration is claimed);
- universal language support based on a fixture in one language;
- remediation text as if every rule had a verified safe fix.

Those fields can be added only with traceable source evidence and tests.

## Scope not yet unified

The following components are real security-related MIZAN subsystems but are not
part of the 34 source-analyzer identities above:

- `ci_scanner.py`: CI configuration findings;
- `repo_health.py`: repository posture/control checks;
- `dependency_scanner.py` and `vulnerabilities.py`: dependency inventory,
  advisory resolution, and vulnerability intelligence;
- `sbom.py`: component inventory and SBOM generation.

They need a subsequent inventory of their actual emitted identifiers and
semantics before being folded into a wider platform-wide catalog. Do not add
their counts to 34 until that audit is complete.

## Historical report handling

`tests/rules/results/RULE_ACCURACY.md` is a dated v0.14.0-dev snapshot of the
then-current 20-plugin-rule inventory. Its historical measurements remain
valuable, but its count is not the current inventory. The current benchmark
denominator is defined by `GOLDEN_BENCHMARK_RULE_IDS` in the canonical
registry and checked against the measured JSON in `docs/MEASUREMENT.md`.


## Additional subsystem inventory (separate signal classes)

The source-code catalog remains **34 rules**. The following subsystem identities are now
registered centrally as subsystem signals; they are deliberately not added to the
34-rule source-analyzer count.

### CI scanner — 7 finding identifiers

| ID | Kind | Evidence tests |
|---|---|---|
| `ci-file-read-error` | Scanner finding | `tests/test_ci_scanner.py` |
| `invalid-yaml` | Scanner finding | `tests/test_ci_scanner.py` |
| `excessive-permissions` | Scanner finding | `tests/test_ci_scanner.py` |
| `pull-request-target` | Scanner finding | `tests/test_ci_scanner.py` |
| `persisted-git-credentials` | Scanner finding | `tests/test_ci_scanner.py` |
| `continue-on-error` | Scanner finding | `tests/test_ci_scanner.py` |
| `unpinned-action` | Scanner finding | `tests/test_ci_scanner.py` |

### Repository health — 10 posture checks

These are measured states, not vulnerability findings. Their pass/fail rows are
decision-neutral and carry evidence/limitations.

| ID | Kind | Evidence tests |
|---|---|---|
| `token-permissions` | Posture check | `tests/test_repo_health.py` |
| `write-all-permissions` | Posture check | `tests/test_repo_health.py` |
| `actions-pinned` | Posture check | `tests/test_repo_health.py` |
| `dangerous-checkout` | Posture check | `tests/test_repo_health.py` |
| `ci-tests-present` | Posture check | `tests/test_repo_health.py` |
| `sast-present` | Posture check | `tests/test_repo_health.py` |
| `security-policy` | Posture check | `tests/test_repo_health.py` |
| `dependabot-config` | Posture check | `tests/test_repo_health.py` |
| `codeowners` | Posture check | `tests/test_repo_health.py` |
| `license` | Posture check | `tests/test_repo_health.py` |

### Dependency inventory — 5 scanner finding identifiers

| ID | Kind | Evidence tests |
|---|---|---|
| `manifest-lockfile-missing` | Inventory finding | `tests/test_dependency_scanner.py`; `tests/test_dependency_intelligence.py` where applicable |
| `manifest-lockfile-ambiguous` | Inventory finding | `tests/test_dependency_scanner.py`; `tests/test_dependency_intelligence.py` where applicable |
| `manifest-lockfile-conflict` | Inventory finding | `tests/test_dependency_scanner.py`; `tests/test_dependency_intelligence.py` where applicable |
| `manifest-too-large` | Inventory finding | `tests/test_dependency_scanner.py`; `tests/test_dependency_intelligence.py` where applicable |
| `invalid-dependency-manifest` | Inventory finding | `tests/test_dependency_scanner.py`; `tests/test_dependency_intelligence.py` where applicable |

OSV findings use the upstream identifier namespace `osv-{OSV_ID}`; the OSV ID
is external advisory identity, not a new MIZAN detector rule. The vulnerability
module enriches these findings with advisory schema `dependency-advisory.v1`
and KEV evidence/status. It does not emit an independent detector-rule family.

### Advisory and SBOM contracts — schemas, not finding families

`vulnerabilities.py` enriches OSV findings using the stable schema
`dependency-advisory.v1`; it is tested in `tests/test_dependency_intelligence.py`.

`sbom.py` consumes the dependency inventory and emits CycloneDX 1.5 under
`mizan-sbom.v1`. It does not emit vulnerability findings or advisory claims.
Its validation, deterministic output, provenance, unresolved-component, and
read-only contracts are tested in `tests/test_sbom.py`.

### Counts and interpretation

- 34 source-analyzer security rule identities.
- 7 CI scanner finding identifiers.
- 10 repository posture checks.
- 5 dependency-inventory finding identifiers, plus dynamic upstream OSV advisory IDs.
- 2 output contracts (`dependency-advisory.v1`, `mizan-sbom.v1`); neither is a detection rule.
- OSV-derived finding IDs use the stable `osv-` prefix plus the upstream OSV ID; they are not counted as MIZAN-authored rules.

These are counts of registered identities/contracts, not a coverage percentage,
not a count of unique vulnerability classes, and not a measured accuracy claim.
