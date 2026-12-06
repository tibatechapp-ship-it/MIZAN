# G3 External Scanner & SARIF Integration Audit

**Date:** 2026-12-06  
**Base:** current main plus the reviewed G1/G2 stacked branches  
**Purpose:** close real interoperability gaps without rebuilding external scanners.

## Executive decision

MIZAN already has a generic SARIF 2.1.0 import pipeline, a normalized `mizan.finding.v1` record, merge/triage behavior, and one optional direct Semgrep connector. It does not need separate Gitleaks and Trivy engines or vendor-specific runtime dependencies merely to ingest their findings.

The correct integration boundary is:

1. Run a supported external scanner outside MIZAN under the operator's chosen permissions and target scope.
2. Export SARIF 2.1.0.
3. Import the report with `mizan import-sarif`.
4. Preserve source identity, tool version, original rule, raw tool level, evidence, and fingerprint.
5. Triage explicitly; never infer MIZAN severity from a SARIF level.

This branch strengthens that boundary by preserving the SARIF driver's tool version and testing minimized upstream Gitleaks and Trivy reports.

## 1. Existing capabilities in main

| Capability | Existing implementation | Boundary |
|---|---|---|
| Native code/secrets rules | Analyzer and security rule catalog | MIZAN-native static evidence |
| Dependency inventory | `dependency-scan` and lockfile readers | Offline inventory; unresolved versions remain unresolved |
| Dependency advisories | OSV client, batching, cache, offline mode | External advisory source; unavailable results remain unknown/incomplete |
| SBOM | CycloneDX 1.5 exporter | Inventory only, not vulnerability detection |
| CI/CD | `ci-scan` | Read-only workflow inspection |
| Repository health | Ten Scorecard-style checks in CI scan | Posture signals, not source-code vulnerabilities |
| External SARIF | `import-sarif` | Generic import; no scanner execution |
| Semgrep | Optional connector | Runs only if the binary is already installed; never auto-installs |

MIZAN has no native container-image or general IaC scanner in this baseline. The matrix's Trivy, Grype, Checkov, and KICS entries remain optional external integrations, not current MIZAN-native coverage.

## 2. SARIF import contract

The importer already:
- accepts SARIF 2.1.0;
- preserves `tool.driver.name`, original `ruleId`, location, message, and original SARIF `level`;
- keeps SARIF `level` as `tool_level` and does not silently map it to MIZAN severity;
- leaves severity `unknown` unless a tool explicitly supplies `properties.severity`;
- preserves result properties in evidence;
- prefers supported `partialFingerprints`, otherwise generates a deterministic SHA-256 fingerprint;
- rejects missing, unreadable, malformed, or unsupported reports instead of returning a false clean result.

**Gap found:** `tool.driver.semanticVersion` and `tool.driver.version` were not carried into normalized provenance. That meant the report's tool identity survived, but the exact producer version could be lost.

## 3. Change in this branch

- Read `semanticVersion` first, then `version`, from SARIF `tool.driver`.
- Preserve the value as `source.version` only when it is a non-empty string or numeric scalar.
- Omit the field when the report does not provide a version; never invent one.
- Add minimized upstream Gitleaks and Trivy SARIF fixtures with source commits and license references.
- Assert tool name, version, rule ID, raw level, location, unknown severity, fingerprint, and unreviewed triage.
- Keep tool execution outside MIZAN; these fixtures exercise import only.

## 4. Fixture provenance

| Fixture | Upstream source | Pinned commit | License |
|---|---|---|---|
| Gitleaks | `testdata/expected/report/sarif_simple.sarif` | `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c` | MIT |
| Trivy | `integration/testdata/alpine-310.sarif.golden` | `4670659fafa2770aa1b3d27e06b10cd4b3f175e9` | Apache-2.0 |

The Gitleaks fixture removes public commit-author/email metadata and replaces its secret-like snippet with a redacted marker. The Trivy fixture retains one public CVE result to exercise its actual SARIF field structure. Both are minimized test fixtures, not scanner output produced by MIZAN.

## 5. What is deliberately not added

- No Gitleaks, Trivy, Checkov, KICS, Grype, or Syft binary is installed or executed.
- No source code, image, or IaC target is uploaded to a remote service.
- No SARIF `level` is converted to MIZAN severity.
- No external finding is relabeled as a native MIZAN detection.
- No container/IaC coverage is claimed until the external scanner's own result and provenance are imported and reviewed.

## 6. Acceptance gates for future adapters

A future direct adapter must be opt-in and disabled unless explicitly requested; verify exact tool version; use argument arrays; apply time/output limits; disclose network/data egress; never execute target code; preserve raw output and digest; map failures to `incomplete`; and pass positive, negative, malformed-report, timeout, and no-network tests.

**Conclusion:** the generic SARIF boundary is the preferred integration strategy. Add tool-specific runtime adapters only when a measured workflow gap cannot be solved by importing a supported report.
