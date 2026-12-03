# MIZAN security coverage matrix

**Status date:** 2026-12-03  
**Purpose:** distinguish implemented checks from bounded coverage and unimplemented areas. This is a scope register, not a certification or proof of exploitability.

## Security domains

| Domain | Current evidence in the repository | Status and boundary |
|---|---|---|
| Secrets and sensitive values | `hardcoded-secret-candidate`; secret redaction/report handling; positive and negative Python/JS/TS fixtures | **Partial.** Literal/high-signal source patterns are covered; binary artifacts, secret-manager state, runtime memory, and every credential format are not. |
| Application vulnerabilities | 29-rule static-analysis corpus includes SQL injection, request-to-SSRF, path traversal, subprocess/shell use, dynamic execution, unsafe deserialization, XSS/template safety, XXE/XML parser settings, unsafe YAML, archive extraction, and request timeouts | **Partial.** The frozen corpus is 29 rules × 5 positive + 5 negative samples (145 + 145). It is not a complete language-wide SAST engine; several flows are same-file and literal-bounded. |
| Security configuration | Credentialed wildcard CORS; TLS verification settings; XML parser controls; Android manifest flags; Docker/Compose/Kubernetes and CloudFormation checks | **Partial.** Only explicit settings and supported syntax are checked. Omitted defaults and computed values are not guessed. |
| Dependencies and supply chain | Manifest/lockfile reconciliation, provenance/conflict/ambiguity findings, OSV.dev vulnerability checks, CISA KEV enrichment, SBOM export | **Implemented with ecosystem limits.** Unsupported manifests and unresolved provenance remain visible; this is not a complete package provenance attestation or malware analysis system. |
| Containers and infrastructure | Dockerfile, Compose, selected Kubernetes workload manifests, selected CloudFormation templates | **Partial.** Terraform, Helm rendering, Kustomize overlays, Azure ARM/Bicep, and Google Cloud templates are not covered by these new scanners. |
| Identity and access control | JWT signature-verification checks; Android exported components without permissions; wildcard IAM policy; public SSH/RDP ingress; Kubernetes service-account token settings | **Partial.** These are configuration candidates, not proof of application authorization correctness. Route-level authorization and complete IDOR analysis are not implemented. |
| Android and mobile | AndroidManifest explicit `debuggable`, cleartext, backup, and exported-component checks | **Partial.** No APK/DEX analysis, runtime permission-flow analysis, Android Network Security Config/certificate-pinning analysis, or iOS scanner is claimed. |
| Cryptography | Weak-crypto and TLS-verification rules; JWT verification configuration | **Partial.** No general cryptographic protocol proof, key lifecycle audit, or cryptographic implementation verification. |
| CI/CD | GitHub Actions checks for `write-all`, `pull_request_target`, persisted checkout credentials, `continue-on-error`, unpinned actions, and untrusted event interpolation in `run:` | **Partial.** GitHub Actions only; GitLab, Jenkins, Azure DevOps, and organization-wide runner/secret settings are not audited here. |
| Database and privacy | SQL-injection flow; publicly accessible RDS configuration; dependency and report redaction paths | **Partial.** No repository-wide PII discovery/classification, data-retention audit, database authorization proof, or complete encryption-at-rest audit. |
| Dangerous behavior | Dynamic execution, subprocess/shell, unsafe deserialization, unsafe YAML/XML, remote-code loading, archive extraction | **Partial.** Static detection only; no sandboxed runtime behavior analysis or malware verdict. |
| Governance and compliance | SBOM output, baseline/evidence ledger, free/open-source policy documentation, CWE/CVSS report mappings | **Partial.** No comprehensive automated license compatibility decision, regulatory certification, or signed provenance attestation is claimed. |

## Engineering-plan status

| Plan stage | Delivered in this implementation wave | Remaining boundary |
|---|---|---|
| Trust and execution safety | Remediation path confinement, symlink rejection, unique path-preserving backups, rollback registration before mutation, explicit rollback/apply errors | Race-hardening against a concurrently hostile local process, backup retention/cleanup policy, and platform-specific filesystem tests still need dedicated review. |
| Project intelligence | Manifest/lockfile reconciliation, dependency provenance and conflict visibility, multi-scanner repository inventory | A complete cross-file semantic dependency graph and project relationship model remain future work. |
| Detection and reasoning | 29-rule frozen corpus plus CI, Android, Docker/Compose, Kubernetes, and CloudFormation checks | Rule expansion must continue from measured gaps; no broad coverage claims for unsupported languages/platforms. |
| Evidence and verification | CWE/CVSS mappings, rule-specific evidence messages, explicit incomplete states for unsupported/unreadable configuration, P1 per-finding risk dimensions with unknown confidence/impact preserved | A finding is not an exploit proof; field calibration and independent external evidence verification remain limited. |
| Coverage accounting | P1 scanner-section numerator/denominator metrics and explicit unknown/not-applicable states for file, language, and live-rule dimensions | Producer-native file/language/rule eligible/analyzed counters are not yet available; these dimensions are deliberately not scored. |
| Safe remediation | Fail-closed validation, backup-before-write, rollback reporting, no silent success on partial restore | Automated fixes remain narrow; human review remains mandatory before merge. |
| Adversarial evaluation | Positive/negative/edge fixtures, 29-rule measurement gate, report mapping tests, fail-closed scanner tests | No large independent field corpus, systematic fuzzing campaign, or calibrated field false-positive rate yet. |
| Performance and UX | Parallel full-scan runner, read-only CLI commands for container and IaC scans, explicit scanner failure propagation | No published repository-size benchmark matrix or dedicated desktop/mobile UX redesign in this wave. |
| Maturity and release | Python 3.11–3.15 CI, wheel/installed-CLI smoke, vulnerability/SAST/automated scan and branch-audit checks | PR #40 remains open and unmerged; final merge/release requires human review and fresh checks on the exact head. |

## Next implementation priorities

1. Add producer-native file/language/rule inventory counters so currently unknown P1 denominators can be measured without inference.
2. Calibrate confidence, impact, and priority against an independent labeled field corpus before enabling any numeric or ranked risk output.
3. Expand CloudFormation IAM trust-policy and permissions-boundary analysis; keep dynamic references explicitly unevaluated.
2. Add Terraform and Helm support only with a real parser or a clearly bounded grammar; do not use broad regexes that imply full HCL/templating coverage.
3. Extend Kubernetes coverage to RBAC, NetworkPolicy, Pod Security settings, and rendered Helm/Kustomize outputs.
4. Extend Android coverage to Network Security Config and APK/DEX metadata; evaluate iOS separately rather than implying mobile parity.
5. Add route-level authorization/IDOR checks only when source-to-sink and auth-context evidence can be tested independently.
6. Build independent field corpora for CI, Android, containers/Kubernetes, and IaC; keep their metrics separate from the 29-rule static-analysis corpus.
7. Add scanner performance benchmarks and a backup retention/permissions policy before broad distribution.

## Interpretation rules

- A passing fixed fixture corpus demonstrates behavior on those fixtures only; it does not establish field accuracy.
- An incomplete scan must never be presented as clean.
- Static findings are candidates for contextual review, not proof of runtime exploitability.
- No scanner in this matrix deploys infrastructure, runs containers, contacts cloud control planes, or auto-merges pull requests.
