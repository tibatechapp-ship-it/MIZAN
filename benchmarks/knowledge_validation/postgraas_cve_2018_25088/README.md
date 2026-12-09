# Postgraas CVE-2018-25088 provenance fixture

This fixture is selectively extracted from the existing MIZAN attack-path corpus work in PR #87. It preserves six source files from Blue Yonder's `postgraas_server` at immutable upstream commit `6789dbbd1ad71398176885dc7edf9667f236602f` (tag `v2.0.0b2`).

- Upstream repository: https://github.com/blue-yonder/postgraas_server
- CVE: CVE-2018-25088 (CWE-89)
- License: Apache-2.0; the upstream license text is preserved under `LICENSES/`
- Upstream fix: `7cd8d016edc74a78af0d81c948bfafbcc93c937c`, released in 2.0.0

The manifest records Git blob SHA-1 values for the vendored files. The accompanying test recomputes those values from the local files, proving local manifest-to-file integrity only. It does **not** fetch the upstream repository or independently verify that the recorded blob IDs match the stated upstream commit and paths; upstream identity verification remains pending.

**Interpretation boundary:** this is a historical CVE source fixture for static analysis. It is parsed as source text only and is never executed. A static candidate does not prove runtime reachability or exploitability. Upstream object identity verification and independent adjudication of MIZAN's expected finding remain pending. This case is excluded from synthetic precision/recall.
