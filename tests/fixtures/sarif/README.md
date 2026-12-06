# External SARIF compatibility fixtures

These are minimized, non-operational interoperability fixtures derived from public upstream test reports. They contain no live credentials or production repository data.

- `gitleaks.sarif`: derived from Gitleaks `testdata/expected/report/sarif_simple.sarif` at commit `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c`. Upstream project license: MIT. The public sample's commit-author/email fingerprint fields were omitted; the secret-like snippet was replaced with a redacted marker.
  - Source: https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/testdata/expected/report/sarif_simple.sarif
  - License: https://github.com/gitleaks/gitleaks/blob/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c/LICENSE
- `trivy.sarif`: minimized from Trivy `integration/testdata/alpine-310.sarif.golden` at commit `4670659fafa2770aa1b3d27e06b10cd4b3f175e9`. Upstream project license: Apache-2.0. One public CVE result is retained to exercise Trivy's SARIF field shape.
  - Source: https://github.com/aquasecurity/trivy/blob/4670659fafa2770aa1b3d27e06b10cd4b3f175e9/integration/testdata/alpine-310.sarif.golden
  - License: https://github.com/aquasecurity/trivy/blob/4670659fafa2770aa1b3d27e06b10cd4b3f175e9/LICENSE

The fixtures test only SARIF import shape and provenance. They do not execute either external tool, verify scanner detection quality, or map external severities into MIZAN severity.
