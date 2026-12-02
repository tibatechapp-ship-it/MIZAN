# Semgrep HTTPSConnection triage — 2026-12-02

## Scope

This note records the four remaining Semgrep
`python.lang.security.audit.httpsconnection-detected` results after the
measurement-script URL hardening in PR #37. No Semgrep rule is disabled and
no finding is suppressed.

## Findings and code evidence

| File / line | Endpoint control | TLS context |
|---|---|---|
| `src/mizan/intel_verify.py:165` | Host is restricted to `api.osv.dev` or `api.github.com`; path must match an explicit allowlist before connection construction. | Explicit `ssl.create_default_context()`. |
| `src/mizan/remote_scan.py:293` | The helper is documented for hard-coded HTTPS hosts; callers select the fixed GitHub API/CDN endpoints and request paths. | Explicit `ssl.create_default_context()`. |
| `src/mizan/vulnerabilities.py:149` | OSV URL parser requires HTTPS, exact `api.osv.dev` host, approved paths, no credentials, no non-default port, query, or fragment. | Explicit `ssl.create_default_context()`. |
| `src/mizan/vulnerabilities.py:505` | CISA KEV hostname and request path are module constants (`www.cisa.gov` and the fixed feed path). | Explicit `ssl.create_default_context()`. |

## Triage result

The rule identifies use of the `http.client.HTTPSConnection` API. In these
four call sites the connection is not created with an implicit or unverified
TLS context: each passes Python's `ssl.create_default_context()`, which
enables certificate-chain verification and hostname checking by default.
The first and third call sites additionally validate destination host/path
before opening the connection.

Based on the code inspected at these exact locations, no missing TLS
certificate-verification configuration was found. These four results are
therefore **reviewed API-pattern warnings, not confirmed exploitable TLS
vulnerabilities**. They remain visible in Semgrep output; this note does not
suppress them or claim that the wider network paths have no other risks.

## Follow-up

- Keep the explicit default SSL context at every call site.
- Preserve host/path validation before connection construction.
- If the transport implementation changes, add regression tests for endpoint
  allowlists and TLS verification before changing this triage.
- Revisit these findings if the scanner rule becomes context-aware or if a
  future change removes the explicit SSL context.
