# MIZAN Intelligence Core — D6 Verified Remediation Intelligence v1

## Scope

D6 connects the existing `repair-request.v1` and `mizan.repair-verification.v1` contracts to the intelligence graph. It ingests an already-produced verification report and links it to the original finding only when that finding is present in the graph.

## Verified classification

A report is classified `verified_static` only when it explicitly claims verification and all measured gates agree: tests ran and passed with return code zero, the original fingerprint persists and no longer fires, no new findings were introduced, and custom rule errors are absent.

A contradictory verified claim is rejected. An incomplete or non-verified report remains `not_verified`. Report identity is retained as a SHA-256 digest.

## Human gate

The adapter never applies a patch, creates a branch, pushes, approves, or merges. `human_review_required` must remain true. Transfer state is recorded separately and is not interpreted as merge approval.

## Limits

The report's own isolation limitations remain authoritative. Environment-level scrubbing is not a complete filesystem or network sandbox. A verified report establishes only the measured checks it records; it does not prove absence of all vulnerabilities.
