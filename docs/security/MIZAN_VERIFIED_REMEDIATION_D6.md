# D6 — Verified Remediation Evidence v1

This module ingests the existing `mizan.repair-verification.v1` report. It does
not run patches or transfer branches. It recomputes whether the report's
`verified` claim is supported by the three measured checks:

1. The original finding no longer fires.
2. No new findings appeared.
3. The project's test suite ran and passed.

It also preserves the immutable pre-patch HEAD, changed-file list, report
digest, execution surface, patch provenance, isolation limitations, and
human-review requirement. The normalized record can be associated with an
existing finding node by exact finding ID; the graph is not mutated and no
finding node is fabricated when the ID is absent.

A `patch_verified` status means only that the report's declared checks passed
under its recorded execution/isolation surface. It does not prove production
runtime safety, exploitability removal, or absence of unobserved regressions.
Human review remains mandatory. No merge is performed.
