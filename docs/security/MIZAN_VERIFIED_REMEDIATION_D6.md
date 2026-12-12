# D6 — Verified Remediation integration contract

MIZAN already has a dedicated repair-verification implementation in
`src/mizan/integrations/verify_repair.py` and contract tests in
`tests/test_verify_repair.py`. It uses a temporary worktree, explicit patch
provenance, environment scrubbing, optional container isolation, regression
checks, finding-fingerprint persistence, and an explicit transfer approval
gate.

This document defines the Intelligence Core integration boundary: a proposed
remediation carries the originating finding ID and a SHA-256 digest of the
matching graph evidence records. The digest travels unchanged through the
repair request and verification report. A graph adapter validates that digest
against the graph, checks the measured finding/test verdict, and records the
report as external verification evidence. It never initiates repair or branch
transfer. Human approval remains mandatory.

Host-trusted test execution is not a sandbox. Container isolation is only as
strong as the pinned image and container configuration. The report's existing
limits must be preserved, not weakened or paraphrased as absolute isolation.
