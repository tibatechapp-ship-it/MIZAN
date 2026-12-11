# D6 — Verified Remediation integration contract

MIZAN already has a dedicated repair-verification implementation in
`src/mizan/integrations/verify_repair.py` and contract tests in
`tests/test_verify_repair.py`. It uses a temporary worktree, explicit patch
provenance, environment scrubbing, optional container isolation, regression
checks, finding-fingerprint persistence, and an explicit transfer approval
gate.

This document defines the Intelligence Core integration boundary: a proposed
remediation must carry the originating finding IDs and evidence digest; the
verification report must retain before/after finding fingerprints, changed
files, test outcomes, isolation limits, and transfer status. The intelligence
graph may record the verification report as evidence, but may not initiate
repair or transfer a branch. Human approval remains mandatory.

Host-trusted test execution is not a sandbox. Container isolation is only as
strong as the pinned image and container configuration. The report's existing
limits must be preserved, not weakened or paraphrased as absolute isolation.
