# D3 — Contextual Risk Engine v1

D3 is a deterministic prioritization layer over an existing finding. It does
not replace severity, confidence, rule validation, or evidence generation.

## Contract

- Every context fact must reference a non-empty evidence record.
- Only static evidence is accepted; runtime attestations are rejected.
- Unknown, unresolved, and not-assessed facts never increase priority.
- The output retains base severity, contextual score, confidence, adjustments,
  unknown context, and exact evidence IDs.
- The score is a transparent prioritization heuristic, not a probability of
  exploitation, CVSS score, or proof of runtime reachability.
- No source is executed and no filesystem is accessed.

## v1 scoring policy

Base score: critical 90, high 70, medium 45, low 20, info 5.
Evidence-backed modifiers: internet exposure +10; critical/high asset +10/+5;
regulated/sensitive data +10/+5; absent authentication +10; static flow
candidate +5. Scores are capped at 100. The policy is explicit and versioned
so later benchmark revisions can compare decisions reproducibly.

## Acceptance

Dedicated tests cover missing evidence, runtime-claim rejection, unknown
context, duplicate facts, confidence bounds, and deterministic output.
