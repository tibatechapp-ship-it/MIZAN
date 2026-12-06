# Independent Python attack-path corpus

Measures the isolated `analyze_python_attack_paths` API and the separately
bounded `analyze_python_project_attack_paths` API. Fixture source is parsed as
text and never executed. The runner records fixture, project-file, manifest,
and engine-revision SHA-256 evidence.

## Tiers

- `synthetic_boundary_v2`: authored boundary fixtures; engineering tests, not
  independent real-world evidence.
- `real_world`: pinned, licensed upstream excerpts with recorded provenance.
  Their labels remain provisional until independent human review; they are
  reported separately and never contribute to synthetic precision/recall.

## Run

```bash
python benchmarks/attack_paths/run.py
```

Supported positive/negative cases contribute to aggregate and per-category
TP/FP/FN/TN, precision, and recall. Unsupported cases must match their declared
diagnostic and are excluded. Out-of-scope cases are unassessed and excluded.
Related files in the single-file tier are hashed but never combined. The
project-flow tier supplies an explicit, pinned source-file set to the separate
project analyzer; it does not scan a repository or access the filesystem on its own.

## Synthetic boundary coverage

The current v2 suite covers alias propagation, request-to-SQL, dynamic
evaluation, constant sinks, source-without-sink, reassignment,
nested-function-local flow, bounded same-file direct-call argument and return
flow, unmodelled wrappers/sanitizer boundaries, positive if-branch flow with
conservative joins, unsupported exception-flow
diagnostics, closure capture, and cross-module limits.

A value passed through `shlex.quote` remains a candidate because sanitizer
semantics are not modelled. This tests conservative behavior; it does not
assert exploitability.

## Real-world sample admission policy

Every real-world case must include:
1. Upstream repository URL and immutable commit SHA.
2. Exact file path and upstream file SHA-256.
3. SPDX license identifier and license text/reference.
4. Minimal extracted snippet, attribution, and preserved required notices.
5. Source/sink rationale and expected label.
6. Independent reviewer and review date.
7. A note identifying a real regression, representative sample, or adaptation.

Do not infer a license from popularity or a README badge. Do not silently
rewrite behavior or change labels to make the analyzer pass. Keep real-world
samples separate from synthetic metrics until provenance and label review pass.

This is not a representative benchmark and cannot establish production
accuracy. Static candidates are not runtime reachability or exploitability
proofs.


## Bounded project-flow tier

The project-flow analyzer is a separate API. It follows explicit imports,
statically resolved factory class unions, direct synchronous calls, simple
positional/keyword bindings, and dictionary-value provenance across the
provided Python source map. The Postgraas CVE-2018-25088 observation is now
evaluated against six pinned upstream files rather than a concatenated
single-file excerpt.

This tier does not provide general interprocedural taint analysis, dynamic
dispatch, arbitrary control-flow joins, ORM modeling, sanitizer semantics,
runtime reachability, or exploitability proof. Its real-world expectation is
reported separately from synthetic precision/recall and still requires
independent human adjudication.
