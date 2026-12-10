# MIZAN Intelligence Core — D1 Graph Contract

**Status:** first implementation slice; static Python repository graph only.  
**Schema:** `mizan.intelligence-graph.v1`

## Why this is not a duplicate analyzer

MIZAN already contains Python symbol analysis, conservative call/inheritance resolution, repository-level import/call linking, attack-path candidates, and evidence-oriented findings. D1 composes those primitives into one stable graph contract; it does not replace them or pretend that the graph itself discovers vulnerabilities.

## Implemented in this slice

- Deterministic file, symbol, unresolved-reference, finding, and evidence nodes.
- Import, call, inheritance, evidence-support, location, and evidence-to-symbol edges.
- Stable IDs derived from typed identity fields.
- SHA-256 digests for every caller-supplied source file.
- Explicit unresolved/ambiguous relationships instead of guessed targets.
- Visible coverage gaps for non-Python inputs and parse failures.
- Caller-supplied finding evidence with rule ID, source location, claim level, and verification status.
- Deterministic JSON-compatible serialization and graph digest.

## Safety and inference contract

- Source is supplied as in-memory text; this API performs no filesystem traversal, subprocess call, network request, or source execution.
- This version indexes `.py` and `.pyi` only. Other files remain visible as unsupported coverage gaps.
- Static relationships are not proof of runtime execution, reachability, attacker control, or exploitability.
- Unresolved calls/imports/inheritance remain explicit unresolved nodes; no target is fabricated.
- External evidence referencing an unknown symbol produces a diagnostic rather than inventing a symbol.
- This graph is an analysis representation, not an authorization to apply remediation.

## Not yet implemented

Cross-language semantic graphing, interprocedural taint propagation, dynamic dispatch/type inference, incremental graph updates, attack-path correlation across findings, runtime telemetry, and verified remediation are later gates. They must be built on independent fixtures and benchmark evidence; this D1 slice does not claim them.

## API

`build_intelligence_graph(sources, evidence_records=())` accepts a mapping of canonical repository-relative paths to source text and optional `GraphEvidence` records. The result exposes `nodes`, `edges`, `evidence`, `diagnostics`, `source_digests`, `to_dict()`, and a deterministic `digest()`.

## Acceptance tests

The D1 test suite covers direct and unresolved relationships, imports, inheritance, evidence linking, unknown symbol handling, path safety, unsupported language coverage, invalid evidence states, parse failures, and deterministic output.
