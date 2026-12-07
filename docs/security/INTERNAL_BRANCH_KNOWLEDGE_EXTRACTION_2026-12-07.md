# Internal GitHub Branch Knowledge Extraction

Audit date: 2026-12-07
Comparison baseline: main at a634d46f2a859657b6e68fcc91fcadb83ebb501f
Working base: PR #92 head 331951c20da04495b6a77c50c16e8717c8a13747

## Purpose

Extract reusable MIZAN engineering knowledge from existing GitHub branches before creating new implementations. This is a branch-diff and source-file audit, not a merge or a claim that every branch passed current CI.

## Findings and decisions

| Branch | Difference from main | Decision |
|---|---:|---|
| feature/mizan-knowledge-ingestion | 21 ahead / 0 behind | Identical to PR #92 head. Reuse PR #92; do not duplicate. |
| feature/security-corpus-audit-ingestion | 4 ahead / 0 behind | Identical to PR #91 head. Reuse PR #91; do not duplicate. |
| feature/security-rule-catalog-a1 | 44 ahead / 48 behind | Its rule_catalog.py blob is byte-identical to current main; catalog already exists. |
| feature/security-rule-catalog | 12 ahead / 84 behind | Historical implementation; do not merge. |
| feature/python-ast-rule-registry-wave1 | 595 ahead / 89 behind | Design reference only. Contains a 35-ID Python AST registry and MAGED/coverage work, but evaluator instrumentation is false for all listed entries; rule execution coverage remains unknown. |
| feature/rule-inventory-registry-closure | 4 ahead / 85 behind | Historical plugin-list approach; superseded by the canonical catalog now on main. |
| docs/global-research-integration-matrix | 4 ahead / 0 behind | Reuse integration matrix, adapter contract and benchmark-evidence strategy as planning references. |
| docs/g4-ai-security-scope-audit | 43 ahead / 0 behind | Reuse G1-G5 audit findings as constraints and gap evidence; do not convert scope notes into implemented-feature claims. |
| feature/ai-model-asset-inventory | 51 ahead / 89 behind | Selective port candidate. Adds offline model-artifact hashing and optional CycloneDX 1.6 AI/ML BOM. Must be rebased and fully retested. |
| feature/llm-output-sink-taint | 11 ahead / 85 behind | Experimental candidate. Adds bounded Python same-file LLM-response-to-process/SQL sink recognition. Requires independent corpus and boundary validation. |
| feature/project-threat-model-foundation | 22 ahead / 3 behind | Main already has threat-model schema, command, implementation and tests. Reuse only genuinely new deltas. |
| security/nov-2026-threat-intel | 0 ahead / 288 behind | Stale; no new commits relative to main. |
| docs/phase2-phase3-gap-review | 1 ahead / 89 behind | Historical reference only. |
| docs/unified-platform-architecture | 530 ahead / 89 behind | Highly diverged; never merge wholesale. Extract only individually reviewed concepts. |

## Knowledge recovered without duplicating current implementation

### Already present — do not rebuild

- The 34-rule source-security catalog is present on current main; the older catalog branch implementation file has the same blob SHA.
- Project threat-model support is already present on main.
- PR #91 already carries the bounded external JSON/JSONL corpus auditor.
- PR #92 already carries rights-gated knowledge ingestion, source register, record fingerprints and exact deduplication.
- Existing MIZAN contracts distinguish static evidence from runtime reachability and keep unknown/incomplete coverage explicit.

### New candidates worth developing

1. AI model artifact inventory: hash local model assets without loading or unpickling them; preserve path, format, size and digest; optional CycloneDX AI/ML BOM. Operator-supplied metadata remains a claim unless independently verified.
2. LLM output-to-dangerous-sink: recognize a limited set of model response APIs and propagate values to process or SQL sinks within one Python file. This is a static candidate only; it does not prove attacker control, runtime reachability or exploitability.
3. Rule evaluation denominator: preserve the distinction between catalog membership, emitted findings and actually evaluated rules. Uninstrumented evaluators must remain unknown; never infer evaluated coverage from findings emitted.
4. Research integration governance: retain Build / Integrate / Compare / Defer decisions, per-tool versioning, corpus provenance, independent labels and explicit incomplete states.
5. AI security boundary: current static checks do not equal runtime prompt-injection defence, MCP authorization, agent monitoring or model-weight malware analysis.

## External GitHub branch lead

A public GitHub repository associated with the supplied threat-intelligence dataset was found at https://github.com/reloading01/threat-intelligence-dataset, with a main branch and data files. Its dataset terms are CC BY-NC-SA 4.0 and include upstream-source restrictions. Treat it as metadata/reference only for commercial MIZAN until rights are cleared. The GitHub owner differs from the Hugging Face identifier reloading0101; preserve that identity mismatch in provenance rather than assuming they are the same publisher account.

The other seven supplied Hugging Face identifiers were not available through the connected GitHub repository/branch API during this audit. Their GitHub mirrors or upstream branches remain unverified; no mirror is inferred from a matching name.

## Porting order

1. Keep PR #91 and PR #92 as the already-built foundation; do not duplicate their code.
2. Port the AI model asset inventory selectively from its diverged branch, after rebasing against the current PR stack and checking dependencies, signature semantics, file limits, symlinks and CycloneDX validation.
3. Evaluate the LLM output sink candidate in an isolated branch with an independently labelled positive/negative corpus; keep it experimental until measurements and framework-boundary tests pass.
4. Reconcile the 35-ID AST registry design with the current 34-rule catalog and evaluator instrumentation. Do not create a second registry.
5. Update the external-source register only when public identity, branch, license, file inventory and per-record provenance are verified.

## Safety and merge policy

- Branch names and branch diffs are evidence of repository state, not proof of correctness.
- A branch that is substantially behind or diverged must not be merged wholesale.
- No corpus payload, executable sample, notebook, exploit or model artifact is executed or loaded during this audit.
- No third-party dataset is downloaded or copied by this branch-audit step.
- No production Rule Registry promotion, severity change, main modification, PR approval or merge is performed.
- Any later code port requires tests and CI on the exact resulting head SHA.
