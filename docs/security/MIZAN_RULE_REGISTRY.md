# MIZAN Security Rule Registry v1

## Scope

This registry currently describes the **34 source-code security rule identities** in
`src/mizan/rule_catalog.py`. It is not a complete inventory of every MIZAN
subsystem signal, dependency advisory, repository posture check, or scanner finding.

The `golden-25` measurement scope is read from this file by MAGED's measurement
gate. The other entries remain `targeted-only`; their presence does not imply
benchmark coverage.

## Source of truth and packaging

The canonical runtime data file is
`src/mizan/data/security_rule_registry.v1.json`. It is packaged in the Python
wheel as `mizan/data/security_rule_registry.v1.json`. The JSON Schema is
`docs/schemas/security-rule-registry.v1.schema.json`.

The loader rejects:
- files larger than its configured byte budget;
- symlinked or non-regular registry files;
- files that change while being read;
- the validated in-memory registry snapshot is recursively immutable, including nested mappings and sequences;
- invalid UTF-8/JSON, duplicate JSON object keys, duplicate rule IDs;
- unknown or missing contract fields and malformed test-path metadata.

The installed-wheel smoke test imports the installed loader and verifies that
all 34 rules and the 25-rule measurement scope can be loaded from the wheel.

## Required per-rule contract

Each record identifies the stable rule ID, version, family, emitter,
implementation, test paths, measurement scope, CWE/CVE disposition, severity,
confidence, evidence, detection mode and inference limits, false-positive
tests, remediation, regression tests, and provenance/license review.

CWE values must use `CWE-<digits>` identifiers and CVE values must use `CVE-YYYY-NNNN...`; malformed IDs and unknown assessment keys are rejected by the loader. The JSON Schema applies field-specific identifier patterns and disallows unknown assessment properties.

An unassessed field must remain explicitly unassessed. Do not fill CWE/CVE,
severity, confidence, evidence, or remediation values by inference from a
rule's name.

## Production promotion gate

**Version 1 does not permit production promotion.** The loader rejects every `production_eligible: true` record, even if editable status fields claim review completion. A future schema version must add an independent, revision-bound review attestation (reviewer identity, exact reviewed revision, timestamp, and verifiable artifact digest) before promotion can be considered.

A future promotion-capable schema must require:
1. Registry-level review is complete.
2. CWE and CVE are each mapped to non-empty identifiers or explicitly marked
   `not_applicable`.
3. Severity is assessed against the supported severity vocabulary.
4. Confidence is assessed as a numeric value in the inclusive range 0–1.
5. Evidence fields and detection semantics have been reviewed, including
   inference limitations.
6. False-positive tests and regression tests are reviewed and mapped.
7. Rule-specific remediation guidance is reviewed.
8. Provenance review is complete and the license status is `verified` or
   `not_applicable`.

A static finding remains a static candidate. This registry does not turn static
evidence into proof of runtime reachability or exploitability. Rule presence
also does not mean that the rule is production enabled in the analyzer.

## Current status

The current registry is a foundation, not a production-ready rule catalog:
- 34 identities are mapped to the canonical emitter catalog.
- 25 entries are in the benchmark scope.
- Severity, confidence, evidence review, and remediation remain unassessed.
- No rule is production eligible.
- Internal source provenance is recorded, but item-level license review is
  still outstanding.

Changes to this contract require a schema/version review, positive and negative
tests, the full supported Python CI matrix, and the installed-wheel smoke test.
PRs remain Draft until human review.
