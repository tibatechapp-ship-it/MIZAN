# MIZAN machine-readable contracts

This directory contains versioned JSON Schemas for serialized MIZAN interfaces.
Schemas define payload shape and invariants; they do not establish that the
underlying scanner observation is correct or independently corroborated.

## Current contracts

| Contract | Purpose | Producer status |
|---|---|---|
| `mizan.maged.v1` | Backward-compatible unified meta-scanner report | Emitted by `mizan maged` |
| `mizan.finding.v1` | Candidate identity, fingerprint, severity, scanner provenance and evidence references | Emitted by companion contracts export |
| `mizan.scan.v1` | Scan-run identity, lifecycle, mode, target and coverage envelope | Emitted by companion contracts export |
| `mizan.evidence.v1` | Bounded provenance-bearing observation and validation metadata | Emitted by companion contracts export |
| `mizan.repair-request.v1` | Human-reviewable remediation handoff | Existing producer; see schema |
| `mizan.repair-verification.v1` | Isolated repair verification result | Existing producer; see schema |

## Compatibility rules

1. Do not add required fields to an existing published schema version. Publish
   a new version for breaking shape or semantic changes.
2. Keep scan identity, finding identity, and evidence identity separate.
   A grouped MAGED finding ID is a correlation/group identifier; it must not
   silently become the identity of an underlying scanner observation.
3. Missing or truncated coverage must remain visible. A report cannot claim
   `complete-clean` when any required scanner/source is missing, failed, or
   unevaluable under its declared coverage contract.
4. Keep severity, confidence, reachability, impact, and remediation priority
   as separate concepts. Do not infer confidence from repeated scanner output.
5. Every evidence record must identify its engine and rule/version, locator,
   validation method/state, limitations, and redaction policy. Do not serialize
   source snippets, secrets, environment values, or arbitrary tool payloads.
6. A schema-valid record is structurally valid only. It is not proof of runtime
   reachability, exploitability, causality, or the truth of an observation.

## Producer integration and migration

The companion producer is available without changing the default MAGED report:

```bash
pip install 'mizan-engine[contracts]'
mizan maged . --output maged.json --contracts-output contracts.json
```

The command validates all three component schemas and the cross-record ID
relationships before writing either output. It also checks both serialized
reports for secret-shaped content. If contract validation or redaction fails,
the export exits non-zero and does not write the companion bundle.

The MAGED adapter preserves the existing finding-group ID and fingerprint
semantics. Each occurrence becomes an evidence record with a deterministic ID.
The scan ID is unique per export. Current occurrence input does not expose a
rule-version value or independently re-read the source file; the evidence
record therefore keeps `rule_version=null` and `validation.state=unvalidated`.
These fields must not be upgraded until the corresponding measurement exists.

Next integration work is deliberately separate from this adapter:
- Introduce a scanner-native rule registry/version contract and preserve the
  version on every emitted occurrence.
- Add independent evidence re-read/verification with a recorded method and
  result, rather than upgrading evidence validation based on a file locator.
- Add a producer-side redaction guarantee test for all secret patterns and
  output destinations.
- Extend coverage to track each scanner rule denominator independently, not
  only MAGED's ten required orchestration sections.
