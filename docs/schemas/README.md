# MIZAN machine-readable contracts

This directory contains versioned JSON Schemas for serialized MIZAN interfaces.
Schemas define payload shape and invariants; they do not establish that the
underlying scanner observation is correct or independently corroborated.

## Current contracts

| Contract | Purpose | Producer status |
|---|---|---|
| `mizan.maged.v1` | Backward-compatible unified meta-scanner report | Emitted by `mizan maged` |
| `mizan.finding.v1` | Stable candidate identity, fingerprint, severity, scanner sources and evidence references | Emitted by companion contracts export |
| `mizan.finding.v1` | Candidate identity, fingerprint, severity, scanner provenance and evidence references | Emitted by companion contracts export |
| `mizan.scan.v1` | Scan-run identity, lifecycle, mode, target and coverage envelope | Schema and sample contract tests added; producer migration pending |
| `mizan.evidence.v1` | Bounded provenance-bearing observation and validation metadata | Schema and sample contract tests added; producer migration pending |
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

## Migration sequence

- Add scan-run identity, finding records and evidence references to the MAGED adapter without
  changing `mizan.maged.v1` grouping/fingerprint behavior.
- Validate the generated adapter records against `scan.v1.json` and
  `evidence.v1.json` at the serialization boundary.
- Add producer-side tests showing provenance preservation, deterministic IDs,
  truncation propagation, unsafe path rejection and fail-closed redaction.
- Introduce any new top-level output only through an explicitly versioned
  schema and compatibility tests.
