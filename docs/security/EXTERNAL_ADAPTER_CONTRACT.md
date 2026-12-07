# MIZAN External Adapter Contract

**Version:** 1.0  
**Status:** design contract; not a claim that every adapter exists.

## 1. Purpose

Define safety, lifecycle, provenance, normalization, and failure requirements for optional external scanners. Native MIZAN findings and imported tool findings remain distinguishable.

## 2. Adapter manifest

Every adapter must declare:

| Field | Requirement |
|---|---|
| adapter_id | Stable identifier |
| adapter_version | MIZAN adapter version |
| tool_name / tool_version | Actual external tool identity and detected version |
| supported_inputs | Explicit file formats, languages, and target types |
| execution_mode | local_process, remote_api, or library |
| network_policy | disabled, required, or optional |
| data_disclosure | Exact data sent outside the host; default none |
| permissions | Minimal filesystem/process/network permissions |
| license | SPDX identifier or unknown pending review |
| version_policy | Exact pin or operator-managed verified version |
| timeout_seconds | Bounded timeout |
| output_contract | SARIF, JSON, or documented native format |
| failure_semantics | Any unverified run maps to incomplete |

A missing mandatory manifest field blocks activation.

## 3. Activation and execution

- Adapters are opt-in and disabled by default unless already documented as part of a current MIZAN command.
- Check availability without installing the tool.
- Never install or upgrade an external scanner automatically.
- Use argument arrays, not shell-concatenated commands.
- Bound timeout, output size, and working directory.
- Never execute files from the inspected repository.
- Do not pass secrets or environment variables to a child process unless explicitly required, reviewed, and documented.
- Network is disabled unless the feature specifically requires it and the operator enables it.
- A remote API adapter must disclose the target, data sent, retention assumptions, and authorization boundary before activation.
- Never send source code or secret values to a remote service by default.

## 4. Raw output and provenance

Record adapter ID/version, external tool name/version, redacted invocation profile, input scope digest, timestamps, exit code/timeout state, raw report format and digest, parser/normalizer version, and source revision when available.

Preserve raw severity, rule ID, message, locations, fingerprints, properties, and tool metadata. If a field is absent, do not invent it.

## 5. Normalized finding mapping

| Field | Rule |
|---|---|
| source.kind | external |
| source.tool | Exact tool-reported name where available |
| source.version | Detected version or unknown |
| source.adapter | Adapter ID and version |
| external_rule_id | Original rule/check identifier |
| external_level | Original severity/level verbatim |
| severity | Map only with documented mapping; otherwise unknown |
| confidence | Do not infer if absent |
| evidence | Original evidence/location retained |
| provenance_digest | Digest of raw report or stable source record |
| normalization_notes | Explicit lossy mapping notes |

External results must not be relabeled as native MIZAN detections.

## 6. Failure semantics

| Condition | Required state |
|---|---|
| Tool missing | incomplete |
| Version cannot be determined | incomplete unless explicit unknown-version mode is approved |
| Unsupported version | incomplete or explicit compatibility warning; never silently trusted |
| Timeout | incomplete |
| Non-zero exit | incomplete unless tool contract documents findings exit codes |
| Missing/malformed/oversized report | incomplete |
| Partial input coverage | coverage_gap and incomplete where run cannot be verified |
| Required network unavailable | incomplete; cache freshness must be stated |
| Zero findings | clean only if requested scope completed |

A failed adapter must never contribute a clean result or reduce another scanner's findings.

## 7. Deduplication

Deduplicate only with a stable equivalence key while preserving every source record. Candidate key components: canonical repository-relative path, normalized rule family, location or content-anchored fingerprint, and evidence digest. Do not merge solely because messages look similar.

## 8. Security tests required

- missing binary and wrong version;
- timeout and non-zero exit;
- no report, malformed SARIF/JSON, oversized report;
- path traversal in reported locations;
- hostile ANSI/control characters;
- secret-bearing environment isolation;
- no-network mode;
- deterministic rerun;
- duplicate findings preserve sources;
- unknown severity remains unknown;
- partial scope remains incomplete;
- repository fixtures are never executed.

## 9. Release gate

An adapter is supported only after license review, threat model/data-flow review, exact version verification, positive and negative fixtures, failure tests, reproducible benchmark or documented non-accuracy scope, CI success on the exact PR head, and human review.

## 10. Non-goals

This contract does not authorize automatic installation, source upload, code execution, remediation, production deployment, or automatic merge.
