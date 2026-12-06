# G5 Governance, Threat Model & Compliance Scope Audit

**Date:** 2026-12-06  
**Baseline:** `main@a634d46f2a859657b6e68fcc91fcadb83ebb501f`

## Executive decision

MIZAN already has a meaningful local governance foundation: a human-authored threat-model artifact, repository-health posture checks, read-only portfolio aggregation, and evidence-backed ATT&CK / ATLAS / D3FEND reference layers.

It is **not** a GRC platform, compliance certification engine, or automated threat-model generator. No NCA ECC, PDPL, ASVS, MASVS, or NIST SSDF control-mapping implementation was found in the current source tree. These frameworks remain research candidates until each control can be mapped to explicit evidence and a versioned source.

## 1. Existing governance capabilities

| Capability | Current implementation | Honest boundary |
|---|---|---|
| Project threat model | `mizan threat-model init/validate`; schema `mizan.threat-model.v1` | Empty human-editable scaffold; no inferred facts |
| Threat scenarios | Actor, asset, entry point, trust boundary, objective, assumption, scenario state | Hypothesis until independently validated |
| Repository posture | Ten local Scorecard-style checks in `ci-scan` | Offline and decision-neutral; cannot see server-side branch protection or review settings |
| Portfolio | `mizan portfolio` self-contained HTML over multiple repositories | Display layer only; no server, account, cloud dashboard, or GRC decision |
| ATT&CK | Pinned Enterprise snapshot and provenance-backed mappings | Categorical reference; no detection, blocking, or compliance claim |
| ATLAS | Pinned AI/ML threat snapshot and official mitigations | AI threat classification only; no runtime defense |
| D3FEND | Pinned defensive reference layer | Advice/display only; not proof that controls are deployed |

## 2. Threat-model contract

The current threat-model scaffold deliberately contains empty lists and records no inferred security facts. It requires source anchors for repository-specific claims. Scenarios have explicit states: `hypothesis`, `validated`, `rejected`, or `inconclusive`.

This is the correct foundation for evidence-led threat analysis. Do not turn static findings into automatically validated attack paths or inferred deployment facts.

## 3. Repository-health limits

The ten local posture checks inspect files in a checkout. They can detect the presence or local configuration of items such as tests, SAST references, CODEOWNERS, security policy, dependency automation, action pinning, and dangerous checkout patterns.

They cannot verify GitHub-side branch protection, required reviewers, secret-scanning settings, organization policies, deployed workflows, or live runtime state. Those states must remain unknown/not_assessed unless a separately authorized API source is introduced.

## 4. Reference mapping is not compliance

ATT&CK, ATLAS, and D3FEND layers preserve upstream provenance and are display-only. Their mappings do not prove a control is implemented, effective, or compliant. A technique-to-countermeasure relationship is not equivalent to an ASVS, MASVS, SSDF, NCA ECC, or PDPL control.

The current main source tree contains no versioned control catalogs or control-to-evidence validator for:
- OWASP ASVS;
- OWASP MASVS/MASTG;
- NIST SSDF;
- NCA Essential Cybersecurity Controls (ECC);
- Saudi PDPL obligations.

An external review note recommends Arabic NCA ECC/PDPL reporting as a future opportunity; that recommendation is not an implementation.

## 5. Recommended control-mapping design

If a compliance layer is approved later, it should be a separate reference/mapping package with:

1. Framework name, exact version, publication date, and official source URL.
2. Stable control ID and verbatim/appropriately licensed control text.
3. Applicability decision with explicit rationale.
4. Required evidence type, evidence source, immutable digest, and collection date.
5. Mapping to MIZAN rule/check IDs without treating a finding as automatic control failure.
6. Human assessor verdict: met, partially_met, not_met, not_applicable, or not_assessed.
7. Evidence freshness and scope limitations.
8. No certification claim unless a qualified assessor and the framework's actual assessment requirements support it.

## 6. G5 acceptance gates

- Freeze the exact framework versions and review reuse/translation rights.
- Map only controls with evidence that MIZAN can actually collect.
- Distinguish code evidence, repository posture, configuration evidence, and operational evidence.
- Keep server-side and runtime facts unknown without authorized live connectors.
- Validate the mapping against independently authored sample projects.
- Require human assessor review for every compliance verdict.
- Publish a coverage denominator and unmapped-control list; do not report a percentage without defining applicability.

## 7. Current status

- Threat-model scaffold: implemented, human-authored, local/offline.
- Repository posture: ten checks implemented, decision-neutral, limited to checkout-visible facts.
- Portfolio: local display report, not GRC.
- ATT&CK / ATLAS / D3FEND: provenance-backed reference layers, display-only.
- NCA ECC / PDPL / ASVS / MASVS / SSDF: not implemented as control mappings.
- Automated compliance certification: explicitly not implemented.

**Conclusion:** G5 has a solid evidence and governance base, but the compliance-control mapping layer remains a separate future project. Preserve the distinction between posture evidence, threat hypotheses, reference mappings, and assessed compliance.
