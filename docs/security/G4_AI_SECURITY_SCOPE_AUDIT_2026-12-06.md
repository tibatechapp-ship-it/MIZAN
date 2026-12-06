# G4 AI Security Scope Audit

**Date:** 2026-12-06  
**Baseline:** `main@a634d46f2a859657b6e68fcc91fcadb83ebb501f`  
**Purpose:** distinguish implemented static AI-supply-chain checks from future LLM/agent runtime defense.

## Executive decision

MIZAN already has a small, measured set of static AI-supply-chain and unsafe-deserialization checks. It does **not** currently provide runtime prompt-injection defense, MCP server/tool authorization analysis, autonomous-agent behavior monitoring, or a dedicated automatic model-artifact inventory scanner.

A previous high-level description of an "AI asset inventory" should not be interpreted as a production inventory subsystem. The current `threat-model` command supports user-declared assets in a local project threat model; it does not discover model artifacts or verify model weights, provenance, signatures, or runtime use.

## 1. Implemented AI-related source rules

| Rule | Current scope | Evidence / gate |
|---|---|---|
| `ai-dangerous-deserialization` | LangChain `allow_dangerous_deserialization=True` | 5 positive + 5 negative golden cases; included in measured 25-rule set |
| `torch-unsafe-load` | `torch.load` without explicit `weights_only=True` mitigation | B614-parity rule; golden coverage |
| `hf-trust-remote-code` | Hugging Face load/download calls opting into `trust_remote_code=True` | B615-parity rule; golden coverage |
| `hf-unpinned-download` | Hugging Face model/dataset downloads without immutable revision pin | Targeted measurement scope; not in the 25-rule golden denominator |
| `hardcoded-secret-candidate` | Literal API keys, including AI provider keys | General secret rule; not an AI-specific runtime credential monitor |
| `unsafe-deserialization` | Python pickle/marshal/dill/shelve patterns | General unsafe-deserialization family |

The current measured golden report records 25 rules, 125 positive samples, 125 negative samples, and 19 edge samples, with 125 TP, 0 FP, and 0 FN on that frozen corpus. This is a bounded benchmark result, not a claim of universal AI security coverage or runtime protection.

## 2. Existing classification and threat-model support

- ATT&CK and ATLAS reference layers classify selected existing rules; mappings are contextual references, not additional detections or compliance certification.
- The project threat-model schema allows operators to declare actors, assets, entry points, trust boundaries, objectives, assumptions, and scenarios.
- These threat-model assets are user-authored context. They are not automatically discovered model artifacts and do not prove deployment or runtime use.

## 3. Explicitly not implemented

| Area | Current status | Why no detection claim is made |
|---|---|---|
| Prompt injection at runtime | Not implemented | Requires runtime content/tool context and an adjudicated threat model |
| Indirect prompt injection in documents/web/retrieval | Not implemented | Static text matching cannot prove model instruction hierarchy or exploitability |
| MCP server/tool authorization | Not implemented | No MCP protocol parser or server-side capability model in the current scanner |
| Agent behavior monitoring | Not implemented | No runtime telemetry, session state, or action trace ingestion |
| LLM output to `eval/exec/subprocess/SQL/filesystem` | No dedicated LLM-source taint rule | Current Python dataflow does not establish these model-output sources across the relevant frameworks |
| Automatic model-artifact inventory | Not implemented | No production scanner for model manifests, weights, signatures, or safetensors metadata |
| Model artifact malware/pickle inspection | Not implemented | Never load or unpickle untrusted model artifacts during a repository scan |

The roadmap explicitly rejects claims of live prompt-injection detection from a static repository scan. Preserve that boundary.

## 4. Future rule candidates — research only

Candidates require framework-specific positive/negative corpora, independent labels, and an explicit source-to-sink model before implementation:

1. Untrusted model output reaching dynamic execution, shell/process launch, raw SQL, filesystem writes, or unsafe template rendering.
2. Tool invocation without server-side authorization, tenant/resource scope checks, or explicit approval for high-impact actions.
3. Untrusted retrieved/document/web content promoted into privileged instruction channels without a documented trust boundary.
4. Model download references without immutable revisions, signature/provenance checks, or trusted-source policy (extend existing HF rules only after measuring the gap).
5. Unsafe model artifact deserialization and unsupported weight formats (extend existing rules only after measuring the gap).

Do not create one broad "prompt injection" regex rule. Each candidate needs a narrowly defined source, sink, framework, evidence, inference limits, and negative cases.

## 5. Required acceptance protocol

- Freeze a licensed corpus with immutable repository SHAs and per-file SHA-256.
- Include benign and malicious examples for LangChain, LlamaIndex, Transformers, common agent frameworks, and MCP servers only where supported.
- Keep framework and language versions pinned.
- Label source, sink, trust boundary, authorization boundary, and expected result independently from the implementation.
- Measure TP/FP/FN/TN and denominators per rule and framework.
- Include false-positive cases: safe structured output, parameterized SQL, allowlisted tool calls, explicit authorization wrappers, safe serialization formats, and pinned model revisions.
- Keep runtime-only claims out of static findings.
- Keep unsupported constructs as unknown/partial/coverage_gap.
- Require zero regressions on existing golden and frozen field corpora before release.

## 6. Decision

**Current G4 status: partially implemented static AI-supply-chain checks; advanced LLM/agent security is research/deferred.**

No new AI rule is added by this audit. The next engineering step is to finish G2 language evidence and then design narrowly scoped source/sink models for one framework at a time. Do not claim AI asset inventory, prompt-injection defense, MCP security, or agent runtime monitoring until those capabilities have independent tests and operational evidence.
