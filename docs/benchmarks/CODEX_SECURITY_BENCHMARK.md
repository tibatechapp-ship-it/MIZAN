# Codex Security Comparative Benchmark and Behavioral Verification

**Status:** research protocol — not a claim of parity, superiority, or completed validation  
**Owner:** MIZAN engineering  
**Baseline:** the exact MIZAN commit recorded in each benchmark run  
**Review policy:** draft-only; human review required

## 1. Purpose and non-goals

This document establishes a reproducible comparison between MIZAN and OpenAI Codex Security. The comparison evaluates observable outputs on the same authorized repositories, commits, fixtures, and ground-truth cases. It does not infer implementation details that a product does not expose.

The benchmark is intended to answer four separate questions:

1. Does a tool identify the vulnerability?
2. Does it support the finding with correct, traceable evidence?
3. Does it distinguish a real weakness from a safe lookalike or an unproven hypothesis?
4. Does its proposed remediation address the root cause without introducing a regression?

It is **not** a claim that the products use the same architecture. It is not a reverse-engineering exercise, and it does not assume access to Codex Security Cloud, private internals, or paid capabilities. A product capability is marked `not_tested` when the required access or evidence is unavailable.

## 2. Publicly documented Codex Security capabilities to evaluate

The public Codex Security materials describe a workflow that can:

- build a repository-specific, editable threat model covering attacker entry points, trust boundaries, sensitive data, and important code paths;
- investigate a repository or commit and prioritize candidate vulnerabilities in system context;
- attempt reproduction in an isolated validation environment;
- propose a targeted patch for human review and verify existing fixes;
- export or integrate findings through supported workflows.

OpenAI also explains that Codex Security does not begin by importing a SAST report as its primary reasoning context. This is a product-design distinction, not evidence that SAST is unnecessary. The comparison must therefore keep **native discovery** separate from **scanner-assisted investigation**.

Public references (reviewed 2026-12-05):

- OpenAI, *Codex Security: now in research preview* (2026-03-06): https://openai.com/index/codex-security-now-in-research-preview/
- OpenAI, *Why Codex Security Doesn’t Include a SAST Report* (2026-03-16): https://openai.com/index/why-codex-security-doesnt-include-sast/
- OpenAI Help Center, *Codex Security*: https://help.openai.com/en/articles/20001107-codex-security
- Official CLI/SDK repository: https://github.com/openai/codex-security

Product availability, feature scope, and CLI behavior can change. Record the exact product surface, version, scan mode, date, account eligibility, and configuration used in every run. Do not treat cloud product behavior and local CLI behavior as interchangeable without evidence.

## 3. MIZAN baseline and boundaries

The comparison must preserve MIZAN's existing contracts:

- Scanning remains read-only. Static analysis does not execute inspected application code.
- A static source-to-sink path is not proof of runtime reachability, feasible execution, exploitability, or successful dispatch.
- Every finding must retain its rule identity/source, evidence locations, confidence and inference limits, and verification state where available.
- Missing, unreadable, unsupported, or partially analyzed inputs must remain visible as incomplete/unknown; they must not become a clean result.
- Remediation is a proposal until explicitly authorized. No automatic patch application, approval, merge, or production write is part of this benchmark.
- Existing rule registry and measurement contracts remain authoritative. Do not create a second hard-coded list of production rules to drive live coverage.

The current frozen MIZAN golden corpus is useful for regression testing of existing Python rules, but it is not a fair cross-product benchmark by itself. It must be supplemented with independently adjudicated multi-file and behavior/invariant cases. Existing published corpus metrics must not be generalized to other languages or arbitrary repositories.

## 4. Comparison matrix

| Dimension | Observable measure | Required evidence | MIZAN status before this benchmark |
|---|---|---|---|
| Repository understanding | Correct inventory of components, entry points, sensitive assets, trust boundaries | Cited paths/symbols and explicit unknowns | Partial foundations; project-level threat model not yet benchmarked |
| Threat model quality | Recall and precision of assets, actors, entry points, trust boundaries, security invariants | Independently authored ground-truth model and adjudication | Not measured |
| Vulnerability discovery | TP, FP, FN by vulnerability class and severity | Finding-to-ground-truth mapping | Existing Python golden corpus only; cross-product set not measured |
| Behavioral/invariant reasoning | Detection of broken authorization, state, validation-order, tenant-isolation, and workflow invariants | Minimal counterexample and source evidence | Research track; not measured |
| Evidence correctness | Correct file, symbol, line/range, data/control relationship, and claim scope | Evidence audit by blinded reviewer | Not measured comparatively |
| Validation | Reproducibility in a declared isolated environment | Reproduction log, environment digest, command, exit/result, artifact hash | No general behavioral validator claimed |
| False-positive control | FP per negative case and per 100 analyzed files; reviewer overturn rate | Similar-shape negative fixtures and adjudication | Existing frozen Python set is not sufficient for product comparison |
| Fix quality | Root-cause coverage, minimality, tests, regression rate | Patch diff, tests before/after, independent review | Not measured comparatively |
| Coverage honesty | Supported, analyzed, skipped, failed, and excluded scope | Per-tool scope manifest and counters | MIZAN has partial coverage contracts; rule-level live counters remain gated on registry producer |
| Reproducibility | Same input/config produces stable normalized outcomes | Commit SHA, tool version, config hash, run manifest | Protocol established here; runs not yet performed |

Do not collapse these dimensions into a single weighted score until the benchmark has enough independently reviewed observations to justify weights. Publish per-dimension results and confidence intervals first.

## 5. Behavioral Security Verification track

### 5.1 Goal

Add a staged verification capability that tests whether a security property actually holds, rather than treating the presence of a validator, sanitizer, authorization check, or branch as proof that the property is enforced.

### 5.2 Candidate case families

Start with small, deterministic, bounded cases:

1. **Validation order:** allowlist or canonicalization checks followed by decoding, normalization, path joining, or redirects.
2. **Authorization invariants:** object ownership, tenant boundaries, role checks, and authorization performed before sensitive reads/writes.
3. **State/workflow invariants:** replay, duplicate transitions, bypassed approval states, and invalid state changes.
4. **Trust-boundary transformations:** proxy headers, forwarded identity, deserialization, templating, and parser differentials.
5. **Resource and numeric constraints:** integer boundaries, quotas, length checks, and overflow-sensitive transformations.
6. **LLM/tool boundaries:** model output or tool arguments flowing to execution, SQL, filesystem, network, or privileged actions. Prompt content alone is not a vulnerability finding.

### 5.3 Verification lifecycle

`inventory → threat hypothesis → static evidence → minimal testable slice → isolated validation (if authorized) → independent result review`

Each stage is recorded separately. A validation attempt must never be implied by a static finding. No application code runs during ordinary MIZAN scanning. Executable validation is a separately invoked, explicitly authorized operation in a disposable sandbox with no production credentials, no host secrets, restricted filesystem, and network disabled by default.

### 5.4 Result vocabulary

| Result | Meaning |
|---|---|
| `candidate` | Static or contextual evidence suggests a possible violation; not reproduced |
| `confirmed` | The defined security property was falsified by a reproducible, in-scope test with recorded evidence |
| `inconclusive` | The test could not establish either outcome, including environment or dependency limitations |
| `not_tested` | No validation was attempted |
| `not_applicable` | The case does not apply to the analyzed component, with a recorded reason |

Never use `confirmed` for a static-only source-to-sink path. Never convert a timeout, missing dependency, unsupported runtime, or failed harness into `not_vulnerable`.

## 6. Benchmark corpus and ground truth

Build a versioned corpus with:

- positive cases containing a documented vulnerability and a minimal reproducible witness;
- negative lookalikes with a meaningful security control or safe data flow;
- boundary cases that distinguish correct behavior from common approximations;
- multi-file cases with imports, wrappers, callbacks, inheritance, and framework boundaries;
- invariant cases where the weakness is not reducible to a single source-to-sink path.

Each case must include: stable case ID, license/source, commit or content digest, language/runtime, vulnerability class, expected security property, positive/negative label, severity rationale, affected files, evidence anchors, safe reproduction instructions, expected outcome, and known limitations.

Ground truth must be authored or independently adjudicated before either tool is run. Keep labels hidden from tool operators where practical. A second reviewer resolves disagreements. Exclude a case from scored metrics if the ground truth is ambiguous; retain it in an unscored appendix with the reason.

Do not copy proprietary or access-restricted findings into the corpus. Respect source licenses and disclose any synthetic case.

## 7. Run protocol

1. Freeze the corpus revision and calculate a SHA-256 digest for every case and the aggregate manifest.
2. Select the same repository commit and equivalent scope for both tools.
3. Record tool name/version, product surface, scan mode, model/provider if exposed, configuration hash, operating system, runtime, date, time budget, and relevant limits.
4. Run native discovery without importing the other tool's findings. Record a separate scanner-assisted phase only if that mode is explicitly part of the experiment.
5. Preserve raw reports. Normalize only for scoring; never discard original severity, confidence, evidence, or status fields.
6. Map findings to ground-truth case IDs using a documented matching policy. One finding cannot satisfy multiple cases unless the adjudication explicitly permits it.
7. Have reviewers score evidence and fix quality without knowing which tool produced the output where practical.
8. Repeat selected cases to measure run-to-run stability. Record timeouts and failures as such.
9. Publish exclusions, unsupported languages, skipped paths, incomplete scans, and unavailable product features beside the scores.
10. Re-run the MIZAN regression suite and relevant measurement gates before proposing any production integration.

## 8. Metrics and definitions

- `precision = TP / (TP + FP)`
- `recall = TP / (TP + FN)`
- `F1 = 2 × precision × recall / (precision + recall)`
- `evidence_accuracy = correctly_supported_claims / reviewed_claims`
- `validation_rate = confirmed / (confirmed + disproven)` only among cases where validation was actually attempted and completed; report inconclusive separately.
- `fix_acceptance = independently_accepted_root_cause_fixes / reviewed_proposed_fixes`
- `regression_rate = fixes_introducing_regressions / fixes_tested`

Report denominators, confidence intervals, severity/class breakdowns, and coverage. If a denominator is zero or unknown, report `not_applicable` or `unknown`; do not substitute zero or 100%.

## 9. Result record (proposed)

The following is a documentation example, not a validated production schema:

```json
{
  "benchmark": "mizan-codex-security-v1",
  "corpus_revision": "REQUIRED_COMMIT_OR_TAG",
  "corpus_sha256": "REQUIRED_SHA256",
  "tool": {
    "name": "MIZAN_OR_CODEX_SECURITY",
    "version": "REQUIRED",
    "surface": "REQUIRED",
    "mode": "native-discovery",
    "configuration_sha256": "REQUIRED_SHA256"
  },
  "target": {
    "repository": "REQUIRED",
    "commit": "REQUIRED_SHA",
    "scope": ["REQUIRED_PATHS"]
  },
  "coverage": {
    "eligible_cases": 0,
    "analyzed_cases": 0,
    "skipped_cases": 0,
    "failed_cases": 0,
    "status": "not_run"
  },
  "metrics": {
    "tp": 0,
    "fp": 0,
    "fn": 0,
    "precision": null,
    "recall": null,
    "evidence_accuracy": null,
    "validation_attempted": 0,
    "confirmed": 0,
    "inconclusive": 0
  },
  "limitations": [],
  "raw_report_sha256": null
}
```

Replace placeholders before a real run. The example's zero counts are structural defaults, not measured results. A production schema must distinguish `not_run`, `unknown`, and `not_applicable`.

## 10. Delivery phases and acceptance gates

### Phase A — protocol and baseline (this change)

- Document the public capability comparison and evidence boundaries.
- Freeze a run manifest format and metric definitions.
- Inventory existing MIZAN measurement fixtures and avoid duplicating the rule catalog.
- No runtime code or scanner behavior changes.

### Phase B — independent corpus

- Create a licensed, versioned corpus across Python first, then add JS/TS only after its language-analysis foundation is independently evaluated.
- Add multi-file and invariant-focused cases.
- Require independent ground truth and positive/negative pairs.

### Phase C — measurement harness

- Add deterministic normalization and case matching.
- Add reviewer scoring for evidence and fixes.
- Make missing/failed tool runs visible; do not fail open.
- Add CI checks for corpus integrity and schema consistency.

### Phase D — bounded verification prototype

- Design a separately invoked sandbox interface.
- Threat-model the sandbox itself before running untrusted code.
- Require explicit user authorization for each validation campaign.
- Default to no network, no secrets, disposable workspace, resource/time limits, and auditable logs.
- Keep validation optional and independent of ordinary read-only scans.

### Phase E — comparative results and production decision

- Run both tools on the same authorized corpus and commits.
- Publish raw artifacts, digests, exclusions, confidence intervals, and limitations.
- Decide whether any capability should enter MIZAN production only after evidence review and regression gates.
- No production integration, automatic fixes, approval, or merge is implied by this protocol.

## 11. Explicit open questions

- Which Codex Security surface and version are available for a fair run, and can raw evidence/validation details be exported?
- Which corpus cases can be run on both tools without violating licensing, access, or data-handling constraints?
- What sandbox implementation can be supported safely on MIZAN's target platforms?
- Which invariant families can be checked deterministically before adding model-assisted reasoning?
- What independent reviewer process and sample size are sufficient to support statistically meaningful comparisons?

Until these questions are answered, the benchmark status remains **protocol defined; comparative measurements not yet run**.
