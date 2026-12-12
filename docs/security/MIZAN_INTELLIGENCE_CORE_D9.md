# MIZAN Intelligence Core — D9 Competitive Benchmark Harness v1

## Scope

D9 adds a rights-gated evaluation harness for adjudicated benchmark cases. Each case must carry source reference, immutable commit, license, file digest, rule ID, language, expected label, predicted label, reviewer, and rationale.

The report calculates TP, FP, TN, FN, precision, recall, F1, false-positive rate, and false-negative rate with explicit denominators. Undefined denominators are `null`, never fabricated as 0% or 100%.

Results are broken down by rule and language. Repeated output digests record determinism. Comparator tool/version/ruleset/outcomes can be recorded separately.

## Competitor comparison

Semgrep, CodeQL, Snyk, SonarQube, and other tools may be included as comparator observations when their versions, rulesets, input scope, and licensing are documented. Agreement is not ground truth. The harness does not execute those tools or claim MIZAN is superior based on consensus.

## Publication gate

A report is publishable only when rights review is approved, every case has a matching entry in `mizan.corpus-rights-review.v1`, and at least two repeated runs are byte-identical by output digest. Each entry binds `case_id`, `source_ref`, immutable `commit`, `license`, `file`, and `sha256`, and records `decision`, `reviewer`, `review_ref`, and `reviewed_at`. Missing, duplicate, extra, or mismatched entries block publication. A status string alone is insufficient. The manifest is an auditable attestation record, not a cryptographic signature; deployments requiring non-repudiation must verify signatures against an independently trusted reviewer key before supplying the manifest.

## Limits

The harness evaluates supplied labels and predictions; it does not independently establish ground truth. A result applies only to the specific pinned corpus, engine revision, rules, languages, and scope. Static analysis does not prove runtime reachability or exploitability.
