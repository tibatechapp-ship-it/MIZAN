# MIZAN Intelligence Core — D7 Contextual Risk Intelligence v1

## Scope

D7 adds a deterministic, explainable triage score based only on explicit finding severity, rule confidence, asset criticality, and exposure supplied by the integrating system.

## Score model

`score = severity_weight × confidence × asset_factor × exposure_factor`, capped at 100.

- Severity weights: critical 40, high 30, medium 20, low 10, info 3.
- Asset factor: 0.8 + 0.2 × criticality (1–5).
- Exposure factor: internet_facing 1.25; internal and unknown 1.0.
- Bands: critical ≥80, high ≥60, medium ≥35, otherwise low.

Missing required context produces `undetermined` with no score. Unknown exposure is not treated as public exposure or as a safety guarantee.

## Limits

This is a prioritization aid, not CVSS, exploitability, runtime reachability, or a probability of compromise. No asset criticality or exposure is inferred from repository names or route syntax. Inputs must come from an explicit inventory or human-reviewed source.
