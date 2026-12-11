# D9 — Reproducible Competitive Benchmark Gate

The benchmark engine calculates precision, recall, F1, false-positive rate,
and false-negative rate from raw TP/FP/TN/FN counts. A zero denominator is
reported as null, never as an invented zero or perfect score.

Publication is blocked unless engine and corpus revisions are immutable,
corpus rights and labels have independent review, tool versions are pinned,
file accounting is complete, unsupported constructs are fully enumerated,
the scan is complete, at least two runs have identical output digests, and
exclusions/limitations are recorded.

This gate is infrastructure, not a benchmark result. It does not run Semgrep,
CodeQL, Snyk, or SonarQube. Comparative claims require identical pinned inputs,
lawful tool access, adjudicated labels, and published raw counts.
