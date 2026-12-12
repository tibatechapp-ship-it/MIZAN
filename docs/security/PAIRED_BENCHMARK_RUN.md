# Paired benchmark capture — MIZAN and Bandit

## Purpose

This workflow captures raw, version-pinned MIZAN/Bandit results on one
identical staged Python source set. It is intentionally manual: a benchmark
run is an explicit measurement, not a pull-request side effect.

## Run

Dispatch **MIZAN Paired Benchmark Capture** on the exact branch or commit
to measure. The workflow records the dispatch commit SHA as the engine
revision and rejects a missing or non-immutable revision.

Equivalent local command:

```bash
python -m pip install -e . "bandit==1.9.4"
MIZAN_ENGINE_REVISION="$(git rev-parse HEAD)" \
  python scripts/benchmark_paired.py --target . --output /tmp/mizan-paired-benchmark
```

## Common scope

The runner creates a temporary staged tree containing only Python source
files. Both tools scan that exact same staged directory. The common intake
excludes test, vendored, generated, locale, cache, build, and legacy-doc
trees, plus `test_*.py` and `conftest.py`. The manifest records every
included relative path and its SHA-256, the staged inventory digest, and
whether the staged tree and original source tree remained unchanged. Scanner
policy files (`.mizan/rules.json`, `.bandit`, `pyproject.toml`, `setup.cfg`,
`tox.ini`) are copied into the same staged root when present and individually
hashed; this preserves MIZAN custom-rule input and any applicable Bandit
configuration rather than silently dropping configuration during staging.

This is a Python-only paired scope. It does not claim parity for MIZAN's
other supported languages or non-Python scanner families. The raw MIZAN
security profile may include checks beyond Bandit's rule family; results
must therefore be interpreted as paired raw observations, not equivalent
rule coverage.

## Evidence produced

- `mizan-security.json`: raw MIZAN JSON output.
- `bandit.json`: raw Bandit JSON output.
- `paired-run-manifest.json`: exact engine SHA, tool versions, common
  file inventory, file digests, report hashes, exit codes, and mutation checks.

Bandit is pinned to 1.9.4. The manifest also hashes the installed Bandit Python
implementation and the MIZAN `src/mizan` source tree, in addition to recording
both versions. The workflow uses pinned GitHub Actions,
read-only repository permissions, and an artifact name derived from the
dispatch SHA.

## Interpretation boundary

This run is **paired raw capture**, not a complete accuracy benchmark:

- No independently adjudicated TP/FP/TN/FN labels are supplied.
- No semantic site matching or disagreement adjudication is performed.
- Precision, recall, F1, and false-positive rates are not assessed.
- Neither correctness nor superiority is established.
- A self-repository run is not a representative multi-repository corpus.

A publishable benchmark still requires lawful pinned repositories,
independent site-level adjudication, matched scope per tool family, and
separate performance/memory measurements. All scans remain read-only.
