# Paired benchmark capture — MIZAN and Bandit

## Purpose

This is the first executable, version-pinned refresh step for the historical
MIZAN/Bandit comparison. It runs both scanners against the same immutable
checkout and preserves both raw JSON reports plus a provenance manifest.

## Run

The GitHub Actions workflow **MIZAN Paired Benchmark Capture** is manual
(\`workflow_dispatch\`) so a benchmark is an intentional measurement, not a
side effect of every pull request. Run it on the exact branch/commit to measure.

Equivalent local command:

\`\`\`bash
python -m pip install -e . "bandit==1.9.4"
python scripts/benchmark_paired.py --target . --output /tmp/mizan-paired-benchmark
\`\`\`

The runner invokes:

- MIZAN: \`mizan scan TARGET --category security --format json --output ...\`
- Bandit: \`bandit -r TARGET -x tests,vendor,i18n -f json -o ...\`

Exit 0 and exit 1 are accepted as completed scans (clean / findings); exit 2,
timeouts, missing reports, malformed JSON, or other nonzero exits are
incomplete and fail the run. The output directory must be outside the target.
The runner hashes the target file inventory before and after both scans and
fails if the scanners modify the target.

## Evidence produced

- \`mizan-security.json\`: unmodified MIZAN JSON output.
- \`bandit.json\`: unmodified Bandit JSON output.
- \`paired-run-manifest.json\`: engine revision, tool versions, report hashes,
  byte sizes, target inventory hashes, exit codes, and scope metadata.

The comparator version is pinned to Bandit 1.9.4. MIZAN is measured at the
exact checked-out commit. The workflow uses a pinned GitHub Actions artifact
upload action and does not grant repository write permissions.

## Interpretation boundary

This run is **paired raw capture**, not a complete accuracy benchmark:

- It does not provide independently adjudicated TP/FP/TN/FN labels.
- It does not perform semantic site matching or resolve disagreements.
- It does not calculate precision, recall, F1, or false-positive rates.
- It does not establish that either tool is correct or superior.
- It is a self-repository snapshot, not a representative random sample.

The historical 10-repository comparison in \`docs/COMPARISON.md\` remains
historical until the same protocol is run across its pinned repository set.
A full benchmark still requires a lawful, pinned multi-repository corpus,
independent site-level adjudication, matched scope/exclusions, and separate
measurements for each language and rule family.

All scans are read-only. The runner does not execute target files, promote
rules, apply fixes, or alter the scanned tree.
