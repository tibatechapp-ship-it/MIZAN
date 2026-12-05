# Independent Python attack-path corpus

This corpus is separate from unit tests and is intended to measure the current
isolated `analyze_python_attack_paths` API. It never executes fixture source;
the runner reads fixture text and passes it to the static analyzer.

## Run

From the repository root, with the project installed (or with its `src` tree
available):

```bash
python benchmarks/attack_paths/run.py
```

The runner writes a JSON report to stdout. It records the analyzer revision
(`git rev-parse HEAD`), manifest SHA-256, and a SHA-256 for every fixture.
Supported positive and negative cases contribute to TP/FP/FN/TN and
precision/recall. Cases marked `unsupported` are reported separately and
excluded from those metrics. Cases marked `out_of_scope` are listed as
unassessed and are also excluded.

This is an initial, deliberately small acceptance corpus, not a representative
real-world benchmark and not evidence of production accuracy. Expand it only
with independently reviewed samples and expected labels. Do not change labels
merely to make the analyzer pass.
