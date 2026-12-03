# Tree-sitter JS/TS parser spike — 2026-12-03

## Purpose and isolation

This branch adds an opt-in measurement harness only. It does not import Tree-sitter
from the product scan path, add a runtime dependency, change findings, or claim
JavaScript/TypeScript security analysis.

## Run in a disposable environment

```sh
python -m pip install tree-sitter tree-sitter-javascript tree-sitter-typescript
python scripts/tree_sitter_spike.py /path/to/repository --output tree-sitter-report.json
python -m unittest tests.test_tree_sitter_spike -v
```

The three parser distributions are loaded only by the experiment. The report
records installed versions, wheel-installed file bytes, license metadata exposed
by package metadata, per-language file counts, parse-error nodes, wall time,
and Python-tracked peak allocation. It explicitly does not call that allocation
native RSS, and it does not treat parse success as security-analysis accuracy.

## Acceptance gates before any product adoption

1. Run on the same frozen JS/TS corpus and retain exact repository SHAs.
2. Publish JS, TS and TSX file counts, parser-error counts, wall time, peak
   Python allocation, and installed distribution footprint.
3. Inspect the actual license files for the parser and each grammar wheel;
   metadata strings alone are not legal clearance.
4. Compare parse-tree behavior on malformed syntax and JSX/TSX fixtures.
5. Keep Tree-sitter out of the product dependency set until the evidence and
   human adoption decision are recorded.

## Current evidence

The existing crossflow experiment is Python-AST based; it is not a Tree-sitter
parser experiment and does not establish JS/TS grammar support. This PR supplies
the missing reproducible harness. **No parser corpus run is claimed in this PR**:
the GitHub-hosted environment has not executed the optional package installation
or the corpus measurement. The harness reports `unavailable` rather than
pretending that a parser was exercised.

## Decision

Experimental tooling only. No runtime dependency, no scanner integration, and
no multilingual capability claim.
