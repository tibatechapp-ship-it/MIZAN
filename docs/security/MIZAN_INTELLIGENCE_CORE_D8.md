# MIZAN Intelligence Core — D8 Continuous Project Intelligence v1

## Scope

D8 introduces deterministic, timestamp-free project snapshots and comparisons over the unified intelligence graph.

Snapshots retain:
- source file SHA-256 digests;
- graph nodes, relationships, and diagnostics;
- graph and snapshot digests;
- scan completeness and explicit static-analysis limits;
- optional immutable engine revision.

Comparisons report added, removed, and changed source files, nodes, edges, and finding nodes.

## Interpretation

A changed graph is a change signal, not automatically a newly introduced vulnerability. A removed finding may reflect a code change, parser/rule change, unsupported coverage, or changed configuration. Compare engine revision and diagnostics before interpreting trend lines.

Partial snapshots remain partial. Missing data is not treated as a clean scan. Snapshot generation performs no execution and does not infer runtime reachability or exploitability.

## Current boundary

This first slice provides deterministic programmatic snapshot and diff APIs. Scheduled repository monitoring, persistence, retention, and dashboard presentation are not included in this PR.
