# D7 — Continuous Project Intelligence v1

Compare two immutable MIZAN intelligence graph snapshots using source SHA-256
digests and finding identifiers. The delta reports added, removed, and changed
files plus added/removed finding IDs. If either snapshot is partial, the delta
is partial. Removed findings are not described as proof of risk absence:
changes may reflect coverage, parser, rule, or configuration differences.

The caller must pin and retain both engine revisions, rule versions, and scan
configuration alongside the snapshots for meaningful longitudinal comparison.
