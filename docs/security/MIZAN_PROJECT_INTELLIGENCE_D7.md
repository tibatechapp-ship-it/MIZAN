# D7 — Continuous Project Intelligence v1

Compare two immutable MIZAN intelligence graph snapshots using source SHA-256
digests and finding identifiers. The delta reports added, removed, and changed
files plus added/removed finding IDs. If either snapshot is partial, the delta
is partial. Removed findings are not described as proof of risk absence:
changes may reflect coverage, parser, rule, or configuration differences.

The caller supplies both immutable `SnapshotProvenance` records: engine revision,
SHA-256 ruleset digest, and SHA-256 scan-configuration digest. Missing provenance
keeps the delta `partial`; one-sided provenance is rejected. These values are
included in each snapshot digest so engine/rule/config changes cannot be mistaken
for source-only changes.
