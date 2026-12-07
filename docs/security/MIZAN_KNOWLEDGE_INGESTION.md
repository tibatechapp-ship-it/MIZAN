# MIZAN Knowledge Ingestion

MIZAN Knowledge Ingestion is a local, read-only intake layer for external
security knowledge. It complements `mizan.security_corpus`: the auditor
identifies candidate structures; the ingestion manifest fingerprints records,
deduplicates identical records across sources, and retains source provenance.

## Rights gate

The versioned source register is
`data/security_knowledge_sources.json`. It records the supplied eight
Hugging Face sources, their declared license evidence, access state, intended
knowledge tracks, and conservative ingestion decision.

**No listed source is currently marked `approved_for_mizan`.** In particular,
non-commercial/share-alike and proprietary sources remain metadata-only.
Conflicting license statements, gated data, and mixed upstream licenses require
written clarification or per-record rights review. A permissive dataset-card
label is not proof that embedded third-party content is covered.

The integrated CLI command is:

    mizan knowledge-ingest records.jsonl \\
      --source-id darkknight25-forensic-toolkit-dataset \\
      --registry data/security_knowledge_sources.json \\
      --rights-approved --output /tmp/mizan-knowledge-manifest.json

The command does not grant rights. It will still refuse unless the selected
registry entry has already been reviewed and explicitly marked
`approved_for_mizan`.

The ingestion API requires both:
- `rights_approved=True` from an explicit operator decision; and
- the registry entry's `rights_status` to be exactly `approved_for_mizan`.

The code does not change registry rights status, infer consent, fetch gated
content, or bypass authentication. Metadata review is not content ingestion.

## Formats and bounded processing

The manifest reader currently supports:
- JSON arrays or single JSON documents, bounded as a complete document by
  `max_record_bytes` before parsing;
- JSONL, one record per non-empty line, read with a strict
  `max_record_bytes + 1` byte ceiling before decoding.

Parquet content ingestion is deliberately disabled. PyArrow's row/batch API
may decompress and materialize a large column chunk before a decoded-record
size check can run. A file-size limit alone is not a reliable decompressed
memory limit. Parquet may be converted only in a separate process with
enforceable memory, CPU, and wall-clock limits; its output can then be passed
through the bounded JSONL path. Do not enable in-process Parquet decoding
until a bounded decoder and adversarial tests exist. All supported inputs are
read as data; no scripts, notebooks, YAML constructors, prompts, or embedded
commands are executed.

The source registry is also read with a 1 MiB pre-parse ceiling and must be a regular, non-symlink file. The ingestion API applies maximum file, record-size, and record-count limits.
For JSON, the complete document (including an array container) must fit within
`max_record_bytes`; this is intentionally stricter than checking array items
after parsing because parsing first would allocate the full document. For
JSONL, oversized lines are rejected immediately and are not drained. The
corpus auditor remains a separate JSON/JSONL structural scanner.
The corpus auditor additionally exposes all `AuditLimits` controls through
its CLI. Use conservative limits first and record any deliberate increase.

## Deduplication and provenance

Each normalized record receives a deterministic SHA-256 fingerprint over
canonical JSON. The manifest stores no raw record text. Identical records are
collapsed by fingerprint while `merge_record_indexes` preserves every
distinct source observation, including source ID, source path, record index,
declared license evidence, and rights status.

File SHA-256, filename, size, and format are recorded separately. The
fingerprint is an identity aid, not a claim that two records are semantically
equivalent. Near-duplicate detection is deliberately not enabled because it
could merge distinct security cases.

## Knowledge tracks

The source registry separates vulnerability intelligence, detection
intelligence, threat intelligence, DFIR knowledge, security reasoning, and
offensive research. Track labels are routing metadata only; they do not
validate technical accuracy or authorize rule promotion.

No content is added to the production Rule Registry. Candidate rules still
require source verification, attribution, human review, positive and negative
fixtures, regression tests, and a versioned golden corpus. Static knowledge
does not prove runtime reachability, exploitability, or severity.

## Current source state

The registry contains metadata only. No Hugging Face dataset has been
downloaded, no gated content has been accessed, and no record-level corpus
audit has been performed in this change. Counts and sizes in the registry
are publisher-page claims, not locally measured results.
