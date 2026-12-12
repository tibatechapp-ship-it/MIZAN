# D9.2 — Licensed multi-repository corpus intake

## Purpose

The mizan.benchmark-corpus.v1 contract is the intake format for a lawful,
pinned, auditable corpus. It separates source provenance, license review,
sample integrity, and independent label adjudication. Validation does not
download, execute, or redistribute third-party files.

## Required provenance

Each source records its repository URL and identity, immutable 40-character
commit, timezone-aware retrieval timestamp, license identifier, redistribution
decision, and itemized license-review attestation. Every sample records a
safe repository-relative POSIX path, SHA-256, language, sample class, and
adjudication state.

A reviewed label must include a boolean expected outcome, reviewer, rationale,
review reference, and timestamp. A pending label must have expected=null.
Scanner output, scanner agreement, and model-generated labels are not
independent ground truth.

## Rights gate

- allowed plus approved license review permits eligible reviewed samples.
- reference_only preserves a lawful pointer but blocks redistribution and
  publication from this intake.
- prohibited blocks publication.
- not_reviewed and reference_only review states block publication.
- A sample with pending adjudication is retained in intake accounting but
  cannot enter the scored truth set.

The returned publication_eligible flag means only that the manifest's
declared fields pass this contract. It does not verify a remote repository,
the downloaded bytes, legal interpretation, or reviewer identity. Before
benchmark execution, independently retrieve the exact pinned file, recompute
SHA-256, verify the license against the repository and file, and preserve the
review evidence.

## Scope and limits

The contract does not itself create a corpus or supply real-world samples.
Do not commit source code unless redistribution is permitted. For reference-
only sources, store metadata and digests only where legally permitted. Never
include credentials, personal data, production secrets, or executable malware.

## Validation

validate_corpus_manifest(manifest) returns source/sample counts, reviewed-label
counts, publication-eligible counts, and explicit limitations. The D9 evaluator
remains responsible for exact case-to-rights-manifest binding, repeated-run
determinism, file accounting, and metric denominators.
