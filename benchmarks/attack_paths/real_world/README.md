# Real-world corpus intake

Status: **intake scaffold only; zero samples admitted**.

Do not add an upstream sample to the scored real-world corpus until every
required provenance field in `CASE_TEMPLATE.json` is completed and reviewed.
Pin the upstream repository to an immutable commit. Verify the repository
license and the exact file path at that commit; a repository-level license
does not automatically settle the licensing of copied third-party files.

Keep upstream source text and extracted fixture text byte-identifiable with
SHA-256. Preserve copyright/license notices and attribution. Record any
normalization or adaptation explicitly; adapted snippets must not be described
as verbatim upstream samples.

The expected label must be reviewed independently from the fixture author.
Record unsupported and out-of-scope behavior honestly. Never tune expected
labels to match current analyzer output.

The real-world set must be reported separately from synthetic results until
the admission review is complete. Empty means no evidence admitted, not zero
vulnerabilities in upstream projects.
