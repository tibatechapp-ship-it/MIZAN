# MIZAN Security Knowledge Corpus Audit

MIZAN may evaluate external cybersecurity knowledge collections as research
inputs. This utility performs a bounded, read-only audit and keeps all output
outside the production Rule Catalog. Its purpose is to identify **MIZAN Rule
Candidates** and **MIZAN Detection Patterns** for later evidence-led review;
it does not certify or promote them.

## Run

    python -m mizan.security_corpus --root /path/to/export --output /tmp/mizan-security-knowledge-audit.json

The utility reads JSON and JSONL only. It does not execute scripts, shell
commands, YAML constructors, notebooks, samples, or embedded code. It does not
add rules to MIZAN and does not include raw record contents in its output.

Default bounds are 512 MiB per file, 64 MiB for a single JSON document, 2 GiB
total, 10,000 files, 250,000 records per file, and 8 MiB per JSONL line. Any
limit or parse failure is recorded as partial rather than treated as a clean
audit. Raise limits explicitly only after reviewing the source.

## MIZAN terminology

| MIZAN product term | Meaning |
| --- | --- |
| MIZAN Security Knowledge Corpus | External knowledge inputs under provenance and rights review |
| MIZAN Rule Candidates | Unapproved candidate detections or security rules |
| MIZAN Vulnerability Cases | Vulnerability examples retained as test/research cases |
| MIZAN Attack Patterns | Descriptive attack-technique knowledge |
| MIZAN Detection Patterns | YARA, Sigma, Semgrep, Snort/Suricata, and KQL-shaped content |
| MIZAN Security Intelligence | Curated, attributed security research |
| MIZAN AI Security Rules | AI/LLM security candidates after validation |
| MIZAN Cloud Security Rules | Cloud-security candidates after validation |
| MIZAN Web Security Rules | Web-security candidates after validation |
| MIZAN Mobile Security Rules | Mobile-security candidates after validation |
| MIZAN Supply Chain Rules | Dependency and supply-chain candidates after validation |
| MIZAN Compliance Controls | Mapped control references, not automatic compliance claims |

These are MIZAN-facing labels. Original dataset names, upstream authors,
source paths, record identifiers, license notices, and third-party references
such as CVE, CWE, and MITRE ATT&CK must remain preserved as provenance. Product
renaming must never erase attribution or imply that MIZAN authored upstream
material.

## Candidate types and validation

The report indexes possible YARA, Sigma, Semgrep, Snort/Suricata, and KQL
artifacts, plus CVE and MITRE ATT&CK references. These are **MIZAN Rule
Candidates**, not validated MIZAN rules. Each candidate must be manually
reviewed, mapped to a stable rule identity, tested with positive and negative
fixtures, and measured in a versioned golden corpus before production use.
Severity, confidence, reachability, exploitability, and remediation remain
unassessed until supported by separate evidence.

## Gated-source fallback: public-surface reverse engineering

If a source requires account approval and its records are unavailable, MIZAN
may analyze only its accessible public surface: repository metadata, visible
file inventory, declared formats, directory taxonomy, published documentation,
license notices, and public upstream references. This can guide a compatible
parser, taxonomy mapping, and bounded ingestion plan.

This fallback **does not** recover or infer hidden records, bypass authentication,
circumvent terms, or establish that unseen files contain particular rules.
Reports must label this work as metadata-only and keep record counts, hashes,
candidate counts, and content findings as unverified until the actual files
are lawfully obtained and audited. No gated content is considered ingested.

## Provenance and rights

The report records file paths, sizes, SHA-256 digests, record digests, and
candidate field paths. A repository-level LICENSE file is recorded as evidence
only; it is not assumed to license every embedded third-party work. Keep source
attribution and per-file provenance alongside every promoted artifact. Owner
authorization does not remove the need to identify embedded upstream content,
source-specific attribution, or incompatible license terms.

## Non-goals

- No network download or authenticated Hugging Face session.
- No authentication bypass or reconstruction of inaccessible records.
- No model fine-tuning or prompt execution.
- No automatic rule promotion, severity assignment, CWE mapping, or remediation.
- No runtime reachability or exploitability claims.
