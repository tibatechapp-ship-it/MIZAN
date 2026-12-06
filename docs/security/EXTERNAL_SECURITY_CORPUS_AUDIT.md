# External security corpus audit

MIZAN may evaluate external cybersecurity knowledge collections as research
inputs. The audit utility in src/mizan/security_corpus.py is deliberately
separate from production scanners and the canonical Rule Catalog.

## Run

    python -m mizan.security_corpus --root /path/to/export --output /tmp/security-corpus-audit.json

The tool reads JSON and JSONL only. It does not execute scripts, shell commands,
YAML constructors, notebooks, samples, or embedded code. It does not add rules
to MIZAN and does not include raw record contents in its output.

Default bounds are 512 MiB per file, 64 MiB for a single JSON document, 2 GiB
total, 10,000 files, 250,000 records per file, and 8 MiB per JSONL line. Any
limit or parse failure is recorded as partial rather than treated as a clean
audit. Raise limits explicitly only after reviewing the source.

## Candidate types

The report indexes possible YARA, Sigma, Semgrep, Snort/Suricata, and KQL
artifacts, plus CVE and MITRE ATT&CK references. These are candidate artifacts,
not validated MIZAN rules. Each candidate must be manually reviewed, mapped
to a stable rule identity, tested with positive and negative fixtures, and
measured in a versioned golden corpus before production use.

## Provenance and rights

The report records file paths, sizes, SHA-256 digests, record digests, and
candidate field paths. A repository-level LICENSE file is recorded as evidence
only; it is not assumed to license every embedded third-party work. Keep source
attribution and per-file provenance alongside every promoted artifact. Owner
authorization does not remove the need to identify embedded upstream content,
source-specific attribution, or incompatible license terms.

## Non-goals

- No network download or authenticated Hugging Face session.
- No model fine-tuning or prompt execution.
- No automatic rule promotion, severity assignment, CWE mapping, or remediation.
- No runtime reachability or exploitability claims.
