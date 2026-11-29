# Third-Party Notices

This repository consumes third-party data and vendored specifications.
This file is the attribution register: every external data source used by
a measured wave is listed here with its license, the wave that consumed
it, and what was (and was not) ingested. Vendored schema files carry
their own notice next to the files.

## ARVO-Meta — wave 7-K (2026-11-29)

- Source: https://github.com/n132/ARVO-Meta (branch `main`, measured
  2026-11-29) — the official metadata for the ARVO dataset
  ("ARVO: Atlas of Reproducible Vulnerabilities for Open-Source
  Software", IEEE EuroS&P 2026, DOI 10.1109/EuroSP68448.2026.00060).
- License: **BSD-2-Clause** (the repository's LICENSE file, measured
  live; the ARVO generator github.com/n132/ARVO and the official HF
  dataset n132n132/ARVO carry the same license).
- What was consumed: the metadata JSON files under `archive_data/meta/`
  (~26.6 MB across 4,993 entries) were downloaded read-only into a
  temporary cache, parsed for advisory identifiers, and used as a
  cross-validation corpus for the `intel-verify` gate
  (`docs/MEASUREMENT.md` §12, measurement note
  `docs/security/notes/2026-11-29_7k_arvo_crossval.md`, reproduction:
  `scripts/measure_7k_arvo_crossval.py`).
- What was NOT consumed: no Docker image, no proof-of-concept input,
  no patch content, and no code from the corpus was executed — the wave
  is data-only (read-only doctrine; execution count: zero).
- Copyright notice reproduced from the BSD-2-Clause license text:
  Copyright (c) individual ARVO authors — see the upstream LICENSE at
  https://github.com/n132/ARVO-Meta/blob/main/LICENSE for the complete
  terms; redistribution of the corpus itself is governed by those terms,
  not by this repository's license.

## Other measured upstream sources (no content ingested)

- CISA KEV — CC0 1.0 (LICENSE fetched live 2026-11-29): consumed live at
  scan time by the KEV check since wave 7-A; no copy is committed.
- GitHub Advisory Database — CC-BY-4.0 (terms effective 2026-08-27):
  consulted live by `intel-verify`; attribution
  https://github.com/advisories; no copy is committed.
- OSV.dev — per-source licenses inside the aggregator (e.g. PyPA
  CC-BY-4.0, Rust CC0): consulted live; no copy is committed.
- MITRE ATT&CK / D3FEND — royalty-free for research/development/commercial
  use with attribution (official ToU pages, measured 2026-11-29):
  referenced by the research plan; no content ingested yet.
- CycloneDX specification schemas (bom-1.5 + companions): vendored
  unmodified under `docs/schemas/vendor/cyclonedx/` — see the NOTICE.md
  in that directory for checksums and license.
