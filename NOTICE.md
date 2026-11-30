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

## MITRE ATT&CK® — wave 7-J-2 (2026-11-29)

- Source: https://github.com/mitre-attack/attack-stix-data — PINNED to
  tag `v20.1`, file
  https://github.com/mitre-attack/attack-stix-data/blob/v20.1/enterprise-attack/enterprise-attack-20.1.json
  (55,277,605 bytes, 26,699 STIX objects, SHA-256
  `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`,
  measured live twice).
- What was consumed: technique metadata for the 8 techniques referenced
  by the categorical mapping layer (`src/mizan/attack_ref.py` — id,
  name, tactics, URL) and a display-only mapping of MIZAN security
  rules to those techniques
  (`docs/MEASUREMENT.md` §13, note
  `docs/security/notes/2026-11-29_7j2_attack_ref.md`, reproduction:
  `scripts/measure_7j2_attack_snapshot.py`). The upstream bundle is NOT
  vendored; only the 8 technique records are embedded in the module.
- License reproduced per the license's own condition ("you reproduce
  MITRE's copyright designation and this license in any such copy"):

  > The MITRE Corporation (MITRE) hereby grants you a non-exclusive,
  > royalty-free license to use ATT&CK® for research, development, and
  > commercial purposes. Any copy you make for such purposes is
  > authorized provided that you reproduce MITRE's copyright designation
  > and this license in any such copy.
  >
  > "© 2026 The MITRE Corporation. This work is reproduced and
  > distributed with the permission of The MITRE Corporation."

  MITRE's disclaimers (AS-IS basis, no warranty, ATT&CK does not
  enumerate all possibilities) apply to this embedded metadata.

## MITRE D3FEND™ — wave 7-J-3 (2026-11-29)

- Source: https://d3fend.mitre.org — PINNED to release **1.6.0**:
  ontology graph
  https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.json
  (4,833,645 bytes, 7,688 objects, SHA-256
  `e1546d432c6aa64d45b62dd9e9484b0774ae84de7ff3605ff9dd4e20278957bf`)
  and the official inferred-mapping artifact
  https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.json
  (60,304,720 bytes, 16,249 SPARQL bindings, SHA-256
  `098e48e2c6de532ac37be6ecdd532da6bb78e85906927c2bcc78b53c45cfe04f`),
  both measured live twice on 2026-11-29.
- What was consumed: the official D3FEND↔ATT&CK countermeasure
  relationships for the 8 techniques referenced by the 7-J-2 mapping
  layer (`src/mizan/d3fend_ref.py` — 68 display records with official
  D3-ids; note `docs/security/notes/2026-11-29_7j3_d3fend_ref.md`;
  reproduction `scripts/measure_7j3_d3fend_snapshot.py`). The upstream
  artifacts are NOT vendored.
- License: MITRE D3FEND Terms of Use — non-exclusive royalty-free for
  research/development/commercial purposes with attribution (same
  style as ATT&CK, measured on d3fend.mitre.org 2026-11-29); the
  ontology repository code is MIT (github.com/d3fend/d3fend-ontology);
  the release page states: "Copyright © 2025 The MITRE Corporation —
  Approved for Public Release; Distribution Unlimited #20-2338 and
  #23-1207". MITRE's disclaimers (AS-IS basis; D3FEND does not
  enumerate all possibilities) apply to this embedded metadata.

## MITRE ATLAS (wave 7-J-4, measured 2026-11-30)

- Source: https://atlas.mitre.org — data repository mitre-atlas/atlas-data,
  PINNED to release **v2026.11** (published 2026-11-27): the official
  STIX bundle
  https://github.com/mitre-atlas/atlas-data/releases/download/v2026.11/stix-atlas.json
  (1,732,828 bytes, 2,030 STIX objects, SHA-256
  `ca6374bf2872b9869239bb6d0b75090d0cdd5e76dfb11338cab12523d86af3e4`),
  measured live twice on 2026-11-30.
- License gate measured BEFORE ingestion (the wave's recorded acceptance
  criterion): the LICENSE files of the four ATLAS component repositories —
  atlas-data, atlas-navigator-data, atlas-website, ai-risk-database —
  each state Apache-2.0 verbatim ("Licensed under the Apache License,
  Version 2.0"; "Copyright 2021-2026 MITRE"), turning the earlier
  website-footer-only yellow verdict into green-with-attribution.
- What was consumed: technique and mitigation metadata for THREE official
  ATLAS techniques (AML.T0010.003, AML.T0011.000, AML.T0012) and the 13
  official mitigations resolved from the bundle's own `mitigates`
  relationships, embedded as display reference records in
  `src/mizan/atlas_ref.py` (note
  `docs/security/notes/2026-11-30_7j4_atlas_ref.md`; reproduction
  `scripts/measure_7j4_atlas_snapshot.py`). The upstream bundle is NOT
  vendored.
- ATT&CK® content inside ATLAS artifacts remains governed by the ATT&CK
  Terms of Use with attribution (see the MITRE ATT&CK section above).
- The Apache-2.0 license text requirement (license reproduction) is
  satisfied by this NOTICE.md section plus the license text at
  http://www.apache.org/licenses/LICENSE-2.0; MITRE's disclaimers (AS-IS
  basis) apply to this embedded metadata.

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
