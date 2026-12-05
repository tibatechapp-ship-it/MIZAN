# Real-world corpus

Status: **one pinned, MIT-licensed upstream excerpt admitted for gap observation;
not included in synthetic precision/recall**.

## Sample: DSVPWA SQL injection excerpt

- Project: DSVPWA — deliberately vulnerable educational Python web application.
- Repository: https://github.com/sgabe/DSVPWA
- Immutable upstream commit: `2e2abd644c39ad0d82a6a02f0e9d944f7bc123a0`
- Source file: `dsvpwa/attacks.py`, lines 100–104.
- License: MIT; the upstream `LICENSE` text is included in
  `LICENSES/DSVPWA-MIT.txt`.
- The local fixture is an attributed excerpt with imports and unrelated
  response-rendering code omitted. It is not executed.
- Expected assessment: `out_of_scope`, not a positive/negative scored case.
  The source is `handler.params`, a request wrapper not currently modelled
  by MIZAN's Python source recognizer. The sink `cursor.execute` is modelled.
  This is a documented coverage gap, not a pass or a false negative hidden
  from the metric.

The runner records the local excerpt SHA-256, upstream immutable commit, file
path, Git blob identity, upstream file SHA-256, license, and assessment separately from synthetic
metrics. Before expanding this set, independently verify the upstream
provenance and review the expected classification.
