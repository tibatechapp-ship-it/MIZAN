# Real-world corpus

Status: **two pinned, licensed upstream samples from independent repositories; neither is included in synthetic precision/recall**.

## Sample 1: DSVPWA SQL injection excerpt

- Project: DSVPWA — deliberately vulnerable educational Python web application.
- Repository: https://github.com/sgabe/DSVPWA
- Immutable upstream commit: `2e2abd644c39ad0d82a6a02f0e9d944f7bc123a0`
- Source file: `dsvpwa/attacks.py`, lines 100–104.
- License: MIT; upstream notice is included in `LICENSES/DSVPWA-MIT.txt`.
- Assessment: `out_of_scope`, not scored. The source is `handler.params`, a request wrapper not currently modelled by MIZAN; the SQL `execute` sink is recognized. This is a documented source-coverage gap, not a pass or hidden false negative.

## Sample 2: Flask tutorial parameterized SQL

- Project: Flask (Pallets), maintained production framework repository.
- Repository: https://github.com/pallets/flask
- Immutable upstream commit: `49943b5a94413a530761350f04e896f76e8d620e`
- Source file: `examples/tutorial/flaskr/auth.py`, lines 88–94.
- Git blob SHA: `34c03a204f03fdfb339640b788044174e7487eb7`.
- License: BSD-3-Clause; upstream notice is included in `LICENSES/FLASK-BSD-3-CLAUSE.txt`.
- Assessment: expected no attack-path candidate. The request-derived username is supplied separately as a bound SQL parameter; the query text itself is a fixed string containing a placeholder. The fixture omits the surrounding route branch so the measured excerpt remains within the analyzer's supported straight-line scope.
- This is a safe negative example, kept outside the synthetic confusion matrix. The next CI report must confirm the analyzer's observed result before treating the expectation as empirically verified.

## Integrity and interpretation

The runner records each local fixture SHA-256, pinned upstream commit, source path, Git blob identity, upstream file SHA-256, license, and assessment separately from synthetic metrics. Fixtures are parsed, never executed. A source/sink pattern, even when reported, is only a static candidate; it does not prove runtime reachability or exploitability. Unsupported and out-of-scope samples remain visible and are not silently counted as negatives.
