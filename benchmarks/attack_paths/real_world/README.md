# Real-world corpus

Status: **six pinned, licensed samples from six independent repositories: one positive vulnerable training example, two safe parameterized-query examples, and three explicit scope-boundary observations. This observational set is not included in synthetic precision/recall.**

## Sample 1: DSVPWA SQL injection excerpt — scope gap

- Project: DSVPWA — deliberately vulnerable educational Python web application.
- Repository: https://github.com/sgabe/DSVPWA
- Immutable upstream commit: `2e2abd644c39ad0d82a6a02f0e9d944f7bc123a0`
- Source file: `dsvpwa/attacks.py`, lines 100–104.
- License: MIT; upstream notice is included in `LICENSES/DSVPWA-MIT.txt`.
- Assessment: `out_of_scope`, not scored. The source is `handler.params`, a request wrapper not currently modelled by MIZAN; the SQL `execute` sink is recognized. This is a documented source-coverage gap, not a pass or hidden false negative.

## Sample 2: Flask tutorial parameterized SQL — safe example

- Project: Flask (Pallets), maintained production framework repository.
- Repository: https://github.com/pallets/flask
- Immutable upstream commit: `49943b5a94413a530761350f04e896f76e8d620e`
- Source file: `examples/tutorial/flaskr/auth.py`, lines 88–94.
- Git blob SHA: `34c03a204f03fdfb339640b788044174e7487eb7`.
- License: BSD-3-Clause; upstream notice is included in `LICENSES/FLASK-BSD-3-CLAUSE.txt`.
- Assessment: expected no attack-path candidate. The request-derived username is supplied separately as a bound SQL parameter; the query text itself is a fixed string containing a placeholder. The fixture omits the surrounding route branch so the measured excerpt remains within the analyzer's supported straight-line scope.

## Sample 3: Sentry production endpoint — ORM scope boundary

- Project: Sentry, production error-monitoring platform repository.
- Repository: https://github.com/getsentry/sentry
- Immutable upstream commit: `1546283d7bd84ece044a870c7dc9c220b684ae65`
- Source file: `src/sentry/releases/endpoints/organization_release_details.py`, lines 404–411.
- Git blob SHA: `955a88975a4f4658f4976937764572bf535d1919`.
- License: FSL-1.1-Apache-2.0; the pinned upstream `LICENSE.md` notice is included in `LICENSES/SENTRY-FSL-1.1-APACHE-2.0.md`.
- Assessment: `out_of_scope`, not scored. The excerpt reads request query parameters used by the endpoint's validation and ORM query construction. MIZAN's current attack-path analyzer does not model Django ORM query sinks. A no-candidate result is a scope-boundary observation, not proof that the whole endpoint is safe.

## Sample 4: GHAS-Pack vulnerable Flask SQL injection — positive observation

- Project: GHAS-Pack, security training/examples repository.
- Repository: https://github.com/VeVarunSharma/ghas-pack
- Immutable upstream commit: `055af2b2a888357a60a4385cfb5213b866f79ba6`
- Source file: `examples/vulnerable/python/sql_injection.py`, lines 47 and 51–52.
- Git blob SHA: `2b37224eaac9be50c2285617706a3832888adf07`.
- License: MIT; upstream notice is included in `LICENSES/GHAS-PACK-MIT.txt`.
- Assessment: expected candidate. The excerpt reads `request.args`, interpolates it into an f-string SQL query, and passes that query variable to `cursor.execute`. It is deliberately vulnerable training code, not production code or evidence of prevalence in deployed systems.

## Sample 5: Freesound Explorer Flask backend — ORM scope boundary

- Project: Freesound Explorer, a Flask web application described by its upstream README as a web interface for exploring Freesound, with account/session handling in its Python backend.
- Repository: https://github.com/ffont/freesound-explorer
- Immutable upstream commit: `14c4111da48751085a36eafeed7a99b73aa901f2`.
- Source file: `backend/routes/main.py`, lines 177–186.
- Git blob SHA: `63eaf62f6f1d1e099da0d2de41bc2ef161d498bc`.
- License: MIT; the pinned upstream notice is included in `LICENSES/FREESOUND-EXPLORER-MIT.txt`.
- Assessment: `out_of_scope`, not scored. The Flask route reads `sid` from `request.args`, passes it through an application UUID-validation helper, then uses `Session.query.filter_by(...)`. The current analyzer does not model SQLAlchemy ORM query operations. The fixture does not assume the helper is a sanitizer or that the overall route is safe; this is another ORM scope-boundary observation.


## Sample 6: Simple Chat API parameterized request SQL — safe example

- Project: Simple Chat API, a small Flask chat API codebase (the source describes itself as a chat API; deployment in production is not independently established by this corpus).
- Repository: https://github.com/tusharsadhwani/chat_api
- Immutable upstream commit: `e281a3ed32465fc5b78c75525254510badddbf63`.
- Source file: `app.py`, lines 80–89.
- Git blob SHA: `7f81bef1044b028c596d126a15049dfb5171557b`.
- License: MIT; the upstream notice is included in `LICENSES/CHAT-API-MIT.txt`.
- Assessment: expected no attack-path candidate. The route reads a verification token from `request.args`, while the SQL query text remains fixed with a `?` placeholder and the token is passed separately as the parameter tuple. This is a safe binding observation for this excerpt only, not a claim that the entire application is secure or production-deployed.

## Integrity and interpretation

The runner records each local fixture SHA-256, pinned upstream commit, source path, line range, Git blob identity, upstream file SHA-256 when available, license, and assessment separately from synthetic metrics. Fixtures are parsed, never executed. Expected observations declared for real-world cases are checked by CI and reported, but out-of-scope cases are not included in precision/recall. A source/sink pattern, even when reported, is only a static candidate; it does not prove runtime reachability or exploitability.

The classifications are corpus annotations based on the cited source excerpts and the analyzer's documented scope. They are not independent external reviewer sign-off. Out-of-scope examples remain visible and are not silently counted as negatives.
