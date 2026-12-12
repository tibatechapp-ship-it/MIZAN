# MIZAN Intelligence Core — D3 Project Intelligence v1

## Scope

D3 adds an evidence-backed Python project surface inventory to the unified graph:

- API route declarations and literal route paths/methods.
- Explicit authorization-related decorators, linked to the exact handler declaration (not merely a repeated function name).
- Database operation candidates for selected database/session/cursor receivers.
- Outbound HTTP client call candidates.
- Request-data and local-process input boundaries, including `sys.argv`.
- Source digests and parse/coverage diagnostics.

## Interpretation rules

A missing authorization decorator is reported as `not_detected`, not as proof that an endpoint is public or unprotected. A route decorator is not proof that a route is registered or reachable. A database/network call is a syntactic candidate, not proof of successful execution or data exfiltration.

## Coverage limits

This slice parses Python AST only. It does not evaluate dynamic decorators, framework routers, dependency injection, middleware, inherited authorization, configuration-driven routes, or runtime service topology. Database and HTTP client recognition is intentionally narrow and may miss wrappers or aliases. Unsupported languages and syntax errors remain visible coverage gaps.

## Validation

Run project-intelligence contract tests and the full CI/security matrix on the final PR head. D3 is a static inventory, not a runtime architecture map.
