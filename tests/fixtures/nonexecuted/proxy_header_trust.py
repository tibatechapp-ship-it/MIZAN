"""Wave 7.4-completion fixture: untrusted proxy routing headers (NEVER
executed).

Read-only corpus entry: the analyzer PARSES this file, it must never
RUN. The __main__ guard below raises SystemExit by construction — any
test that imports or executes this module fails loudly, proving the
non-execution invariant.

Positive sites (the untrusted-proxy-header-trust rule, wave 7.4
completion): X-Original-URL / X-Rewrite-URL are spoofable proxy
routing headers — access-control decisions built on them are the
documented bypass shape (PortSwigger/OWASP methodology).

Documented negatives (must stay silent, measured in
tests/test_nonexecuted_fixtures.py):
  - X-Forwarded-For: the broader family is the recorded taint-gap —
    legitimate proxy deployments read it (measured, ROADMAP 7.4)
  - the bare mention: a name in a list literal is not a header READ
  - Host: the trusted router's canonical input, the documented fix
"""
import os


def legacy_route(request):
    return request.headers.get("X-Original-URL")  # site 1


def rewrite_route(request):
    return request.META["HTTP_X_REWRITE_URL"]  # site 2


def forwarded_family(request):
    return request.headers.get("X-Forwarded-For")  # negative: taint-gap


CDN_DOC_HEADERS = ["X-Original-URL", "X-Rewrite-URL"]  # negative: mention


def canonical_input(request):
    return request.headers.get("Host")  # negative: trusted input


def env_other(request_id):
    return os.environ.get("HTTP_X_FORWARDED_FOR", request_id)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "non-executed fixture: this corpus is parsed by the analyzer, "
        "never run (wave 7-B doctrine)")
