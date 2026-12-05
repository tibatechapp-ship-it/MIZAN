# Extracted production-code excerpt from Sentry's organization release endpoint.
# Upstream: https://github.com/getsentry/sentry
# Commit: 1546283d7bd84ece044a870c7dc9c220b684ae65
# File: src/sentry/releases/endpoints/organization_release_details.py, lines 404-414.
# License: FSL-1.1-Apache-2.0; see LICENSES/SENTRY-FSL-1.1-APACHE-2.0.md.
# Adaptation: imports, class context, and surrounding validation are omitted.
# The request values are used in validation/query-building and ORM operations;
# this analyzer does not model Django ORM query sinks. This fixture is parsed,
# never executed.

project_id = request.GET.get("project") or request.GET.get("project_id")
with_health = request.GET.get("health") == "1"
summary_stats_period = request.GET.get("summaryStatsPeriod") or "14d"
health_stats_period = request.GET.get("healthStatsPeriod") or (
    "24h" if with_health else ""
)
sort = request.GET.get("sort") or "date"
status_filter = request.GET.get("status", "open")
query = request.GET.get("query")

if summary_stats_period not in STATS_PERIODS:
    raise ParseError(detail=get_stats_period_detail("summaryStatsPeriod", STATS_PERIODS))
if health_stats_period and health_stats_period not in STATS_PERIODS:
    raise ParseError(detail=get_stats_period_detail("healthStatsPeriod", STATS_PERIODS))
