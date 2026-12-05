# Extracted production-code excerpt from Sentry's organization release endpoint.
# Upstream: https://github.com/getsentry/sentry
# Commit: 1546283d7bd84ece044a870c7dc9c220b684ae65
# File: src/sentry/releases/endpoints/organization_release_details.py, lines 404-411.
# License: FSL-1.1-Apache-2.0; see LICENSES/SENTRY-FSL-1.1-APACHE-2.0.md.
# Adaptation: imports, class context, and subsequent validation are omitted.
# Request values enter request handling and ORM query-building in the original
# endpoint. This analyzer does not model Django ORM sinks. The excerpt is
# parsed, never executed.

project_id = request.GET.get("project") or request.GET.get("project_id")
with_health = request.GET.get("health") == "1"
with_adoption_stages = request.GET.get("adoptionStages") == "1"
summary_stats_period = request.GET.get("summaryStatsPeriod") or "14d"
health_stats_period = request.GET.get("healthStatsPeriod") or (
    "24h" if with_health else ""
)
sort = request.GET.get("sort") or "date"
status_filter = request.GET.get("status", "open")
query = request.GET.get("query")
