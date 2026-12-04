"""SARIF 2.1.0 output for MIZAN scan results."""

import json

from mizan._version import __version__ as TOOL_VERSION  # single source of truth
from mizan.vulnerabilities import severity_of

SARIF_VERSION = "2.1.0"
TOOL_NAME = "MIZAN Security"

_SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "UNKNOWN": "warning",
}


def build_sarif(scan_result):
    """Convert scan_repository() output to a SARIF 2.1.0 JSON string."""
    rules = {}
    results = []

    for finding in scan_result["findings"]:
        dep = finding["dependency"]
        vuln = finding["vuln"]
        vuln_id = vuln.get("id", "UNKNOWN")
        summary = vuln.get("summary") or vuln.get("details") or vuln_id
        rule_id = f"MIZAN-{dep['ecosystem']}-{vuln_id}"

        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": str(summary)[:200]},
                "helpUri": f"https://osv.dev/vulnerability/{vuln_id}",
                "properties": {
                    "ecosystem": dep["ecosystem"],
                },
            }

        results.append({
            "ruleId": rule_id,
            "level": _SEVERITY_TO_LEVEL.get(severity_of(vuln), "warning"),
            "message": {
                "text": (
                    f"{dep['name']} {dep['version']} is affected by "
                    f"{vuln_id}: {summary}"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": dep.get("manifest", "unknown")},
                }
            }],
            "properties": {
                "package": dep["name"],
                "version": dep["version"],
                "ecosystem": dep["ecosystem"],
                "vuln_id": vuln_id,
                "aliases": vuln.get("aliases", []),
                # Wave 7-A (items 7.1/7.2/7.6): version provenance and the
                # unified advisory travel with every SARIF result — no
                # score without its recorded source.
                "version_source": dep.get("version_source"),
                "advisory_source": "OSV",
                "advisory_url": f"https://osv.dev/vulnerability/{vuln_id}",
                "fixed_versions": (finding.get("advisory") or {}).get(
                    "fixed_versions", []),
                "kev_status": (finding.get("advisory") or {}).get(
                    "kev_status", "unknown"),
                "confidence": (finding.get("advisory") or {}).get(
                    "confidence", "unknown"),
                "intel_updated_at": (finding.get("advisory") or {}).get(
                    "intel_updated_at"),
            },
        })

    # P0 truthfulness (2026-11-30): the SARIF document alone must never
    # read as a clean scan when the scan was INCOMPLETE. The run carries
    # its state explicitly in run-level properties (schema-valid SARIF
    # PropertyBag); a consumer that only counts results still sees the
    # real verification story in the same document.
    if "incomplete_sources" in scan_result:
        incomplete_sources = list(scan_result.get("incomplete_sources") or [])
    else:
        # Compatibility for callers constructing legacy scan-result dicts.
        incomplete_sources = []
        if scan_result.get("osv_errors"):
            incomplete_sources.append("osv")
        if scan_result.get("osv_unchecked"):
            incomplete_sources.append("osv-offline")
        if scan_result.get("unresolved_dependencies"):
            incomplete_sources.append("deps-unresolved")
        if scan_result.get("truncated"):
            incomplete_sources.append("file-limit-truncated")
        if scan_result.get("traversal_errors"):
            incomplete_sources.append("filesystem-traversal-errors")
    scan_state = scan_result.get(
        "scan_state", "incomplete" if incomplete_sources else "completed"
    )
    run_properties = {
        "scan_state": scan_state,
        "complete": scan_state == "completed",
        "incomplete_sources": incomplete_sources,
        "osv_error_count": len(scan_result.get("osv_errors") or []),
        "osv_unchecked_count": len(scan_result.get("osv_unchecked") or []),
        "unresolved_dependency_count": len(
            scan_result.get("unresolved_dependencies") or []),
        "files_truncated": bool(scan_result.get("truncated")),
        "filesystem_traversal_error_count": len(
            scan_result.get("traversal_errors") or []),
    }

    execution_successful = scan_state == "completed"
    invocation = {"executionSuccessful": execution_successful}
    if not execution_successful:
        reason = ", ".join(incomplete_sources) or scan_state
        invocation["toolExecutionNotifications"] = [{
            "level": "warning",
            "message": {
                "text": f"MIZAN scan incomplete: {reason}",
            },
        }]

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/tibatechapp-ship-it/MIZAN",
                    "rules": list(rules.values()),
                }
            },
            "properties": run_properties,
            "invocations": [invocation],
            "results": results,
        }],
    }
    return json.dumps(document, indent=2)
