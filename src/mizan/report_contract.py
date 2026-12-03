"""Fail-closed validation for scan reports consumed by the GitHub Action."""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any


class ReportContractError(ValueError):
    """A scan report is missing, malformed, or does not prove complete coverage."""


def validate_sarif_report(report: Any) -> int:
    if not isinstance(report, Mapping) or report.get("version") != "2.1.0":
        raise ReportContractError("SARIF report must be a SARIF 2.1.0 object")
    runs = report.get("runs")
    if not isinstance(runs, list) or not runs or not isinstance(runs[0], Mapping):
        raise ReportContractError("SARIF report must contain at least one run")
    run = runs[0]
    properties = run.get("properties")
    if not isinstance(properties, Mapping):
        raise ReportContractError("SARIF run is missing completion properties")
    sources = properties.get("incomplete_sources")
    if not isinstance(sources, list):
        raise ReportContractError("SARIF run is missing incomplete_sources")
    if sources or properties.get("scan_state") != "completed":
        raise ReportContractError(
            "SARIF report does not prove complete coverage: "
            + ", ".join(str(item) for item in sources or ["scan_state"])
        )
    results = run.get("results")
    if not isinstance(results, list):
        raise ReportContractError("SARIF run results must be an array")
    return len(results)


def validate_json_report(report: Any) -> int:
    if not isinstance(report, Mapping):
        raise ReportContractError("JSON scan report must be an object")
    state = report.get("scan_state")
    if not isinstance(state, str) or state not in {"complete-clean", "complete-with-findings"}:
        raise ReportContractError("JSON scan report is not in a complete state")
    sources = report.get("incomplete_sources")
    if not isinstance(sources, list):
        raise ReportContractError("JSON scan report is missing incomplete_sources")
    if sources:
        raise ReportContractError(
            "JSON scan report has incomplete sources: "
            + ", ".join(str(item) for item in sources)
        )
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ReportContractError("JSON scan report findings must be an array")
    if state == "complete-clean" and findings:
        raise ReportContractError("complete-clean report unexpectedly contains findings")
    if state == "complete-with-findings" and not findings:
        raise ReportContractError("complete-with-findings report has no findings")
    return len(findings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("format", choices=("sarif", "json"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.path.open(encoding="utf-8") as stream:
            report = json.load(stream)
        count = (
            validate_sarif_report(report)
            if args.format == "sarif"
            else validate_json_report(report)
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ReportContractError) as exc:
        print(f"invalid or incomplete {args.format} scan report: {exc}", file=sys.stderr)
        return 2
    print(count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
