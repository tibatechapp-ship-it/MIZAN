"""Scan orchestration and CLI for `mizan scan`."""

import argparse
import json
import os
import sys
from pathlib import Path

from mizan.detector import collect_files_detailed
from mizan.sarif import build_sarif
from mizan.vulnerabilities import (
    OsvScanError,
    build_advisory,
    check_vulnerabilities_batch,
    fetch_kev_catalog,
    parse_dependencies,
)


def scan_repository(root):
    """Scan `root` and return a dict of findings.

    Uses ONE batched OSV round-trip for all dependencies instead of one
    query per package. Local caching is opt-in via MIZAN_OSV_CACHE=1.

    Review 3ad1cd4 #1/#3: the result carries the completion truth —
    ``truncated``, ``unreadable_paths`` and the derived
    ``incomplete_sources``/``scan_state`` — so a partial walk or an
    unreadable subtree can never present itself as a clean pass.
    """
    collection = collect_files_detailed(root)
    files = collection.files
    truncated = collection.truncated
    unreadable_paths = sorted(collection.unreadable_paths)
    dependencies = parse_dependencies(files, root=root)

    # Wave 7-A (item 7.3): dependencies without an exact version are
    # NAMED, never silently dropped and never matched against a guessed
    # version — the scan stays incomplete-honest about them.
    unresolved_dependencies = [
        d for d in dependencies if not d.get("version")
    ]
    resolvable = [d for d in dependencies if d.get("version")]

    use_cache = os.environ.get("MIZAN_OSV_CACHE") == "1"
    checked = check_vulnerabilities_batch(resolvable, use_cache=use_cache)

    findings = []
    osv_errors = []
    osv_unchecked = []
    for result in checked:
        source = result.get("source")
        if source in ("scan-error", "detail-error"):
            # RW-203: a failed verification is NOT a clean result — surface
            # it explicitly so CI can distinguish "checked, clean" from
            # "could not verify" instead of hiding behind zero findings.
            osv_errors.append({
                "name": result.get("name", ""),
                "version": result.get("version", ""),
                "ecosystem": result.get("ecosystem", ""),
                "source": source,
                "error": result.get("error", ""),
                "vuln_ids": result.get("vuln_ids", []),
            })
        elif source == "offline-miss":
            osv_unchecked.append({
                "name": result.get("name", ""),
                "version": result.get("version", ""),
                "ecosystem": result.get("ecosystem", ""),
                "source": source,
            })
        for vuln in result.get("vulns", []):
            dep = {k: v for k, v in result.items()
                   if k in ("name", "version", "ecosystem", "manifest",
                            "version_source")}
            findings.append({
                "dependency": dep,
                "vuln": vuln,
                "advisory": None,
            })

    # Wave 7-A (items 7.2/7.6): one shared CISA KEV lookup — fetched
    # lazily, only when there is at least one finding to enrich (no
    # network round-trip for clean scans).
    if findings:
        kev_catalog = fetch_kev_catalog(use_cache=use_cache)
        for finding in findings:
            finding["advisory"] = build_advisory(
                finding["vuln"], finding["dependency"],
                kev_catalog=kev_catalog)

    # Review 3ad1cd4 #1/#3 — unified four-state completion contract:
    #   complete-clean         every source checked, zero findings
    #   complete-with-findings every source checked, findings present
    #   incomplete             coverage gaps: unresolved dependencies,
    #                          file-collection truncation/unreadable
    #                          paths, OSV verification failures, offline
    #                          cache misses
    #   run-failure            process-level failure (exit only, no
    #                          payload: bad path, OSV outage)
    # Exit codes (documented in README and action.yml BEFORE this change):
    #   0 = complete-clean; 1 = complete-with-findings only when coverage
    #   is complete; 2 = incomplete (even when findings exist — findings
    #   remain in the report, but partial verification never passes the gate);
    #   run-failure also exits 2 per the pre-existing documented
    #   RW-203 contract, distinguishable by the stderr reason.
    incomplete_sources = []
    if truncated or unreadable_paths:
        # Review 3ad1cd4 #3: a capped or partially-unreadable walk is a
        # coverage gap — the report names it, the gate refuses it.
        incomplete_sources.append("file-collection")
    if osv_errors:
        incomplete_sources.append("osv")
    if osv_unchecked:
        incomplete_sources.append("osv-offline")
    if unresolved_dependencies:
        incomplete_sources.append("deps-unresolved")

    # Coverage completeness takes precedence over finding count. Findings
    # remain in the report, but partial verification is never labelled complete.
    scan_state = (
        "incomplete" if incomplete_sources
        else "complete-with-findings" if findings
        else "complete-clean"
    )

    return {
        "root": str(root),
        "files_scanned": len(files),
        "truncated": truncated,
        "unreadable_paths": unreadable_paths,
        "dependencies_checked": len(resolvable),
        "dependencies_declared": len(dependencies),
        "unresolved_dependencies": unresolved_dependencies,
        "findings": findings,
        "osv_errors": osv_errors,
        "osv_unchecked": osv_unchecked,
        "incomplete_sources": incomplete_sources,
        "scan_state": scan_state,
    }


def main(argv=None):
    """CLI entry point for the vulnerability (OSV) scanner."""
    parser = argparse.ArgumentParser(prog="mizan scan")
    parser.add_argument("path", nargs="?", default=".", help="Repository root")
    parser.add_argument("--format", choices=["sarif", "json"], default="sarif")
    parser.add_argument("--output", "-o", help="Write to file instead of stdout")
    args = parser.parse_args(argv)

    root = Path(args.path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        print(f"error: invalid path: {root}", file=sys.stderr)
        return 2

    try:
        result = scan_repository(root)
    except OsvScanError as exc:
        # RW-203: an OSV outage must NOT masquerade as exit 1 ("findings")
        # or 0 ("clean"). It is a scan FAILURE — exit 2, with the reason.
        print(f"error: OSV vulnerability scan failed: {exc}", file=sys.stderr)
        return 2

    if args.format == "sarif":
        content = build_sarif(result)
    else:
        content = json.dumps(result, indent=2, default=str)

    if args.output:
        Path(args.output).write_text(content, encoding="utf-8")
    else:
        print(content)

    # P0 exit contract (2026-11-30, unified 2026-12-03 with the review
    # of 3ad1cd4): exit 0 must mean the scan COMPLETED — every declared
    # dependency verified AND full file-collection coverage.
    #   0 = complete-clean; 1 = complete-with-findings with full coverage;
    #   2 = incomplete (even with findings) or run-failure (reason on stderr).
    # The incomplete sources are computed INSIDE scan_repository (single
    # source of truth) and travel in the JSON and SARIF run properties.
    incomplete_sources = result["incomplete_sources"]
    if incomplete_sources:
        return 2
    if result["findings"]:
        return 1
    return 0
