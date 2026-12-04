"""Scan orchestration and CLI for `mizan scan`."""

import argparse
import json
import os
import sys
from pathlib import Path

from mizan.detector import collect_files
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
    """
    files, truncated, traversal_errors = collect_files(root, return_errors=True)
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

    return {
        "root": str(root),
        "files_scanned": len(files),
        "truncated": truncated,
        "traversal_errors": traversal_errors,
        "dependencies_checked": len(resolvable),
        "dependencies_declared": len(dependencies),
        "unresolved_dependencies": unresolved_dependencies,
        "findings": findings,
        "osv_errors": osv_errors,
        "osv_unchecked": osv_unchecked,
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

    # P0 exit contract (2026-11-30, aligned with the action.yml contract
    # text at "Run MIZAN vuln-scan"): exit 0 must mean the scan COMPLETED
    # — every declared dependency was actually verified against OSV.
    #   0 = completed: no findings AND nothing left unverifiable
    #   1 = findings present (real findings override incompleteness —
    #       the same doctrine as the full-scan gate; the incomplete
    #       sources still travel in the JSON and in the SARIF run
    #       properties, so "1" never hides a partial verification)
    #   2 = incomplete: osv_errors (RW-203 verification failed),
    #       osv_unchecked (offline cache miss), or unresolved_dependencies
    #       (Wave 7-A: no exact version) — a partial verification is
    #       NEVER a clean pass.
    incomplete_sources = []
    if result["osv_errors"]:
        incomplete_sources.append("osv")
    if result["osv_unchecked"]:
        incomplete_sources.append("osv-offline")
    if result["unresolved_dependencies"]:
        incomplete_sources.append("deps-unresolved")
    if result.get("truncated"):
        incomplete_sources.append("file-limit-truncated")
    if result.get("traversal_errors"):
        incomplete_sources.append("filesystem-traversal-errors")
    if result["findings"]:
        return 1
    return 2 if incomplete_sources else 0
