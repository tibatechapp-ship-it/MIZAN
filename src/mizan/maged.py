"""MAGED — MIZAN's evidence-preserving meta-scanner.

MAGED does not replace the specialist scanners or claim that agreement
between them proves a vulnerability. It runs the existing read-only
scan suite once, preserves scanner provenance, deduplicates findings
using MIZAN's canonical fingerprint, and refuses a complete state when
a required scanner or coverage source is missing.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
import posixpath
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .gate import fingerprint, normalize_severity
from .dependency_reachability import build_dependency_reachability
from .cross_file_references import build_cross_file_references
from .report.redact import redact
from .coverage_risk import (
    assess_finding_risk,
    build_coverage_metrics,
    source_inventory_counts,
)


REQUIRED_SECTIONS = (
    "analysis",
    "detection",
    "scanner",
    "git",
    "ci",
    "containers",
    "iac",
    "dependencies",
    "change_risk",
    "documentation",
)


def _walk_findings(section_name: str, value: Any, engine: str = ""):
    """Yield (section path, engine, finding) without mutating scanner data."""
    if isinstance(value, dict):
        current_engine = value.get("engine") or engine
        findings = value.get("findings")
        if isinstance(findings, list):
            for finding in findings:
                if isinstance(finding, dict):
                    yield section_name, str(current_engine), finding
        for key, child in value.items():
            if key == "findings":
                continue
            if isinstance(child, (dict, list)):
                yield from _walk_findings(
                    f"{section_name}.{key}", child, str(current_engine)
                )
    elif isinstance(value, list):
        for index, child in enumerate(value):
            if isinstance(child, (dict, list)):
                yield from _walk_findings(
                    f"{section_name}[{index}]", child, engine
                )


def _safe_occurrence(section: str, engine: str, finding: dict) -> dict:
    """Project a finding onto the stable, non-source-snippet report contract."""
    line = finding.get("line", 0)
    if isinstance(line, bool) or not isinstance(line, int) or line < 0:
        line = 0
    occurrence = {
        "section": section,
        "engine": redact(str(engine or "unspecified")),
        "rule": redact(str(finding.get("rule") or "unclassified")),
        "severity": normalize_severity(finding.get("severity")),
        "file": redact(str(finding.get("file") or "")),
        "line": line,
        "message": redact(str(finding.get("message") or "")),
    }
    dependency = finding.get("dependency")
    if isinstance(dependency, dict):
        safe_dependency = {
            key: (
                redact(dependency[key])
                if isinstance(dependency[key], str)
                else dependency[key]
            )
            for key in ("name", "version", "ecosystem", "manifest")
            if isinstance(dependency.get(key), (str, int, float))
        }
        if safe_dependency:
            occurrence["dependency"] = safe_dependency
    vuln = finding.get("vuln")
    if isinstance(vuln, dict) and isinstance(vuln.get("id"), str):
        occurrence["vulnerability_id"] = redact(vuln["id"])
    flow = finding.get("flow_evidence")
    if isinstance(flow, dict) and engine == "MIZAN AST Analyzer":
        source_family = flow.get("source_family")
        sink_kind = flow.get("sink_kind")
        source_lines = flow.get("source_lines")
        sink_line = flow.get("sink_line")
        if (
            source_family in {"input", "request"}
            and sink_kind in {
                "sql-execute", "subprocess", "outbound-http", "file-open"
            }
            and isinstance(source_lines, list)
            and 1 <= len(source_lines) <= 100
            and all(
                isinstance(line, int) and not isinstance(line, bool) and line > 0
                for line in source_lines
            )
            and isinstance(sink_line, int)
            and not isinstance(sink_line, bool)
            and sink_line == line
            and flow.get("analysis_scope") == "single-file-static"
        ):
            occurrence["flow_evidence"] = {
                "source_family": source_family,
                "source_lines": sorted(set(source_lines)),
                "sink_kind": sink_kind,
                "sink_line": sink_line,
                "analysis_scope": "single-file-static",
            }
    return occurrence


def _finding_group_id(identity: str, severity: str) -> str:
    payload = f"{identity}|{severity}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:20]



MAX_CORRELATION_CLUSTERS = 2000
MAX_STATIC_FLOW_PATHS = 2000


def _correlate_findings(findings: list[dict]) -> dict:
    """Index exact shared artifacts; never infer causality or exploit paths.

    A cluster is only a review hint based on an exact repository-relative
    file path or exact ecosystem/package identity. It is not an attack path,
    taint-flow proof, or independent corroboration.
    """
    buckets = defaultdict(set)
    evidence_by_key = {}
    for group in findings:
        group_id = group.get("id")
        if not isinstance(group_id, str) or not group_id:
            continue
        occurrences = group.get("occurrences", [])
        if not isinstance(occurrences, list):
            continue
        for occurrence in occurrences:
            if not isinstance(occurrence, dict):
                continue
            file_path = occurrence.get("file")
            if (isinstance(file_path, str) and file_path
                    and len(file_path) <= 4096
                    and "[REDACTED" not in file_path):
                normalized = posixpath.normpath(file_path.replace("\\", "/"))
                is_windows_absolute = (
                    len(normalized) >= 2 and normalized[1] == ":"
                )
                if (
                    normalized not in (".", "")
                    and not normalized.startswith(("../", "/"))
                    and not is_windows_absolute
                ):
                    key = ("same-file", normalized)
                    buckets[key].add(group_id)
                    evidence_by_key[key] = {"file": normalized}
            vulnerability_id = occurrence.get("vulnerability_id")
            if (isinstance(vulnerability_id, str) and vulnerability_id
                    and len(vulnerability_id) <= 256):
                normalized_vulnerability_id = vulnerability_id.casefold()
                if "[redacted" not in normalized_vulnerability_id:
                    key = ("same-vulnerability", normalized_vulnerability_id)
                    buckets[key].add(group_id)
                    evidence_by_key[key] = {
                        "vulnerability_id": normalized_vulnerability_id.upper()
                    }
            dependency = occurrence.get("dependency")
            if isinstance(dependency, dict):
                name = dependency.get("name")
                ecosystem = dependency.get("ecosystem")
                if (isinstance(name, str) and name and isinstance(ecosystem, str)
                        and ecosystem and "[REDACTED" not in name + ecosystem):
                    key = ("same-dependency", ecosystem.casefold(), name.casefold())
                    buckets[key].add(group_id)
                    evidence_by_key[key] = {
                        "ecosystem": key[1],
                        "name": key[2],
                    }

    clusters = []
    truncated = False
    for key in sorted(buckets):
        finding_ids = sorted(buckets[key])
        if len(finding_ids) < 2:
            continue
        if len(clusters) >= MAX_CORRELATION_CLUSTERS:
            truncated = True
            break
        basis = {
            "same-file": "exact normalized repository-relative path match",
            "same-dependency": "exact ecosystem and package-name match",
            "same-vulnerability": "exact vulnerability identifier match",
        }[key[0]]
        identity = "|".join((key[0], *key[1:], *finding_ids))
        clusters.append({
            "id": hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20],
            "kind": key[0], "status": "candidate", "finding_ids": finding_ids,
            "basis": basis, "evidence": evidence_by_key[key],
        })
    return {
        "state": "partial" if truncated else "complete",
        "clusters": clusters, "clusters_emitted": len(clusters),
        "cluster_limit": MAX_CORRELATION_CLUSTERS, "truncated": truncated,
        "attack_paths_claimed": 0,
        "interpretation": (
            "Clusters identify exact shared artifacts or dependency identity "
            "for human review only. They do not establish causality, reachability, "
            "taint flow, exploitability, or an attack path."
        ),
    }


def _detect_severity_conflicts(findings: list[dict]) -> list[dict]:
    """Surface one fingerprint reported at different severities for review.

    No severity is selected, averaged, or promoted. The original groups and
    their scanner provenance remain intact.
    """
    by_fingerprint = defaultdict(list)
    for finding in findings:
        fingerprint_value = finding.get("fingerprint")
        finding_id = finding.get("id")
        severity = finding.get("severity")
        if (
            isinstance(fingerprint_value, str) and fingerprint_value
            and isinstance(finding_id, str) and finding_id
            and isinstance(severity, str) and severity
        ):
            by_fingerprint[fingerprint_value].append(finding)

    conflicts = []
    for fingerprint_value, reports in sorted(by_fingerprint.items()):
        severities = sorted({item["severity"] for item in reports})
        if len(severities) < 2:
            continue
        report_rows = sorted(
            (
                {
                    "finding_id": item["id"],
                    "severity": item["severity"],
                    "scanner_sources": sorted(
                        source for source in item.get("scanner_sources", [])
                        if isinstance(source, str)
                    ),
                }
                for item in reports
            ),
            key=lambda item: (item["severity"], item["finding_id"]),
        )
        identity = "|".join((
            fingerprint_value, *severities,
            *(item["finding_id"] for item in report_rows),
        ))
        conflicts.append({
            "id": hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20],
            "kind": "severity-disagreement",
            "status": "review-required",
            "fingerprint": fingerprint_value,
            "reported_severities": severities,
            "reports": report_rows,
            "automatic_resolution": False,
        })
    return conflicts


def _build_flow_paths(findings: list[dict], root: Path) -> tuple[list[dict], bool]:
    """Build bounded static source-to-sink candidates from structured evidence.

    A path is emitted only when the source lines, sink line, sink kind, and
    repository-relative file are all explicit and internally consistent.
    These are static analysis paths, not runtime reachability or exploit proof.
    """
    paths = {}
    truncated = False
    root = root.resolve()
    for group in findings:
        finding_id = group.get("id")
        if not isinstance(finding_id, str) or not finding_id:
            continue
        for occurrence in group.get("occurrences", []):
            if not isinstance(occurrence, dict):
                continue
            flow = occurrence.get("flow_evidence")
            file_path = occurrence.get("file")
            if not isinstance(flow, dict) or not isinstance(file_path, str):
                continue
            normalized = posixpath.normpath(file_path.replace("\\", "/"))
            if (
                not normalized or normalized in (".", "")
                or normalized.startswith(("../", "/"))
                or (len(normalized) >= 2 and normalized[1] == ":")
                or len(normalized) > 4096
                or not normalized.endswith(".py")
            ):
                continue
            source_path = (root / Path(*normalized.split("/"))).resolve()
            try:
                source_path.relative_to(root)
            except ValueError:
                continue
            if not source_path.is_file():
                continue
            source_family = flow.get("source_family")
            sink_kind = flow.get("sink_kind")
            source_lines = flow.get("source_lines")
            sink_line = flow.get("sink_line")
            occurrence_line = occurrence.get("line")
            if (
                source_family not in {"input", "request"}
                or sink_kind not in {
                    "sql-execute", "subprocess", "outbound-http", "file-open"
                }
                or flow.get("analysis_scope") != "single-file-static"
                or not isinstance(source_lines, list)
                or not 1 <= len(source_lines) <= 100
                or not all(
                    isinstance(line, int) and not isinstance(line, bool)
                    and line > 0 for line in source_lines
                )
                or not isinstance(sink_line, int)
                or isinstance(sink_line, bool)
                or sink_line < 1
                or sink_line != occurrence_line
            ):
                continue
            source_lines = sorted(set(source_lines))
            if any(line > sink_line for line in source_lines):
                continue
            try:
                with source_path.open("r", encoding="utf-8", errors="replace") as stream:
                    source_line_count = sum(1 for _ in stream)
            except OSError:
                continue
            if max([sink_line, *source_lines]) > source_line_count:
                continue
            identity = "|".join((
                finding_id, normalized, source_family, sink_kind,
                str(sink_line), *(str(line) for line in source_lines),
            ))
            path_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:20]
            if path_id not in paths and len(paths) >= MAX_STATIC_FLOW_PATHS:
                truncated = True
                continue
            paths[path_id] = {
                "id": path_id,
                "status": "static-candidate",
                "finding_id": finding_id,
                "file": normalized,
                "source_family": source_family,
                "source_lines": source_lines,
                "sink_kind": sink_kind,
                "sink_line": sink_line,
                "analysis_scope": "single-file-static",
                "runtime_exploitability_claimed": False,
            }
    return [paths[key] for key in sorted(paths)], truncated

def _safe_incomplete_details(raw: dict, sources: list[str]) -> dict:
    """Expose bounded, redacted reasons for incomplete coverage."""
    details = {}
    dependencies = raw.get("dependencies")
    if not isinstance(dependencies, dict):
        dependencies = {}
    if "deps-unresolved" in sources:
        records = dependencies.get("unresolved_dependencies", [])
        safe_records = []
        if isinstance(records, list):
            for record in records[:100]:
                if not isinstance(record, dict):
                    continue
                safe_records.append({
                    key: (
                        redact(str(record[key]))
                        if isinstance(record.get(key), str)
                        else record[key]
                    )
                    for key in (
                        "name", "constraint", "ecosystem", "source",
                        "scope", "version_source", "section",
                    )
                    if isinstance(record.get(key), (str, int, float))
                })
        details["deps-unresolved"] = {
            "count": len(records) if isinstance(records, list) else 0,
            "records": safe_records,
            "truncated": isinstance(records, list) and len(records) > 100,
        }
    if "osv" in sources or "osv-offline" in sources:
        safe_errors = []
        for key in ("osv_errors", "osv_unchecked"):
            values = dependencies.get(key, [])
            if not isinstance(values, list):
                continue
            for value in values[:100]:
                if isinstance(value, dict):
                    safe_errors.append({
                        field: (
                            redact(str(value[field]))
                            if isinstance(value.get(field), str)
                            else value[field]
                        )
                        for field in (
                            "name", "version", "ecosystem", "source",
                            "scope", "version_source", "error",
                        )
                        if isinstance(value.get(field), (str, int, float))
                    })
        details["osv"] = {"records": safe_errors}
    return details


def run_maged_scan(directory=".", jobs=4) -> dict:
    """Run the complete MIZAN scanner suite and synthesize MAGED evidence.

    All underlying scanners remain read-only. MAGED does not execute
    project code, deploy infrastructure, alter files, or auto-remediate.
    """
    if not isinstance(jobs, int) or isinstance(jobs, bool) or jobs < 1:
        raise ValueError("jobs must be a positive integer")

    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"Invalid repository directory: {root}")

    # Local import avoids a module cycle: cli owns the established suite.
    from .cli import _collect_incomplete_sources, full_scan_repository

    raw = full_scan_repository(str(root), jobs=jobs)
    incomplete_sources = list(_collect_incomplete_sources(raw))
    analysis_result = raw.get("analysis")
    if isinstance(analysis_result, dict) and any(
        isinstance(item, dict) and item.get("rule") == "file-read-error"
        for item in analysis_result.get("findings", [])
    ):
        incomplete_sources.append("source-read-errors")
    missing_sections = [
        name for name in REQUIRED_SECTIONS
        if not isinstance(raw.get(name), dict)
    ]
    incomplete_sources.extend(
        f"missing-scanner:{name}" for name in missing_sections
    )
    incomplete_sources = sorted(set(incomplete_sources))

    groups = {}
    section_summaries = []
    for name in REQUIRED_SECTIONS:
        section = raw.get(name)
        if not isinstance(section, dict):
            section_summaries.append({
                "name": name, "status": "missing", "findings": 0,
            })
            continue
        section_error = bool(section.get("error"))
        section_summaries.append({
            "name": name,
            "engine": str(section.get("engine") or name),
            "status": "incomplete" if section_error else "completed",
            "findings": int(section.get("findings_count") or 0),
        })
        for source, engine, finding in _walk_findings(name, section):
            severity = normalize_severity(finding.get("severity"))
            identity = fingerprint(finding, root=str(root))
            key = (identity, severity)
            group = groups.get(key)
            if group is None:
                occurrence = _safe_occurrence(source, engine, finding)
                group = {
                    "id": _finding_group_id(identity, severity),
                    "fingerprint": identity,
                    "rule": occurrence["rule"],
                    "severity": severity,
                    "file": occurrence["file"],
                    "line": occurrence["line"],
                    "message": occurrence["message"],
                    "scanner_sources": [],
                    "occurrences": [],
                }
                groups[key] = group
            occurrence = _safe_occurrence(source, engine, finding)
            if source not in group["scanner_sources"]:
                group["scanner_sources"].append(source)
            # Preserve provenance while avoiding duplicate copies from
            # the shared analysis snapshot consumed by the code scanner.
            occurrence_key = (
                source, occurrence["engine"], occurrence["rule"],
                occurrence["file"], str(occurrence["line"]),
                occurrence["message"],
            )
            existing = {
                (
                    item["section"], item["engine"], item["rule"],
                    item["file"], str(item["line"]), item["message"],
                )
                for item in group["occurrences"]
            }
            if occurrence_key not in existing:
                group["occurrences"].append(occurrence)

    findings = sorted(
        groups.values(),
        key=lambda item: (
            -{"critical": 5, "high": 4, "medium": 3, "low": 2,
              "info": 1, "warning": 1}.get(item["severity"], 0),
            item["file"], str(item["line"]), item["rule"], item["id"],
        ),
    )
    for group in findings:
        group["scanner_sources"].sort()
        group["occurrences"].sort(
            key=lambda item: (item["section"], item["engine"])
        )
        group["risk_assessment"] = assess_finding_risk(group)

    severity_counts = Counter(item["severity"] for item in findings)
    analysis_section = raw.get("analysis")
    file_counts, language_counts = source_inventory_counts(
        analysis_section if isinstance(analysis_section, dict) else {},
        collection_complete="file-collection" not in incomplete_sources,
    )
    coverage_metrics = build_coverage_metrics(
        list(REQUIRED_SECTIONS), section_summaries,
        file_counts=file_counts,
        language_counts=language_counts,
    )
    risk_not_assessed = sum(
        item["risk_assessment"]["assessment_state"] == "not_assessed"
        for item in findings
    )
    flow_paths, flow_paths_truncated = _build_flow_paths(findings, root)
    dependency_section = raw.get("dependencies")
    dependency_records = (dependency_section.get("dependencies", [])
                         if isinstance(dependency_section, dict) else [])
    dependency_reachability = build_dependency_reachability(
        dependency_records, root
    )
    cross_file_references = build_cross_file_references(root)
    from .security_graph import build_security_graph
    security_graph = build_security_graph(findings, flow_paths, cross_file_references)
    state = (
        "incomplete" if incomplete_sources
        else "complete-with-findings" if findings
        else "complete-clean"
    )
    return {
        "schema": "mizan.maged.v1",
        "engine": "MAGED",
        "version": raw.get("version"),
        "repository": redact(str(root)),
        "mode": "read-only",
        "execution_performed": False,
        "execution": raw.get("execution", {}),
        "scan_state": state,
        "coverage": {
            "complete": not incomplete_sources,
            "required_sections": list(REQUIRED_SECTIONS),
            "sections": section_summaries,
            "missing_sections": missing_sections,
            "scanners_failed": list(raw.get("scanners_failed") or []),
            "incomplete_sources": incomplete_sources,
            "incomplete_details": _safe_incomplete_details(
                raw, incomplete_sources
            ),
            "metrics": coverage_metrics,
        },
        "summary": {
            "scanner_sections": len(REQUIRED_SECTIONS),
            "findings_unique": len(findings),
            "findings_by_severity": dict(sorted(severity_counts.items())),
            "risk_assessments_not_assessed": risk_not_assessed,
            "severity_conflicts": len(_detect_severity_conflicts(findings)),
            "static_flow_paths": len(flow_paths),
            "security_graph_nodes": security_graph["node_count"],
            "security_graph_edges": security_graph["edge_count"],
            "cross_file_module_imports": len(cross_file_references["module_imports"]),
            "cross_file_symbol_references": len(cross_file_references["symbol_references"]),
            "cross_file_call_sites": len(cross_file_references["call_site_references"]),
            "cross_file_call_chains": len(cross_file_references["call_chains"]),
        },
        "findings": findings,
        "conflicts": _detect_severity_conflicts(findings),
        "flow_paths": flow_paths,
        "flow_paths_truncated": flow_paths_truncated,
        "security_graph": security_graph,
        "dependency_reachability": dependency_reachability,
        "cross_file_references": cross_file_references,
        "correlation": _correlate_findings(findings),
        "interpretation": {
            "corroboration_policy": (
                "Multiple scanner occurrences preserve provenance; they are "
                "not treated as independent proof or used to inflate confidence."
            ),
            "limitations": (
                "MAGED aggregates the current MIZAN scanners. It does not "
                "prove exploitability, runtime reachability, or complete "
                "coverage beyond each scanner's declared scope."
            ),
        },
    }



def _contract_timestamp() -> str:
    """Return a UTC timestamp suitable for JSON Schema date-time fields."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def build_scan_evidence_contracts(
    report: dict, *, target: str = "repository", started_at: str | None = None
) -> dict:
    """Build independent scan/evidence records without changing MAGED v1.

    The MAGED finding ID remains a group identifier. Each occurrence receives
    its own deterministic evidence ID derived from its preserved provenance.
    """
    if not isinstance(report, dict) or report.get("schema") != "mizan.maged.v1":
        raise ValueError("contracts export requires a mizan.maged.v1 report")

    now = _contract_timestamp()
    started_at = started_at or now
    coverage = report.get("coverage")
    if not isinstance(coverage, dict):
        raise ValueError("MAGED report has no coverage object")

    sections = coverage.get("sections", [])
    completed = sorted(
        item["name"] for item in sections
        if isinstance(item, dict) and item.get("status") == "completed"
        and isinstance(item.get("name"), str)
    )
    failed = sorted(
        item["name"] for item in sections
        if isinstance(item, dict) and item.get("status") == "incomplete"
        and isinstance(item.get("name"), str)
    )
    missing = sorted(
        item["name"] for item in sections
        if isinstance(item, dict) and item.get("status") == "missing"
        and isinstance(item.get("name"), str)
    )
    incomplete_sources = sorted({
        str(value) for value in coverage.get("incomplete_sources", [])
        if isinstance(value, str) and value
    })
    coverage_state = (
        "complete" if coverage.get("complete") is True
        and not failed and not missing and not incomplete_sources
        else "partial" if sections or incomplete_sources
        else "unknown"
    )
    report_state = report.get("scan_state")
    state = (
        report_state if report_state in {
            "complete-clean", "complete-with-findings", "incomplete"
        } else "failed"
    )
    if state in {"complete-clean", "complete-with-findings"} and coverage_state != "complete":
        state = "incomplete"

    evidence_records = []
    evidence_ids = []
    finding_ids = []
    for finding in report.get("findings", []):
        if not isinstance(finding, dict):
            continue
        finding_id = finding.get("id")
        if isinstance(finding_id, str) and finding_id:
            finding_ids.append(finding_id)
        for occurrence in finding.get("occurrences", []):
            if not isinstance(occurrence, dict):
                continue
            section = occurrence.get("section")
            engine = occurrence.get("engine")
            rule = occurrence.get("rule")
            if not all(isinstance(x, str) and x for x in (section, engine, rule)):
                continue
            file_path = occurrence.get("file")
            if not isinstance(file_path, str) or not file_path:
                file_path = None
            else:
                file_path = file_path.replace("\\", "/")
                if (
                    file_path.startswith("/")
                    or (len(file_path) > 1 and file_path[1] == ":")
                    or any(part == ".." for part in file_path.split("/"))
                ):
                    file_path = None
            line = occurrence.get("line")
            if isinstance(line, bool) or not isinstance(line, int) or line < 1:
                line = None
            if file_path is None:
                line = None
            material = json.dumps(
                {
                    "finding_id": finding_id,
                    "section": section,
                    "engine": engine,
                    "rule": rule,
                    "file": file_path,
                    "line": line,
                    "message": occurrence.get("message", ""),
                },
                sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            )
            evidence_id = "evidence-" + hashlib.sha256(
                material.encode("utf-8")
            ).hexdigest()[:32]
            evidence_ids.append(evidence_id)
            flow = occurrence.get("flow_evidence")
            summary = redact(str(occurrence.get("message") or "Scanner observation."))
            evidence_records.append({
                "schema": "mizan.evidence.v1",
                "evidence_id": evidence_id,
                "finding_id": str(finding_id or ""),
                "kind": "flow-observation" if isinstance(flow, dict)
                else "source-location" if file_path else "tool-output-summary",
                "source": {
                    "engine": redact(engine),
                    "engine_version": report.get("version"),
                    "rule_id": redact(rule),
                    "rule_version": None,
                    "source_section": redact(section),
                },
                "locator": {
                    "path": file_path,
                    "line_start": line,
                    "line_end": line if line is not None else None,
                    "subject": redact(str(finding_id or "")) or None,
                },
                "observation": {
                    "summary": summary[:2048] or "Scanner observation.",
                    "value_class": "code-pattern" if file_path else "metadata",
                    "content_digest": None,
                },
                "collected_at": now,
                "validation": {
                    "state": "unvalidated",
                    "method": "MAGED allowlisted occurrence projection; no independent source recheck",
                    "checked_at": None,
                },
                "limitations": [
                    "An occurrence is a scanner observation, not proof of exploitability or runtime reachability.",
                    "Rule version is not exposed by the current scanner occurrence contract.",
                ],
                "redaction": {
                    "state": "applied",
                    "policy": "mizan-report-redaction-v1",
                },
            })

    evidence_records.sort(key=lambda item: item["evidence_id"])
    finding_ids = sorted(set(finding_ids))
    evidence_ids = sorted(set(evidence_ids))
    scan = {
        "schema": "mizan.scan.v1",
        "scan_id": "scan-" + uuid.uuid4().hex,
        "engine": redact(str(report.get("engine") or "MAGED")),
        "engine_version": report.get("version"),
        "started_at": started_at,
        "completed_at": now,
        "state": state,
        "mode": "read-only",
        "execution_performed": False,
        "target": {
            "kind": "local-path",
            "display_name": redact(target)[:512] or "repository",
            "revision": None,
        },
        "coverage": {
            "state": coverage_state,
            "required_sections": sorted(
                str(x) for x in coverage.get("required_sections", [])
                if isinstance(x, str)
            ),
            "completed_sections": completed,
            "missing_sections": missing,
            "failed_sections": failed,
            "incomplete_sources": incomplete_sources,
        },
        "finding_ids": finding_ids,
        "evidence_ids": evidence_ids,
        "limitations": [
            "Coverage is measured only against MAGED's declared required scanner sections.",
            "A schema-valid record is not proof of runtime reachability or exploitability.",
        ],
    }
    findings_out = []
    evidence_by_finding = defaultdict(list)
    for evidence in evidence_records:
        evidence_by_finding[evidence["finding_id"]].append(evidence["evidence_id"])
    for finding in report.get("findings", []):
        if not isinstance(finding, dict):
            continue
        finding_id = finding.get("id")
        fingerprint_value = finding.get("fingerprint")
        rule_id = finding.get("rule")
        severity = finding.get("severity")
        if not all(isinstance(value, str) and value for value in (
            finding_id, fingerprint_value, rule_id, severity
        )):
            continue
        scanner_sources = sorted({
            redact(str(value)) for value in finding.get("scanner_sources", [])
            if isinstance(value, str) and value
        })
        if not scanner_sources:
            raise ValueError(
                f"finding {finding_id} has no preserved scanner provenance"
            )
        findings_out.append({
            "schema": "mizan.finding.v1",
            "finding_id": finding_id,
            "fingerprint": fingerprint_value,
            "rule_id": redact(rule_id),
            "severity": severity if severity in {
                "critical", "high", "medium", "low", "info", "warning", "unknown"
            } else "unknown",
            "status": "candidate",
            "description": redact(str(finding.get("message") or "Security finding candidate."))[:2048],
            "scanner_sources": scanner_sources,
            "evidence_ids": sorted(set(evidence_by_finding.get(finding_id, []))),
            "limitations": [
                "This record preserves a scanner candidate and its occurrence references; it is not proof of exploitability or runtime reachability."
            ],
        })
    findings_out.sort(key=lambda item: item["finding_id"])
    valid_finding_ids = {item["finding_id"] for item in findings_out}
    evidence_records = [
        item for item in evidence_records
        if item["finding_id"] in valid_finding_ids
    ]
    for finding in findings_out:
        finding["evidence_ids"] = sorted({
            item["evidence_id"] for item in evidence_records
            if item["finding_id"] == finding["finding_id"]
        })
    finding_ids = sorted(valid_finding_ids)
    evidence_ids = sorted({item["evidence_id"] for item in evidence_records})
    scan["finding_ids"] = finding_ids
    scan["evidence_ids"] = evidence_ids
    return {
        "schema": "mizan.scan-evidence-bundle.v1",
        "scan": scan,
        "findings": findings_out,
        "evidence": evidence_records,
    }


def validate_scan_evidence_contracts(bundle: dict) -> None:
    """Validate a companion contract bundle; fail closed if jsonschema is absent."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:
        raise ValueError(
            "contracts export requires the MIZAN test extra (jsonschema)"
        ) from exc

    root = Path(__file__).resolve().parents[2]
    checker = FormatChecker()
    validators = {}
    for name in ("scan.v1.json", "finding.v1.json", "evidence.v1.json"):
        path = root / "docs" / "schemas" / name
        try:
            schema = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot load contract schema {name}") from exc
        Draft202012Validator.check_schema(schema)
        validators[name] = Draft202012Validator(
            schema, format_checker=checker
        )

    if bundle.get("schema") != "mizan.scan-evidence-bundle.v1":
        raise ValueError("unsupported scan/evidence bundle schema")
    if not isinstance(bundle.get("scan"), dict):
        raise ValueError("scan/evidence bundle is missing its scan envelope")
    if not all(isinstance(bundle.get(key), list) for key in ("findings", "evidence")):
        raise ValueError("scan/evidence bundle findings and evidence must be arrays")
    scan_errors = list(validators["scan.v1.json"].iter_errors(bundle["scan"]))
    if scan_errors:
        raise ValueError(
            "scan contract validation failed: "
            + "; ".join(error.message for error in scan_errors[:5])
        )
    for index, record in enumerate(bundle["findings"]):
        errors = list(validators["finding.v1.json"].iter_errors(record))
        if errors:
            raise ValueError(
                f"finding contract validation failed at item {index}: "
                + "; ".join(error.message for error in errors[:5])
            )
    for index, record in enumerate(bundle["evidence"]):
        locator = record.get("locator", {}) if isinstance(record, dict) else {}
        start = locator.get("line_start")
        end = locator.get("line_end")
        if start is not None and end is not None and end < start:
            raise ValueError(
                f"evidence contract validation failed at item {index}: "
                "line_end must be greater than or equal to line_start"
            )
        errors = list(validators["evidence.v1.json"].iter_errors(record))
        if errors:
            raise ValueError(
                f"evidence contract validation failed at item {index}: "
                + "; ".join(error.message for error in errors[:5])
            )

    findings_by_id = {item["finding_id"]: item for item in bundle["findings"]}
    evidence_by_id = {item["evidence_id"]: item for item in bundle["evidence"]}
    if len(findings_by_id) != len(bundle["findings"]):
        raise ValueError("finding contract contains duplicate finding IDs")
    if len(evidence_by_id) != len(bundle["evidence"]):
        raise ValueError("evidence contract contains duplicate evidence IDs")
    scan = bundle["scan"]
    try:
        started = datetime.fromisoformat(scan["started_at"].replace("Z", "+00:00"))
        completed = datetime.fromisoformat(scan["completed_at"].replace("Z", "+00:00"))
    except (TypeError, ValueError, KeyError) as exc:
        raise ValueError("scan lifecycle timestamps are invalid") from exc
    if started > completed:
        raise ValueError("scan started_at must not be later than completed_at")
    coverage = scan["coverage"]
    required_sections = set(coverage["required_sections"])
    completed_sections = set(coverage["completed_sections"])
    if coverage["state"] == "complete" and (
        required_sections != completed_sections
        or coverage["missing_sections"]
        or coverage["failed_sections"]
        or coverage["incomplete_sources"]
    ):
        raise ValueError("complete coverage does not match required/completed sections")
    if scan["state"] == "complete-clean" and scan["finding_ids"]:
        raise ValueError("complete-clean scan cannot contain findings")
    if scan["state"] == "complete-with-findings" and not scan["finding_ids"]:
        raise ValueError("complete-with-findings scan must contain findings")
    if scan["state"] in {"complete-clean", "complete-with-findings"} and coverage["state"] != "complete":
        raise ValueError("completed scan state requires complete coverage")
    if set(scan["finding_ids"]) != set(findings_by_id):
        raise ValueError("scan finding_ids do not match emitted finding records")
    if set(scan["evidence_ids"]) != set(evidence_by_id):
        raise ValueError("scan evidence_ids do not match emitted evidence records")
    evidence_for_finding = defaultdict(set)
    for item in bundle["evidence"]:
        owner = item["finding_id"]
        if owner not in findings_by_id:
            raise ValueError("evidence record references an unknown finding ID")
        evidence_for_finding[owner].add(item["evidence_id"])
    for finding_id, finding in findings_by_id.items():
        if set(finding["evidence_ids"]) != evidence_for_finding[finding_id]:
            raise ValueError(
                f"finding {finding_id} evidence_ids do not match evidence records"
            )
