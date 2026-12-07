"""Read-only, bounded audit of external cybersecurity JSON/JSONL corpora.

The report contains provenance metadata and candidate locations only. It never
executes corpus content, copies raw records, or updates the production Rule
Catalog.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator

REPORT_SCHEMA = "mizan.security-corpus-audit.v1"
EXTENSIONS = {".json", ".jsonl"}
SKIP_DIRS = {".git", ".cache", "__pycache__", "node_modules", ".venv"}

PATTERNS = {
    "yara_rule": re.compile(
        r"(?im)^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*:\s*[^{]+)?\s*\{"
    ),
    "snort_suricata_rule": re.compile(
        r"(?im)^\s*alert\s+(?:tcp|udp|ip|icmp|http|tls|dns)\b.*?->"
    ),
    "kql_query": re.compile(
        r"(?is)\b(?:DeviceProcessEvents|DeviceNetworkEvents|DeviceFileEvents|"
        r"SigninLogs|AuditLogs|SecurityEvent)\b.{0,400}?"
        r"\|\s*(?:where|project|summarize|extend)\b"
    ),
    "cve_reference": re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE),
    "attack_technique_reference": re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
}
SPDX_PATTERN = re.compile(
    r"SPDX-License-Identifier:\s*([A-Za-z0-9.+-]+)", re.IGNORECASE
)


@dataclass(frozen=True)
class AuditLimits:
    max_file_bytes: int = 536_870_912
    max_json_bytes: int = 67_108_864
    max_total_bytes: int = 2_147_483_648
    max_files: int = 10_000
    max_records_per_file: int = 250_000
    max_line_bytes: int = 8_388_608
    max_text_bytes: int = 2_097_152
    max_depth: int = 16
    max_candidate_entries: int = 50_000

    def __post_init__(self) -> None:
        for name in (
            "max_file_bytes", "max_json_bytes", "max_total_bytes", "max_files",
            "max_records_per_file", "max_line_bytes", "max_text_bytes",
            "max_depth", "max_candidate_entries",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_bytes(record: Any) -> bytes:
    return json.dumps(
        record, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def _strings(value: Any, path: str = "$", depth: int = 0,
             max_depth: int = 16) -> Iterator[tuple[str, str]]:
    if depth > max_depth:
        return
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                escaped = key.replace("~", "~0").replace("/", "~1")[:160]
                yield from _strings(child, f"{path}/{escaped}", depth + 1, max_depth)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _strings(child, f"{path}/{index}", depth + 1, max_depth)


def _structured_candidates(record: Any, file_path: str, record_index: int,
                           record_hash: str, max_depth: int) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def visit(value: Any, field_path: str, depth: int) -> None:
        if depth > max_depth:
            return
        if isinstance(value, dict):
            keys = {str(key).lower() for key in value}
            kind = None
            if {"detection", "logsource", "condition"}.issubset(keys):
                kind = "sigma_rule"
            elif {"id", "pattern", "languages"}.issubset(keys):
                kind = "semgrep_rule"
            elif "runs" in keys and ("version" in keys or "$schema" in keys):
                kind = "sarif_document"
            if kind:
                found.append({
                    "artifact_type": kind,
                    "file": file_path,
                    "record_index": record_index,
                    "field_path": field_path,
                    "record_sha256": record_hash,
                })
            for key, child in value.items():
                if isinstance(key, str):
                    escaped = key.replace("~", "~0").replace("/", "~1")[:160]
                    visit(child, f"{field_path}/{escaped}", depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, f"{field_path}/{index}", depth + 1)

    visit(record, "$", 0)
    return found


def _record_candidates(record: Any, file_path: str, record_index: int,
                       record_hash: str, limits: AuditLimits) -> list[dict[str, Any]]:
    found = _structured_candidates(
        record, file_path, record_index, record_hash, limits.max_depth
    )
    seen = {
        (item["artifact_type"], item["field_path"])
        for item in found
    }
    for field_path, text in _strings(record, max_depth=limits.max_depth):
        encoded = text.encode("utf-8", errors="replace")
        if len(encoded) > limits.max_text_bytes:
            continue
        text_hash = _digest(encoded)
        for kind, pattern in PATTERNS.items():
            if not pattern.search(text):
                continue
            key = (kind, field_path)
            if key in seen:
                continue
            seen.add(key)
            found.append({
                "artifact_type": kind,
                "file": file_path,
                "record_index": record_index,
                "field_path": field_path,
                "record_sha256": record_hash,
                "content_sha256": text_hash,
                "content_bytes": len(encoded),
            })
    return found


def _license_evidence(root: Path) -> dict[str, Any]:
    for name in ("LICENSE", "LICENSE.txt", "LICENCE", "LICENCE.txt"):
        path = root / name
        if not path.is_file() or path.is_symlink():
            continue
        try:
            with path.open("rb") as stream:
                content = stream.read(1_048_577)
        except OSError:
            return {"path": name, "status": "unreadable", "spdx_id": None}
        if len(content) > 1_048_576:
            content = content[:1_048_576]
        text = content.decode("utf-8", errors="replace")
        match = SPDX_PATTERN.search(text)
        return {
            "path": name,
            "sha256": _digest(content),
            "spdx_id": match.group(1) if match else None,
            "status": "present_requires_human_interpretation",
            "scope": "repository-level only; not per-file proof",
        }
    return {
        "path": None,
        "sha256": None,
        "spdx_id": None,
        "status": "not_found",
        "scope": "per-file provenance and rights remain unverified",
    }


def _discover(root: Path, max_files: int) -> tuple[list[Path], bool]:
    found: list[Path] = []
    for current, directories, filenames in os.walk(root, followlinks=False):
        base = Path(current)
        directories[:] = sorted(
            name for name in directories
            if name not in SKIP_DIRS and not name.startswith(".")
            and not (base / name).is_symlink()
        )
        for filename in sorted(filenames):
            path = base / filename
            if filename.startswith(".") or path.is_symlink():
                continue
            if path.suffix.lower() in EXTENSIONS:
                found.append(path)
                if len(found) > max_files:
                    return found[:max_files], True
    return found, False


def _file_result(relative: str, size: int, fmt: str) -> dict[str, Any]:
    return {
        "path": relative, "size_bytes": size, "format": fmt,
        "sha256": None, "status": "not_assessed", "skip_reason": None,
        "records_seen": 0, "records_assessed": 0,
        "invalid_records": 0, "duplicate_records": 0,
        "oversized_records": 0, "candidate_counts": {},
    }


def _audit_jsonl(path: Path, relative: str, size: int,
                 limits: AuditLimits) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    result = _file_result(relative, size, "jsonl")
    candidates: list[dict[str, Any]] = []
    hashes: set[str] = set()
    counts: Counter[str] = Counter()
    file_hash = hashlib.sha256()
    partial = False
    line_number = 0

    with path.open("rb") as stream:
        while True:
            line = stream.readline(limits.max_line_bytes + 1)
            if not line:
                break
            line_number += 1
            file_hash.update(line)
            if len(line) > limits.max_line_bytes:
                result["oversized_records"] += 1
                partial = True
                while line and not line.endswith(b"\n"):
                    line = stream.readline(65_536)
                    file_hash.update(line)
                continue
            payload = line.strip()
            if not payload:
                continue
            result["records_seen"] += 1
            if result["records_assessed"] >= limits.max_records_per_file:
                partial = True
                continue
            try:
                record = json.loads(payload.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                result["invalid_records"] += 1
                partial = True
                continue
            record_hash = _digest(payload)
            if record_hash in hashes:
                result["duplicate_records"] += 1
                continue
            hashes.add(record_hash)
            result["records_assessed"] += 1
            for item in _record_candidates(
                record, relative, line_number, record_hash, limits
            ):
                counts[item["artifact_type"]] += 1
                if len(candidates) < limits.max_candidate_entries:
                    candidates.append(item)
                else:
                    partial = True

    result["sha256"] = file_hash.hexdigest()
    result["candidate_counts"] = dict(sorted(counts.items()))
    result["status"] = "partial" if partial else "complete"
    return result, candidates


def _audit_json(path: Path, relative: str, size: int,
                limits: AuditLimits) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    result = _file_result(relative, size, "json")
    candidates: list[dict[str, Any]] = []
    data = path.read_bytes()
    result["sha256"] = _digest(data)
    try:
        parsed = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        result["invalid_records"] = 1
        result["skip_reason"] = "invalid_json"
        result["status"] = "partial"
        return result, candidates

    records = parsed if isinstance(parsed, list) else [parsed]
    result["records_seen"] = len(records)
    hashes: set[str] = set()
    counts: Counter[str] = Counter()
    partial = len(records) > limits.max_records_per_file
    for index, record in enumerate(records[:limits.max_records_per_file]):
        try:
            raw = _canonical_bytes(record)
        except (TypeError, ValueError, RecursionError):
            result["invalid_records"] += 1
            partial = True
            continue
        record_hash = _digest(raw)
        if record_hash in hashes:
            result["duplicate_records"] += 1
            continue
        hashes.add(record_hash)
        result["records_assessed"] += 1
        for item in _record_candidates(record, relative, index, record_hash, limits):
            counts[item["artifact_type"]] += 1
            if len(candidates) < limits.max_candidate_entries:
                candidates.append(item)
            else:
                partial = True
    if partial and len(records) > limits.max_records_per_file:
        result["skip_reason"] = "record_limit_reached"
    result["candidate_counts"] = dict(sorted(counts.items()))
    result["status"] = "partial" if partial else "complete"
    return result, candidates


def audit_directory(root: Path, limits: AuditLimits | None = None) -> dict[str, Any]:
    limits = limits or AuditLimits()
    root = root.expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"source directory does not exist: {root}")

    paths, discovery_truncated = _discover(root, limits.max_files)
    files: list[dict[str, Any]] = []
    candidate_index: list[dict[str, Any]] = []
    total_bytes = 0
    partial = discovery_truncated

    for path in paths:
        relative = path.relative_to(root).as_posix()
        try:
            size = path.stat().st_size
        except OSError:
            item = _file_result(relative, 0, path.suffix.lower().lstrip("."))
            item["skip_reason"] = "stat_failed"
            files.append(item)
            partial = True
            continue

        fmt = path.suffix.lower().lstrip(".")
        reason = None
        if size > limits.max_file_bytes:
            reason = "file_size_limit"
        elif total_bytes + size > limits.max_total_bytes:
            reason = "total_size_limit"
        elif fmt == "json" and size > limits.max_json_bytes:
            reason = "json_memory_limit"

        if reason:
            item = _file_result(relative, size, fmt)
            item["skip_reason"] = reason
            files.append(item)
            partial = True
            continue

        total_bytes += size
        try:
            if fmt == "jsonl":
                item, candidates = _audit_jsonl(path, relative, size, limits)
            else:
                item, candidates = _audit_json(path, relative, size, limits)
        except OSError:
            item = _file_result(relative, size, fmt)
            item["skip_reason"] = "read_failed"
            candidates = []
            partial = True

        if item["status"] != "complete":
            partial = True
        files.append(item)
        remaining = max(0, limits.max_candidate_entries - len(candidate_index))
        if len(candidates) > remaining:
            candidates = candidates[:remaining]
            partial = True
        candidate_index.extend(candidates)

    totals: Counter[str] = Counter()
    for item in files:
        totals.update(item["candidate_counts"])

    return {
        "schema": REPORT_SCHEMA,
        "source_name": root.name,
        "status": "partial" if partial else "complete",
        "limits": asdict(limits),
        "license_evidence": _license_evidence(root),
        "summary": {
            "discovered_files": len(paths),
            "assessed_files": sum(item["sha256"] is not None for item in files),
            "skipped_files": sum(item["sha256"] is None for item in files),
            "bytes_assessed": total_bytes,
            "records_seen": sum(item["records_seen"] for item in files),
            "records_assessed": sum(item["records_assessed"] for item in files),
            "invalid_records": sum(item["invalid_records"] for item in files),
            "duplicate_records": sum(item["duplicate_records"] for item in files),
            "candidate_artifacts": dict(sorted(totals.items())),
        },
        "files": files,
        "candidate_index": candidate_index,
        "interpretation": {
            "raw_content_included": False,
            "source_execution_performed": False,
            "rule_registry_modified": False,
            "candidate_status": "requires_human_review_and_golden_tests",
            "license_scope": (
                "A repository-level LICENSE is evidence only; it does not "
                "establish rights or provenance for every embedded item."
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit JSON/JSONL cybersecurity corpora without executing content."
    )
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-file-bytes", type=int, default=AuditLimits().max_file_bytes)
    parser.add_argument("--max-json-bytes", type=int, default=AuditLimits().max_json_bytes)
    parser.add_argument("--max-total-bytes", type=int, default=AuditLimits().max_total_bytes)
    parser.add_argument("--max-files", type=int, default=AuditLimits().max_files)
    parser.add_argument(
        "--max-records-per-file", type=int,
        default=AuditLimits().max_records_per_file,
    )
    parser.add_argument("--max-line-bytes", type=int, default=AuditLimits().max_line_bytes)
    parser.add_argument("--max-text-bytes", type=int, default=AuditLimits().max_text_bytes)
    parser.add_argument("--max-depth", type=int, default=AuditLimits().max_depth)
    parser.add_argument(
        "--max-candidate-entries", type=int,
        default=AuditLimits().max_candidate_entries,
    )
    args = parser.parse_args(argv)
    try:
        limits = AuditLimits(
            max_file_bytes=args.max_file_bytes,
            max_json_bytes=args.max_json_bytes,
            max_total_bytes=args.max_total_bytes,
            max_files=args.max_files,
            max_records_per_file=args.max_records_per_file,
            max_line_bytes=args.max_line_bytes,
            max_text_bytes=args.max_text_bytes,
            max_depth=args.max_depth,
            max_candidate_entries=args.max_candidate_entries,
        )
    except ValueError as exc:
        parser.error(str(exc))
    report = audit_directory(args.root, limits)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    counts = report["summary"]["candidate_artifacts"]
    print(
        f"{report['status']}: {report['summary']['assessed_files']} files, "
        f"{report['summary']['records_assessed']} records, "
        f"{sum(counts.values())} candidate artifacts"
    )
    return 0 if report["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
