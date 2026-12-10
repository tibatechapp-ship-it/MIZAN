"""Rights-gated, deterministic metadata ingestion for MIZAN knowledge sources.

This module stores fingerprints and provenance, never raw third-party records.
Content ingestion requires an explicit rights approval in the source registry.
"""
from __future__ import annotations

import hashlib
import stat
from contextlib import nullcontext
import json
import os
from pathlib import Path
from typing import Any, Iterable, Iterator

REGISTRY_SCHEMA = "mizan.knowledge-source-registry.v1"
MANIFEST_SCHEMA = "mizan.knowledge-ingestion-manifest.v1"
MAX_SOURCE_REGISTRY_BYTES = 1_048_576


class KnowledgeIngestionError(ValueError):
    """Raised when source metadata or ingestion limits are invalid."""


class RightsGateError(KnowledgeIngestionError):
    """Raised when content ingestion is not approved for a source."""


def _canonical_bytes(record: Any) -> bytes:
    return json.dumps(
        record, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_file(
    path: Path, chunk_bytes: int = 1024 * 1024, *, max_bytes: int | None = None
) -> str:
    """Hash a file incrementally, optionally enforcing a hard byte budget."""
    if (not isinstance(chunk_bytes, int) or isinstance(chunk_bytes, bool)
            or chunk_bytes <= 0):
        raise KnowledgeIngestionError("chunk_bytes must be a positive integer")
    if max_bytes is not None and (
        not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0
    ):
        raise KnowledgeIngestionError("max_bytes must be a positive integer")
    source_path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        path_before = source_path.lstat()
        if not stat.S_ISREG(path_before.st_mode):
            raise KnowledgeIngestionError("hash input must be a regular, non-symlink file")
        fd = os.open(source_path, flags)
    except KnowledgeIngestionError:
        raise
    except OSError as exc:
        raise KnowledgeIngestionError(
            f"cannot safely open hash input: {type(exc).__name__}"
        ) from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or (
            path_before.st_dev, path_before.st_ino
        ) != (before.st_dev, before.st_ino):
            raise KnowledgeIngestionError("hash input path changed or is not a regular file")
        initial_size = before.st_size
        if max_bytes is not None and initial_size > max_bytes:
            raise KnowledgeIngestionError("file exceeds max_file_bytes while hashing")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                budget = chunk_bytes if max_bytes is None else min(
                    chunk_bytes, max_bytes - total + 1
                )
                chunk = stream.read(budget)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise KnowledgeIngestionError("file exceeds max_file_bytes while hashing")
                digest.update(chunk)
        after = os.fstat(fd)
        try:
            path_after = source_path.lstat()
        except OSError as exc:
            raise KnowledgeIngestionError("hash input path changed while hashing") from exc
        if not stat.S_ISREG(path_after.st_mode) or (
            path_after.st_dev, path_after.st_ino
        ) != (after.st_dev, after.st_ino):
            raise KnowledgeIngestionError("hash input path changed while hashing")
        before_identity = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if before_identity != after_identity or total != after.st_size:
            raise KnowledgeIngestionError("file changed while hashing")
    finally:
        os.close(fd)
    return digest.hexdigest()


def load_source_registry(path: Path) -> dict[str, Any]:
    """Read a bounded registry through one verified, non-symlink file descriptor."""
    source_path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        path_before = source_path.lstat()
        if not stat.S_ISREG(path_before.st_mode):
            raise KnowledgeIngestionError(
                "source registry must be a regular, non-symlink file"
            )
        fd = os.open(source_path, flags)
    except KnowledgeIngestionError:
        raise
    except OSError as exc:
        raise KnowledgeIngestionError(
            f"cannot safely open source registry: {type(exc).__name__}"
        ) from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or (
            path_before.st_dev, path_before.st_ino
        ) != (before.st_dev, before.st_ino):
            raise KnowledgeIngestionError(
                "source registry path changed or is not a regular file"
            )
        if before.st_size > MAX_SOURCE_REGISTRY_BYTES:
            raise KnowledgeIngestionError("source registry exceeds the 1 MiB size limit")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_SOURCE_REGISTRY_BYTES + 1)
        after = os.fstat(fd)
        try:
            path_after = source_path.lstat()
        except OSError as exc:
            raise KnowledgeIngestionError(
                "source registry path changed while reading"
            ) from exc
        if not stat.S_ISREG(path_after.st_mode) or (
            path_after.st_dev, path_after.st_ino
        ) != (after.st_dev, after.st_ino):
            raise KnowledgeIngestionError("source registry path changed while reading")
        if len(raw) > MAX_SOURCE_REGISTRY_BYTES or after.st_size > MAX_SOURCE_REGISTRY_BYTES:
            raise KnowledgeIngestionError("source registry exceeds the 1 MiB size limit")
        before_identity = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if before_identity != after_identity or len(raw) != after.st_size:
            raise KnowledgeIngestionError("source registry changed while reading")
    finally:
        os.close(fd)
    try:
        registry = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise KnowledgeIngestionError(f"cannot read source registry: {type(exc).__name__}") from exc
    if not isinstance(registry, dict) or registry.get("schema") != REGISTRY_SCHEMA:
        raise KnowledgeIngestionError("unsupported knowledge source registry schema")
    sources = registry.get("sources")
    if not isinstance(sources, list):
        raise KnowledgeIngestionError("registry sources must be a list")
    seen: set[str] = set()
    for source in sources:
        if not isinstance(source, dict):
            raise KnowledgeIngestionError("each source entry must be an object")
        source_id = source.get("source_id")
        url = source.get("url")
        if not isinstance(source_id, str) or not source_id.strip() or source_id in seen:
            raise KnowledgeIngestionError("source_id values must be non-empty and unique")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise KnowledgeIngestionError(f"{source_id}: source URL must use HTTPS")
        if source.get("ingestion_mode") not in {
            "metadata_only", "metadata_only_until_access_and_rights_review",
            "metadata_only_until_per_record_license_map",
            "content_review_after_file_level_license_check",
        }:
            raise KnowledgeIngestionError(f"{source_id}: unknown ingestion mode")
        seen.add(source_id)
    return registry


def _iter_json_records(path: Path, max_record_bytes: int,
                       max_records: int, max_file_bytes: int,
                       *, stream: Any = None) -> Iterator[tuple[int, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        context = nullcontext(stream) if stream is not None else path.open("rb")
        with context as stream:
            record_number = 0
            line_number = 0
            total_bytes = 0
            while True:
                # Enforce both per-record and whole-file budgets before decoding.
                remaining_file_bytes = max_file_bytes - total_bytes
                if remaining_file_bytes < 0:
                    raise KnowledgeIngestionError("file exceeds max_file_bytes")
                read_limit = min(max_record_bytes, remaining_file_bytes) + 1
                line = stream.readline(read_limit)
                if not line:
                    break
                line_number += 1
                total_bytes += len(line)
                if total_bytes > max_file_bytes:
                    raise KnowledgeIngestionError("file exceeds max_file_bytes")
                if len(line) > max_record_bytes:
                    # Stop immediately. The bounded read has already proved the
                    # record is oversized; draining an attacker-controlled line
                    # would add unbounded I/O time without improving safety.
                    raise KnowledgeIngestionError(
                        f"record {line_number} exceeds max_record_bytes"
                    )
                if not line.strip():
                    continue
                record_number += 1
                if record_number > max_records:
                    raise KnowledgeIngestionError("max_records limit reached")
                try:
                    yield line_number, json.loads(line.decode("utf-8-sig"))
                except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
                    raise KnowledgeIngestionError(
                        f"invalid JSONL record at line {line_number}"
                    ) from exc
        return
    if suffix == ".json":
        # JSON documents are bounded before parsing. This deliberately applies
        # max_record_bytes to the complete JSON document (including an array
        # container), avoiding an unbounded read before per-item validation.
        read_limit = min(max_record_bytes, max_file_bytes) + 1
        context = nullcontext(stream) if stream is not None else path.open("rb")
        with context as stream:
            raw = stream.read(read_limit)
        if len(raw) > max_file_bytes:
            raise KnowledgeIngestionError("file exceeds max_file_bytes")
        if len(raw) > max_record_bytes:
            raise KnowledgeIngestionError("JSON document exceeds max_record_bytes")
        try:
            parsed = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise KnowledgeIngestionError("invalid JSON document") from exc
        records = parsed if isinstance(parsed, list) else [parsed]
        if len(records) > max_records:
            raise KnowledgeIngestionError("max_records limit reached")
        yield from enumerate(records, 1)
        return
    if suffix == ".parquet":
        # PyArrow's row/batch API may decompress and materialize a large
        # column chunk before a decoded-record size can be checked. Until the
        # decoder can run under an enforceable memory budget, fail closed.
        raise KnowledgeIngestionError(
            "Parquet content ingestion is disabled until bounded decoding "
            "is available; convert in an isolated, resource-limited process"
        )
    raise KnowledgeIngestionError("supported formats are .json and .jsonl")


def ingest_file(
    path: Path,
    source_id: str,
    registry: dict[str, Any],
    *,
    rights_approved: bool = False,
    max_file_bytes: int = 512 * 1024 * 1024,
    max_record_bytes: int = 8 * 1024 * 1024,
    max_records: int = 250_000,
) -> dict[str, Any]:
    """Create a content-free fingerprint manifest after an explicit rights gate."""
    path = path.expanduser()
    limits = (max_file_bytes, max_record_bytes, max_records)
    if any(not isinstance(value, int) or isinstance(value, bool) or value <= 0
           for value in limits):
        raise KnowledgeIngestionError("all ingestion limits must be positive integers")
    source = next(
        (item for item in registry["sources"] if item["source_id"] == source_id),
        None,
    )
    if source is None:
        raise KnowledgeIngestionError(f"unknown source_id: {source_id}")
    if not rights_approved or source.get("rights_status") != "approved_for_mizan":
        raise RightsGateError(
            "content ingestion blocked: source requires documented rights approval"
        )

    records: dict[str, dict[str, Any]] = {}
    duplicates = 0
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise KnowledgeIngestionError(
            f"cannot safely open input file: {type(exc).__name__}"
        ) from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise KnowledgeIngestionError("input must be a regular file")
        if before.st_size > max_file_bytes:
            raise KnowledgeIngestionError("file exceeds max_file_bytes")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for index, record in _iter_json_records(
                path, max_record_bytes, max_records, max_file_bytes, stream=stream
            ):
                try:
                    canonical = _canonical_bytes(record)
                except (TypeError, ValueError, RecursionError) as exc:
                    raise KnowledgeIngestionError(
                        f"record {index} cannot be canonicalized"
                    ) from exc
                if len(canonical) > max_record_bytes:
                    raise KnowledgeIngestionError(
                        f"record {index} exceeds max_record_bytes after decoding"
                    )
                fingerprint = hashlib.sha256(canonical).hexdigest()
                if fingerprint in records:
                    duplicates += 1
                    continue
                records[fingerprint] = {
                    "record_sha256": fingerprint,
                    "source_id": source_id,
                    "source_record_index": index,
                    "source_path": path.name,
                    "license_evidence": source.get("declared_license"),
                    "rights_status": source.get("rights_status"),
                }
            stream.seek(0)
            digest = hashlib.sha256()
            total = 0
            while True:
                chunk = stream.read(min(1024 * 1024, max_file_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_file_bytes:
                    raise KnowledgeIngestionError("file exceeds max_file_bytes while hashing")
                digest.update(chunk)
        after = os.fstat(fd)
        identity_before = (before.st_dev, before.st_ino, before.st_size,
                           before.st_mtime_ns, before.st_ctime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size,
                          after.st_mtime_ns, after.st_ctime_ns)
        if identity_before != identity_after or total != after.st_size:
            raise KnowledgeIngestionError("file changed while ingesting")
        size = after.st_size
        file_sha256 = digest.hexdigest()
    finally:
        os.close(fd)

    return {
        "schema": MANIFEST_SCHEMA,
        "source": {
            "source_id": source_id,
            "name": source["name"],
            "url": source["url"],
            "declared_license": source.get("declared_license"),
            "rights_status": source.get("rights_status"),
        },
        "input": {
            "filename": path.name,
            "size_bytes": size,
            "sha256": file_sha256,
            "format": path.suffix.lower().lstrip("."),
        },
        "summary": {
            "records_seen": len(records) + duplicates,
            "unique_records": len(records),
            "duplicate_records": duplicates,
        },
        "record_index": list(records.values()),
        "interpretation": {
            "raw_record_content_stored": False,
            "source_content_executed": False,
            "rule_registry_modified": False,
            "security_validation_performed": False,
            "promotion_status": "not_promoted_requires_human_review_and_golden_tests",
        },
    }


def merge_record_indexes(*indexes: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate identical records across sources while retaining all provenance."""
    merged: dict[str, dict[str, Any]] = {}
    for index in indexes:
        for item in index:
            fingerprint = item.get("record_sha256")
            if not isinstance(fingerprint, str) or len(fingerprint) != 64:
                raise KnowledgeIngestionError("record index contains an invalid SHA-256")
            entry = merged.setdefault(fingerprint, {
                "record_sha256": fingerprint,
                "observed_in": [],
            })
            observation = {
                key: item.get(key) for key in (
                    "source_id", "source_path", "source_record_index",
                    "license_evidence", "rights_status",
                )
            }
            if observation not in entry["observed_in"]:
                entry["observed_in"].append(observation)
    result = list(merged.values())
    for entry in result:
        entry["observed_in"].sort(
            key=lambda item: (
                str(item.get("source_id")), str(item.get("source_path")),
                int(item.get("source_record_index") or 0),
            )
        )
    return sorted(result, key=lambda item: item["record_sha256"])
