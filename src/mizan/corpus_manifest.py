"""Validate provenance and rights metadata for benchmark corpus intake."""
from __future__ import annotations
import re
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any, Mapping

_SCHEMA = "mizan.benchmark-corpus.v1"
_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_SHA64 = re.compile(r"^[0-9a-f]{64}$")
_SAMPLE_TYPES = {"positive", "negative", "boundary", "real_world"}
_REDISTRIBUTION = {"allowed", "reference_only", "prohibited"}
_REVIEW_STATES = {"approved", "reference_only", "not_reviewed"}

def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())

def _timestamp(value: Any) -> bool:
    if not _nonempty(value):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None

def _safe_relative_path(value: Any) -> bool:
    if not _nonempty(value) or "\\" in value:
        return False
    path = PurePosixPath(value)
    return bool(path.parts) and not path.is_absolute() and all(part not in {"", ".", ".."} for part in path.parts)

def validate_corpus_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a corpus manifest; never treats tool output as ground truth."""
    if not isinstance(manifest, Mapping):
        raise TypeError("manifest must be an object")
    if manifest.get("schema") != _SCHEMA:
        raise ValueError(f"schema must be {_SCHEMA}")
    if not _nonempty(manifest.get("corpus_id")) or not _nonempty(manifest.get("revision")):
        raise ValueError("corpus_id and revision are required")
    sources = manifest.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("sources must be a non-empty list")

    source_ids: set[str] = set()
    sample_ids: set[str] = set()
    total_samples = reviewed_samples = eligible_samples = 0
    source_summaries = []
    for source_index, source in enumerate(sources):
        if not isinstance(source, Mapping):
            raise TypeError(f"source {source_index} must be an object")
        source_id = source.get("source_id")
        if not _nonempty(source_id) or source_id in source_ids:
            raise ValueError(f"source {source_index} has a missing or duplicate source_id")
        source_ids.add(source_id)
        if (not _nonempty(source.get("source_url")) or not source["source_url"].startswith("https://")\n                or not _nonempty(source.get("repository"))):
            raise ValueError(f"source {source_id} requires source_url and repository")
        if not _nonempty(source.get("commit")) or not _SHA40.fullmatch(source["commit"]):
            raise ValueError(f"source {source_id} commit must be a full immutable SHA-1")
        if not _timestamp(source.get("retrieved_at")):
            raise ValueError(f"source {source_id} retrieved_at must be timezone-aware ISO-8601")

        license_info = source.get("license")
        if not isinstance(license_info, Mapping):
            raise ValueError(f"source {source_id} requires license metadata")
        if not _nonempty(license_info.get("identifier")):
            raise ValueError(f"source {source_id} license identifier is required")
        redistribution = license_info.get("redistribution")
        review_status = license_info.get("review_status")
        if not isinstance(redistribution, str) or redistribution not in _REDISTRIBUTION:
            raise ValueError(f"source {source_id} has invalid redistribution decision")
        if not isinstance(review_status, str) or review_status not in _REVIEW_STATES:
            raise ValueError(f"source {source_id} has invalid license review_status")
        if review_status == "approved":
            if not all(_nonempty(license_info.get(key)) for key in ("reviewer", "review_ref")):
                raise ValueError(f"source {source_id} approved license review requires reviewer and review_ref")
            if not _timestamp(license_info.get("reviewed_at")):
                raise ValueError(f"source {source_id} approved license review requires reviewed_at")

        samples = source.get("samples")
        if not isinstance(samples, list) or not samples:
            raise ValueError(f"source {source_id} samples must be a non-empty list")
        source_eligible = redistribution == "allowed" and review_status == "approved"
        source_reviewed = source_publishable = 0
        for sample_index, sample in enumerate(samples):
            if not isinstance(sample, Mapping):
                raise TypeError(f"sample {source_id}[{sample_index}] must be an object")
            sample_id = sample.get("sample_id")
            if not _nonempty(sample_id) or sample_id in sample_ids:
                raise ValueError(f"source {source_id} has a missing or duplicate sample_id")
            sample_ids.add(sample_id)
            total_samples += 1
            if not _safe_relative_path(sample.get("path")):
                raise ValueError(f"sample {sample_id} path must be a safe relative POSIX path")
            if not _nonempty(sample.get("sha256")) or not _SHA64.fullmatch(sample["sha256"]):
                raise ValueError(f"sample {sample_id} sha256 must be 64 lowercase hex characters")
            if (not _nonempty(sample.get("language")) or not isinstance(sample.get("sample_type"), str)\n                    or sample["sample_type"] not in _SAMPLE_TYPES):
                raise ValueError(f"sample {sample_id} requires language and a supported sample_type")
            adjudication = sample.get("adjudication")
            if not isinstance(adjudication, Mapping):
                raise ValueError(f"sample {sample_id} requires an adjudication record")
            status = adjudication.get("status")
            if status == "reviewed":
                if type(adjudication.get("expected")) is not bool:
                    raise ValueError(f"sample {sample_id} reviewed expected label must be boolean")
                if not all(_nonempty(adjudication.get(key)) for key in ("reviewer", "rationale", "review_ref")):
                    raise ValueError(f"sample {sample_id} reviewed label requires reviewer, rationale, and review_ref")
                if not _timestamp(adjudication.get("reviewed_at")):
                    raise ValueError(f"sample {sample_id} reviewed label requires reviewed_at")
                reviewed_samples += 1
                source_reviewed += 1
                if source_eligible:
                    eligible_samples += 1
                    source_publishable += 1
            elif status == "pending":
                if adjudication.get("expected") is not None:
                    raise ValueError(f"sample {sample_id} pending label must have expected=null")
            else:
                raise ValueError(f"sample {sample_id} adjudication status must be reviewed or pending")
        source_summaries.append({
            "source_id": source_id, "sample_count": len(samples),
            "license_review_status": review_status, "redistribution": redistribution,
            "reviewed_sample_count": source_reviewed,
            "publication_eligible_sample_count": source_publishable,
        })
    return {
        "schema": "mizan.benchmark-corpus-validation.v1",
        "corpus_id": manifest["corpus_id"], "revision": manifest["revision"],
        "source_count": len(sources), "sample_count": total_samples,
        "reviewed_sample_count": reviewed_samples,
        "publication_eligible_sample_count": eligible_samples,
        "publication_eligible": total_samples > 0 and eligible_samples == total_samples,
        "sources": source_summaries,
        "limitations": [
            "manifest_validation_does_not_verify_remote_source_or_file_bytes",
            "license_review_is_an_auditable_attestation_not_legal_advice",
            "adjudication_must_be_independent_of_scanner_outputs",
            "tool_agreement_is_not_ground_truth",
        ],
    }
