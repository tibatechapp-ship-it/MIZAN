"""Reproducible benchmark metrics and publication gate."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Mapping

_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_HEX256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class BenchmarkCounts:
    tp: int
    fp: int
    tn: int
    fn: int


@dataclass(frozen=True, slots=True)
class BenchmarkMetrics:
    precision: float | None
    recall: float | None
    f1: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None


@dataclass(frozen=True, slots=True)
class BenchmarkRun:
    engine_revision: str
    corpus_id: str
    corpus_revision: str
    corpus_license_reviewed: bool
    labels_independently_reviewed: bool
    tool_versions: Mapping[str, str]
    counts: BenchmarkCounts
    files_total: int
    files_assessed: int
    files_skipped: int
    unsupported_constructs: int
    unsupported_manifest: tuple[str, ...]
    run_count: int
    output_digests: tuple[str, ...]
    scan_complete: bool
    exclusions: tuple[str, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class BenchmarkGate:
    schema: str
    publishable: bool
    reasons: tuple[str, ...]
    metrics: BenchmarkMetrics
    counts: BenchmarkCounts
    files_total: int
    files_assessed: int
    files_skipped: int
    unsupported_constructs: int
    engine_revision: str
    corpus_id: str
    corpus_revision: str
    tool_versions: tuple[tuple[str, str], ...]
    deterministic: bool
    corpus_license_reviewed: bool
    labels_independently_reviewed: bool
    scan_complete: bool
    run_count: int
    output_digests: tuple[str, ...]
    unsupported_manifest: tuple[str, ...]
    exclusions: tuple[str, ...]
    limitations: tuple[str, ...]
    execution_performed: bool = False

    def to_dict(self) -> dict:
        return {
            "schema": self.schema, "publishable": self.publishable,
            "reasons": list(self.reasons), "metrics": asdict(self.metrics),
            "counts": asdict(self.counts), "files_total": self.files_total,
            "files_assessed": self.files_assessed, "files_skipped": self.files_skipped,
            "unsupported_constructs": self.unsupported_constructs,
            "engine_revision": self.engine_revision, "corpus_id": self.corpus_id,
            "corpus_revision": self.corpus_revision,
            "tool_versions": [{"name": n, "version": v} for n, v in self.tool_versions],
            "deterministic": self.deterministic,
            "corpus_license_reviewed": self.corpus_license_reviewed,
            "labels_independently_reviewed": self.labels_independently_reviewed,
            "scan_complete": self.scan_complete,
            "run_count": self.run_count,
            "output_digests": list(self.output_digests),
            "unsupported_manifest": list(self.unsupported_manifest),
            "exclusions": list(self.exclusions),
            "limitations": list(self.limitations),
            "execution_performed": False,
        }


def _nonnegative(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


def calculate_metrics(counts: BenchmarkCounts) -> BenchmarkMetrics:
    if not isinstance(counts, BenchmarkCounts):
        raise TypeError("counts must be BenchmarkCounts")
    for name in ("tp", "fp", "tn", "fn"):
        _nonnegative(getattr(counts, name), name)
    pden, rden = counts.tp + counts.fp, counts.tp + counts.fn
    fpden, fnden = counts.fp + counts.tn, counts.fn + counts.tp
    precision = counts.tp / pden if pden else None
    recall = counts.tp / rden if rden else None
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        # Both denominators exist and there are no true positives: F1 is zero.
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return BenchmarkMetrics(
        precision, recall, f1,
        counts.fp / fpden if fpden else None,
        counts.fn / fnden if fnden else None,
    )


def evaluate_benchmark_run(run: BenchmarkRun) -> BenchmarkGate:
    if not isinstance(run, BenchmarkRun):
        raise TypeError("run must be BenchmarkRun")
    for name in ("files_total", "files_assessed", "files_skipped",
                 "unsupported_constructs", "run_count"):
        _nonnegative(getattr(run, name), name)
    reasons = []
    if not isinstance(run.engine_revision, str) or not _SHA.fullmatch(run.engine_revision):
        reasons.append("engine_revision_not_immutable")
    if (
        not isinstance(run.corpus_id, str) or not run.corpus_id.strip()
        or not isinstance(run.corpus_revision, str)
        or not _SHA.fullmatch(run.corpus_revision)
    ):
        reasons.append("corpus_identity_or_revision_not_immutable")
    if run.corpus_license_reviewed is not True:
        reasons.append("corpus_license_not_reviewed")
    if run.labels_independently_reviewed is not True:
        reasons.append("ground_truth_not_independently_reviewed")
    if not isinstance(run.tool_versions, Mapping) or not run.tool_versions or any(
        not isinstance(n, str) or not n.strip()
        or not isinstance(v, str) or not v.strip()
        or v.lower() in {"latest", "unknown", "unversioned"}
        for n, v in run.tool_versions.items()
    ):
        reasons.append("tool_versions_not_pinned")
    if run.files_assessed + run.files_skipped != run.files_total:
        reasons.append("file_accounting_incomplete")
    if (
        not isinstance(run.unsupported_manifest, (tuple, list))
        or len(run.unsupported_manifest) != run.unsupported_constructs
        or any(not isinstance(x, str) or not x.strip() for x in run.unsupported_manifest)
    ):
        reasons.append("unsupported_constructs_not_fully_accounted")
    if run.scan_complete is not True:
        reasons.append("scan_incomplete")
    digests_valid = (
        isinstance(run.output_digests, (tuple, list))
        and all(isinstance(x, str) and _HEX256.fullmatch(x) for x in run.output_digests)
    )
    deterministic = (
        digests_valid and len(run.output_digests) == run.run_count
        and len(run.output_digests) >= 2
        and len(set(run.output_digests)) == 1 and run.run_count >= 2
    )
    if not deterministic:
        reasons.append("determinism_not_demonstrated")
    if (
        not isinstance(run.exclusions, (tuple, list)) or not run.exclusions
        or any(not isinstance(x, str) or not x.strip() for x in run.exclusions)
    ):
        reasons.append("exclusions_not_recorded")
    if (
        not isinstance(run.limitations, (tuple, list)) or not run.limitations
        or any(not isinstance(x, str) or not x.strip() for x in run.limitations)
    ):
        reasons.append("limitations_not_recorded")
    return BenchmarkGate(
        "mizan.benchmark-gate.v1", not reasons, tuple(sorted(set(reasons))),
        calculate_metrics(run.counts), run.counts, run.files_total,
        run.files_assessed, run.files_skipped, run.unsupported_constructs,
        run.engine_revision, run.corpus_id, run.corpus_revision,
        tuple(sorted(run.tool_versions.items())) if (
            isinstance(run.tool_versions, Mapping)
            and all(isinstance(k, str) and isinstance(v, str)
                    for k, v in run.tool_versions.items())
        ) else (),
        deterministic, run.corpus_license_reviewed is True,
        run.labels_independently_reviewed is True, run.scan_complete is True,
        run.run_count,
        tuple(run.output_digests) if isinstance(run.output_digests, (tuple, list)) else (),
        tuple(run.unsupported_manifest) if isinstance(run.unsupported_manifest, (tuple, list)) else (),
        tuple(run.exclusions) if isinstance(run.exclusions, (tuple, list)) else (),
        tuple(run.limitations) if isinstance(run.limitations, (tuple, list)) else (),
    )


def benchmark_digest(gate: BenchmarkGate) -> str:
    payload = json.dumps(gate.to_dict(), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()
