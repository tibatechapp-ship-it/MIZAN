"""Deterministic project snapshot comparison over MIZAN intelligence graphs."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from .intelligence_graph import IntelligenceGraph


@dataclass(frozen=True, slots=True)
class SnapshotProvenance:
    """Immutable engine, ruleset, and configuration identity for one scan."""
    engine_revision: str
    ruleset_digest: str
    config_digest: str


@dataclass(frozen=True, slots=True)
class ProjectIntelligenceDelta:
    schema: str
    status: str
    previous_digest: str
    current_digest: str
    added_files: tuple[str, ...]
    removed_files: tuple[str, ...]
    changed_files: tuple[str, ...]
    added_findings: tuple[str, ...]
    removed_findings: tuple[str, ...]
    provenance_complete: bool = False
    previous_provenance: SnapshotProvenance | None = None
    current_provenance: SnapshotProvenance | None = None
    execution_performed: bool = False
    risk_absence_claimed: bool = False

    def to_dict(self) -> dict:
        return {
            **asdict(self),
            "added_files": list(self.added_files),
            "removed_files": list(self.removed_files),
            "changed_files": list(self.changed_files),
            "added_findings": list(self.added_findings),
            "removed_findings": list(self.removed_findings),
        }


def _finding_ids(graph: IntelligenceGraph) -> set[str]:
    return {
        node.label for node in graph.nodes
        if node.kind == "finding"
    }


def _validate_provenance(value: SnapshotProvenance) -> SnapshotProvenance:
    if not isinstance(value, SnapshotProvenance):
        raise TypeError("snapshot provenance must be a SnapshotProvenance value")
    if not isinstance(value.engine_revision, str) or not value.engine_revision.strip():
        raise ValueError("engine_revision must be a non-empty immutable revision")
    for name, digest in (
        ("ruleset_digest", value.ruleset_digest),
        ("config_digest", value.config_digest),
    ):
        if (
            not isinstance(digest, str) or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise ValueError(f"{name} must be a lowercase SHA-256 hex digest")
    return value


def compare_project_snapshots(
    previous: IntelligenceGraph,
    current: IntelligenceGraph,
    *,
    previous_provenance: SnapshotProvenance | None = None,
    current_provenance: SnapshotProvenance | None = None,
) -> ProjectIntelligenceDelta:
    """Compare immutable graph snapshots; missing provenance keeps the delta partial."""
    if not isinstance(previous, IntelligenceGraph) or not isinstance(current, IntelligenceGraph):
        raise TypeError("previous and current must be IntelligenceGraph snapshots")
    if (previous_provenance is None) != (current_provenance is None):
        raise ValueError("previous and current provenance must be supplied together")
    provenance_complete = previous_provenance is not None
    if provenance_complete:
        previous_provenance = _validate_provenance(previous_provenance)
        current_provenance = _validate_provenance(current_provenance)
    before = dict(previous.source_digests)
    after = dict(current.source_digests)
    before_findings = _finding_ids(previous)
    after_findings = _finding_ids(current)
    payload_before = json.dumps({
        "graph": previous.to_dict(),
        "provenance": asdict(previous_provenance) if previous_provenance else None,
    }, sort_keys=True, separators=(",", ":"))
    payload_after = json.dumps({
        "graph": current.to_dict(),
        "provenance": asdict(current_provenance) if current_provenance else None,
    }, sort_keys=True, separators=(",", ":"))
    digest_before = hashlib.sha256(payload_before.encode()).hexdigest()
    digest_after = hashlib.sha256(payload_after.encode()).hexdigest()
    return ProjectIntelligenceDelta(
        schema="mizan.project-intelligence-delta.v1",
        status=(
            "complete"
            if previous.status == current.status == "complete" and provenance_complete
            else "partial"
        ),
        previous_digest=digest_before,
        current_digest=digest_after,
        added_files=tuple(sorted(set(after) - set(before))),
        removed_files=tuple(sorted(set(before) - set(after))),
        changed_files=tuple(sorted(
            path for path in set(before) & set(after) if before[path] != after[path]
        )),
        added_findings=tuple(sorted(after_findings - before_findings)),
        removed_findings=tuple(sorted(before_findings - after_findings)),
        provenance_complete=provenance_complete,
        previous_provenance=previous_provenance,
        current_provenance=current_provenance,
    )
