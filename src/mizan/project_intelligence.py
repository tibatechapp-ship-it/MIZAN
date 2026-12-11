"""Deterministic project snapshot comparison over MIZAN intelligence graphs."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from .intelligence_graph import IntelligenceGraph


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


def compare_project_snapshots(
    previous: IntelligenceGraph,
    current: IntelligenceGraph,
) -> ProjectIntelligenceDelta:
    """Compare immutable graph snapshots; partial input stays visibly partial."""
    if not isinstance(previous, IntelligenceGraph) or not isinstance(current, IntelligenceGraph):
        raise TypeError("previous and current must be IntelligenceGraph snapshots")
    before = dict(previous.source_digests)
    after = dict(current.source_digests)
    before_findings = _finding_ids(previous)
    after_findings = _finding_ids(current)
    payload_before = json.dumps(previous.to_dict(), sort_keys=True, separators=(",", ":"))
    payload_after = json.dumps(current.to_dict(), sort_keys=True, separators=(",", ":"))
    digest_before = hashlib.sha256(payload_before.encode()).hexdigest()
    digest_after = hashlib.sha256(payload_after.encode()).hexdigest()
    return ProjectIntelligenceDelta(
        schema="mizan.project-intelligence-delta.v1",
        status="complete" if previous.status == current.status == "complete" else "partial",
        previous_digest=digest_before,
        current_digest=digest_after,
        added_files=tuple(sorted(set(after) - set(before))),
        removed_files=tuple(sorted(set(before) - set(after))),
        changed_files=tuple(sorted(
            path for path in set(before) & set(after) if before[path] != after[path]
        )),
        added_findings=tuple(sorted(after_findings - before_findings)),
        removed_findings=tuple(sorted(before_findings - after_findings)),
    )
