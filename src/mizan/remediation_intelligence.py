"""Evidence-gated ingestion of measured verify-repair reports.

This module consumes reports produced by MIZAN's existing verify-repair
workflow. It never executes patches, transfers branches, or treats a
static patch-verification result as runtime reachability evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Mapping


_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_REQUIRED_CHECKS = {
    "the original finding no longer fires",
    "no new findings of any rule appeared",
    "the project's test suite passes",
}


@dataclass(frozen=True, slots=True)
class RemediationVerification:
    schema: str
    report_sha256: str
    finding_id: str
    head_before: str
    changed_files: tuple[str, ...]
    verified: bool
    status: str
    checks: tuple[dict, ...]
    new_findings_count: int
    tests_ran: bool
    tests_passed: bool
    human_review_required: bool
    transfer_requested: bool
    transfer_done: bool
    execution_surface: str
    patch_provenance: str
    isolation_limits: tuple[str, ...]
    execution_performed: bool = False
    runtime_reachability: str = "not_assessed"
    exploitability: str = "not_assessed"

    def to_dict(self) -> dict:
        return {
            **asdict(self),
            "changed_files": list(self.changed_files),
            "checks": [dict(item) for item in self.checks],
            "isolation_limits": list(self.isolation_limits),
        }


@dataclass(frozen=True, slots=True)
class RemediationGraphAssociation:
    schema: str
    report_sha256: str
    finding_id: str
    finding_node_id: str | None
    status: str
    verified: bool
    human_review_required: bool
    runtime_reachability: str = "not_assessed"
    execution_performed: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _canonical(value: Mapping) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def ingest_remediation_verification(report: Mapping) -> RemediationVerification:
    """Validate and normalize a verify-repair report without trusting its verdict."""
    if not isinstance(report, Mapping):
        raise TypeError("report must be a mapping")
    if report.get("schema") != "mizan.repair-verification.v1":
        raise ValueError("unsupported verification report schema")

    request = report.get("request")
    patch = report.get("patch")
    finding_check = report.get("finding_check")
    tests = report.get("tests")
    transfer = report.get("transfer")
    checks = report.get("checks")
    if not all(isinstance(item, Mapping) for item in (
        request, patch, finding_check, tests, transfer
    )):
        raise ValueError("verification report is missing required object sections")

    finding_id = request.get("finding_id")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("request.finding_id must be non-empty")
    if finding_check.get("original_finding_id") != finding_id:
        raise ValueError("finding identity changed between request and verification")

    head_before = report.get("head_before")
    if not isinstance(head_before, str) or not _SHA40.fullmatch(head_before):
        raise ValueError("head_before must be a full immutable commit SHA")

    changed_files = patch.get("changed_files")
    if not isinstance(changed_files, list) or not changed_files:
        raise ValueError("patch.changed_files must be a non-empty list")
    normalized_files = []
    for path in changed_files:
        if (
            not isinstance(path, str) or not path or path.startswith("/")
            or "\\" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise ValueError(f"unsafe or non-canonical changed file path: {path!r}")
        normalized_files.append(path)
    if len(set(normalized_files)) != len(normalized_files):
        raise ValueError("patch.changed_files contains duplicates")

    original_still_fires = finding_check.get("original_still_fires")
    new_count = finding_check.get("new_findings_count")
    new_findings = finding_check.get("new_findings")
    if type(original_still_fires) is not bool:
        raise ValueError("finding_check.original_still_fires must be boolean")
    if isinstance(new_count, bool) or not isinstance(new_count, int) or new_count < 0:
        raise ValueError("finding_check.new_findings_count must be non-negative")
    if not isinstance(new_findings, list) or len(new_findings) != new_count:
        raise ValueError("new_findings_count does not match new_findings")

    tests_ran = tests.get("ran")
    tests_passed = tests.get("passed")
    if type(tests_ran) is not bool or type(tests_passed) is not bool:
        raise ValueError("tests.ran and tests.passed must be booleans")
    if tests_passed and not tests_ran:
        raise ValueError("tests cannot pass when they did not run")

    if not isinstance(checks, list):
        raise ValueError("checks must be a list")
    measured = {}
    normalized_checks = []
    for check in checks:
        if not isinstance(check, Mapping):
            raise ValueError("each check must be an object")
        what = check.get("what")
        status = check.get("status")
        passed = check.get("passed")
        if not isinstance(what, str) or not what.strip():
            raise ValueError("check.what must be non-empty")
        if status == "measured":
            if type(passed) is not bool:
                raise ValueError("measured checks require a boolean passed value")
            measured[what] = passed
        elif status == "declared-only":
            if passed is not None:
                raise ValueError("declared-only checks cannot claim a measured result")
        else:
            raise ValueError("unknown verification check status")
        normalized_checks.append({
            "what": what,
            "status": status,
            "passed": passed,
        })

    if not _REQUIRED_CHECKS.issubset(measured):
        raise ValueError("required measured verification checks are missing")
    checks_pass = all(measured[name] for name in _REQUIRED_CHECKS)
    conditions_pass = (
        not original_still_fires and new_count == 0 and tests_ran and tests_passed
        and checks_pass
    )
    claimed_verified = report.get("verified")
    if type(claimed_verified) is not bool:
        raise ValueError("verified must be boolean")
    if claimed_verified and not conditions_pass:
        raise ValueError("report claims verified but measured checks do not support it")

    human_review_required = report.get("human_review_required")
    if human_review_required is not True:
        raise ValueError("human_review_required must remain true")
    transfer_requested = transfer.get("requested")
    transfer_done = transfer.get("done")
    if type(transfer_requested) is not bool or type(transfer_done) is not bool:
        raise ValueError("transfer.requested and transfer.done must be booleans")
    if transfer_done and not transfer_requested:
        raise ValueError("transfer cannot be done unless it was requested")

    isolation_limits = report.get("isolation_limits")
    if not isinstance(isolation_limits, list) or not isolation_limits or any(
        not isinstance(item, str) or not item.strip() for item in isolation_limits
    ):
        raise ValueError("isolation_limits must contain explicit limitations")

    execution_surface = report.get("execution_surface")
    patch_provenance = report.get("patch_provenance")
    if execution_surface not in {"host", "container"}:
        raise ValueError("execution_surface must be host or container")
    if patch_provenance not in {"trusted", "untrusted"}:
        raise ValueError("patch_provenance must be trusted or untrusted")

    return RemediationVerification(
        schema="mizan.remediation-verification-evidence.v1",
        report_sha256=hashlib.sha256(_canonical(report)).hexdigest(),
        finding_id=finding_id,
        head_before=head_before,
        changed_files=tuple(sorted(normalized_files)),
        verified=claimed_verified,
        status="patch_verified" if claimed_verified else "not_verified",
        checks=tuple(sorted(normalized_checks, key=lambda item: item["what"])),
        new_findings_count=new_count,
        tests_ran=tests_ran,
        tests_passed=tests_passed,
        human_review_required=True,
        transfer_requested=transfer_requested,
        transfer_done=transfer_done,
        execution_surface=execution_surface,
        patch_provenance=patch_provenance,
        isolation_limits=tuple(sorted(isolation_limits)),
    )


def associate_remediation_verification(
    graph,
    report: Mapping,
) -> RemediationGraphAssociation:
    """Link a normalized report to an existing finding node without mutating the graph."""
    record = ingest_remediation_verification(report)
    nodes = getattr(graph, "nodes", None)
    if nodes is None:
        raise TypeError("graph must expose a nodes collection")
    finding = next((
        node for node in nodes
        if node.kind == "finding" and node.label == record.finding_id
    ), None)
    return RemediationGraphAssociation(
        schema="mizan.remediation-graph-association.v1",
        report_sha256=record.report_sha256,
        finding_id=record.finding_id,
        finding_node_id=finding.node_id if finding is not None else None,
        status="linked" if finding is not None else "finding_not_in_graph",
        verified=record.verified,
        human_review_required=True,
    )
