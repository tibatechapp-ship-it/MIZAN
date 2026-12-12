"""Ingest measured repair-verification reports into the intelligence graph.

This adapter does not apply patches or transfer branches. It only classifies
an existing verification report and preserves the conditions behind that
classification.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Mapping


@dataclass(frozen=True, slots=True)
class RemediationIntelligence:
    remediation_id: str
    finding_id: str
    status: str
    report_sha256: str
    head_before: str
    changed_files: tuple[str, ...]
    tests_ran: bool
    tests_passed: bool
    original_finding_still_fires: bool
    new_findings_count: int
    custom_rules_errors: int
    transfer_requested: bool
    transfer_done: bool
    human_review_required: bool

    def to_dict(self) -> dict:
        return asdict(self)


def ingest_remediation_verification(report: Mapping) -> RemediationIntelligence:
    """Classify one mizan.repair-verification.v1 report conservatively."""
    if not isinstance(report, Mapping):
        raise TypeError("verification report must be a mapping")
    if report.get("schema") != "mizan.repair-verification.v1":
        raise ValueError("unsupported repair verification schema")
    request = report.get("request")
    patch = report.get("patch")
    tests = report.get("tests")
    finding = report.get("finding_check")
    transfer = report.get("transfer")
    if not all(isinstance(item, Mapping) for item in (request, patch, tests, finding, transfer)):
        raise ValueError("verification report is missing required object sections")
    if request.get("schema") != "repair-request.v1":
        raise ValueError("repair request schema mismatch")
    finding_id = request.get("finding_id")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("repair report finding_id must be non-empty")
    if finding.get("original_finding_id") != finding_id:
        raise ValueError("original finding fingerprint did not persist through verification")
    head_before = report.get("head_before")
    if not isinstance(head_before, str) or re.fullmatch(r"[0-9a-fA-F]{40}", head_before) is None:
        raise ValueError("head_before must be a full hexadecimal commit SHA")
    changed_files = patch.get("changed_files")
    if not isinstance(changed_files, list) or not changed_files or not all(
        isinstance(item, str) and item.strip()
        and not item.startswith("/") and "\\" not in item
        and all(part not in {"", ".", ".."} for part in item.split("/"))
        for item in changed_files
    ):
        raise ValueError("verification report must name safe relative POSIX changed-file paths")
    if patch.get("applied") is not True:
        raise ValueError("verification report does not attest that the patch was applied in its worktree")
    if not isinstance(tests.get("ran"), bool) or not isinstance(tests.get("passed"), bool):
        raise ValueError("tests.ran and tests.passed must be explicit booleans")
    returncode = tests.get("returncode")
    if returncode is not None and (
        not isinstance(returncode, int) or isinstance(returncode, bool)
    ):
        raise ValueError("tests.returncode must be an integer or null")
    tests_ran = tests["ran"]
    tests_passed = tests["passed"] and returncode == 0
    still_fires = finding.get("original_still_fires")
    if not isinstance(still_fires, bool):
        raise ValueError("original_still_fires must be an explicit boolean")
    new_count = finding.get("new_findings_count")
    if not isinstance(new_count, int) or isinstance(new_count, bool) or new_count < 0:
        raise ValueError("new_findings_count must be a non-negative integer")
    custom_errors = finding.get("custom_rules_errors")
    if not isinstance(custom_errors, list):
        raise ValueError("custom_rules_errors must be a list")
    human_review_required = report.get("human_review_required") is True
    verified_claim = report.get("verified")
    if not isinstance(verified_claim, bool):
        raise ValueError("verified must be an explicit boolean")
    measured_conditions = (
        tests_ran and tests_passed and not still_fires
        and new_count == 0 and not custom_errors
    )
    if verified_claim and not measured_conditions:
        raise ValueError("report claims verified but measured acceptance conditions are not satisfied")
    if not human_review_required:
        raise ValueError("human_review_required must remain true")
    status = "verified_static" if verified_claim and measured_conditions else "not_verified"
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    remediation_id = "rem_" + hashlib.sha256(
        f"{finding_id}:{head_before}:{digest}".encode("utf-8")
    ).hexdigest()[:24]
    return RemediationIntelligence(
        remediation_id=remediation_id,
        finding_id=finding_id,
        status=status,
        report_sha256=digest,
        head_before=head_before,
        changed_files=tuple(sorted(set(changed_files))),
        tests_ran=tests_ran,
        tests_passed=tests_passed,
        original_finding_still_fires=still_fires,
        new_findings_count=new_count,
        custom_rules_errors=len(custom_errors),
        transfer_requested=transfer.get("requested") is True,
        transfer_done=transfer.get("done") is True,
        human_review_required=True,
    )
