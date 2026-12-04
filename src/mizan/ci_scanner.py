"""Read-only CI/CD configuration scanner."""

import os
import re
from pathlib import Path

import yaml

from ._version import __version__
from .rule_catalog import CI_FINDING_RULE_IDS

IGNORED_DIRS = {
    ".git", ".venv", "venv", "__pycache__",
    "node_modules", "dist", "build",
    ".pytest_cache", ".mypy_cache",
}

def _checkout_credential_findings(document, content, relative):
    """Flag checkout steps unless credential persistence is explicitly disabled."""
    findings = []
    jobs = document.get("jobs", {}) if isinstance(document, dict) else {}
    if not isinstance(jobs, dict):
        return findings

    checkout_lines = iter(
        content.count("\n", 0, match.start()) + 1
        for match in re.finditer(
            r"""(?im)^[ \t]*(?:-[ \t]*)?uses[ \t]*:[ \t]*["']?actions/checkout@""",
            content,
        )
    )
    missing = object()

    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps", [])
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if not isinstance(uses, str) or not uses.lower().startswith(
                "actions/checkout@"
            ):
                continue

            line = next(checkout_lines, 1)
            options = step.get("with")
            if not isinstance(options, dict):
                options = {}
            persist = options.get("persist-credentials", missing)
            explicitly_false = persist is False or (
                isinstance(persist, str) and persist.strip().lower() == "false"
            )
            if explicitly_false:
                continue

            state = (
                "omitted (the action default is true)"
                if persist is missing
                else "not explicitly false"
            )
            findings.append({
                "file": relative,
                "line": line,
                "rule": CI_FINDING_RULE_IDS[4],
                "severity": "medium",
                "message": (
                    "Checkout persists Git credentials: "
                    f"persist-credentials is {state}."
                ),
            })
    return findings


def find_ci_files(root):
    """Locate CI configuration files in the repository."""
    for current, dirs, filenames in os.walk(root):
        dirs[:] = sorted(
            d for d in dirs if d not in IGNORED_DIRS
        )

        for filename in sorted(filenames):
            path = Path(current) / filename
            relative = path.relative_to(root).as_posix()

            if (
                relative.startswith(".github/workflows/")
                and path.suffix.lower() in {".yml", ".yaml"}
            ) or filename == ".gitlab-ci.yml":
                yield path


def inspect_ci_file(path, root):
    """Inspect one CI configuration file and return its findings."""
    findings = []
    relative = path.relative_to(root).as_posix()

    try:
        content = path.read_text(
            encoding="utf-8",
            errors="replace"
        )
    except OSError as exc:
        return [{
            "file": relative,
            "line": 0,
            "rule": CI_FINDING_RULE_IDS[0],
            "severity": "warning",
            "message": str(exc),
        }]

    try:
        yaml.safe_load(content)
    except yaml.YAMLError:
        return [{
            "file": relative,
            "line": 0,
            "rule": CI_FINDING_RULE_IDS[1],
            "severity": "high",
            "message": "CI configuration contains invalid YAML.",
        }]

    findings.extend(_checkout_credential_findings(
        yaml.safe_load(content), content, relative
    ))

    rules = [
        (
            r"(?m)^\s*permissions\s*:\s*write-all\s*$",
            CI_FINDING_RULE_IDS[2],
            "high",
            "Workflow grants write-all permissions."
        ),
        (
            r"(?m)^\s*(?:on\s*:\s*)?pull_request_target\b",
            CI_FINDING_RULE_IDS[3],
            "warning",
            "Review privileged pull_request_target workflows carefully."
        ),
        (
            r"(?m)^\s*continue-on-error\s*:\s*true\s*$",
            CI_FINDING_RULE_IDS[5],
            "medium",
            "A workflow step may ignore execution failures."
        ),
        (
            r"(?m)^\s*(?:-\s+)?uses\s*:\s*[^#\s]+@(?![0-9a-fA-F]{40}\s*(?:#.*)?$)[^\s]+",
            CI_FINDING_RULE_IDS[6],
            "medium",
            "Action is not pinned to a full commit SHA."
        ),
    ]

    for pattern, rule, severity, message in rules:
        for match in re.finditer(pattern, content):
            line = content.count("\n", 0, match.start()) + 1
            findings.append({
                "file": relative,
                "line": line,
                "rule": rule,
                "severity": severity,
                "message": message,
            })

    return findings


def scan_ci_repository(directory="."):
    """Scan the repository's CI configuration (read-only section)."""
    root = Path(directory).expanduser().resolve()

    if not root.is_dir():
        raise ValueError(f"Invalid repository directory: {root}")

    findings = []
    files = list(find_ci_files(root))

    for path in files:
        findings.extend(inspect_ci_file(path, root))

    # Wave 7-F: Scorecard-style repository health — ten FIXED checks,
    # read-only, decision-neutral (measured states published, never
    # gating; see repo_health.py). Findings above keep driving gates.
    from .repo_health import scan_repo_health
    repo_health = scan_repo_health(directory)

    return {
        "engine": "MIZAN CI/CD Scanner",
        "version": __version__,
        "repository": str(root),
        "files_scanned": len(files),
        "findings_count": len(findings),
        "findings": findings,
        "repo_health": repo_health,
        "mode": "read-only",
        "execution_performed": False,
    }
