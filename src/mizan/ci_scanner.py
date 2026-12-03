"""Read-only CI/CD configuration scanner."""

import os
import re
from pathlib import Path

import yaml

from ._version import __version__

IGNORED_DIRS = {
    ".git", ".venv", "venv", "__pycache__",
    "node_modules", "dist", "build",
    ".pytest_cache", ".mypy_cache",
}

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


_UNTRUSTED_GITHUB_CONTEXT = re.compile(
    r"\\$\\{\\{\\s*github\\.(?:head_ref|event\\.(?:"
    r"pull_request\\.(?:title|body|head\\.(?:ref|label))|"
    r"issue\\.(?:title|body)|comment\\.body|review\\.body|"
    r"discussion\\.(?:title|body)))\\s*\\}\\}",
    re.IGNORECASE,
)


def _run_script_lines(content):
    """Yield (1-based line, script text) for inline and block run: values."""
    lines = content.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"^(?P<indent>\\s*)(?:-\\s*)?run\\s*:\\s*(?P<value>.*)$", line)
        if not match:
            continue
        value = match.group("value").strip()
        if value.startswith(("|", ">")):
            base_indent = len(match.group("indent"))
            for offset in range(index + 1, len(lines)):
                candidate = lines[offset]
                if not candidate.strip():
                    continue
                indent = len(candidate) - len(candidate.lstrip())
                if indent <= base_indent:
                    break
                yield offset + 1, candidate
        else:
            yield index + 1, match.group("value")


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
            "rule": "ci-file-read-error",
            "severity": "warning",
            "message": str(exc),
        }]

    try:
        yaml.safe_load(content)
    except yaml.YAMLError:
        return [{
            "file": relative,
            "line": 0,
            "rule": "invalid-yaml",
            "severity": "high",
            "message": "CI configuration contains invalid YAML.",
        }]

    rules = [
        (
            r"(?m)^\s*permissions\s*:\s*write-all\s*$",
            "excessive-permissions",
            "high",
            "Workflow grants write-all permissions."
        ),
        (
            r"(?m)^\s*(?:on\s*:\s*)?pull_request_target\b",
            "pull-request-target",
            "warning",
            "Review privileged pull_request_target workflows carefully."
        ),
        (
            r"(?m)^\s*persist-credentials\s*:\s*true\s*$",
            "persisted-git-credentials",
            "medium",
            "Checkout persists Git credentials in the workspace."
        ),
        (
            r"(?m)^\s*continue-on-error\s*:\s*true\s*$",
            "continue-on-error",
            "medium",
            "A workflow step may ignore execution failures."
        ),
        (
            r"(?m)^\s*(?:-\s+)?uses\s*:\s*[^#\s]+@(?![0-9a-fA-F]{40}\s*(?:#.*)?$)[^\s]+",
            "unpinned-action",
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

    # GitHub evaluates expressions before the shell starts. Directly
    # interpolating attacker-controlled event text into run: is therefore
    # script injection; passing it through env: keeps it as data.
    seen_injection_lines = set()
    for line_number, script_line in _run_script_lines(content):
        if _UNTRUSTED_GITHUB_CONTEXT.search(script_line):
            if line_number in seen_injection_lines:
                continue
            seen_injection_lines.add(line_number)
            findings.append({
                "file": relative,
                "line": line_number,
                "rule": "workflow-expression-injection",
                "severity": "high",
                "message": (
                    "Untrusted GitHub event data is interpolated directly "
                    "into a shell run block; pass it through env: and quote "
                    "or validate it before use."
                ),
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
