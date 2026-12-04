"""Wave 7-F: repository health checks — Scorecard-style, offline,
read-only, decision-neutral.

Ten FIXED checks measured from the repository tree itself (no network,
no API): each has a written acceptance rule in this file, deterministic
behavior on any tree, and regression tests in tests/test_repo_health.py.
The checks are OpenSSF Scorecard-aligned in INTENT but honestly scoped
to what a local read-only tree inspection can know — server-side state
(branch protection rules, GitHub review settings) is NOT visible from a
checkout, and where a check would need it the limitation is RECORDED on
the check row instead of being silently claimed.

Decision neutrality (E-02): health rows are MEASURED STATES published
in the report — they never gate, never block, never change the exit
code. Gate-blocking remains the findings' job (excessive-permissions,
unpinned-action, ...). Publishing a failed health row is the honest
signal; turning it into an exit code is a policy decision for the
repo owner, not one MIZAN makes silently.
"""

import re
from pathlib import Path

from ._version import __version__
from .rule_catalog import REPO_HEALTH_CHECK_IDS

REPO_HEALTH_SCHEMA = "mizan-repo-health.v1"

_LICENSE_RE = re.compile(r"^LICENSE(\.md|\.txt|\.MIT)?$", re.IGNORECASE)
_SECURITY_POLICY_RE = re.compile(r"^SECURITY(\.md|\.txt)?$", re.IGNORECASE)
_CODEOWNERS_PATHS = {
    "CODEOWNERS", "docs/CODEOWNERS", ".github/CODEOWNERS",
}
_SAST_TOOLS_RE = re.compile(
    r"\b(semgrep|codeql|bandit|mizan|trivy|snyk|sonarqube|"
    r"brakeman|gosec)\b", re.IGNORECASE)
_TEST_STEP_RE = re.compile(
    r"\b(pytest|pytest-cov|unittest|tox|mocha|jest|vitest|go test|"
    r"cargo test|npm test|make test|gradle test)\b", re.IGNORECASE)

# dangerous-checkout: pull_request_target + checking out the PR HEAD
# ref (refs/pull/*/head or github.event.pull_request) — the measured
# dangerous combo; a pull_request_target workflow that only reads
# artifacts/comments is NOT flagged here (the findings-level rule
# pull-request-target already warns on the trigger alone).
_DANGEROUS_CHECKOUT_RE = re.compile(
    r"refs/pull/\$\{\{[^}]*\}\}/head|"
    r"github\.event\.pull_request\.(head|number)", re.IGNORECASE)


def _iter_workflow_files(root):
    workflows = root / ".github" / "workflows"
    if not workflows.is_dir():
        return []
    return sorted(p for p in workflows.iterdir()
                  if p.is_file()
                  and p.suffix.lower() in {".yml", ".yaml"})


def _read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def scan_repo_health(directory="."):
    """Run the ten fixed repository-health checks (read-only).

    Returns the mizan-repo-health.v1 block embedded into the ci-scan
    report. Every row carries evidence (what was seen, not assumed);
    unknown server-side state is recorded as a limitation on the row,
    never as a pass.
    """
    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"Invalid repository directory: {root}")

    checks = []

    workflows = _iter_workflow_files(root)
    contents = {p: _read(p) for p in workflows}
    relative = {p: p.relative_to(root).as_posix() for p in workflows}

    # 1. token-permissions — every workflow declares a top-level
    #    `permissions:` block (Scorecard Token-Permissions intent).
    missing_perm = [
        relative[p] for p, text in contents.items()
        if not re.search(r"(?m)^permissions\s*:", text)]
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[0],
        "name": "Workflows declare explicit token permissions",
        "pass": not missing_perm,
        "evidence": missing_perm or [
            f"{relative[p]}: top-level permissions declared"
            for p in contents],
        "limitation": None,
    })

    # 2. write-all-permissions — no workflow grants write-all.
    write_all = [
        relative[p] for p, text in contents.items()
        if re.search(r"(?m)^permissions\s*:\s*write-all\s*$", text)]
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[1],
        "name": "No workflow grants permissions: write-all",
        "pass": not write_all,
        "evidence": write_all or [
            f"{relative[p]}: no write-all" for p in contents],
        "limitation": None,
    })

    # 3. actions-pinned — every remote `uses:` pinned to a full commit
    #    SHA (Scorecard Pinned-Dependencies intent). Local action
    #    references (`uses: ./action`) resolve inside the same
    #    repository and need no SHA pin — exempted, recorded as
    #    evidence, never flagged (0-FP on the codebase's own tree,
    #    measured).
    unpinned = []
    local_refs = []
    for p, text in contents.items():
        for m in re.finditer(
                r"(?m)^\s*(?:-\s+)?uses\s*:\s*(\S+)", text):
            ref = m.group(1)
            if ref.startswith("./"):
                local_refs.append(f"{relative[p]}: {ref} (local)")
                continue
            if not re.search(r"@[0-9a-fA-F]{40}$", ref):
                unpinned.append(f"{relative[p]}: {ref}")
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[2],
        "name": "Remote actions pinned to full commit SHAs",
        "pass": not unpinned,
        "evidence": unpinned or [
            f"{relative[p]}: all remote uses pinned"
            for p in contents] + local_refs,
        "limitation": None,
    })

    # 4. dangerous-checkout — no pull_request_target workflow checks
    #    out untrusted PR head code (Scorecard Dangerous-Workflow).
    #    Trigger forms measured: block ("pull_request_target:") and
    #    single-line ("on: pull_request_target"); the list form
    #    ("on: [push, pull_request_target]") is a NAMED limitation —
    #    recorded below, never silently claimed as covered.
    dangerous = []
    for p, text in contents.items():
        if re.search(r"(?m)^\s*(?:on\s*:\s*)?pull_request_target\b",
                     text) and \
                _DANGEROUS_CHECKOUT_RE.search(text):
            dangerous.append(relative[p])
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[3],
        "name": "pull_request_target never checks out PR head code",
        "pass": not dangerous,
        "evidence": dangerous or [
            f"{relative[p]}: no dangerous checkout" for p in contents],
        "limitation": "The on: [push, pull_request_target] list form "
                      "of the trigger is not matched — recorded, not "
                      "silently claimed.",
    })

    # 5. ci-tests-present — at least one workflow runs a test step
    #    (Scorecard CI-Tests intent).
    test_workflows = [
        relative[p] for p, text in contents.items()
        if _TEST_STEP_RE.search(text)]
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[4],
        "name": "CI runs tests",
        "pass": bool(test_workflows),
        "evidence": test_workflows or ["no workflow runs a test step"],
        "limitation": None,
    })

    # 6. sast-present — at least one workflow invokes a static analysis
    #    tool (Scorecard SAST intent).
    sast_workflows = [
        relative[p] for p, text in contents.items()
        if _SAST_TOOLS_RE.search(text)]
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[5],
        "name": "CI runs static security analysis",
        "pass": bool(sast_workflows),
        "evidence": sast_workflows or [
            "no workflow invokes a known SAST tool"],
        "limitation": None,
    })

    # 7. security-policy — SECURITY.md present (Scorecard
    #    Security-Policy intent).
    policy_hits = [
        str(p.relative_to(root).as_posix()) for base in
        (root, root / ".github", root / "docs")
        if base.is_dir()
        for p in base.iterdir() if p.is_file()
        and _SECURITY_POLICY_RE.match(p.name)]
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[6],
        "name": "Security policy file present",
        "pass": bool(policy_hits),
        "evidence": policy_hits or ["no SECURITY.md found"],
        "limitation": None,
    })

    # 8. dependabot-config — .github/dependabot.yml present (Scorecard
    #    Dependency-Tool intent).
    dependabot = root / ".github" / "dependabot.yml"
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[7],
        "name": "Dependabot configuration present",
        "pass": dependabot.is_file(),
        "evidence": [".github/dependabot.yml"] if dependabot.is_file()
        else ["no .github/dependabot.yml"],
        "limitation": None,
    })

    # 9. codeowners — CODEOWNERS present as the review-routing proxy.
    #    Limitation recorded: SERVER-SIDE branch protection (required
    #    reviews, dismissal) is not visible from a checkout — this
    #    check measures only the file's presence, never claims the
    #    protection itself.
    owners = [
        rel for rel in _CODEOWNERS_PATHS
        if (root / rel).is_file()]
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[8],
        "name": "CODEOWNERS present (review routing proxy)",
        "pass": bool(owners),
        "evidence": owners or ["no CODEOWNERS file found"],
        "limitation": "Branch protection itself is server-side state; "
                      "not measurable from a read-only checkout — only "
                      "the file's presence is claimed.",
    })

    # 10. license — LICENSE present at the repository root (Scorecard
    #     License intent).
    license_hits = [
        p.name for p in root.iterdir() if p.is_file()
        and _LICENSE_RE.match(p.name)]
    checks.append({
        "id": REPO_HEALTH_CHECK_IDS[9],
        "name": "License file present",
        "pass": bool(license_hits),
        "evidence": license_hits or ["no LICENSE file at repository root"],
        "limitation": None,
    })

    passed = sum(1 for c in checks if c["pass"])
    return {
        "schema": REPO_HEALTH_SCHEMA,
        "engine": "MIZAN Repository Health",
        "version": __version__,
        "mode": "read-only",
        "execution_performed": False,
        "decision_neutral": True,
        "checks": checks,
        "summary": {
            "passed": passed,
            "failed": len(checks) - passed,
            "total": len(checks),
        },
    }
