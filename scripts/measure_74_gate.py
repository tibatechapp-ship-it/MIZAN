"""Wave 7.4-completion FP-gate measurement — the mandatory gate BEFORE
publishing the three gap-category rules (docs/ROADMAP.md item 7.4).

Methodology (mirrors waves 7-G and 7.5, MEASUREMENT.md):

  * frozen sample A — the 7-E quintet (ultralytics__yolov5,
    TauricResearch__TradingAgents, virattt__ai-hedge-fund,
    TheAlgorithms__Python, D4Vinci__Scrapling): the new rules must fire
    ZERO findings here, and every other rule's counts must stay
    byte-identical to the pre-change run (SHA-256 over the sorted
    (rule, file, line) triples).
  * frozen sample B — the 23-repo fp_gate sample (the 7-H corpus):
    the broader honest measurement; same zero-new-rule contract and
    digest equality.

The engine under test is the PRODUCT code path itself:
``mizan.analyzer.iter_source_files`` + ``analyze_file`` — the same
entry the `scan` command uses. Output is deterministic (sorted
traversal, sorted findings) so two runs are byte-identical.

Before/after discipline: the BEFORE artifacts are produced with the
HEAD analyzer (git stash), the AFTER artifacts with the wave code in
place; both sets are committed under tests/benchmark/results/.

Usage:
    python3 scripts/measure_74_gate.py --sample quintet  [--json PATH]
    python3 scripts/measure_74_gate.py --sample fp23     [--json PATH]
"""

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from mizan.analyzer import analyze_file, iter_source_files  # noqa: E402

FP_GATE_ROOT = Path("/home/z/my-project/fp_gate_repos")

QUINTET = [
    "ultralytics__yolov5",
    "TauricResearch__TradingAgents",
    "virattt__ai-hedge-fund",
    "TheAlgorithms__Python",
    "D4Vinci__Scrapling",
]
NEW_RULES = (
    "untrusted-proxy-header-trust",
    "xml-external-entity-parser",
    "xml-parser-dangerous-settings",
)
INFORMATIONAL = {"python-syntax-error", "file-read-error"}


def scan_repo(repo_path: Path) -> dict:
    """Scan one frozen repository through the product code path."""
    t0 = time.perf_counter()
    findings = []
    n_files = 0
    unanalyzable = 0
    for path in iter_source_files(repo_path):
        n_files += 1
        result = analyze_file(path, repo_path)
        if len(result) == 1 and result[0].get("rule") in INFORMATIONAL:
            unanalyzable += 1
        findings.extend(result)
    elapsed = time.perf_counter() - t0

    by_rule = {}
    for f in findings:
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1

    triples = sorted(
        (f["rule"], f.get("file", ""), f.get("line", 0)) for f in findings
    )
    digest = hashlib.sha256(
        json.dumps(triples, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "repo": repo_path.name,
        "files": n_files,
        "unanalyzable": unanalyzable,
        "total_findings": len(findings),
        "new_rule_findings": {r: by_rule.get(r, 0) for r in NEW_RULES},
        "by_rule": dict(sorted(by_rule.items())),
        "digest": digest,
        "seconds": round(elapsed, 3),
    }


def run_sample(repos: list) -> dict:
    """Run scan_repo over a frozen sample, in sorted order."""
    per_repo = []
    for name in repos:
        repo_path = FP_GATE_ROOT / name
        if not repo_path.is_dir():
            print(f"MISSING frozen repo: {repo_path}", file=sys.stderr)
            sys.exit(2)
        per_repo.append(scan_repo(repo_path))
    return {
        "new_rules": list(NEW_RULES),
        "repos": per_repo,
        "totals": {
            "files": sum(r["files"] for r in per_repo),
            "total_findings": sum(r["total_findings"] for r in per_repo),
            "new_rule_findings": {
                r: sum(x["new_rule_findings"][r] for x in per_repo)
                for r in NEW_RULES
            },
            "unanalyzable": sum(r["unanalyzable"] for r in per_repo),
        },
    }


def main() -> None:
    """Measure one sample before/after the 7.4 rules with a pinned baseline."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", choices=["quintet", "fp23"], required=True)
    ap.add_argument("--json", default=None,
                    help="write the measurement record to this path")
    args = ap.parse_args()

    repos = QUINTET if args.sample == "quintet" else sorted(
        p.name for p in FP_GATE_ROOT.iterdir()
        if p.is_dir() and not p.name.startswith("."))
    record = run_sample(repos)
    text = json.dumps(record, indent=2, sort_keys=True)
    if args.json:
        Path(args.json).write_text(text)
    print(text)


if __name__ == "__main__":
    main()
