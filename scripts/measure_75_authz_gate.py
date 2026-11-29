"""Wave 7.5 FP-gate measurement — the mandatory gate BEFORE publishing
the object-level authorization rule (docs/ROADMAP.md, item 7.5).

Methodology (mirrors waves 7-G and 7-H, MEASUREMENT.md):

  * frozen sample A — the 7-E quintet (ultralytics__yolov5,
    TauricResearch__TradingAgents, virattt__ai-hedge-fund,
    TheAlgorithms__Python, D4Vinci__Scrapling): the new rule must fire
    ZERO findings here, and every other rule's counts must stay
    byte-identical to the pre-change run.
  * frozen sample B — the 23-repo fp_gate sample (the 7-H corpus):
    the broader honest measurement; every finding of the new rule is
    reported for manual adjudication, nothing is auto-merged.

The engine under test is the PRODUCT code path itself:
``mizan.analyzer.iter_source_files`` + ``analyze_file`` — the same
entry the `scan` command uses. Output is deterministic (sorted
traversal, sorted findings) so two runs are byte-identical.

Usage:
    python3 scripts/measure_75_authz_gate.py --sample quintet  [--json PATH]
    python3 scripts/measure_75_authz_gate.py --sample fp23     [--json PATH]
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
NEW_RULE = "unauthorized-object-access-candidate"


def scan_repo(repo_path: Path) -> dict:
    """Scan one frozen repository through the product code path.

    Returns the deterministic measurement record: file count,
    per-rule finding counts, the new-rule hit count, the SHA-256
    digest over sorted (rule, file, line) triples, and the wall
    time (metadata only — excluded from the stability contract).
    """
    t0 = time.perf_counter()
    findings = []
    n_files = 0
    unanalyzable = 0
    for path in iter_source_files(repo_path):
        n_files += 1
        result = analyze_file(path, repo_path)
        if len(result) == 1 and result[0].get("rule") in {
            "python-syntax-error", "file-read-error",
        }:
            unanalyzable += 1
        findings.extend(result)
    elapsed = time.perf_counter() - t0

    by_rule = {}
    for f in findings:
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1

    # Digest over sorted (rule, file, line) triples — stability contract.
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
        "new_rule_findings": by_rule.get(NEW_RULE, 0),
        "by_rule": dict(sorted(by_rule.items())),
        "digest": digest,
        "seconds": round(elapsed, 3),
    }


def run_sample(repos: list[str]) -> dict:
    """Run :func:`scan_repo` over a frozen sample, in sorted order.

    The result carries per-repo records and totals — pure function
    of the sample modulo the wall-time metadata fields.
    """
    per_repo = []
    for name in repos:
        repo_path = FP_GATE_ROOT / name
        if not repo_path.is_dir():
            print(f"MISSING frozen repo: {repo_path}", file=sys.stderr)
            sys.exit(2)
        per_repo.append(scan_repo(repo_path))
    return {
        "new_rule": NEW_RULE,
        "repos": per_repo,
        "totals": {
            "files": sum(r["files"] for r in per_repo),
            "total_findings": sum(r["total_findings"] for r in per_repo),
            "new_rule_findings": sum(
                r["new_rule_findings"] for r in per_repo
            ),
            "unanalyzable": sum(r["unanalyzable"] for r in per_repo),
        },
    }


def main() -> None:
    """CLI entry: choose the frozen sample, scan, print, optionally save.

    ``--json PATH`` persists the run so the before/after gate artifacts
    stay reproducible and test-verifiable.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", choices=["quintet", "fp23"], required=True)
    ap.add_argument("--json", type=Path, default=None)
    args = ap.parse_args()

    repos = QUINTET if args.sample == "quintet" else sorted(
        p.name for p in FP_GATE_ROOT.iterdir() if p.is_dir()
    )
    result = run_sample(repos)
    result["sample"] = args.sample

    text = json.dumps(result, sort_keys=True, indent=1)
    print(text)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(text + "\n", encoding="utf-8")
        print(f"[saved] {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
