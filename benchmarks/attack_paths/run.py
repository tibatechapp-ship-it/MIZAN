"""Run the independent, non-executing Python attack-path corpus."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from mizan.attack_paths import analyze_python_attack_paths  # noqa: E402


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def engine_revision() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def main() -> int:
    corpus = Path(__file__).resolve().parent
    manifest_path = corpus / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    supported = []
    unsupported = []
    out_of_scope = []
    failures = []

    for case in manifest["cases"]:
        source_path = corpus / case["file"]
        source_bytes = source_path.read_bytes()
        source = source_bytes.decode("utf-8")
        result = analyze_python_attack_paths(source, path=case["file"])
        candidate_found = bool(result.candidates)
        row = {
            "id": case["id"],
            "label": case["label"],
            "fixture_sha256": sha256(source_bytes),
            "candidate_found": candidate_found,
            "diagnostics": [item.get("code") for item in result.diagnostics],
            "analyzer_status": result.status,
        }

        if case["label"] == "unsupported":
            expected = case["expected_diagnostic"]
            row["expected_diagnostic"] = expected
            row["passed"] = expected in row["diagnostics"]
            unsupported.append(row)
            if not row["passed"]:
                failures.append(case["id"])
        elif case["label"] == "out_of_scope":
            row["assessment"] = "not_assessed"
            out_of_scope.append(row)
        else:
            expected = bool(case["expected_candidate"])
            row["expected_candidate"] = expected
            row["passed"] = candidate_found == expected
            supported.append(row)
            if not row["passed"]:
                failures.append(case["id"])

    tp = sum(r["label"] == "positive" and r["candidate_found"] for r in supported)
    fn = sum(r["label"] == "positive" and not r["candidate_found"] for r in supported)
    fp = sum(r["label"] == "negative" and r["candidate_found"] for r in supported)
    tn = sum(r["label"] == "negative" and not r["candidate_found"] for r in supported)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None

    report = {
        "schema": "mizan.attack-path-corpus-report.v1",
        "engine_revision": engine_revision(),
        "manifest_sha256": sha256(manifest_bytes),
        "counts": {
            "supported": len(supported),
            "unsupported": len(unsupported),
            "out_of_scope": len(out_of_scope),
            "failed_cases": len(failures),
        },
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "precision": precision,
        "recall": recall,
        "supported_cases": supported,
        "unsupported_cases": unsupported,
        "out_of_scope_cases": out_of_scope,
        "failures": failures,
        "limitations": [
            "initial_small_corpus_not_representative",
            "fixture_source_is_never_executed",
            "unsupported_and_out_of_scope_cases_are_excluded_from_metrics",
            "static_candidates_are_not_runtime_or_exploitability_proofs",
        ],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
