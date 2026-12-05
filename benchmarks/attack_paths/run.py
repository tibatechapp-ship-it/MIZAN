"""Run the independent, non-executing Python attack-path corpus."""
from __future__ import annotations
import hashlib
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from mizan.attack_paths import analyze_python_attack_paths  # noqa: E402


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def engine_revision() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True,
                              capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def confusion(rows: list[dict]) -> dict:
    tp = sum(r["label"] == "positive" and r["candidate_found"] for r in rows)
    fn = sum(r["label"] == "positive" and not r["candidate_found"] for r in rows)
    fp = sum(r["label"] == "negative" and r["candidate_found"] for r in rows)
    tn = sum(r["label"] == "negative" and not r["candidate_found"] for r in rows)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None, "samples": len(rows)}


def main() -> int:
    corpus = Path(__file__).resolve().parent
    manifest_path = corpus / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    supported, unsupported, out_of_scope, failures = [], [], [], []
    by_category = defaultdict(list)

    for case in manifest["cases"]:
        source_path = corpus / case["file"]
        source_bytes = source_path.read_bytes()
        result = analyze_python_attack_paths(source_bytes.decode("utf-8"), path=case["file"])
        candidate_found = bool(result.candidates)
        row = {"id": case["id"], "label": case["label"],
               "category": case.get("category", "uncategorized"),
               "fixture_sha256": sha256(source_bytes),
               "candidate_found": candidate_found,
               "diagnostics": [item.get("code") for item in result.diagnostics],
               "analyzer_status": result.status}
        related_hashes = {}
        for relative in case.get("related_files", []):
            related_hashes[relative] = sha256((corpus / relative).read_bytes())
        if related_hashes:
            row["related_fixture_sha256"] = related_hashes
            row["assessment"] = "not_assessed_single_file_analyzer"

        if case["label"] == "unsupported":
            row["expected_diagnostic"] = case["expected_diagnostic"]
            row["passed"] = row["expected_diagnostic"] in row["diagnostics"]
            unsupported.append(row)
            if not row["passed"]:
                failures.append(case["id"])
        elif case["label"] == "out_of_scope":
            row["assessment"] = row.get("assessment", "not_assessed")
            out_of_scope.append(row)
        else:
            row["expected_candidate"] = bool(case["expected_candidate"])
            row["passed"] = candidate_found == row["expected_candidate"]
            supported.append(row)
            by_category[row["category"]].append(row)
            if not row["passed"]:
                failures.append(case["id"])

    metrics = confusion(supported)
    report = {
        "schema": "mizan.attack-path-corpus-report.v1",
        "corpus_tier": manifest.get("corpus_tier", "unspecified"),
        "engine_revision": engine_revision(),
        "manifest_sha256": sha256(manifest_bytes),
        "counts": {"supported": len(supported), "unsupported": len(unsupported),
                   "out_of_scope": len(out_of_scope), "failed_cases": len(failures)},
        "confusion_matrix": {k: metrics[k] for k in ("tp", "fp", "fn", "tn")},
        "precision": metrics["precision"], "recall": metrics["recall"],
        "category_metrics": {k: confusion(v) for k, v in sorted(by_category.items())},
        "supported_cases": supported, "unsupported_cases": unsupported,
        "out_of_scope_cases": out_of_scope, "failures": failures,
        "limitations": [
            "synthetic_boundary_corpus_not_representative_of_real_projects",
            "fixture_source_is_never_executed",
            "unsupported_and_out_of_scope_cases_are_excluded_from_metrics",
            "static_candidates_are_not_runtime_or_exploitability_proofs",
            "sanitizer_semantics_are_not_modelled",
            "related_files_are_hashed_but_never_combined_by_single_file_analyzer",
        ],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
