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
from mizan.python_project_attack_paths import analyze_python_project_attack_paths  # noqa: E402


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

    real_world_cases = []
    real_world_failures = []
    real_world_manifest_path = corpus / "real_world" / "manifest.json"
    real_world_manifest_bytes = real_world_manifest_path.read_bytes()
    real_world_manifest = json.loads(real_world_manifest_bytes)
    for case in real_world_manifest.get("cases", []):
        sample_path = corpus / "real_world" / case["file"]
        sample_bytes = sample_path.read_bytes()
        project_hashes = {}
        if case.get("project_root") and case.get("project_files"):
            project_root = corpus / case["project_root"]
            project_sources = {}
            for relative in case["project_files"]:
                project_bytes = (project_root / relative).read_bytes()
                project_sources[relative] = project_bytes.decode("utf-8")
                project_hashes[relative] = sha256(project_bytes)
            result = analyze_python_project_attack_paths(project_sources)
        else:
            result = analyze_python_attack_paths(
                sample_bytes.decode("utf-8"),
                path=f"real_world/{case['file']}",
            )
        upstream = case["upstream"]
        candidate_found = bool(result.candidates)
        row = {
            "id": case["id"],
            "project": upstream["project"],
            "upstream_repository": upstream["repository_url"],
            "upstream_commit": upstream["commit_sha"],
            "upstream_file": upstream["file_path"],
            "upstream_line_range": upstream.get("line_range"),
            "upstream_file_git_blob_sha": upstream["git_blob_sha"],
            "upstream_file_sha256": upstream.get("file_sha256"),
            "license_spdx": upstream["license_spdx"],
            "fixture_sha256": sha256(sample_bytes),
            "project_file_sha256": project_hashes,
            "project_source_sha256": getattr(result, "source_sha256", None),
            "label": case["label"],
            "category": case["category"],
            "candidate_found": candidate_found,
            "candidate_details": [
                {
                    "source_family": item.source.family,
                    "source_line": item.source.line,
                    "source_expression": item.source.expression,
                    "sink_kind": item.sink_kind,
                    "sink_line": item.sink_line,
                    "sink_expression": item.sink_expression,
                    "scope": item.scope,
                    "via_names": list(item.via_names),
                    "runtime_reachability": item.runtime_reachability,
                    "exploitability": item.exploitability,
                }
                for item in result.candidates
            ],
            "diagnostics": [item.get("code") for item in result.diagnostics],
            "diagnostic_details": list(result.diagnostics),
            "analyzer_status": result.status,
            "assessment": case.get("assessment", "manual_review_required"),
            "rationale": case.get("rationale", ""),
        }
        if "expected_candidate" in case:
            row["expected_candidate"] = bool(case["expected_candidate"])
            row["expectation_checked"] = True
            row["expectation_passed"] = (
                candidate_found == row["expected_candidate"]
            )
            if not row["expectation_passed"]:
                real_world_failures.append(case["id"])
        else:
            row["expectation_checked"] = False
            row["expectation_passed"] = None
        real_world_cases.append(row)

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
        "real_world_corpus_status": real_world_manifest.get("status", "unspecified"),
        "real_world_manifest_sha256": sha256(real_world_manifest_bytes),
        "real_world_sample_count": len(real_world_cases),
        "real_world_expectation_failures": real_world_failures,
        "real_world_cases": real_world_cases,
        "supported_cases": supported, "unsupported_cases": unsupported,
        "out_of_scope_cases": out_of_scope, "failures": failures,
        "limitations": [
            "synthetic_boundary_corpus_not_representative_of_real_projects",
            "fixture_source_is_never_executed",
            "unsupported_and_out_of_scope_cases_are_excluded_from_metrics",
            "static_candidates_are_not_runtime_or_exploitability_proofs",
            "sanitizer_semantics_are_not_modelled",
            "related_files_are_hashed_but_never_combined_by_single_file_analyzer",
            "real_world_expected_observations_are_not_precision_recall_labels",
        ],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if failures or real_world_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
