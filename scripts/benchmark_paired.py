"""Capture a reproducible, read-only MIZAN/Bandit paired scan.

This runner records raw outputs and provenance. It deliberately does not infer
TP/FP/FN/TN or claim accuracy: those require independently adjudicated labels.
"""
from __future__ import annotations
import argparse, hashlib, json, os, subprocess, sys
from pathlib import Path
from typing import Any

EXCLUDED_DIRS = {".git", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", "build", "dist", "vendor", "node_modules"}
ACCEPTED_SCAN_CODES = {0, 1}

def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def tree_digest(root: Path) -> tuple[str, int]:
    """Hash relative paths and file bytes, excluding VCS/build/cache directories."""
    root = root.resolve()
    entries = []
    for path in sorted(root.rglob("*")):
        if any(part in EXCLUDED_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        entries.append({"path": path.relative_to(root).as_posix(), "sha256": _sha256_file(path)})
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest(), len(entries)

def _version(binary: str) -> str:
    result = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{binary} version probe failed with exit {result.returncode}")
    value = (result.stdout or result.stderr).strip()
    if not value:
        raise RuntimeError(f"{binary} returned an empty version")
    return value.splitlines()[0][:300]

def _run_scan(command: list[str], report: Path, tool: str) -> dict[str, Any]:
    result = subprocess.run(command, capture_output=True, text=True, timeout=1800, check=False)
    if result.returncode not in ACCEPTED_SCAN_CODES:
        raise RuntimeError(f"{tool} scan incomplete: exit={result.returncode}; stderr={(result.stderr or '')[-2000:]}")
    if not report.is_file():
        raise RuntimeError(f"{tool} reported exit {result.returncode} but produced no report")
    try:
        parsed = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{tool} produced an invalid JSON report: {exc}") from exc
    if not isinstance(parsed, (dict, list)):
        raise RuntimeError(f"{tool} report root must be an object or array")
    return {"exit_code": result.returncode, "report": report.name, "report_sha256": _sha256_file(report), "report_bytes": report.stat().st_size, "root_type": "object" if isinstance(parsed, dict) else "array"}

def run_paired(target: Path, output: Path, mizan_bin: str = "mizan", bandit_bin: str = "bandit") -> dict[str, Any]:
    target = target.expanduser().resolve(strict=True)
    output = output.expanduser().resolve()
    if not target.is_dir():
        raise ValueError("target must be a directory")
    if output == target or target in output.parents:
        raise ValueError("output directory must be outside the scanned target")
    output.mkdir(parents=True, exist_ok=True)
    before_digest, before_files = tree_digest(target)
    mizan_version, bandit_version = _version(mizan_bin), _version(bandit_bin)
    mizan_report, bandit_report = output / "mizan-security.json", output / "bandit.json"
    mizan_command = [mizan_bin, "scan", str(target), "--category", "security", "--format", "json", "--output", str(mizan_report)]
    bandit_command = [bandit_bin, "-r", str(target), "-x", "tests,vendor,i18n", "-f", "json", "-o", str(bandit_report)]
    mizan_result = _run_scan(mizan_command, mizan_report, "MIZAN")
    bandit_result = _run_scan(bandit_command, bandit_report, "Bandit")
    after_digest, after_files = tree_digest(target)
    unchanged = before_digest == after_digest and before_files == after_files
    manifest = {
        "schema": "mizan.paired-scan-capture.v1",
        "engine_revision": os.environ.get("GITHUB_SHA"),
        "target": ".",
        "target_file_count_before": before_files,
        "target_file_count_after": after_files,
        "target_inventory_sha256_before": before_digest,
        "target_inventory_sha256_after": after_digest,
        "target_unchanged": unchanged,
        "tools": {"mizan": {"version": mizan_version, "scan": mizan_result}, "bandit": {"version": bandit_version, "scan": bandit_result}},
        "scope": {"same_target_tree": True, "bandit_exclusions": ["tests", "vendor", "i18n"], "mizan_profile": "security", "execution_performed": False, "raw_reports_preserved": True},
        "interpretation": {"accuracy_metrics": "not_assessed", "ground_truth": "not_supplied", "site_matching": "not_performed", "tool_agreement_is_ground_truth": False, "claim": "paired raw scan capture only; not an accuracy or superiority benchmark"},
        "status": "complete" if unchanged else "incomplete_target_mutation",
    }
    (output / "paired-run-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not unchanged:
        raise RuntimeError("scanned target changed during paired run; result is incomplete")
    return manifest

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mizan-bin", default="mizan")
    parser.add_argument("--bandit-bin", default="bandit")
    args = parser.parse_args(argv)
    try:
        result = run_paired(args.target, args.output, args.mizan_bin, args.bandit_bin)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"paired benchmark incomplete: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"status": result["status"], "engine_revision": result["engine_revision"], "mizan_version": result["tools"]["mizan"]["version"], "bandit_version": result["tools"]["bandit"]["version"], "target_unchanged": result["target_unchanged"]}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
