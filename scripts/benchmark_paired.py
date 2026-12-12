"""Capture a reproducible, read-only, common-scope MIZAN/Bandit scan."""
from __future__ import annotations

import argparse
import hashlib
import importlib
from importlib.metadata import PackageNotFoundError, distribution
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_SHA40 = __import__("re").compile(r"^[0-9a-f]{40}$")
EXCLUDED_DIRS = {
    ".git", ".venv", "venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "build", "dist", "vendor",
    "node_modules", "tests", "__tests__", "i18n", "locales",
    "translations", "e2e",
}
EXCLUDED_FILES = {"conftest.py"}
EXCLUDED_PREFIXES = ("test_",)
ACCEPTED_SCAN_CODES = {0, 1}
POLICY_CONFIG_FILES = (".mizan/rules.json", ".bandit", "pyproject.toml", "setup.cfg", "tox.ini")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_digest(root: Path) -> tuple[str, int]:
    """Hash relative paths and bytes, excluding VCS/build/cache directories."""
    root = root.resolve()
    entries = []
    for path in sorted(root.rglob("*")):
        if any(part in EXCLUDED_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        entries.append({
            "path": path.relative_to(root).as_posix(),
            "sha256": _sha256_file(path),
        })
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest(), len(entries)


def _build_common_python_scope(source: Path, destination: Path) -> list[dict[str, str]]:
    """Copy only the identical, declared Python source set for both scanners."""
    destination.mkdir(parents=True, exist_ok=False)
    included = []
    for path in sorted(source.rglob("*.py")):
        relative = path.relative_to(source)
        if path.is_symlink() or any(part in EXCLUDED_DIRS for part in relative.parts):
            continue
        if path.name in EXCLUDED_FILES or path.name.startswith(EXCLUDED_PREFIXES):
            continue
        if "docs" in relative.parts and "legacy" in relative.parts:
            continue
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        included.append({"path": relative.as_posix(), "sha256": _sha256_file(path)})
    if not included:
        raise RuntimeError("common Python scope is empty; refusing a meaningless paired run")
    return included


def _copy_policy_inputs(source: Path, destination: Path) -> list[dict[str, str]]:
    """Copy scanner policy/config files into the shared staged root."""
    copied = []
    for name in POLICY_CONFIG_FILES:
        path = source / name
        if not path.is_file() or path.is_symlink():
            continue
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        copied.append({"path": name, "sha256": _sha256_file(path)})
    return copied


def _distribution_fingerprint(name: str, package_prefix: str) -> dict[str, Any]:
    """Hash installed package source files and return distribution provenance."""
    try:
        dist = distribution(name)
        module = importlib.import_module(package_prefix)
    except (PackageNotFoundError, ImportError) as exc:
        raise RuntimeError(f"required benchmark package {name!r} is unavailable") from exc
    package_paths = getattr(module, "__path__", None)
    if package_paths:
        roots = [Path(item).resolve() for item in package_paths]
    else:
        module_file = getattr(module, "__file__", None)
        if not module_file:
            raise RuntimeError(f"cannot locate installed package sources for {name}")
        roots = [Path(module_file).resolve().parent]
    entries = []
    for root in roots:
        for path in sorted(root.rglob("*")):
            if (
                path.is_symlink()
                or not path.is_file()
                or "__pycache__" in path.parts
                or path.suffix == ".pyc"
            ):
                continue
            entries.append({
                "path": path.relative_to(root).as_posix(),
                "sha256": _sha256_file(path),
            })
    if not entries:
        raise RuntimeError(f"could not fingerprint installed {name} package sources")
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
    return {
        "version": dist.version,
        "source_file_count": len(entries),
        "source_sha256": hashlib.sha256(payload).hexdigest(),
    }

def _version(binary: str) -> str:
    result = subprocess.run(
        [binary, "--version"], capture_output=True, text=True, timeout=30, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"{binary} version probe failed with exit {result.returncode}")
    value = (result.stdout or result.stderr).strip()
    if not value:
        raise RuntimeError(f"{binary} returned an empty version")
    return value.splitlines()[0][:300]


def _run_scan(command: list[str], report: Path, tool: str) -> dict[str, Any]:
    result = subprocess.run(
        command, capture_output=True, text=True, timeout=1800, check=False
    )
    if result.returncode not in ACCEPTED_SCAN_CODES:
        raise RuntimeError(
            f"{tool} scan incomplete: exit={result.returncode}; "
            f"stderr={(result.stderr or '')[-2000:]}"
        )
    if not report.is_file():
        raise RuntimeError(f"{tool} reported exit {result.returncode} but produced no report")
    try:
        parsed = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{tool} produced an invalid JSON report: {exc}") from exc
    if not isinstance(parsed, (dict, list)):
        raise RuntimeError(f"{tool} report root must be an object or array")
    return {
        "exit_code": result.returncode,
        "report": report.name,
        "report_sha256": _sha256_file(report),
        "report_bytes": report.stat().st_size,
        "root_type": "object" if isinstance(parsed, dict) else "array",
    }


def run_paired(
    target: Path,
    output: Path,
    engine_revision: str | None = None,
    mizan_bin: str = "mizan",
    bandit_bin: str = "bandit",
) -> dict[str, Any]:
    target = target.expanduser().resolve(strict=True)
    output = output.expanduser().resolve()
    revision = engine_revision or os.environ.get("MIZAN_ENGINE_REVISION")
    if not isinstance(revision, str) or not _SHA40.fullmatch(revision):
        raise ValueError("engine_revision must be the exact 40-character measured commit SHA")
    if not target.is_dir():
        raise ValueError("target must be a directory")
    if output == target or target in output.parents:
        raise ValueError("output directory must be outside the scanned target")
    output.mkdir(parents=True, exist_ok=True)

    before_digest, before_files = tree_digest(target)
    mizan_version, bandit_version = _version(mizan_bin), _version(bandit_bin)
    mizan_provenance = _distribution_fingerprint("mizan-engine", "mizan")
    bandit_provenance = _distribution_fingerprint("bandit", "bandit")
    mizan_metadata_version = mizan_provenance["version"].lower()
    mizan_cli_version = mizan_version.lower()
    if mizan_metadata_version not in mizan_cli_version and mizan_metadata_version.replace(".dev0", "-dev") not in mizan_cli_version:
        raise RuntimeError("MIZAN CLI version does not match installed distribution metadata")
    if bandit_provenance["version"].lower() not in bandit_version.lower():
        raise RuntimeError("Bandit CLI version does not match installed distribution metadata")
    mizan_report = output / "mizan-security.json"
    bandit_report = output / "bandit.json"

    with tempfile.TemporaryDirectory(prefix="mizan-paired-scope-") as temporary:
        staged = Path(temporary) / "common-python-scope"
        included = _build_common_python_scope(target, staged)
        policy_inputs = _copy_policy_inputs(target, staged)
        staged_before, staged_count_before = tree_digest(staged)
        mizan_command = [
            mizan_bin, "scan", str(staged), "--category", "security",
            "--format", "json", "--output", str(mizan_report),
        ]
        bandit_command = [
            bandit_bin, "-r", str(staged), "-f", "json", "-o", str(bandit_report),
        ]
        mizan_result = _run_scan(mizan_command, mizan_report, "MIZAN")
        bandit_result = _run_scan(bandit_command, bandit_report, "Bandit")
        staged_after, staged_count_after = tree_digest(staged)

    after_digest, after_files = tree_digest(target)
    source_unchanged = before_digest == after_digest and before_files == after_files
    staged_unchanged = (
        staged_before == staged_after and staged_count_before == staged_count_after
    )
    manifest = {
        "schema": "mizan.paired-scan-capture.v2",
        "engine_revision": revision,
        "target": ".",
        "source_inventory": {
            "file_count_before": before_files,
            "file_count_after": after_files,
            "sha256_before": before_digest,
            "sha256_after": after_digest,
            "unchanged": source_unchanged,
        },
        "common_scope": {
            "language": "python",
            "included_extensions": [".py"],
            "excluded_directories": sorted(EXCLUDED_DIRS),
            "excluded_file_names": sorted(EXCLUDED_FILES),
            "excluded_file_prefixes": list(EXCLUDED_PREFIXES),
            "files": included,
            "file_count": len(included),
            "policy_inputs": policy_inputs,
            "inventory_sha256": staged_before,
            "staged_tree_unchanged": staged_unchanged,
            "both_tools_scanned_same_staged_tree": True,
        },
        "tools": {
            "mizan": {
                "version": mizan_version,
                "source_file_count": mizan_provenance["source_file_count"],
                "source_sha256": mizan_provenance["source_sha256"],
                "scan": mizan_result,
            },
            "bandit": {
                "version": bandit_version,
                "source_file_count": bandit_provenance["source_file_count"],
                "source_sha256": bandit_provenance["source_sha256"],
                "scan": bandit_result,
            },
        },
        "configuration": {
            "mizan_profile": "security",
            "mizan_custom_rules_file": ".mizan/rules.json",
            "bandit_config_mode": "default unless a copied .bandit or pyproject.toml config is present",
            "config_files_hashed_and_staged": policy_inputs,
        },
        "scope": {
            "same_python_file_set": True,
            "mizan_profile": "security",
            "execution_performed": False,
            "raw_reports_preserved": True,
        },
        "interpretation": {
            "accuracy_metrics": "not_assessed",
            "ground_truth": "not_supplied",
            "site_matching": "not_performed",
            "tool_agreement_is_ground_truth": False,
            "claim": "paired raw capture on a common Python file set only; not an accuracy or superiority benchmark",
        },
        "status": (
            "complete"
            if source_unchanged and staged_unchanged
            else "incomplete_target_mutation"
        ),
    }
    (output / "paired-run-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if not source_unchanged or not staged_unchanged:
        raise RuntimeError("source or staged scan tree changed during paired run")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--engine-revision", default=os.environ.get("MIZAN_ENGINE_REVISION"))
    parser.add_argument("--mizan-bin", default="mizan")
    parser.add_argument("--bandit-bin", default="bandit")
    args = parser.parse_args(argv)
    try:
        result = run_paired(
            args.target, args.output, args.engine_revision,
            args.mizan_bin, args.bandit_bin,
        )
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"paired benchmark incomplete: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({
        "status": result["status"],
        "engine_revision": result["engine_revision"],
        "mizan_version": result["tools"]["mizan"]["version"],
        "bandit_version": result["tools"]["bandit"]["version"],
        "common_python_files": result["common_scope"]["file_count"],
        "source_unchanged": result["source_inventory"]["unchanged"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
