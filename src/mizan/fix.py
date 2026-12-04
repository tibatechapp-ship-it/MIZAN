"""Safe dependency fix engine with test-based validation."""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

from mizan.scan import scan_repository


@dataclass
class FixPlan:
    """A proposed safe upgrade, pending validation and approval."""
    manifest: str
    package: str
    ecosystem: str
    current_version: str
    target_version: str | None
    vuln_ids: list = field(default_factory=list)
    reason: str = "upgrade"


@dataclass
class FixResult:
    """The outcome of one applied fix attempt."""
    applied: list = field(default_factory=list)
    rolled_back: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    test_output: str = ""
    tests_passed: bool | None = None
    rollback_errors: list = field(default_factory=list)


# ----- version helpers -----

def _parse_version(v):
    """Best-effort version parse into a comparable tuple."""
    try:
        from packaging.version import Version
        return Version(v)
    except ImportError:
        pass
    parts = []
    for p in re.split(r"[.\-+]", v):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(p)
    return tuple(parts)


def _min_fixed_for_vuln(vuln, package=None, ecosystem=None):
    """Return a fixed version only from the matching OSV package/ecosystem."""
    fixed_versions = []
    for affected in vuln.get("affected", []):
        if not isinstance(affected, dict):
            continue
        if package is not None or ecosystem is not None:
            affected_package = affected.get("package")
            if not isinstance(affected_package, dict):
                continue
            def normalize_name(value):
                return re.sub(r"[-_.]+", "-", str(value).casefold())

            affected_name = normalize_name(affected_package.get("name", ""))
            affected_ecosystem = str(
                affected_package.get("ecosystem", "")
            ).casefold()
            if package is not None and affected_name != normalize_name(package):
                continue
            if ecosystem is not None and affected_ecosystem != str(ecosystem).casefold():
                continue
        for rng in affected.get("ranges", []):
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events", []):
                if isinstance(event, dict) and "fixed" in event:
                    fixed_versions.append(event["fixed"])
    if not fixed_versions:
        return None
    try:
        return max(fixed_versions, key=_parse_version)
    except Exception:
        return fixed_versions[-1]


# ----- planning -----

def plan_fixes(scan_result):
    """Convert vuln-scan findings into FixPlan objects."""
    # group by (manifest, package, ecosystem, current_version)
    grouped = {}
    for finding in scan_result.get("findings", []):
        dep = finding["dependency"]
        vuln = finding["vuln"]
        key = (
            dep.get("manifest", "<unknown>"),
            dep["name"],
            dep.get("ecosystem", "unknown"),
            dep["version"],
        )
        grouped.setdefault(key, []).append(vuln)

    plans = []
    for (manifest, package, ecosystem, current), vulns in grouped.items():
        vuln_ids = [v.get("id", "?") for v in vulns]
        fixed_candidates = []
        unfixed = False
        for v in vulns:
            mf = _min_fixed_for_vuln(v, package=package, ecosystem=ecosystem)
            if mf is None:
                unfixed = True
            else:
                fixed_candidates.append(mf)

        if unfixed or not fixed_candidates:
            plans.append(FixPlan(
                manifest=manifest,
                package=package,
                ecosystem=ecosystem,
                current_version=current,
                target_version=None,
                vuln_ids=vuln_ids,
                reason="no_fix_available",
            ))
            continue

        try:
            target = max(fixed_candidates, key=_parse_version)
        except Exception:
            target = fixed_candidates[-1]

        plans.append(FixPlan(
            manifest=manifest,
            package=package,
            ecosystem=ecosystem,
            current_version=current,
            target_version=target,
            vuln_ids=vuln_ids,
            reason="upgrade",
        ))

    return plans


# ----- apply to requirements.txt -----

_REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*==\s*([^\s;#]+)(.*)$")


def _apply_to_requirements_txt(path, plan):
    """Rewrite `name==old` to `name==new` in requirements.txt. Returns bool."""
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return False

    lines = content.splitlines()
    changed = False
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#") or not stripped:
            new_lines.append(line)
            continue
        match = _REQ_LINE.match(stripped)
        if match:
            name, version, rest = match.groups()
            if name.lower() == plan.package.lower() and version == plan.current_version:
                new_lines.append(f"{name}=={plan.target_version}{rest}")
                changed = True
                continue
        new_lines.append(line)

    if changed:
        trailing = "\n" if content.endswith("\n") else ""
        path.write_text("\n".join(new_lines) + trailing, encoding="utf-8")
    return changed


def _apply_to_pyproject_toml(path, plan):
    """Rewrite `name==old` to `name==new` in pyproject.toml.

    Uses plain text replacement (no TOML rewrite) to preserve formatting.
    Handles PEP 621 arrays and Poetry `name = "version"` strings.
    """
    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return False

    pkg = plan.package
    old_v = plan.current_version
    new_v = plan.target_version
    if not new_v:
        return False

    # Escape for regex
    import re as _re
    pkg_re = _re.escape(pkg)
    old_re = _re.escape(old_v)

    # Case 1: PEP 621 array entry: "name==old" (with optional marker/extras)
    #   legacy = ["requests==2.0.0"]
    pattern1 = _re.compile(
        rf'("{pkg_re}(?:\[[^\]]*\])?\s*==\s*){old_re}(?=[\s;#"])'
    )
    new_content, n1 = pattern1.subn(rf'\g<1>{new_v}', content)

    # Case 2: Poetry exact string: name = "old"
    pattern2 = _re.compile(
        rf'(^\s*{pkg_re}\s*=\s*"){old_re}(")',
        _re.MULTILINE,
    )
    new_content, n2 = pattern2.subn(rf'\g<1>{new_v}\g<2>', new_content)

    # Case 3: Poetry with ^/~ prefix: name = "^old"
    pattern3 = _re.compile(
        rf'(^\s*{pkg_re}\s*=\s*"[\^~]){old_re}(")',
        _re.MULTILINE,
    )
    new_content, n3 = pattern3.subn(rf'\g<1>{new_v}\g<2>', new_content)

    total = n1 + n2 + n3
    if total == 0:
        return False

    path.write_text(new_content, encoding="utf-8")
    return True


def _apply_plan(root, plan):
    """Apply a single plan to the appropriate manifest. Returns bool."""
    manifest_path = root / plan.manifest
    if not manifest_path.exists() or plan.target_version is None:
        return False
    if manifest_path.name == "requirements.txt":
        return _apply_to_requirements_txt(manifest_path, plan)
    if manifest_path.name == "pyproject.toml":
        return _apply_to_pyproject_toml(manifest_path, plan)
    return False


# ----- test runner -----

def _pytest_available():
    """Return True if pytest is importable in the current interpreter."""
    try:
        import importlib.util
        return importlib.util.find_spec("pytest") is not None
    except Exception:
        return False


def detect_test_command(root):
    """Return a test command list if one is discoverable, else None."""
    has_pytest_config = (
        (root / "pytest.ini").exists()
        or (root / "tox.ini").exists()
        or (root / "conftest.py").exists()
    )
    if (root / "pyproject.toml").exists():
        try:
            import tomllib
        except ImportError:
            try:
                import tomli as tomllib
            except ImportError:
                tomllib = None
        if tomllib:
            try:
                data = tomllib.loads(
                    (root / "pyproject.toml").read_text(encoding="utf-8")
                )
                if "pytest" in data.get("tool", {}):
                    has_pytest_config = True
                for dep in data.get("project", {}).get("dependencies", []):
                    if isinstance(dep, str) and "pytest" in dep.lower():
                        has_pytest_config = True
                        break
            except (OSError, ValueError):
                pass

    if has_pytest_config and _pytest_available():
        return [sys.executable, "-m", "pytest", "-q"]

    if (root / "tests").is_dir():
        return [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"]

    if (root / "package.json").exists():
        return ["npm", "test", "--silent"]

    return None


def run_tests(root, timeout=180):
    """Run discovered test command. Returns (passed, output)."""
    cmd = detect_test_command(root)
    if cmd is None:
        return (None, "(no test command detected)")
    try:
        result = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = (result.stdout or "") + (result.stderr or "")
        return (result.returncode == 0, output[-2000:])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (False, f"test runner error: {exc}")


# ----- orchestrator -----

def _create_backup_directory(root):
    """Create a unique backup directory without following repository symlinks."""
    root_resolved = Path(root).resolve()
    state_dir = root_resolved / ".mizan"
    backup_parent = state_dir / "backup"

    for directory in (state_dir, backup_parent):
        if directory.is_symlink():
            raise OSError("backup directory path contains a symlink")
        directory.mkdir(exist_ok=True)
        if directory.resolve() != directory:
            raise OSError("backup directory resolves outside its expected path")

    prefix = time.strftime("%Y%m%d-%H%M%S") + "-"
    backup_dir = Path(tempfile.mkdtemp(prefix=prefix, dir=str(backup_parent)))
    if backup_dir.is_symlink() or backup_dir.resolve() != backup_dir:
        raise OSError("created backup directory failed path validation")
    return backup_dir


def _contains_symlink(root, relative_path):
    """Return true when any existing path component beneath root is a symlink."""
    current = Path(root)
    for part in Path(relative_path).parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def apply_fixes(root, plans, validate=True, trust_tests=False):
    """Apply plans with backup + validation + rollback.

    Repository test commands are executable project code. They are not
    launched on the host unless the operator explicitly trusts the target
    repository via the trust_tests argument or --trust-tests.
    """
    result = FixResult()
    to_apply = [p for p in plans if p.target_version is not None]
    result.skipped = [asdict(p) for p in plans if p.target_version is None]

    if not to_apply:
        return result

    # Backups must remain inside the target repository. A tracked .mizan
    # symlink must never redirect manifest copies outside the worktree.
    root_resolved = root.resolve()
    try:
        backup_dir = _create_backup_directory(root_resolved)
    except OSError as exc:
        result.skipped.append({
            "manifest": ".mizan/backup",
            "reason": "backup_directory_unsafe_or_unavailable",
            "error": str(exc),
        })
        return result

    # group plans by manifest
    by_manifest = {}
    for plan in to_apply:
        by_manifest.setdefault(plan.manifest, []).append(plan)

    # backup + apply
    applied_manifests = []
    for manifest, mplans in by_manifest.items():
        manifest_relative = Path(manifest)
        if manifest_relative.is_absolute() or ".." in manifest_relative.parts:
            result.skipped.append({
                "manifest": manifest,
                "reason": "unsafe_manifest_path",
            })
            continue
        if _contains_symlink(root_resolved, manifest_relative):
            result.skipped.append({
                "manifest": manifest,
                "reason": "symlinked_manifest_path",
            })
            continue
        manifest_path = (root_resolved / manifest_relative).resolve()
        try:
            manifest_path.relative_to(root_resolved)
        except ValueError:
            result.skipped.append({
                "manifest": manifest,
                "reason": "unsafe_manifest_path",
            })
            continue
        if not manifest_path.is_file():
            result.skipped.append({
                "manifest": manifest,
                "reason": "manifest_not_found",
            })
            continue
        backup_path = backup_dir / manifest_relative
        try:
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(manifest_path, backup_path)
        except OSError as exc:
            result.skipped.append({
                "manifest": manifest,
                "reason": "backup_failed",
                "error": str(exc),
            })
            continue
        any_changed = False
        try:
            for plan in mplans:
                if _apply_plan(root, plan):
                    result.applied.append(asdict(plan))
                    any_changed = True
        except Exception as exc:
            # A write can fail after truncating or partially replacing a
            # manifest. Restore this manifest and every earlier change in
            # the batch before returning; never leave a half-applied batch.
            result.skipped.append({
                "manifest": manifest,
                "reason": "apply_failed",
                "error": f"{type(exc).__name__}: {exc}",
            })
            restore_items = [(manifest_path, backup_path)] + list(
                reversed(applied_manifests)
            )
            for restore_path, restore_backup in restore_items:
                try:
                    shutil.copy2(restore_backup, restore_path)
                    relative = str(restore_path.relative_to(root_resolved))
                    if relative not in result.rolled_back:
                        result.rolled_back.append(relative)
                except OSError as rollback_exc:
                    result.rollback_errors.append({
                        "manifest": str(restore_path.relative_to(root_resolved)),
                        "error": str(rollback_exc),
                    })
            result.applied = []
            return result

        if any_changed:
            applied_manifests.append((manifest_path, backup_path))
        else:
            result.skipped.append({
                "manifest": manifest,
                "reason": "no_supported_edit",
            })

    if not applied_manifests:
        return result

    # validate
    if validate:
        if trust_tests:
            passed, output = run_tests(root)
        else:
            passed = None
            output = (
                "tests not run: executing repository test code on the host "
                "requires explicit --trust-tests approval"
            )
        result.test_output = output
        result.tests_passed = passed
        if passed is not True:
            # A missing test command is not evidence that the change is safe.
            # Roll back unless validation explicitly completed successfully.
            for manifest_path, backup_path in applied_manifests:
                try:
                    shutil.copy2(backup_path, manifest_path)
                    result.rolled_back.append(str(manifest_path.relative_to(root)))
                except OSError as exc:
                    result.rollback_errors.append({
                        "manifest": str(manifest_path.relative_to(root)),
                        "error": str(exc),
                    })
            result.applied = []

    return result


# ----- CLI -----

def main(argv=None):
    """CLI entry point: plan or apply validated dependency fixes."""
    parser = argparse.ArgumentParser(prog="mizan fix")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument(
        "--plan",
        action="store_true",
        help="Show planned fixes without modifying files",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply fixes with test-based validation",
    )
    parser.add_argument(
        "--no-validate",
        action="store_true",
        help="Apply fixes without running tests",
    )
    parser.add_argument(
        "--trust-tests",
        action="store_true",
        help=(
            "Explicitly trust the target repository and allow its test "
            "commands to execute on this host during validation"
        ),
    )
    parser.add_argument("--format", choices=["json", "text"], default="text")
    args = parser.parse_args(argv)

    root = Path(args.path).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        print(f"error: invalid path: {root}", file=sys.stderr)
        return 2

    if not args.plan and not args.apply:
        print("error: specify --plan or --apply", file=sys.stderr)
        return 2

    scan = scan_repository(root)
    plans = plan_fixes(scan)

    if args.plan:
        if args.format == "json":
            print(json.dumps([asdict(p) for p in plans], indent=2))
        else:
            if not plans:
                print("No fixes needed.")
            for p in plans:
                if p.target_version:
                    print(f"[UPGRADE] {p.package} {p.current_version} -> {p.target_version}")
                    print(f"  manifest: {p.manifest}")
                    print(f"  fixes:    {', '.join(p.vuln_ids)}")
                else:
                    print(f"[SKIP]    {p.package} {p.current_version} (no fix available)")
                    print(f"  vulns:    {', '.join(p.vuln_ids)}")
        return 0

    # --apply
    validate = not args.no_validate
    result = apply_fixes(
        root, plans, validate=validate, trust_tests=args.trust_tests
    )

    if args.format == "json":
        print(json.dumps(asdict(result), indent=2))
    else:
        if result.applied:
            print(f"Applied {len(result.applied)} fix(es):")
            for a in result.applied:
                print(f"  + {a['package']} {a['current_version']} -> {a['target_version']} ({a['manifest']})")
        if result.skipped:
            print(f"Skipped {len(result.skipped)} (no fix available)")
        if result.rolled_back:
            print(f"Rolled back {len(result.rolled_back)} manifest(s) due to test failure:")
            for m in result.rolled_back:
                print(f"  - {m}")
        if result.tests_passed is True:
            print("Tests: PASSED")
        elif result.tests_passed is False:
            print("Tests: FAILED (rolled back)")
            print("Test output (tail):")
            print(result.test_output)
        elif result.tests_passed is None:
            if "requires explicit --trust-tests" in result.test_output:
                print(
                    "Tests: not run (repository tests are untrusted by default; "
                    "pass --trust-tests only for a trusted repository)"
                )
            else:
                print("Tests: not run (no test command detected)")
        if result.rollback_errors:
            print("Rollback errors:")
            for error in result.rollback_errors:
                print(f"  ! {error['manifest']}: {error['error']}")

    if result.rolled_back or result.rollback_errors or result.tests_passed is False:
        return 1
    return 0
