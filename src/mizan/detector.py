"""Safe, read-only project technology detection."""

import json
import os
import re
from pathlib import Path

from ._version import __version__

IGNORED = {
    ".git", ".venv", "venv", "__pycache__",
    "node_modules", "dist", "build", ".next",
    ".pytest_cache", ".mypy_cache",
    ".mizan",  # MIZAN backups and runtime data
}

MARKERS = {
    "Python": ["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
    "JavaScript": ["package.json", "package-lock.json"],
    "TypeScript": ["tsconfig.json"],
    "Rust": ["Cargo.toml"],
    "Go": ["go.mod"],
    "Java": ["pom.xml", "build.gradle", "build.gradle.kts"],
    "PHP": ["composer.json"],
    "Ruby": ["Gemfile"],
    "Dart": ["pubspec.yaml"],
    "C#": [".csproj", ".sln"],
    "C/C++": ["CMakeLists.txt", "Makefile"],
    "Docker": ["Dockerfile", "docker-compose.yml", "compose.yaml"],
}

FRAMEWORKS = {
    "FastAPI": ["fastapi"],
    "Django": ["django"],
    "Flask": ["flask"],
    "React": ["react"],
    "Next.js": ["next"],
    "Vue": ["vue"],
    "Angular": ["@angular/core"],
    "Svelte": ["svelte"],
    "Express": ["express"],
    "Laravel": ["laravel/framework"],
}


FRAMEWORK_MANIFESTS = {
    "FastAPI": ("pyproject.toml", "requirements.txt"),
    "Django": ("pyproject.toml", "requirements.txt"),
    "Flask": ("pyproject.toml", "requirements.txt"),
    "React": ("package.json",),
    "Next.js": ("package.json",),
    "Vue": ("package.json",),
    "Angular": ("package.json",),
    "Svelte": ("package.json",),
    "Express": ("package.json",),
    "Laravel": ("composer.json",),
}

TOOLS = {
    "Python": ["Ruff", "Mypy", "Bandit", "Pytest"],
    "JavaScript": ["ESLint", "npm audit", "Jest"],
    "TypeScript": ["ESLint", "TypeScript compiler"],
    "Rust": ["Clippy", "Cargo test"],
    "Go": ["go vet", "go test"],
    "Java": ["Checkstyle", "JUnit"],
    "PHP": ["PHPStan", "PHPUnit"],
    "Ruby": ["RuboCop", "RSpec"],
    "Dart": ["dart analyze", "dart test"],
    "C#": ["dotnet format", "dotnet test"],
    "C/C++": ["Clang-Tidy", "CTest"],
    "Docker": ["Trivy"],
}

EXTENSIONS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".rs": "Rust",
    ".go": "Go",
    ".java": "Java",
    ".php": "PHP",
    ".rb": "Ruby",
    ".dart": "Dart",
    ".cs": "C#",
    ".c": "C/C++",
    ".cpp": "C/C++",
}

MAX_FILES = 20000
MAX_MANIFEST_SIZE = 2 * 1024 * 1024


def _read_manifest_text(path, *, errors="strict"):
    """Read a manifest only when its size does not exceed the limit."""
    try:
        with path.open("rb") as file:
            raw = file.read(MAX_MANIFEST_SIZE + 1)
        if len(raw) > MAX_MANIFEST_SIZE:
            return None
        return raw.decode("utf-8", errors=errors)
    except (OSError, UnicodeError):
        return None


def collect_files(root: Path, *, return_errors=False):
    """Collect files; optionally expose traversal errors for completeness checks."""
    files = []
    truncated = False
    traversal_errors = []

    def record_walk_error(error):
        traversal_errors.append({
            "path": str(getattr(error, "filename", "") or ""),
            "error": type(error).__name__,
        })

    for current, dirs, names in os.walk(
        root, followlinks=False, onerror=record_walk_error
    ):
        current_path = Path(current)
        retained_dirs = []
        for name in sorted(dirs):
            if name in IGNORED:
                continue
            child = current_path / name
            if child.is_symlink():
                traversal_errors.append({
                    "path": str(child),
                    "error": "SymlinkSkipped",
                })
                continue
            retained_dirs.append(name)
        dirs[:] = retained_dirs

        for name in sorted(names):
            path = current_path / name

            if path.is_symlink():
                traversal_errors.append({
                    "path": str(path),
                    "error": "SymlinkSkipped",
                })
                continue
            if not path.is_file():
                continue

            if len(files) >= MAX_FILES:
                truncated = True
                return (files, truncated, traversal_errors) if return_errors else (files, truncated)

            files.append(path)

    if return_errors:
        return files, truncated, traversal_errors
    return files, truncated


def _normalize_package(name):
    return name.strip().lower().replace("_", "-")


def _extract_requirement_name(value):
    """Extract a package name from a requirements-style entry."""
    value = value.strip()

    if not value or value.startswith("#") or value.startswith("-"):
        return None

    value = re.split(r"\s+#", value, maxsplit=1)[0].strip()

    match = re.match(
        r"^([A-Za-z0-9][A-Za-z0-9_.-]*)"
        r"(?:\[[^\]]*\])?"
        r"\s*(?:[<>=!~;@]|$)",
        value,
    )

    if not match:
        return None

    return _normalize_package(match.group(1))


def _read_json_dependencies(path):
    content = _read_manifest_text(path)
    if content is None:
        return set()

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return set()

    if not isinstance(data, dict):
        return set()

    names = set()

    for section in (
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
        "require",
        "require-dev",
    ):
        dependencies = data.get(section, {})
        if isinstance(dependencies, dict):
            names.update(
                _normalize_package(name)
                for name in dependencies
                if isinstance(name, str)
            )

    return names


def _read_python_dependencies(path):
    """Read Python dependencies from requirements.txt or pyproject.toml."""
    content = _read_manifest_text(path, errors="ignore")
    if content is None:
        return set()

    if path.name == "requirements.txt":
        lines = content.splitlines()
        return {
            name
            for value in lines
            for name in [_extract_requirement_name(value)]
            if name
        }

    try:
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib

        data = tomllib.loads(content)
    except (ImportError, ValueError):
        return set()

    if not isinstance(data, dict):
        return set()

    names = set()

    project = data.get("project", {})
    if isinstance(project, dict):
        dependencies = project.get("dependencies", [])
        if isinstance(dependencies, list):
            for value in dependencies:
                if isinstance(value, str):
                    name = _extract_requirement_name(value)
                    if name:
                        names.add(name)

        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for values in optional.values():
                if isinstance(values, list):
                    for value in values:
                        if isinstance(value, str):
                            name = _extract_requirement_name(value)
                            if name:
                                names.add(name)

    tool = data.get("tool", {})
    if isinstance(tool, dict):
        poetry = tool.get("poetry", {})
        if isinstance(poetry, dict):
            sections = [
                poetry.get("dependencies", {}),
                poetry.get("dev-dependencies", {}),
            ]

            groups = poetry.get("group", {})
            if isinstance(groups, dict):
                for group in groups.values():
                    if isinstance(group, dict):
                        sections.append(group.get("dependencies", {}))

            for section in sections:
                if isinstance(section, dict):
                    names.update(
                        _normalize_package(name)
                        for name in section
                        if isinstance(name, str)
                        and name.lower() != "python"
                    )

    return names


def _read_dependencies(path):
    if path.name in {"package.json", "composer.json"}:
        return _read_json_dependencies(path)

    if path.name in {"pyproject.toml", "requirements.txt"}:
        return _read_python_dependencies(path)

    return set()


def detect_project(directory="."):
    """Detect project technologies without executing or modifying files."""
    root = Path(directory).expanduser().resolve()

    if not root.exists() or not root.is_dir():
        raise ValueError(f"Invalid project directory: {root}")

    files, truncated = collect_files(root)

    names = {path.name.lower() for path in files}
    suffixes = {path.suffix.lower() for path in files}

    languages = []

    for language, markers in MARKERS.items():
        if any(
            marker.lower() in names
            or (
                marker.startswith(".")
                and marker.lower() in suffixes
            )
            for marker in markers
        ):
            languages.append(language)

    for suffix, language in EXTENSIONS.items():
        if suffix in suffixes and language not in languages:
            languages.append(language)

    dependencies_by_manifest = {}

    supported_manifests = {
        "package.json",
        "composer.json",
        "pyproject.toml",
        "requirements.txt",
    }

    for path in files:
        if path.name in supported_manifests:
            dependencies_by_manifest.setdefault(path.name, set()).update(
                _read_dependencies(path)
            )

    frameworks = sorted(
        framework
        for framework, indicators in FRAMEWORKS.items()
        if any(
            _normalize_package(indicator)
            in dependencies_by_manifest.get(manifest, set())
            for manifest in FRAMEWORK_MANIFESTS.get(framework, ())
            for indicator in indicators
        )
    )

    suggested_tools = {
        tool
        for language in languages
        for tool in TOOLS.get(language, [])
    }

    if "dockerfile" in names:
        suggested_tools.add("Trivy")

    return {
        "engine": "MIZAN Smart Detector",
        "version": __version__,
        "repository": str(root),
        "files_discovered": len(files),
        "scan_limit_reached": truncated,
        "languages": sorted(languages),
        "frameworks": frameworks,
        "suggested_tools": sorted(suggested_tools),
        "execution_performed": False,
        "mode": "read-only",
    }


def _unresolved_manifest(path, ecosystem, reason="manifest-parse-error", name=None):
    """Represent a manifest the parser could not safely interpret."""
    return {
        "name": name or f"<{reason}:{path.name}>",
        "version": None,
        "ecosystem": ecosystem,
        "version_source": reason,
    }


def _read_package_lock(path):
    """Yield {name, version, ecosystem, version_source} from package-lock.json (v2/v3)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError):
        yield _unresolved_manifest(path, "npm", "manifest-read-error")
        return
    except json.JSONDecodeError:
        yield _unresolved_manifest(path, "npm", "manifest-parse-error")
        return
    if not isinstance(data, dict):
        yield _unresolved_manifest(path, "npm", "manifest-schema-unresolved")
        return
    packages = data.get("packages")
    if not isinstance(packages, dict):
        # package-lock v1 and malformed lockfiles are not silently clean.
        yield _unresolved_manifest(path, "npm", "manifest-schema-unresolved")
        return
    for key, entry in packages.items():
        if not key:
            continue
        name = key.split("node_modules/")[-1]
        if not isinstance(entry, dict):
            yield _unresolved_manifest(
                path, "npm", "lockfile-entry-unresolved", name=name
            )
            continue
        version = entry.get("version")
        if name and isinstance(version, str) and version:
            yield {
                "name": name,
                "version": version,
                "ecosystem": "npm",
                "version_source": "lockfile",
            }
        elif name:
            yield _unresolved_manifest(
                path, "npm", "lockfile-version-unresolved", name=name
            )


def _read_poetry_lock(path):
    """Yield exact Poetry lock pins; preserve parser failures as unresolved."""
    try:
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except ImportError:
        yield _unresolved_manifest(path, "PyPI", "manifest-parser-unavailable")
        return
    except (OSError, UnicodeError, ValueError):
        yield _unresolved_manifest(path, "PyPI", "manifest-parse-error")
        return
    packages = data.get("package") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        yield _unresolved_manifest(path, "PyPI", "manifest-schema-unresolved")
        return
    for pkg in packages:
        if not isinstance(pkg, dict):
            yield _unresolved_manifest(path, "PyPI", "lockfile-entry-unresolved")
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if isinstance(name, str) and isinstance(version, str) and version:
            yield {
                "name": name, "version": version, "ecosystem": "PyPI",
                "version_source": "lockfile",
            }
        else:
            yield _unresolved_manifest(
                path, "PyPI", "lockfile-version-unresolved",
                name=name if isinstance(name, str) else None,
            )


def _read_pipfile_lock(path):
    """Yield exact Pipfile.lock pins; preserve parser failures as unresolved."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        yield _unresolved_manifest(path, "PyPI", "manifest-parse-error")
        return
    if not isinstance(data, dict):
        yield _unresolved_manifest(path, "PyPI", "manifest-schema-unresolved")
        return
    for section in ("default", "develop"):
        entries = data.get(section, {})
        if entries is None:
            continue
        if not isinstance(entries, dict):
            yield _unresolved_manifest(path, "PyPI", "manifest-schema-unresolved")
            continue
        for name, entry in entries.items():
            version = entry.get("version") if isinstance(entry, dict) else None
            if isinstance(name, str) and isinstance(version, str) and version.lstrip("="):
                yield {
                    "name": name, "version": version.lstrip("="),
                    "ecosystem": "PyPI", "version_source": "lockfile",
                }
            else:
                yield _unresolved_manifest(
                    path, "PyPI", "lockfile-version-unresolved",
                    name=name if isinstance(name, str) else None,
                )


def _read_cargo_lock(path):
    """Yield exact Cargo.lock pins; preserve parser failures as unresolved."""
    try:
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except ImportError:
        yield _unresolved_manifest(path, "crates.io", "manifest-parser-unavailable")
        return
    except (OSError, UnicodeError, ValueError):
        yield _unresolved_manifest(path, "crates.io", "manifest-parse-error")
        return
    packages = data.get("package") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        yield _unresolved_manifest(path, "crates.io", "manifest-schema-unresolved")
        return
    for pkg in packages:
        if not isinstance(pkg, dict):
            yield _unresolved_manifest(path, "crates.io", "lockfile-entry-unresolved")
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        if isinstance(name, str) and isinstance(version, str) and version:
            yield {
                "name": name, "version": version, "ecosystem": "crates.io",
                "version_source": "lockfile",
            }
        else:
            yield _unresolved_manifest(
                path, "crates.io", "lockfile-version-unresolved",
                name=name if isinstance(name, str) else None,
            )


def _read_uv_lock(path):
    """Yield registry pins and keep non-registry uv sources unresolved."""
    try:
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except ImportError:
        yield _unresolved_manifest(path, "PyPI", "manifest-parser-unavailable")
        return
    except (OSError, UnicodeError, ValueError):
        yield _unresolved_manifest(path, "PyPI", "manifest-parse-error")
        return
    packages = data.get("package") if isinstance(data, dict) else None
    if not isinstance(packages, list):
        yield _unresolved_manifest(path, "PyPI", "manifest-schema-unresolved")
        return
    for pkg in packages:
        if not isinstance(pkg, dict):
            yield _unresolved_manifest(path, "PyPI", "lockfile-entry-unresolved")
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        source = pkg.get("source") or {}
        if isinstance(source, dict) and "registry" in source:
            if isinstance(name, str) and isinstance(version, str) and version:
                yield {
                    "name": name, "version": version, "ecosystem": "PyPI",
                    "version_source": "lockfile",
                }
            else:
                yield _unresolved_manifest(
                    path, "PyPI", "lockfile-version-unresolved",
                    name=name if isinstance(name, str) else None,
                )
        elif isinstance(source, dict) and source.get("editable") == ".":
            # The root workspace package is the project itself, not a
            # dependency to query against PyPI.
            continue
        else:
            # Local workspace members, path and git packages are not PyPI
            # pins. Keep them visible as unresolved instead of dropping them.
            yield _unresolved_manifest(
                path, "PyPI", "lockfile-source-unresolved",
                name=name if isinstance(name, str) else None,
            )


def iter_locked_packages(files):
    """Yield all exact-version packages from lock files in `files`.

    Wave 7-A: every record carries ``version_source: "lockfile"`` — a
    true lock file is the strongest version provenance the scanner has.
    """
    for path in files:
        if path.name == "package-lock.json":
            records = _read_package_lock(path)
        elif path.name == "poetry.lock":
            records = _read_poetry_lock(path)
        elif path.name == "Pipfile.lock":
            records = _read_pipfile_lock(path)
        elif path.name == "Cargo.lock":
            records = _read_cargo_lock(path)
        elif path.name == "uv.lock":
            records = _read_uv_lock(path)
        else:
            continue
        for record in records:
            record["manifest_path"] = str(path)
            yield record


def _resolve_installed_version(name):
    """Return installed version of `name`, or None if not installed."""
    try:
        from importlib.metadata import version, PackageNotFoundError
    except ImportError:
        return None
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def _env_resolve_enabled():
    """Wave 7-A (item 7.1): range resolution from the SCANNER's own
    installed environment was silently applied to every scanned
    repository — reporting the scanner's dependency versions as the
    target's (a lie for any external repo). It is now opt-in only, for
    self-inspection of the environment MIZAN itself runs in; the result
    is labeled ``manifest-range-resolved`` (best-effort, low confidence)
    and never mixed with lockfile truth."""
    return os.environ.get("MIZAN_RESOLVE_FROM_ENV") == "1"


def _read_pyproject_dependencies(path):
    """Yield {name, version, ecosystem} from pyproject.toml.

    Reads:
    - [project] dependencies
    - [project] optional-dependencies (PEP 621)
    - [dependency-groups] (PEP 735)
    - [tool.poetry.dependencies], [tool.poetry.dev-dependencies],
      [tool.poetry.group.*.dependencies] (Poetry)

    Exact `==` pins are used directly. For range specifiers, the currently
    installed version is used as a best-effort resolution.
    """
    try:
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except ImportError:
        yield _unresolved_manifest(path, "PyPI", "manifest-parser-unavailable")
        return
    except (OSError, UnicodeError):
        yield _unresolved_manifest(path, "PyPI", "manifest-read-error")
        return
    except ValueError:
        yield _unresolved_manifest(path, "PyPI", "manifest-parse-error")
        return

    import re as _re
    pin = _re.compile(
        r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)$"
    )
    name_re = _re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)")

    def _emit(value):
        if not isinstance(value, str):
            yield _unresolved_manifest(path, "PyPI", "manifest-entry-unresolved")
            return
        requirement = value.split(";", 1)[0].strip()
        match = pin.fullmatch(requirement)
        if match:
            yield {"name": match.group(1), "version": match.group(2),
                   "ecosystem": "PyPI", "version_source": "manifest-pin"}
            return
        m = name_re.match(value)
        if not m:
            yield _unresolved_manifest(path, "PyPI", "manifest-entry-unresolved")
            return
        if _env_resolve_enabled():
            resolved = _resolve_installed_version(m.group(1))
            if resolved:
                yield {"name": m.group(1), "version": resolved,
                       "ecosystem": "PyPI",
                       "version_source": "manifest-range-resolved"}
                return
        yield {"name": m.group(1), "version": None, "ecosystem": "PyPI",
               "version_source": "manifest-range-unresolved"}

    project = data.get("project", {})
    if not isinstance(project, dict):
        yield _unresolved_manifest(path, "PyPI", "manifest-schema-unresolved")
    else:
        dependencies = project.get("dependencies", [])
        if isinstance(dependencies, list):
            for value in dependencies:
                yield from _emit(value)
        else:
            yield _unresolved_manifest(path, "PyPI", "manifest-entry-unresolved")

        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group_name, group in optional.items():
                if isinstance(group, list):
                    for value in group:
                        yield from _emit(value)
                else:
                    yield _unresolved_manifest(
                        path, "PyPI", "manifest-entry-unresolved",
                        name=f"<optional-group:{group_name}>",
                    )
        else:
            yield _unresolved_manifest(path, "PyPI", "manifest-entry-unresolved")

        dev_dependencies = project.get("dev-dependencies", [])
        if isinstance(dev_dependencies, list):
            for value in dev_dependencies:
                yield from _emit(value)
        elif "dev-dependencies" in project:
            yield _unresolved_manifest(path, "PyPI", "manifest-entry-unresolved")

    groups = data.get("dependency-groups", {})
    if isinstance(groups, dict):
        for group_name, group in groups.items():
            if isinstance(group, list):
                for value in group:
                    yield from _emit(value)
            else:
                yield _unresolved_manifest(
                    path, "PyPI", "manifest-entry-unresolved",
                    name=f"<dependency-group:{group_name}>",
                )
    elif "dependency-groups" in data:
        yield _unresolved_manifest(path, "PyPI", "manifest-entry-unresolved")

    tool = data.get("tool", {})
    if isinstance(tool, dict):
        poetry = tool.get("poetry", {})
        if isinstance(poetry, dict):
            sections = [
                poetry.get("dependencies", {}),
                poetry.get("dev-dependencies", {}),
            ]
            pgroups = poetry.get("group", {})
            if isinstance(pgroups, dict):
                for group in pgroups.values():
                    if isinstance(group, dict):
                        sections.append(group.get("dependencies", {}))
            import re as _re2
            _exact_version_re = _re2.compile(
                r"\d+(?:\.\d+){1,3}(?:[A-Za-z0-9.+_-]*)?"
            )
            for section in sections:
                if not isinstance(section, dict):
                    yield _unresolved_manifest(
                        path, "PyPI", "manifest-entry-unresolved"
                    )
                    continue
                for name, spec in section.items():
                    if not isinstance(name, str) or name.lower() == "python":
                        continue
                    raw = None
                    if isinstance(spec, str):
                        raw = spec
                    elif isinstance(spec, dict):
                        v = spec.get("version")
                        if isinstance(v, str):
                            raw = v
                    if raw is None:
                        if isinstance(spec, dict) and any(
                            key in spec for key in ("path", "git", "url")
                        ):
                            yield {
                                "name": name, "version": None,
                                "ecosystem": "PyPI",
                                "version_source": "manifest-source-unresolved",
                            }
                        continue
                    exact = raw.strip()
                    if _exact_version_re.fullmatch(exact):
                        # Only a bare complete version is treated as exact.
                        # Caret, tilde, wildcard, comparator and compound
                        # constraints remain unresolved instead of being
                        # truncated into a fabricated installed version.
                        yield {"name": name, "version": exact,
                               "ecosystem": "PyPI",
                               "version_source": "manifest-pin"}
                    else:
                        if _env_resolve_enabled():
                            resolved = _resolve_installed_version(name)
                            if resolved:
                                yield {"name": name, "version": resolved,
                                       "ecosystem": "PyPI",
                                       "version_source": "manifest-range-resolved"}
                                continue
                        yield {"name": name, "version": None,
                               "ecosystem": "PyPI",
                               "version_source": "manifest-range-unresolved"}
