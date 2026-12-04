"""Dependency manifest inspection + OSV.dev vulnerability check."""

import json
import os
import re

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from pathlib import Path

from mizan._version import __version__
from mizan.rule_catalog import DEPENDENCY_FINDING_RULE_IDS, OSV_FINDING_ID_PREFIX
from mizan.reachability import annotate_reachability
from mizan.vulnerabilities import (
    build_advisory,
    check_vulnerabilities_batch,
    fetch_kev_catalog,
    severity_of,
    parse_requirements_txt,
)

MAX_MANIFEST_SIZE = 2 * 1024 * 1024

MANIFESTS = {
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "composer.json",
}

# Wave 7-A (item 7.1): true lock files are dependency sources too — a
# version read from a lock file is the strongest provenance ("lockfile"),
# stronger than any manifest pin.
LOCKFILES = {
    "Cargo.lock": "crates.io",
    "package-lock.json": "npm",
    "poetry.lock": "PyPI",
    "uv.lock": "PyPI",
    "Pipfile.lock": "PyPI",
    "uv.lock": "PyPI",
}

_GO_SUM = "go.sum"


def _canonical_pypi_name(name):
    """Apply PEP 503 name normalization for manifest/lockfile joins."""
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _numeric_release_tuple(version):
    """Parse only plain numeric release versions; leave other PEP 440 forms unknown."""
    raw = str(version).strip()
    if not re.fullmatch(r"\d+(?:\.\d+)*", raw):
        return None
    return tuple(int(part) for part in raw.split("."))


def _pypi_constraint_matches_numeric_release(constraint, version):
    """Conservatively evaluate simple PEP 440 numeric specifiers.

    Unsupported forms (compatible releases, wildcards, prereleases, epochs,
    local versions, URLs, etc.) return None rather than being guessed.
    """
    _, specifier = _split_requirement(constraint)
    specifier = specifier.strip()
    candidate = _numeric_release_tuple(version)
    if candidate is None:
        return None
    if not specifier:
        return True

    pattern = re.compile(
        r"^(?:(?:>=|<=|==|!=|>|<)\s*\d+(?:\.\d+)*"
        r")(?:\s*,\s*(?:>=|<=|==|!=|>|<)\s*\d+(?:\.\d+)*\s*)*$"
    )
    if not pattern.fullmatch(specifier):
        return None

    def compare(left, right):
        width = max(len(left), len(right))
        left_padded = left + (0,) * (width - len(left))
        right_padded = right + (0,) * (width - len(right))
        return (left_padded > right_padded) - (left_padded < right_padded)

    for match in re.finditer(r"(>=|<=|==|!=|>|<)\s*(\d+(?:\.\d+)*)", specifier):
        operator, required = match.groups()
        required_tuple = tuple(int(part) for part in required.split("."))
        relation = compare(candidate, required_tuple)
        if operator == ">=" and relation < 0:
            return False
        if operator == "<=" and relation > 0:
            return False
        if operator == ">" and relation <= 0:
            return False
        if operator == "<" and relation >= 0:
            return False
        if operator == "==" and relation != 0:
            return False
        if operator == "!=" and relation == 0:
            return False
    return True


def _reconcile_pyproject_with_uv_lock(dependencies, findings):
    """Resolve pyproject ranges only when one uv.lock release uniquely satisfies them."""
    lock_versions = {}
    for record in dependencies:
        if record.get("source") != "uv.lock" or record.get("ecosystem") != "PyPI":
            continue
        # Non-registry lock records are visible but hold no exact release;
        # str(None) must never masquerade as a version in the lock map.
        if not record.get("version"):
            continue
        key = _canonical_pypi_name(record.get("name", ""))
        if key:
            lock_versions.setdefault(key, set()).add(str(record["version"]))

    checked = matched = 0
    for record in dependencies:
        if (
            record.get("source") != "pyproject.toml"
            or record.get("ecosystem") != "PyPI"
            or record.get("version")
        ):
            continue

        checked += 1
        key = _canonical_pypi_name(record.get("name", ""))
        versions = sorted(lock_versions.get(key, set()))
        if not versions:
            record["lockfile_resolution"] = "not-found"
            findings.append({
                "file": "pyproject.toml",
                "rule": DEPENDENCY_FINDING_RULE_IDS[0],
                "severity": "warning",
                "message": f"{record.get('name', '?')} has no registry release in uv.lock.",
            })
            continue
        if len(versions) != 1:
            record["lockfile_resolution"] = "ambiguous"
            findings.append({
                "file": "pyproject.toml",
                "rule": DEPENDENCY_FINDING_RULE_IDS[1],
                "severity": "warning",
                "message": (
                    f"{record.get('name', '?')} has multiple uv.lock releases; "
                    "the manifest declaration was not assigned an arbitrary version."
                ),
            })
            continue

        version = versions[0]
        satisfies = _pypi_constraint_matches_numeric_release(
            record.get("constraint", ""), version
        )
        if satisfies is None:
            record["lockfile_resolution"] = "unsupported-constraint"
            continue
        if not satisfies:
            record["lockfile_resolution"] = "constraint-conflict"
            findings.append({
                "file": "pyproject.toml",
                "rule": DEPENDENCY_FINDING_RULE_IDS[2],
                "severity": "warning",
                "message": (
                    f"{record.get('name', '?')} constraint "
                    f"{record.get('constraint', '')!r} does not admit uv.lock "
                    f"version {version}; the declaration remains unresolved."
                ),
            })
            continue

        record["version"] = version
        record["version_source"] = "lockfile"
        record["resolved_from"] = "uv.lock"
        record["lockfile_resolution"] = "matched"
        matched += 1

    return {"checked": checked, "matched": matched, "unresolved": checked - matched}


def _poetry_pin(constraint):
    """Poetry constraint grammar (documented): a bare full numeric
    version ("23.1.0") IS an exact pin; "==X" is exact; caret/tilde/
    comparison/asterisk forms are ranges — honestly unresolved."""
    raw = str(constraint).strip()
    if raw.startswith("=="):
        return _exact_pin(raw, "PyPI")
    if re.fullmatch(r"\d+(?:\.\d+)*(?:[A-Za-z0-9.+_-]*)?", raw):
        # Preserve prerelease/build suffixes exactly; never truncate to a
        # numeric prefix. Range operators and wildcards fail this full match.
        return raw, "manifest-pin"
    return None, "manifest-range-unresolved"


def _exact_pin(constraint, ecosystem):
    """Wave 7-A (item 7.1): decide whether a manifest constraint pins an
    EXACT version, per-ecosystem, by documented rules — never by guess.

    Returns (version, version_source): exact pins yield the version with
    ``manifest-pin``; everything else yields (None,
    ``manifest-range-unresolved``). Ecosystem semantics honored:
    Cargo treats a bare ``1.2.3`` as a caret range (only ``=1.2.3`` is
    exact); npm/composer treat a bare full semver as exact; PyPI needs
    ``==``; Go requires are exact but MVS may select higher, so they are
    provenance-"manifest-pin", never "lockfile".
    """
    raw = str(constraint).strip()
    if not raw or raw in ("*", "latest"):
        return None, "manifest-range-unresolved"
    if ecosystem == "PyPI":
        match = re.fullmatch(
            r"==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)", raw
        )
        if match:
            return match.group(1), "manifest-pin"
        return None, "manifest-range-unresolved"
    if ecosystem == "npm":
        if raw.startswith(("^", "~", ">", "<", "=", "*")) or \
                any(c in raw for c in "xX*") or " " in raw:
            return None, "manifest-range-unresolved"
        parts = raw.split(".")
        if len(parts) >= 2 and all(p.isdigit() for p in parts):
            return raw, "manifest-pin"
        return None, "manifest-range-unresolved"
    if ecosystem == "crates.io":
        if raw.startswith("="):
            version = raw[1:].strip()
            if version and "." in version:
                return version, "manifest-pin"
        return None, "manifest-range-unresolved"
    if ecosystem == "Go":
        if raw.startswith("v") and raw[1:].replace(".", "").isdigit():
            return raw[1:], "manifest-pin"
        return None, "manifest-range-unresolved"
    if ecosystem == "Packagist":
        if raw.startswith(("^", "~", ">", "<", "=", "*")) or " " in raw:
            return None, "manifest-range-unresolved"
        parts = raw.split(".")
        if len(parts) >= 2 and all(p.isdigit() for p in parts):
            return raw, "manifest-pin"
        return None, "manifest-range-unresolved"
    return None, "manifest-range-unresolved"


def _is_requirements_file(name):
    """v0.11.0: requirements*.txt — including requirements-dev.txt — are
    dependency manifests (previously only exact 'requirements.txt' was
    scanned, so dev-pinned dependency sets went entirely unseen)."""
    return name == "requirements.txt" or (
        name.startswith("requirements") and name.endswith(".txt")
    )


def parse_requirements(path, root=None):
    """Use the shared requirements parser for exact pins, ranges and includes."""
    root_path = Path(root).resolve() if root is not None else path.resolve().parent
    dependencies = []
    for record in parse_requirements_txt(path, root=root_path):
        manifest_path = Path(record.pop("manifest_path")).resolve()
        try:
            source = manifest_path.relative_to(root_path).as_posix()
        except ValueError:
            source = manifest_path.name
        scope = "dev" if "dev" in manifest_path.stem.lower() else "runtime"
        dependencies.append({
            **record,
            "source": source,
            "scope": scope,
        })
    return dependencies


def _pypi_records(path, records):
    """Tag requirements/pyproject records with ecosystem + dev scope.

    v0.11.0: ``requirements-dev.txt`` / ``requirements_dev.txt`` style
    filenames mark a dev-scoped dependency set (a documented filename
    convention, not a guess about content).
    """
    scope = "dev" if "dev" in Path(path).stem.lower() else "runtime"
    return [dict(record, ecosystem="PyPI", scope=scope) for record in records]


def _poetry_record(package, constraint, scope, section):
    """Build a record from a Poetry dependency entry.

    Poetry constraints are either a plain string (``"^3.10"``) or a table
    (``{version = "2.0", extras = ["socks"], python = ">=3.8"}``). The
    table form is normalized: the version becomes the constraint and the
    declared extras are folded into the package name
    (``requests[socks]``) so OSV can still resolve the package, while
    non-package keys (``python``, ``optional``, ``markers``) are ignored.
    """
    if isinstance(constraint, dict):
        extras = constraint.get("extras") or []
        name = package + ("[" + ",".join(extras) + "]" if extras else "")
        raw = str(constraint.get("version", "*"))
        if any(key in constraint for key in ("path", "git", "url")):
            version, provenance = None, "manifest-source-unresolved"
        else:
            version, provenance = _poetry_pin(raw)
        return {
            "name": name,
            "constraint": raw,
            "version": version,
            "version_source": provenance,
            "source": "pyproject.toml",
            "ecosystem": "PyPI",
            "scope": scope,
            "section": section,
        }
    version, provenance = _poetry_pin(str(constraint))
    return {
        "name": package,
        "constraint": str(constraint),
        "version": version,
        "version_source": provenance,
        "source": "pyproject.toml",
        "ecosystem": "PyPI",
        "scope": scope,
        "section": section,
    }


def _split_requirement(req):
    """Split a PEP 508-style requirement string into (name, spec).

    "flask[async]==2.0.0 ; python_version>'3.8'" -> ("flask", "==2.0.0").
    The spec (version part) feeds _exact_pin; the name is already
    extracted by the caller's splitting rules.
    """
    text = str(req).split(";")[0].strip()
    match = re.match(
        r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(\[[^\]]*\])?\s*(.*)$", text)
    if not match:
        return text, ""
    return match.group(1), match.group(3).strip()


def parse_manifest(path, root=None):
    """Parse a dependency manifest into dependency records."""
    name = path.name

    if _is_requirements_file(name):
        return parse_requirements(path, root=root)

    if name == "package.json":
        data = json.loads(path.read_text(encoding="utf-8"))
        result = []

        for section in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
        ):
            for package, version in data.get(section, {}).items():
                resolved, provenance = _exact_pin(str(version), "npm")
                result.append({
                    "name": package,
                    "constraint": str(version),
                    "version": resolved,
                    "version_source": provenance,
                    "source": name,
                    "ecosystem": "npm",
                    # v0.11.0: devDependencies never ship to production
                    # runtimes — deterministic scope, used for the
                    # documented dev-severity cap on OSV findings.
                    "scope": "dev" if section == "devDependencies"
                             else "runtime",
                })

        return result

    if name == "pyproject.toml":
        data = tomllib.loads(
            path.read_text(encoding="utf-8")
        )
        # E-03 (2026-11-17 review): the previous parser read ONLY
        # `project.dependencies`, silently skipping every other dependency
        # declaration the file can legally carry — PEP 621 optional
        # dependencies (extras), PEP 735 dependency groups, and the two
        # Poetry forms. A missing extra that ships a known-vulnerable
        # package must not become a clean "no dependencies" report, so all
        # documented sections are now collected, each with a deterministic
        # scope.
        result = []

        def _requirement_record(item, scope, section):
            req = str(item).strip()
            _name, spec = _split_requirement(req)
            version, provenance = _exact_pin(spec, "PyPI")
            return {
                "name": _name,
                "constraint": req,
                "version": version,
                "version_source": provenance,
                "source": name,
                "ecosystem": "PyPI",
                "scope": scope,
                "section": section,
            }

        project = data.get("project", {})
        for item in project.get("dependencies", []) or []:
            result.append(_requirement_record(item, "runtime",
                                              "project.dependencies"))

        # PEP 621 extras: installed whenever the consumer asks for the
        # extra, so they are runtime-scoped (a dev-only extra is still a
        # real, installable dependency — the deterministic rule is
        # documented, not a guess about intent).
        for extra, reqs in (project.get("optional-dependencies", {}) or {}
                            ).items():
            for item in reqs or []:
                record = _requirement_record(
                    item, "runtime", f"project.optional-dependencies.{extra}")
                result.append(record)

        # PEP 735 dependency groups: declared for development workflows,
        # deterministic dev scope (same rule as requirements-dev.txt and
        # package.json devDependencies).
        for group, reqs in (data.get("dependency-groups", {}) or {}
                            ).items():
            for item in reqs or []:
                record = _requirement_record(
                    item, "dev", f"dependency-groups.{group}")
                result.append(record)

        poetry = (data.get("tool", {}).get("poetry", {}) or {})
        for item in poetry.get("dependencies", {}) or {}:
            if item == "python":
                continue  # language constraint, not a package
            record = _poetry_record(item, poetry["dependencies"][item],
                                    "runtime", "tool.poetry.dependencies")
            result.append(record)
        # Legacy Poetry dev section (pre-1.2 style).
        for item in poetry.get("dev-dependencies", {}) or {}:
            if item == "python":
                continue
            record = _poetry_record(item, poetry["dev-dependencies"][item],
                                    "dev", "tool.poetry.dev-dependencies")
            result.append(record)
        # Poetry 1.2+ group form; dev/test/docs/lint groups are
        # deterministically dev-scoped, everything else runtime.
        poetry_groups = poetry.get("group", {}) or {}
        dev_group_names = {"dev", "test", "docs", "lint"}
        for group_name, group_def in poetry_groups.items():
            deps = (group_def or {}).get("dependencies", {}) or {}
            for item in deps:
                if item == "python":
                    continue
                record = _poetry_record(
                    item, deps[item],
                    "dev" if group_name in dev_group_names else "runtime",
                    f"tool.poetry.group.{group_name}.dependencies")
                result.append(record)

        return result

    if name == "Cargo.toml":
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        result = []

        for section in (
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
        ):
            for package, constraint in data.get(section, {}).items():
                resolved, provenance = _exact_pin(str(constraint), "crates.io")
                result.append({
                    "name": package,
                    "constraint": str(constraint),
                    "version": resolved,
                    "version_source": provenance,
                    "source": name,
                    "ecosystem": "crates.io",
                    # dev- AND build-dependencies are not shipped inside
                    # the produced artifact (simplification documented in
                    # the CHANGELOG).
                    "scope": "runtime" if section == "dependencies"
                             else "dev",
                })

        return result

    if name == "composer.json":
        data = json.loads(path.read_text(encoding="utf-8"))
        result = []

        for section in ("require", "require-dev"):
            for package, version in data.get(section, {}).items():
                if package != "php":
                    resolved, provenance = _exact_pin(str(version), "Packagist")
                    result.append({
                        "name": package,
                        "constraint": str(version),
                        "version": resolved,
                        "version_source": provenance,
                        "source": name,
                        "ecosystem": "Packagist",
                        "scope": "dev" if section == "require-dev"
                                 else "runtime",
                    })

        return result

    if name == "go.mod":
        result = []

        # v0.11.0: also parse single-line `require mod v1` forms and
        # require-blocks (the previous line regex only matched dep lines
        # that started the line, missing the common one-line require).
        in_block = False
        for line in path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            if line == "require (":
                in_block = True
                continue
            if in_block and line == ")":
                in_block = False
                continue
            if in_block:
                match = re.match(r"([A-Za-z0-9._/-]+)\s+(v\S+)", line)
            else:
                match = re.match(
                    r"(?:require\s+)?([A-Za-z0-9._/-]+)\s+(v\S+)", line
                )
            if match:
                constraint = match.group(2)
                resolved, provenance = _exact_pin(constraint, "Go")
                result.append({
                    "name": match.group(1),
                    "constraint": constraint,
                    "version": resolved,
                    "version_source": provenance,
                    "source": name,
                    "ecosystem": "Go",
                    "scope": "runtime",
                })

        return result

    if name == "Pipfile":
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        result = []

        for section in ("packages", "dev-packages"):
            for package, version in data.get(section, {}).items():
                constraint = str(version)
                resolved, provenance = _exact_pin(constraint, "PyPI")
                result.append({
                    "name": package,
                    "constraint": constraint,
                    "version": resolved,
                    "version_source": provenance,
                    "source": name,
                    "ecosystem": "PyPI",
                    "scope": "dev" if section == "dev-packages"
                             else "runtime",
                })

        return result

    return []


def parse_lockfile(path):
    """Wave 7-A (item 7.1): parse a true lock file into exact-version
    records with ``version_source: "lockfile"`` — the strongest version
    provenance. Unparsable lock files raise ValueError like manifests."""
    name = path.name
    ecosystem = LOCKFILES[name]

    if name == "uv.lock":
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise ValueError(
                f"Unsupported uv.lock format version: {data.get('version')!r}"
            )
        packages = data.get("package")
        if not isinstance(packages, list):
            raise ValueError("uv.lock must contain a package array")
        result = []
        for pkg in packages:
            if not isinstance(pkg, dict):
                raise ValueError("uv.lock package entries must be tables")
            pkg_name = pkg.get("name")
            version = pkg.get("version")
            if not pkg_name or not version:
                raise ValueError("uv.lock package is missing name or version")
            source = pkg.get("source") or {}
            if not isinstance(source, dict):
                raise ValueError("uv.lock package source must be a table")
            # OSV's PyPI ecosystem is valid only for registry packages.
            # Git/path/directory sources remain visible but unresolved:
            # do not query an unrelated PyPI package with the same name.
            if "registry" in source:
                result.append({
                    "name": str(pkg_name),
                    "version": str(version),
                    "version_source": "lockfile",
                    "source": name,
                    "ecosystem": ecosystem,
                    "scope": "lockfile",
                })
            else:
                source_kind = next(iter(source), "unspecified")
                result.append({
                    "name": str(pkg_name),
                    "constraint": str(version),
                    "version": None,
                    "version_source": "lockfile-non-registry-source",
                    "source": name,
                    "ecosystem": ecosystem,
                    "scope": "lockfile",
                    "source_kind": source_kind,
                })
        return result

    if name == "poetry.lock":
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        result = []
        for pkg in data.get("package", []):
            if not isinstance(pkg, dict):
                continue
            pkg_name = pkg.get("name")
            version = pkg.get("version")
            if pkg_name and version:
                result.append({
                    "name": str(pkg_name),
                    "version": str(version),
                    "version_source": "lockfile",
                    "source": name,
                    "ecosystem": ecosystem,
                    # A lock inventory has no dev/runtime split the
                    # scanner derives — the documented honest scope.
                    "scope": "lockfile",
                })
        return result

    if name == "Pipfile.lock":
        data = json.loads(path.read_text(encoding="utf-8"))
        result = []
        for section in ("default", "develop"):
            for pkg_name, entry in (data.get(section) or {}).items():
                if isinstance(entry, dict) and entry.get("version"):
                    result.append({
                        "name": str(pkg_name),
                        "version": str(entry["version"]).lstrip("="),
                        "version_source": "lockfile",
                        "source": name,
                        "ecosystem": ecosystem,
                        "scope": "dev" if section == "develop" else "runtime",
                    })
        return result

    if name == "package-lock.json":
        data = json.loads(path.read_text(encoding="utf-8"))
        result = []
        packages = data.get("packages") or {}
        if isinstance(packages, dict):
            for key, entry in packages.items():
                if not key or not isinstance(entry, dict):
                    continue
                pkg_name = key.split("node_modules/")[-1]
                version = entry.get("version")
                if pkg_name and version:
                    result.append({
                        "name": str(pkg_name),
                        "version": str(version),
                        "version_source": "lockfile",
                        "source": name,
                        "ecosystem": ecosystem,
                        "scope": "dev" if entry.get("dev") else "runtime",
                    })
        return result

    if name == "Cargo.lock":
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        result = []
        for pkg in data.get("package", []):
            if not isinstance(pkg, dict):
                continue
            pkg_name = pkg.get("name")
            version = pkg.get("version")
            if pkg_name and version:
                result.append({
                    "name": str(pkg_name),
                    "version": str(version),
                    "version_source": "lockfile",
                    "source": name,
                    "ecosystem": ecosystem,
                    "scope": "lockfile",
                })
        return result

    return []


def parse_go_sum_candidates(path):
    """Wave 7-A (item 7.1): inventory the versions go.sum lists.

    go.sum records checksums for every version the build graph may touch
    — it does NOT encode which version is selected (that is go.mod +
    MVS). Reading it as a lock would be a lie, so these versions are
    returned as a NAMED candidate inventory: recorded in the report,
    never OSV-queried, never claimed as locked.
    """
    versions = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        module, version = parts[0], parts[1]
        if version.endswith("/go.mod"):
            # metadata-only checksum line for the module graph
            continue
        versions.setdefault(module, set()).add(version)
    return [
        {
            "name": module,
            "versions": sorted(candidates),
            "source": _GO_SUM,
            "note": (
                "candidate versions listed in go.sum — go.sum does not "
                "encode which version the build selects; recorded, not "
                "OSV-checked, never claimed as locked"
            ),
        }
        for module, candidates in sorted(versions.items())
    ]


def _normalize_pypi_name(name):
    """PEP 503 name normalization — case- and separator-insensitive."""
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _root_project_name(root):
    """The scanned project's own declared name (root pyproject.toml), or None."""
    manifest = Path(root) / "pyproject.toml"
    if not manifest.is_file():
        return None
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    name = (data.get("project", {}) or {}).get("name")
    return str(name) if name else None


def resolve_lockfile_intelligence(dependencies, lockfiles, root):
    """Two lock-backed, evidence-gated resolution steps — never guesses.

    Step 1 — manifest ranges resolved BY THE LOCK: uv.lock embeds the
    workspace root's ``package.metadata.requires-dist`` — the constraint
    set the resolver itself saw when it produced the lock. A manifest
    range record is upgraded to the locked exact version ONLY when BOTH
    hold, measured from the lock's own bytes:

      1. the lock's requires-dist declares the SAME normalized package
         name with the SAME normalized specifier as the manifest record
         (a stale lock — pyproject.toml constraints moved on without a
         re-lock — can never certify a range it was not built from);
      2. the lock actually pins an exact version for that package from
         an external source (registry — the same provenance OSV's PyPI
         ecosystem requires).

    Step 2 — workspace-root reclassification: a non-registry lock record
    (``lockfile-non-registry-source``) whose normalized name equals the
    scanned project's OWN declared name is THE PROJECT ITSELF, not a
    dependency. It is reclassified into a named inventory entry —
    recorded, visible, never OSV-queried, and never holding the
    unresolved gate hostage (the go.sum-candidates precedent: recorded,
    not queried, never claimed as locked). Non-registry DEPENDENCIES
    (git/path sources that are not the project) keep the documented
    unresolved contract and stay visible to the gate.

    Returns (dependencies, workspace_root_package_inventory).
    """
    workspace_root_package = []

    for rel in lockfiles or []:
        path = Path(rel)
        if not path.is_absolute():
            path = Path(root) / rel
        if path.name != "uv.lock":
            continue
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue

        requires_dist = {}
        locked = {}
        for pkg in data.get("package", []):
            if not isinstance(pkg, dict):
                continue
            source = pkg.get("source") or {}
            local = isinstance(source, dict) and any(
                key in source for key in ("virtual", "editable", "directory")
            )
            pkg_name = pkg.get("name")
            version = pkg.get("version")
            if local:
                metadata = pkg.get("metadata") or {}
                if isinstance(metadata, dict):
                    for entry in metadata.get("requires-dist") or []:
                        if isinstance(entry, dict) and entry.get("name"):
                            requires_dist.setdefault(
                                _normalize_pypi_name(entry["name"]),
                                str(entry.get("specifier", "") or "").strip(),
                            )
                continue
            if pkg_name and version:
                locked.setdefault(
                    _normalize_pypi_name(pkg_name), str(version))

        if not requires_dist or not locked:
            continue

        for record in dependencies:
            if record.get("version"):
                continue
            if record.get("version_source") != "manifest-range-unresolved":
                continue
            if record.get("source") != "pyproject.toml":
                continue
            normalized = _normalize_pypi_name(record.get("name", ""))
            if normalized not in requires_dist or normalized not in locked:
                continue
            _name, spec = _split_requirement(record.get("constraint", ""))
            if "".join(requires_dist[normalized].split()) != \
                    "".join(spec.split()):
                continue
            record["version"] = locked[normalized]
            record["version_source"] = "manifest-range-resolved-by-lockfile"

    project_name = _root_project_name(root)
    if project_name:
        normalized_project = _normalize_pypi_name(project_name)
        root_records = [
            record for record in dependencies
            if record.get("version_source") == "lockfile-non-registry-source"
            and _normalize_pypi_name(record.get("name", ""))
                == normalized_project
        ]
        for record in root_records:
            dependencies.remove(record)
            workspace_root_package.append({
                "name": record.get("name"),
                "version_constraint": record.get("constraint"),
                "source_kind": record.get("source_kind"),
                "source": record.get("source"),
                "note": (
                    "workspace root package recorded by uv.lock — the "
                    "project itself, not a PyPI dependency; recorded, "
                    "not OSV-queried, never counted as unresolved"
                ),
            })

    return dependencies, workspace_root_package


def collect_dependency_inventory(directory="."):
    """Walk dependency sources and preserve every coverage limitation.

    The inventory is offline. Unreadable, oversized, malformed, or skipped
    symlinked inputs are returned as incomplete sources rather than silently
    disappearing from an otherwise clean inventory.
    """
    root = Path(directory).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"Invalid directory: {root}")

    ignored = {
        ".git", ".venv", "venv", "node_modules",
        "__pycache__", "dist", "build",
    }
    manifests = []
    lockfiles = []
    go_sum_candidates = []
    go_candidate_inventory = []
    dependencies = []
    findings = []
    traversal_errors = []
    incomplete_sources = []

    def record_traversal_error(path, error):
        traversal_errors.append({
            "path": str(path),
            "error": str(error),
        })
        incomplete_sources.append("filesystem-traversal-error")

    def on_walk_error(exc):
        record_traversal_error(
            getattr(exc, "filename", None) or root,
            type(exc).__name__,
        )

    for current, dirs, names in os.walk(
        root, followlinks=False, onerror=on_walk_error
    ):
        current_path = Path(current)
        retained_dirs = []
        for name in sorted(dirs):
            if name in ignored:
                continue
            child = current_path / name
            if child.is_symlink():
                record_traversal_error(child, "SymlinkSkipped")
                continue
            retained_dirs.append(name)
        dirs[:] = retained_dirs

        for name in sorted(names):
            path = current_path / name
            if path.is_symlink():
                record_traversal_error(path, "SymlinkSkipped")
                continue

            is_manifest = path.name in MANIFESTS or _is_requirements_file(path.name)
            is_lockfile = path.name in LOCKFILES
            is_go_sum = path.name == _GO_SUM
            if not (is_manifest or is_lockfile or is_go_sum):
                continue

            try:
                if not path.is_file():
                    continue
                size = path.stat().st_size
            except OSError as exc:
                record_traversal_error(path, type(exc).__name__)
                continue

            relative_path = str(path.relative_to(root))
            if size > MAX_MANIFEST_SIZE:
                findings.append({
                    "file": relative_path,
                    "rule": DEPENDENCY_FINDING_RULE_IDS[3],
                    "severity": "warning",
                    "message": "Manifest exceeds the scanning size limit.",
                })
                incomplete_sources.append("manifest-size-limit")
                continue

            if is_go_sum:
                # go.sum candidates are recorded, never queried as exact pins.
                go_sum_candidates.append(relative_path)
                try:
                    go_candidate_inventory.extend(parse_go_sum_candidates(path))
                except (ValueError, OSError, UnicodeError) as exc:
                    findings.append({
                        "file": relative_path,
                        "rule": DEPENDENCY_FINDING_RULE_IDS[4],
                        "severity": "warning",
                        "message": str(exc)[:200],
                    })
                    incomplete_sources.append("go-sum-parse-error")
                continue

            try:
                items = (
                    parse_lockfile(path)
                    if is_lockfile else parse_manifest(path, root=root)
                )
                (lockfiles if is_lockfile else manifests).append(relative_path)
                dependencies.extend(items)
            except (ValueError, OSError, UnicodeError, TypeError, AttributeError) as exc:
                findings.append({
                    "file": relative_path,
                    "rule": DEPENDENCY_FINDING_RULE_IDS[4],
                    "severity": "warning",
                    "message": str(exc)[:200],
                })
                incomplete_sources.append("manifest-parse-error")

    # An included requirements file may also be discovered by the walk.
    # Deduplicate by its own relative path and declaration, never basename.
    unique_dependencies = {}
    for dependency in dependencies:
        key = (
            dependency.get("source"),
            dependency.get("ecosystem"),
            dependency.get("name"),
            dependency.get("constraint"),
            dependency.get("version"),
            dependency.get("scope"),
            dependency.get("section"),
        )
        unique_dependencies.setdefault(key, dependency)
    dependencies = list(unique_dependencies.values())

    dependencies, workspace_root_package = resolve_lockfile_intelligence(
        dependencies, lockfiles, root
    )
    reconciliation = _reconcile_pyproject_with_uv_lock(dependencies, findings)

    return {
        "root": root,
        "manifests": manifests,
        "manifest_lockfile_reconciliation": reconciliation,
        "lockfiles": lockfiles,
        "workspace_root_package": workspace_root_package,
        "go_sum_candidates": go_sum_candidates,
        "go_candidate_inventory": go_candidate_inventory,
        "dependencies": dependencies,
        "findings": findings,
        "traversal_errors": traversal_errors,
        "incomplete_sources": sorted(set(incomplete_sources)),
    }


def scan_dependencies(directory="."):
    """Scan dependency manifests and return the dependencies section."""
    inventory = collect_dependency_inventory(directory)
    root = inventory["root"]

    manifests = inventory["manifests"]
    lockfiles = inventory["lockfiles"]
    go_sum_candidates = inventory["go_sum_candidates"]
    go_candidate_inventory = inventory["go_candidate_inventory"]
    dependencies = inventory["dependencies"]
    findings = inventory["findings"]
    incomplete_sources = list(inventory.get("incomplete_sources", []))
    traversal_errors = list(inventory.get("traversal_errors", []))

    # Wave 7-A (item 7.3): dependencies without an exact version are
    # NAMED in the report — never silently dropped, never matched
    # against a guessed version, never counted as "checked".
    unresolved_dependencies = [
        d for d in dependencies if not d.get("version")
    ]
    if unresolved_dependencies:
        incomplete_sources.append("deps-unresolved")
    # A manifest record reconciled to uv.lock describes the same concrete
    # package as the lock record. Query each ecosystem/name/version once,
    # preferring the lockfile-provenance record to avoid duplicate OSV calls.
    resolvable_by_key = {}
    for dependency in dependencies:
        if not dependency.get("version"):
            continue
        key = (
            str(dependency.get("ecosystem", "")).lower(),
            _canonical_pypi_name(dependency.get("name", ""))
            if dependency.get("ecosystem") == "PyPI"
            else str(dependency.get("name", "")).lower(),
            str(dependency.get("version", "")),
        )
        existing = resolvable_by_key.get(key)
        if existing is None or (
            dependency.get("source") in LOCKFILES
            and existing.get("source") not in LOCKFILES
        ):
            resolvable_by_key[key] = dependency
    resolvable = list(resolvable_by_key.values())

    # RW-204: the full-scan gate must see OSV findings. This section
    # previously NEVER queried OSV (`vulnerability_database_checked` was
    # hardcoded False) while the report promised "deps/OSV" gating — a
    # silent coverage hole. One batched round-trip (offline-aware via
    # MIZAN_OFFLINE / MIZAN_OSV_CACHE); failures are surfaced as
    # ``osv_errors`` / ``osv_unchecked`` and drive the gate's
    # "incomplete" decision — never cached as a clean result.
    #
    # Wave 7-A additions: (a) only EXACT-version dependencies are queried
    # (live-measured: OSV answers a versionless query with the union of
    # every affected version — 16 vulns for requests@"" vs 12 for the
    # real pin 2.3.0); (b) the querybatch protocol is parsed from its
    # real "vulns" records (the previous "vuln_ids" read collapsed every
    # answer to zero findings); (c) one shared CISA KEV lookup (item 7.2)
    # feeds the per-finding advisory object.
    #
    # (c) is lazy: the feed is fetched only when at least one OSV finding
    # exists to enrich — a clean scan makes no KEV round-trip.
    use_cache = os.environ.get("MIZAN_OSV_CACHE") == "1"
    osv_results = check_vulnerabilities_batch(
        resolvable, use_cache=use_cache
    )
    osv_errors = []
    osv_unchecked = []
    dev_capped = 0
    for entry in osv_results:
        dep = {k: v for k, v in entry.items()
               if k in ("name", "version", "ecosystem", "source", "scope",
                        "version_source")}
        source = entry.get("source")
        if source in ("scan-error", "detail-error"):
            osv_errors.append({
                **dep, "source": source,
                "error": entry.get("error", ""),
                "vuln_ids": entry.get("vuln_ids", []),
            })
        elif source == "offline-miss":
            osv_unchecked.append({**dep, "source": source})
        for vuln in entry.get("vulns", []):
            severity = severity_of(vuln)
            finding = {
                "file": dep.get("source") or dep.get("name", ""),
                "rule": f"{OSV_FINDING_ID_PREFIX}{vuln.get('id', 'unknown')}",
                "severity": severity,
                "message": f"{dep.get('name', '?')}@{dep.get('version', '?')}: "
                           f"{vuln.get('summary') or vuln.get('id', '')}",
                "dependency": dep,
                "vuln": vuln,
                # Wave 7-A (items 7.2/7.6): unified advisory — source,
                # update timestamp, KEV status, fixed versions and a
                # confidence derived from the version provenance. No
                # score without a recorded source. Filled after the
                # loop with ONE shared KEV lookup.
                "advisory": None,
            }
            # v0.11.0 — deterministic dev-dependency cap. devDependencies /
            # dev-packages / require-dev never ship to production runtimes,
            # so a CRITICAL/HIGH OSV record on them is capped at "medium"
            # (below the default gate) with the original severity PRESERVED
            # in "original_severity" — visible, never hidden, and the cap
            # is undone by gating on "critical,high,medium" explicitly.
            if dep.get("scope") == "dev" and \
                    str(severity).upper() in ("CRITICAL", "HIGH"):
                finding["severity"] = "medium"
                finding["original_severity"] = str(severity).upper()
                finding["scope"] = "dev"
                dev_capped += 1
            findings.append(finding)

    # Wave 7-A: one shared KEV catalog lookup for the whole scan, only
    # when findings exist to enrich it.
    kev_catalog = None
    if any("vuln" in f for f in findings):
        kev_catalog = fetch_kev_catalog(use_cache=use_cache)
        for finding in findings:
            if "vuln" in finding:
                finding["advisory"] = build_advisory(
                    finding["vuln"], finding["dependency"],
                    kev_catalog=kev_catalog)

    if osv_errors:
        incomplete_sources.append("osv")
    if osv_unchecked:
        incomplete_sources.append("osv-offline")
    if go_sum_candidates:
        incomplete_sources.append("go-sum-candidates")
    incomplete_sources = sorted(set(incomplete_sources))

    # v0.11.0 — shallow reachability annotation (informational ONLY:
    # "not-imported" never downgrades anything; see reachability.py).
    reachability_annotated = annotate_reachability(findings, root)

    return {
        "engine": "MIZAN Dependency Scanner",
        "version": __version__,
        "repository": str(root),
        "manifests_scanned": len(manifests),
        "manifests": manifests,
        "lockfiles_scanned": len(lockfiles),
        "lockfiles": lockfiles,
        "manifest_lockfile_reconciliation": inventory["manifest_lockfile_reconciliation"],
        "workspace_root_package": inventory.get(
            "workspace_root_package", []),
        "dependencies_count": len(dependencies),
        "dependencies": dependencies,
        "dependencies_checked": len(resolvable),
        "unresolved_count": len(unresolved_dependencies),
        "unresolved_dependencies": unresolved_dependencies,
        "go_sum_candidate_files": go_sum_candidates,
        "go_sum_candidates": go_candidate_inventory,
        "findings_count": len(findings),
        "findings": findings,
        "dev_severity_capped": dev_capped,
        "reachability_annotated": reachability_annotated,
        "reachability_mode": "shallow import scan — informational, never severity-changing",
        "vulnerability_database_checked": True,
        "kev_feed_checked": kev_catalog is not None,
        "osv_errors": osv_errors,
        "osv_unchecked": osv_unchecked,
        "traversal_errors": traversal_errors,
        "incomplete_sources": incomplete_sources,
        "scan_state": "incomplete" if incomplete_sources else "completed",
        "complete": not incomplete_sources,
        "mode": "read-only",
        "execution_performed": False,
    }
