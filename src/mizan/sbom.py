"""Wave 7-D: SBOM export — `mizan sbom` (CycloneDX v1.5).

Builds a Software Bill of Materials from the SAME offline dependency
inventory the vulnerability scanner uses (collect_dependency_inventory,
7.1) — one inventory, two consumers, zero drift. Read-only: no file in
the scanned tree is touched, no network is contacted (SBOM is inventory
data, not detection: no OSV/KEV round-trip happens here and no advisory
claim is embedded — the report says so about itself).

Honesty decisions, each recorded in the emitted document:

- ``version_source`` (item 7.1) travels into every component as the
  ``mizan:version_source`` property — lockfile beats manifest; a range
  without an exact version is exported as a versionless component
  (CycloneDX makes ``version`` optional exactly for this) with
  ``mizan:unresolved=true`` and the raw constraint preserved in
  ``mizan:constraint``. Nothing is guessed, nothing is dropped.
- go.sum candidate versions are exported with ``mizan:version_source=
  go-sum-candidate`` and the honest note — recorded, never claimed as
  locked, never merged into the locked set.
- Determinism for audit reproducibility: ``serialNumber`` is a UUIDv5
  derived from the SHA-256 of the canonical component set, and
  ``metadata.timestamp`` is OMITTED (legal in CycloneDX 1.5) so two
  scans of an identical tree produce byte-identical SBOMs. The policy
  is recorded in ``mizan:timestamp_policy``.
- Before anything is emitted the document passes a structural self
  check against the MIZAN profile (``docs/schemas/mizan-sbom.v1.json``)
  — an invalid SBOM is refused loudly, never printed (exit 2).
"""

import hashlib
import json
import re
import sys
import uuid
from pathlib import Path

from mizan._version import __version__
from mizan.rule_catalog import MIZAN_SBOM_SCHEMA_ID
from mizan.dependency_scanner import collect_dependency_inventory

SBOM_PROFILE_SCHEMA = MIZAN_SBOM_SCHEMA_ID

# CycloneDX 1.5 serialNumber grammar (bom-1.5.schema.json, measured).
_SERIAL_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}"
    r"-[0-9a-f]{12}$")

# CycloneDX scope enum + the honest mapping used here.
_SCOPE_MAP = {"runtime": "required", "dev": "optional"}

# ecosystem (7.1 records) -> Package URL type
_PURL_TYPE = {
    "PyPI": "pypi",
    "npm": "npm",
    "Go": "golang",
    "crates.io": "cargo",
    "Packagist": "packagist",
}

# Namespaces that only ever appear as go.sum candidates (never locked).
_GO_SUM_SOURCE = "go-sum-candidate"

_TIMESTAMP_POLICY = "omitted-for-byte-reproducibility"


def build_purl(ecosystem, name, version):
    """Package URL for the 7.1 ecosystems, or None when unsupported.

    Names arrive canonical (lockfiles) or as-written (manifests); the
    only transformation applied is the one the purl spec itself demands
    for the npm scope prefix and PyPI lowercasing — recorded here, not
    improvised per call site. Unsupported ecosystems return None and
    the component keeps its ecosystem as a property instead of a wrong
    purl (never a malformed identifier).
    """
    ptype = _PURL_TYPE.get(ecosystem)
    if not ptype or not name or not version:
        return None
    name = str(name)
    if ptype == "pypi":
        return f"pkg:pypi/{name.lower()}@{version}"
    if ptype == "npm":
        if name.startswith("@") and "/" in name:
            scope, _, base = name[1:].partition("/")
            return f"pkg:npm/%40{scope}/{base}@{version}"
        return f"pkg:npm/{name}@{version}"
    if ptype == "golang":
        # go module paths: namespace = everything before the last "/",
        # name = the last segment (purl-spec golang definition).
        path, sep, base = name.rpartition("/")
        if sep:
            return f"pkg:golang/{path}/{base}@{version}"
        return f"pkg:golang/{base}@{version}"
    if ptype == "packagist":
        vendor, sep, base = name.partition("/")
        if sep:
            return f"pkg:packagist/{vendor}/{base}@{version}"
        return f"pkg:packagist/{name}@{version}"
    # cargo and anything else: flat name
    return f"pkg:{ptype}/{name}@{version}"


def _properties(record, unresolved, extra=None):
    props = [
        {"name": "mizan:version_source",
         "value": str(record.get("version_source") or "unspecified")},
        {"name": "mizan:source_file",
         "value": str(record.get("source") or "unknown")},
    ]
    if record.get("ecosystem"):
        props.append({"name": "mizan:ecosystem",
                      "value": str(record["ecosystem"])})
    if record.get("constraint"):
        props.append({"name": "mizan:constraint",
                      "value": str(record["constraint"])})
    if unresolved:
        props.append({"name": "mizan:unresolved", "value": "true"})
    if record.get("note"):
        props.append({"name": "mizan:note", "value": str(record["note"])})
    for name, value in (extra or []):
        props.append({"name": name, "value": value})
    return props


def _component(record, index):
    """One CycloneDX component from one 7.1 inventory record."""
    name = str(record.get("name") or "")
    version = record.get("version") or None
    unresolved = not version
    purl = build_purl(record.get("ecosystem"), name, version)

    comp = {"type": "library", "name": name}
    if version:
        comp["version"] = str(version)
    bom_ref = purl or f"mizan:unresolved:{record.get('ecosystem', 'unknown')}:{name}:{index}"
    comp["bom-ref"] = bom_ref
    if purl:
        comp["purl"] = purl
    scope = _SCOPE_MAP.get(record.get("scope") or "runtime", "required")
    comp["scope"] = scope
    comp["properties"] = _properties(record, unresolved)
    return comp


def _dedupe(dependencies):
    """Collapse duplicate (ecosystem, name) records — the LOCKFILE
    record wins (7.1: strongest provenance), then manifest pins.
    go.sum candidate records are NEVER deduped into this set; they are
    exported separately with their own provenance."""
    best = {}
    candidates = []
    for record in dependencies:
        if record.get("version_source") == _GO_SUM_SOURCE:
            candidates.append(record)
            continue
        key = (str(record.get("ecosystem") or "").lower(),
               str(record.get("name") or "").lower())
        rank = 0 if record.get("version_source") == "lockfile" else 1
        if key not in best or rank < best[key][0]:
            best[key] = (rank, record)
    return [rec for _, rec in best.values()], candidates


def _serial_number(components):
    """Deterministic UUIDv5 from the canonical component set — the same
    dependency tree yields the same serialNumber, so two exports are
    byte-identical and diffable in audit."""
    canonical = json.dumps(
        sorted(json.dumps(c, sort_keys=True) for c in components),
        sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    namespace = uuid.uuid5(uuid.NAMESPACE_URL,
                           "https://mizan.security/sbom-namespace")
    return "urn:uuid:" + str(uuid.uuid5(namespace, digest))


def _validate_profile(doc):
    """Structural self check against the MIZAN profile (offline, no
    schema library needed — the profile constraints are fixed and
    small). Raises ValueError with a named reason; the caller refuses
    to emit anything invalid (exit 2, never a silent pass)."""
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError("self-check: bomFormat must be CycloneDX")
    if doc.get("specVersion") != "1.5":
        raise ValueError("self-check: specVersion must be 1.5")
    if doc.get("version") != 1:
        raise ValueError("self-check: document version must be 1")
    if not _SERIAL_RE.match(doc.get("serialNumber") or ""):
        raise ValueError("self-check: serialNumber is not a valid "
                         "urn:uuid identifier")
    refs = set()
    for i, comp in enumerate(doc.get("components") or []):
        if not comp.get("name"):
            raise ValueError(f"self-check: component {i} has no name")
        if not comp.get("type"):
            raise ValueError(f"self-check: component {i} has no type")
        if not comp.get("version"):
            flags = {p["name"] for p in comp.get("properties") or []}
            if "mizan:unresolved" not in flags:
                raise ValueError(
                    f"self-check: versionless component {i} "
                    f"({comp.get('name')}) is not flagged unresolved")
        ref = comp.get("bom-ref")
        if not ref:
            raise ValueError(f"self-check: component {i} has no bom-ref")
        if ref in refs:
            raise ValueError(f"self-check: duplicate bom-ref {ref}")
        refs.add(ref)
        for prop in comp.get("properties") or []:
            if not prop.get("name") or not prop.get("value"):
                raise ValueError(
                    f"self-check: empty property in component "
                    f"{comp.get('name')}")
    return True


def build_sbom(directory="."):
    """Build the CycloneDX 1.5 SBOM from the offline 7.1 inventory.

    Returns (document, summary). The document passes _validate_profile
    before it is returned — a build that cannot produce a valid SBOM
    raises ValueError (loud refusal), it never returns a broken doc.
    The summary carries the honest counts the CLI surfaces.
    """
    inventory = collect_dependency_inventory(directory)

    has_sources = (inventory["manifests"] or inventory["lockfiles"]
                   or inventory["go_sum_candidates"])
    if not has_sources:
        raise ValueError(
            "no dependency manifests, lockfiles or go.sum files found "
            "— an empty inventory is never exported as a silent pass")

    deduped, _ = _dedupe(inventory["dependencies"])
    # go.sum candidates live in their OWN inventory list (7.1) — never
    # mixed into the dependency records: they are recorded, not locked.
    go_candidates = inventory["go_candidate_inventory"]

    components = [_component(record, i) for i, record in enumerate(deduped)]
    for j, cand in enumerate(go_candidates):
        for version in cand.get("versions") or []:
            record = {
                "name": cand.get("name"),
                "version": version,
                "ecosystem": "Go",
                "scope": "runtime",
                "source": cand.get("source"),
                "version_source": _GO_SUM_SOURCE,
                "note": cand.get("note"),
            }
            components.append(_component(record, f"go-sum-{j}"))

    components.sort(key=lambda c: (c.get("purl") or c["bom-ref"]).lower())

    unresolved = [c for c in components if not c.get("version")]
    resolved_count = len(components) - len(unresolved)
    incomplete_sources = list(inventory.get("incomplete_sources", []))
    complete = not incomplete_sources
    traversal_errors = list(inventory.get("traversal_errors", []))
    candidate_count = sum(
        len(c.get("versions") or []) for c in go_candidates)
    inventory_files = inventory["manifests"] + inventory["lockfiles"] \
        + inventory["go_sum_candidates"]

    doc = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": _serial_number(components),
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "MIZAN Security Scanner",
                    "version": __version__,
                }],
            },
            "component": {
                "type": "application",
                "name": inventory["root"].name or "root",
                "bom-ref": "mizan:scan-root",
                "properties": [
                    {"name": "mizan:sbom_mode",
                     "value": "inventory-only-no-advisory-claims"},
                    {"name": "mizan:timestamp_policy",
                     "value": _TIMESTAMP_POLICY},
                    {"name": "mizan:generator",
                     "value": f"MIZAN Security Scanner {__version__}"},
                    {"name": "mizan:unresolved_count",
                     "value": str(len(unresolved))},
                    {"name": "mizan:resolved_count",
                     "value": str(resolved_count)},
                    {"name": "mizan:go_sum_candidate_count",
                     "value": str(candidate_count)},
                    {"name": "mizan:complete",
                     "value": "true" if complete else "false"},
                    {"name": "mizan:incomplete_sources",
                     "value": ";".join(incomplete_sources) or "none"},
                    {"name": "mizan:traversal_error_count",
                     "value": str(len(traversal_errors))},
                    {"name": "mizan:inventory_files",
                     "value": ";".join(inventory_files)},
                ],
            },
        },
        "components": components,
    }

    _validate_profile(doc)

    summary = {
        "root": str(inventory["root"]),
        "resolved_count": resolved_count,
        "unresolved_count": len(unresolved),
        "go_sum_candidate_count": candidate_count,
        "component_count": len(components),
        "inventory_files": inventory_files,
        "findings_count": len(inventory["findings"]),
        "complete": complete,
        "incomplete_sources": incomplete_sources,
        "traversal_error_count": len(traversal_errors),
        "named_unresolved": sorted(
            {c["name"] for c in unresolved}),
    }
    return doc, summary


def run_cli(path=".", out=None):
    """CLI entry — returns the process exit code.

    0 — the SBOM was built from a complete inventory and passed the
        profile self check.
    2 — invalid directory, zero dependency files, self-check failure,
        or an incomplete inventory. An incomplete SBOM is still emitted
        with explicit completeness metadata, then exits 2.
    """
    try:
        doc, summary = build_sbom(path)
    except (ValueError, OSError) as exc:
        print(json.dumps({
            "schema": SBOM_PROFILE_SCHEMA,
            "engine": "MIZAN SBOM",
            "error": str(exc),
            "exit": 2,
        }, ensure_ascii=False))
        return 2

    target = None
    if out:
        # Normalize the user-supplied report path the same way every
        # other --output command does (save_or_print semantics) and
        # refuse an existing DIRECTORY target — the traversal-safe,
        # codebase-canonical write form.
        target = Path(str(out)).expanduser()
        if target.is_dir():
            print(json.dumps({
                "schema": SBOM_PROFILE_SCHEMA,
                "engine": "MIZAN SBOM",
                "error": f"--output points at an existing directory: "
                         f"{target}",
                "exit": 2,
            }, ensure_ascii=False))
            return 2
        target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, indent=2, ensure_ascii=False)
    if target:
        target.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    print(json.dumps(summary, ensure_ascii=False), file=sys.stderr)
    return 0 if summary["complete"] else 2


if __name__ == "__main__":
    argv = sys.argv[1:]
    out = None
    if "--output" in argv:
        idx = argv.index("--output")
        if idx + 1 >= len(argv):
            raise SystemExit("--output requires a path argument")
        out = argv[idx + 1]
        argv = argv[:idx] + argv[idx + 2:]
    raise SystemExit(run_cli(argv[0] if argv else ".", out=out))
