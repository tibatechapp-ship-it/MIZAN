#!/usr/bin/env python3
"""7-J-4 verification: the pinned ATLAS snapshot, the license gate, and
the AI-threat mapping layer.

Method (recorded in docs/security/notes/2026-11-30_7j4_atlas_ref.md):

  * LICENSE GATE (the wave's recorded acceptance criterion): fetches the
    live LICENSE of every MITRE ATLAS component repository —
    atlas-data, atlas-navigator-data, atlas-website, ai-risk-database —
    and verifies each states Apache-2.0 verbatim (the 7-J yellow verdict
    measured on the website footer alone turns green-with-attribution).
  * Fetches the PINNED upstream snapshot — mitre-atlas/atlas-data
    release v2026.11, asset stix-atlas.json — verifies its SHA-256 and
    byte size against the constants in src/mizan/atlas_ref.py, then
    verifies every embedded technique and mitigation (name, tactics,
    url, mitigates relationships) against the same snapshot.
  * Verifies the mapping surface: provenance on every record, every
    technique id resolves, the mapped rule-id set equals the security
    plugin registry plus the analyzer-emitted extras, and the
    non-AI-surface rules are recorded explicitly (never invented).
  * Run TWICE with identical verification fields (timestamp excluded).
  * Tokenless: the fetches are GitHub release/CDN/raw downloads.
  * Output: full JSON to $MIZAN_7J4_OUT (default inside the system temp
    directory). The script measures; the note adjudicates.
"""

import hashlib
import json
import os
import sys
import tempfile
import time
import urllib.request

from _safe_http import open_https

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_REPO_ROOT, "src"))

from mizan.atlas_ref import (  # noqa: E402
    ANALYZER_EMITTED_EXTRA,
    ATLAS_MAPPING,
    ATLAS_MITIGATIONS,
    ATLAS_SNAPSHOT,
    ATLAS_TECHNIQUES,
    mapping_surface,
)
from mizan.plugins import PLUGINS  # noqa: E402

UA = "MIZAN-Security-7J4/1.0"
OUT_PATH = os.environ.get(
    "MIZAN_7J4_OUT",
    os.path.join(tempfile.gettempdir(), "7j4_atlas_snapshot.json"))
CACHE_PATH = os.environ.get(
    "MIZAN_7J4_CACHE",
    os.path.join(tempfile.gettempdir(), "stix-atlas-2026.11.json"))

_TAG = ATLAS_SNAPSHOT["tag"]

# The measured license-gate components (the wave's acceptance criterion).
_LICENSE_COMPONENTS = {
    "atlas-data": "https://raw.githubusercontent.com/mitre-atlas/"
                  "atlas-data/" + _TAG + "/LICENSE",
    "atlas-navigator-data": "https://raw.githubusercontent.com/"
                            "mitre-atlas/atlas-navigator-data/"
                            "main/LICENSE",
    "atlas-website": "https://raw.githubusercontent.com/mitre-atlas/"
                     "atlas-website/main/LICENSE.txt",
    "ai-risk-database": "https://raw.githubusercontent.com/mitre-atlas/"
                        "ai-risk-database/main/LICENSE",
}


def _fetch(url, headers_only_size=None):
    """Fetch a URL (size-keyed cache when a size is supplied)."""
    cache = CACHE_PATH if "stix-atlas" in url else (
        CACHE_PATH + "." + hashlib.sha256(url.encode()).hexdigest()[:12])
    if headers_only_size and os.path.exists(cache) \
            and os.path.getsize(cache) == headers_only_size:
        with open(cache, "rb") as fh:
            return fh.read()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with open_https(url, allowed_hosts={"raw.githubusercontent.com"}, headers={"User-Agent": UA}, timeout=300) as resp:
        data = resp.read()
    with open(cache, "wb") as fh:
        fh.write(data)
    return data


def verify_license_gate():
    """Fetch every ATLAS component LICENSE live and verify Apache-2.0."""
    checks = {}
    for repo, url in sorted(_LICENSE_COMPONENTS.items()):
        raw = _fetch(url)
        text = raw.decode("utf-8", errors="replace")
        checks[repo] = {
            "url": url,
            "bytes": len(raw),
            "states_apache_2_0": ("Apache License" in text
                                  and "Version 2.0" in text),
            "copyright_line": (text.splitlines()[0].strip()
                               if text.splitlines() else ""),
        }
    checks["all_green_with_attribution"] = all(
        c["states_apache_2_0"] for c in checks.values()
        if isinstance(c, dict))
    return checks


def fetch_snapshot():
    """Fetch the pinned snapshot (cached) and return its bytes."""
    expected = ATLAS_SNAPSHOT["upstream_bytes"]
    if (os.path.exists(CACHE_PATH)
            and os.path.getsize(CACHE_PATH) == expected):
        with open(CACHE_PATH, "rb") as fh:
            return fh.read()
    return _fetch(ATLAS_SNAPSHOT["source_url"],
                  headers_only_size=expected)


def verify_snapshot(raw):
    """Verify the pinned checksum and extract the embedded objects."""
    digest = hashlib.sha256(raw).hexdigest()
    checks = {
        "sha256_matches": digest == ATLAS_SNAPSHOT["upstream_sha256"],
        "bytes_match": len(raw) == ATLAS_SNAPSHOT["upstream_bytes"],
        "sha256": digest,
        "bytes": len(raw),
    }
    bundle = json.loads(raw)
    objects = bundle.get("objects", [])
    checks["object_count"] = len(objects)
    checks["object_count_matches"] = (
        len(objects) == ATLAS_SNAPSHOT["upstream_objects"])

    # techniques: id, name, tactics, url
    techniques = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        ext = [e for e in obj.get("external_references", [])
               if e.get("external_id") in ATLAS_TECHNIQUES]
        if not ext:
            continue
        tid = ext[0]["external_id"]
        techniques[tid] = {
            "name": obj.get("name"),
            "tactics": [p.get("phase_name")
                        for p in obj.get("kill_chain_phases", [])],
            "url": ext[0].get("url"),
        }
    checks["techniques_found"] = sorted(techniques)
    checks["techniques_missing"] = sorted(
        set(ATLAS_TECHNIQUES) - set(techniques))
    drift = []
    for tid, meta in ATLAS_TECHNIQUES.items():
        live = techniques.get(tid)
        if live is None:
            drift.append({"technique": tid, "field": "existence"})
            continue
        for field in ("name", "tactics", "url"):
            if live.get(field) != meta.get(field):
                drift.append({"technique": tid, "field": field,
                              "expected": meta.get(field),
                              "measured": live.get(field)})
    checks["technique_drift"] = drift

    # mitigations: resolve ATLAS's own ``mitigates`` relationships
    coa_names = {}
    for obj in objects:
        if obj.get("type") == "course-of-action":
            ext = [e for e in obj.get("external_references", [])
                   if e.get("external_id") in ATLAS_MITIGATIONS]
            if ext:
                coa_names[obj["id"]] = ext[0]["external_id"]
    mitigates = {}
    for obj in objects:
        if obj.get("type") != "relationship" \
                or obj.get("relationship_type") != "mitigates":
            continue
        mid = coa_names.get(obj.get("source_ref"))
        target = obj.get("target_ref")
        if mid is None or target is None:
            continue
        live_tids = [t for t, meta in techniques.items()
                     if meta["name"] == target]
        for obj2 in objects:
            if obj2.get("id") == target and obj2.get("type") == \
                    "attack-pattern":
                ext2 = [e for e in obj2.get("external_references", [])
                        if e.get("external_id") in ATLAS_TECHNIQUES]
                if ext2:
                    mitigates.setdefault(
                        ext2[0]["external_id"], set()).add(mid)
    checks["mitigation_ids_found"] = sorted({
        m for ids in mitigates.values() for m in ids})
    checks["mitigations_missing"] = sorted(
        set(ATLAS_MITIGATIONS) - set(checks["mitigation_ids_found"]))
    checks["mitigation_drift"] = [
        {"technique": tid,
         "expected": sorted(ids),
         "measured": sorted(mitigates.get(tid, set()))}
        for tid, ids in sorted(
            {"AML.T0010.003": {"AML.M0005", "AML.M0008", "AML.M0013",
                               "AML.M0014", "AML.M0017", "AML.M0023",
                               "AML.M0035", "AML.M0042"},
             "AML.T0011.000": {"AML.M0011", "AML.M0013", "AML.M0014",
                               "AML.M0016", "AML.M0018"},
             "AML.T0012": {"AML.M0005", "AML.M0019", "AML.M0043"}}
            .items())
        if sorted(mitigates.get(tid, set())) != sorted(ids)]
    return checks


def verify_mapping():
    """Verify the mapping surface against the registries."""
    surface = mapping_surface()
    security_ids = set()
    for plugin in PLUGINS:
        if plugin.category == "security":
            security_ids.update(plugin.rules)
    mapped_ids = {m["rule_id"] for m in ATLAS_MAPPING}
    checks = dict(surface)
    checks["security_registry_ids"] = sorted(security_ids)
    checks["unmapped_security_rules"] = sorted(
        security_ids - mapped_ids - set(ANALYZER_EMITTED_EXTRA))
    checks["unknown_rule_ids"] = sorted(
        mapped_ids - security_ids - set(ANALYZER_EMITTED_EXTRA))
    checks["null_technique_rules"] = sorted(
        m["rule_id"] for m in ATLAS_MAPPING
        if m["technique_id"] is None)
    return checks


def main():
    """Measure the 7-J-4 verification and print the decision record."""
    started = time.time()
    license_checks = verify_license_gate()
    print(f"license gate all-green: "
          f"{license_checks['all_green_with_attribution']}")
    raw = fetch_snapshot()
    print(f"snapshot bytes: {len(raw)}")
    snapshot_checks = verify_snapshot(raw)
    print(f"sha256 matches: {snapshot_checks['sha256_matches']}  "
          f"bytes match: {snapshot_checks['bytes_match']}  "
          f"objects: {snapshot_checks['object_count']}")
    print(f"techniques found: {len(snapshot_checks['techniques_found'])}  "
          f"missing: {snapshot_checks['techniques_missing']}  "
          f"drift: {len(snapshot_checks['technique_drift'])}")
    print(f"mitigations found: "
          f"{len(snapshot_checks['mitigation_ids_found'])}  "
          f"missing: {snapshot_checks['mitigations_missing']}  "
          f"drift: {len(snapshot_checks['mitigation_drift'])}")
    mapping_checks = verify_mapping()
    print(f"mapping: {mapping_checks['mapping_count']} records  "
          f"mapped: {mapping_checks['mapped']}  "
          f"null: {mapping_checks['recorded_without_technique']}  "
          f"provenance: {mapping_checks['every_mapping_has_provenance']}")
    result = {
        "wave": "7-J-4",
        "schema": "mizan.atlas-snapshot-verification.v1",
        "license_gate": license_checks,
        "snapshot_checks": snapshot_checks,
        "mapping_checks": mapping_checks,
        "verdict": {
            "license_gate_green_with_attribution":
                license_checks["all_green_with_attribution"],
            "snapshot_pinned_ok": (
                snapshot_checks["sha256_matches"]
                and snapshot_checks["bytes_match"]
                and snapshot_checks["object_count_matches"]
                and not snapshot_checks["techniques_missing"]
                and not snapshot_checks["technique_drift"]
                and not snapshot_checks["mitigations_missing"]
                and not snapshot_checks["mitigation_drift"]),
            "mapping_ok": (
                mapping_checks["every_mapping_has_provenance"]
                and mapping_checks["every_technique_resolves"]
                and mapping_checks["every_mitigation_resolves"]
                and mapping_checks["mapped_rule_ids_covered"]
                and not mapping_checks["unmapped_security_rules"]
                and not mapping_checks["unknown_rule_ids"]),
        },
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime()),
        "duration_seconds": round(time.time() - started, 1),
    }
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
    print(f"full record: {OUT_PATH}")


if __name__ == "__main__":
    main()
