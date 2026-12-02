#!/usr/bin/env python3
"""7-J-2 verification: the pinned ATT&CK snapshot and the mapping layer.

Method (recorded in docs/security/notes/2026-11-29_7j2_attack_ref.md):

  * Fetches the PINNED upstream snapshot — mitre-attack/attack-stix-data
    tag v20.1, enterprise-attack/enterprise-attack-20.1.json — verifies
    its SHA-256 and byte size against the constants in
    src/mizan/attack_ref.py, then verifies every embedded technique
    (name, tactics, url) against the same snapshot.
  * Verifies the mapping surface: provenance on every record, every
    technique id resolves, the mapped rule-id set equals the security
    plugin registry plus the analyzer-emitted extras, and the
    no-technique rules are recorded explicitly (never invented).
  * Run TWICE with identical verification fields (timestamp excluded).
  * Tokenless: the fetch is a raw.githubusercontent.com CDN download.
  * Output: full JSON to $MIZAN_7J2_OUT (default inside the system temp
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

from mizan.attack_ref import (  # noqa: E402
    ANALYZER_EMITTED_EXTRA,
    ATTACK_MAPPING,
    ATTACK_SNAPSHOT,
    ATTACK_TECHNIQUES,
    mapping_surface,
)
from mizan.plugins import PLUGINS  # noqa: E402

UA = "MIZAN-Security-7J2/1.0"
OUT_PATH = os.environ.get(
    "MIZAN_7J2_OUT",
    os.path.join(tempfile.gettempdir(), "7j2_attack_snapshot.json"))
CACHE_PATH = os.environ.get(
    "MIZAN_7J2_CACHE",
    os.path.join(tempfile.gettempdir(), "enterprise-attack-20.1.json"))


def fetch_snapshot():
    """Fetch the pinned snapshot (cached) and return its bytes."""
    expected = ATTACK_SNAPSHOT["upstream_bytes"]
    if (os.path.exists(CACHE_PATH)
            and os.path.getsize(CACHE_PATH) == expected):
        with open(CACHE_PATH, "rb") as fh:
            return fh.read()
    req = urllib.request.Request(ATTACK_SNAPSHOT["source_url"],
                                 headers={"User-Agent": UA})
    with open_https(ATTACK_SNAPSHOT["source_url"], allowed_hosts={"raw.githubusercontent.com"}, headers={"User-Agent": UA}, timeout=300) as resp:
        data = resp.read()
    with open(CACHE_PATH, "wb") as fh:
        fh.write(data)
    return data


def verify_snapshot(raw):
    """Verify the pinned checksum and extract the embedded techniques."""
    digest = hashlib.sha256(raw).hexdigest()
    checks = {
        "sha256_matches": digest == ATTACK_SNAPSHOT["upstream_sha256"],
        "bytes_match": len(raw) == ATTACK_SNAPSHOT["upstream_bytes"],
        "sha256": digest,
        "bytes": len(raw),
    }
    bundle = json.loads(raw)
    objects = bundle.get("objects", [])
    checks["object_count"] = len(objects)
    checks["object_count_matches"] = (
        len(objects) == ATTACK_SNAPSHOT["upstream_objects"])
    techniques = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        ext = [e for e in obj.get("external_references", [])
               if e.get("source_name") == "mitre-attack"
               and e.get("external_id")]
        if not ext:
            continue
        tid = ext[0]["external_id"]
        if tid in ATTACK_TECHNIQUES:
            techniques[tid] = {
                "name": obj.get("name"),
                "tactics": [
                    p.get("phase_name")
                    for p in obj.get("kill_chain_phases", [])
                    if p.get("kill_chain_name") == "mitre-attack"],
                "url": ext[0].get("url"),
            }
    checks["techniques_found"] = sorted(techniques)
    checks["techniques_missing"] = sorted(
        set(ATTACK_TECHNIQUES) - set(techniques))
    drift = []
    for tid, meta in ATTACK_TECHNIQUES.items():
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
    return checks


def verify_mapping():
    """Verify the mapping surface against the registries."""
    surface = mapping_surface()
    security_ids = set()
    for plugin in PLUGINS:
        if plugin.category == "security":
            security_ids.update(plugin.rules)
    mapped_ids = {m["rule_id"] for m in ATTACK_MAPPING}
    checks = dict(surface)
    checks["security_registry_ids"] = sorted(security_ids)
    checks["unmapped_security_rules"] = sorted(
        security_ids - mapped_ids - set(ANALYZER_EMITTED_EXTRA))
    checks["unknown_rule_ids"] = sorted(
        mapped_ids - security_ids - set(ANALYZER_EMITTED_EXTRA))
    checks["null_technique_rules"] = sorted(
        m["rule_id"] for m in ATTACK_MAPPING
        if m["technique_id"] is None)
    return checks


def main():
    """Measure the 7-J-2 verification and print the decision record."""
    started = time.time()
    raw = fetch_snapshot()
    print(f"snapshot bytes: {len(raw)}")
    snapshot_checks = verify_snapshot(raw)
    print(f"sha256 matches: {snapshot_checks['sha256_matches']}  "
          f"bytes match: {snapshot_checks['bytes_match']}  "
          f"objects: {snapshot_checks['object_count']}")
    print(f"techniques found: {len(snapshot_checks['techniques_found'])}  "
          f"missing: {snapshot_checks['techniques_missing']}  "
          f"drift: {len(snapshot_checks['technique_drift'])}")
    mapping_checks = verify_mapping()
    print(f"mapping: {mapping_checks['mapping_count']} records  "
          f"mapped: {mapping_checks['mapped']}  "
          f"null: {mapping_checks['recorded_without_technique']}  "
          f"provenance: {mapping_checks['every_mapping_has_provenance']}")
    print(f"unmapped security rules: "
          f"{mapping_checks['unmapped_security_rules']}  "
          f"unknown rule ids: {mapping_checks['unknown_rule_ids']}")
    result = {
        "wave": "7-J-2",
        "schema": "mizan.attack-snapshot-verification.v1",
        "snapshot_checks": snapshot_checks,
        "mapping_checks": mapping_checks,
        "verdict": {
            "snapshot_pinned_ok": (
                snapshot_checks["sha256_matches"]
                and snapshot_checks["bytes_match"]
                and not snapshot_checks["techniques_missing"]
                and not snapshot_checks["technique_drift"]),
            "mapping_ok": (
                mapping_checks["every_mapping_has_provenance"]
                and mapping_checks["every_technique_resolves"]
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
