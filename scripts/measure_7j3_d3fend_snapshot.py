#!/usr/bin/env python3
"""7-J-3 verification: the pinned D3FEND artifacts and the defensive layer.

Method (recorded in docs/security/notes/2026-11-29_7j3_d3fend_ref.md):

  * Fetches BOTH pinned upstream artifacts — d3fend.mitre.org release
    1.6.0 (d3fend.json ontology graph, d3fend-full-mappings.json official
    SPARQL-inferred relationships) — and verifies their SHA-256 digests,
    byte sizes, object counts, and binding counts against the constants
    in src/mizan/d3fend_ref.py.
  * Re-derives the countermeasure sets live from the mappings artifact
    (deduped on technique+relationship, official D3-ids resolved from
    the ontology graph) and compares EXACTLY with the module constants —
    any difference is a named drift finding, never silently accepted.
  * Re-measures the parent-fallback claim: T1059.004 must have zero
    direct mappings in the artifact while its parent T1059 carries them.
  * Run TWICE with identical verification fields (timestamp excluded).
  * Tokenless: d3fend.mitre.org downloads need no credentials.
  * Output: full JSON to $MIZAN_7J3_OUT (default inside the system temp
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

from mizan.d3fend_ref import (  # noqa: E402
    D3FEND_SNAPSHOT,
    OFFICIAL_COUNTERMEASURES,
    PARENT_FALLBACK,
    d3fend_surface,
)

UA = "MIZAN-Security-7J3/1.0"
OUT_PATH = os.environ.get(
    "MIZAN_7J3_OUT",
    os.path.join(tempfile.gettempdir(), "7j3_d3fend_snapshot.json"))


def _fetch_pinned(url, expected_bytes):
    """Fetch a pinned artifact (cached by exact size in the temp dir)."""
    cache = os.path.join(tempfile.gettempdir(),
                         os.path.basename(url))
    if os.path.exists(cache) and os.path.getsize(cache) == expected_bytes:
        with open(cache, "rb") as fh:
            return fh.read()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with open_https(url, allowed_hosts={"d3fend.mitre.org"}, headers={"User-Agent": UA}, timeout=600) as resp:
        data = resp.read()
    with open(cache, "wb") as fh:
        fh.write(data)
    return data


def _sha256(raw):
    """Hex digest of the raw bytes."""
    return hashlib.sha256(raw).hexdigest()


def verify_artifacts(ontology_raw, mappings_raw):
    """Verify both pinned digests, sizes, and structural counts."""
    ontology = json.loads(ontology_raw)
    mappings = json.loads(mappings_raw)
    checks = {
        "ontology_sha256_matches": (
            _sha256(ontology_raw) == D3FEND_SNAPSHOT["ontology_sha256"]),
        "ontology_bytes_match": (
            len(ontology_raw) == D3FEND_SNAPSHOT["ontology_bytes"]),
        "ontology_objects": len(ontology.get("@graph", [])),
        "mappings_sha256_matches": (
            _sha256(mappings_raw) == D3FEND_SNAPSHOT["mappings_sha256"]),
        "mappings_bytes_match": (
            len(mappings_raw) == D3FEND_SNAPSHOT["mappings_bytes"]),
        "mappings_bindings": (
            len(mappings.get("results", {}).get("bindings", []))),
    }
    checks["ontology_counts_match"] = (
        checks["ontology_objects"] == D3FEND_SNAPSHOT["ontology_objects"])
    checks["mappings_counts_match"] = (
        checks["mappings_bindings"]
        == D3FEND_SNAPSHOT["mappings_bindings"])
    return checks


def derive_live(ontology, mappings):
    """Re-derive the countermeasure sets from the pinned artifacts."""
    label2id = {}
    for obj in ontology.get("@graph", []):
        if "d3f:d3fend-id" in obj and "rdfs:label" in obj:
            label2id.setdefault(obj["rdfs:label"], obj["d3f:d3fend-id"])
    live = {}
    for row in mappings.get("results", {}).get("bindings", []):
        off_id = row.get("off_tech_id", {}).get("value")
        def_tech = row.get("def_tech_label", {}).get("value")
        rel = row.get("def_tactic_label", {}).get("value")
        if off_id in OFFICIAL_COUNTERMEASURES and def_tech:
            live.setdefault(off_id, set()).add((def_tech, rel))
    derived = {}
    for tid in OFFICIAL_COUNTERMEASURES:
        items = []
        for def_tech, rel in sorted(live.get(tid, set())):
            items.append({"d3fend_id": label2id.get(def_tech),
                          "label": def_tech,
                          "relationship": rel})
        derived[tid] = items
    return derived


def compare(derived):
    """Compare the live derivation with the module constants exactly."""
    drift = []
    for tid, expected in OFFICIAL_COUNTERMEASURES.items():
        actual = derived.get(tid, [])
        exp = sorted((rec["d3fend_id"], rec["label"],
                      rec["relationship"]) for rec in expected)
        act = sorted((rec["d3fend_id"], rec["label"],
                      rec["relationship"]) for rec in actual)
        if exp != act:
            drift.append({
                "technique": tid,
                "only_in_module": sorted(set(exp) - set(act)),
                "only_live": sorted(set(act) - set(exp)),
            })
    return drift


def main():
    """Measure the 7-J-3 verification and print the decision record."""
    started = time.time()
    ontology_raw = _fetch_pinned(D3FEND_SNAPSHOT["ontology_url"],
                                 D3FEND_SNAPSHOT["ontology_bytes"])
    mappings_raw = _fetch_pinned(D3FEND_SNAPSHOT["mappings_url"],
                                 D3FEND_SNAPSHOT["mappings_bytes"])
    checks = verify_artifacts(ontology_raw, mappings_raw)
    print(f"ontology sha256 ok: {checks['ontology_sha256_matches']}  "
          f"mappings sha256 ok: {checks['mappings_sha256_matches']}")
    print(f"ontology objects: {checks['ontology_objects']}  "
          f"mappings bindings: {checks['mappings_bindings']}")
    derived = derive_live(json.loads(ontology_raw),
                          json.loads(mappings_raw))
    drift = compare(derived)
    print(f"countermeasure drift: {len(drift)} technique sets differ")
    fallback_ok = (len(derived["T1059.004"]) == 0
                   and len(derived["T1059"]) > 0)
    print(f"parent-fallback claim (T1059.004 empty, T1059 non-empty): "
          f"{fallback_ok}")
    surface = d3fend_surface()
    print(f"surface: {surface['countermeasure_records']} records over "
          f"{surface['techniques_covered']} techniques  "
          f"provenance: {surface['every_record_has_provenance']}  "
          f"official ids: {surface['every_record_has_official_id']}")
    result = {
        "wave": "7-J-3",
        "schema": "mizan.d3fend-snapshot-verification.v1",
        "artifact_checks": checks,
        "countermeasure_drift": drift,
        "parent_fallback_measured": fallback_ok,
        "surface": surface,
        "verdict": {
            "snapshot_pinned_ok": (
                checks["ontology_sha256_matches"]
                and checks["ontology_bytes_match"]
                and checks["ontology_counts_match"]
                and checks["mappings_sha256_matches"]
                and checks["mappings_bytes_match"]
                and checks["mappings_counts_match"]),
            "layer_matches_upstream": not drift,
            "fallback_claim_ok": fallback_ok,
            "surface_ok": (
                surface["every_record_has_provenance"]
                and surface["every_record_has_official_id"]),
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
