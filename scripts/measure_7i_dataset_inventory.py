#!/usr/bin/env python3
"""7-I pre-access measurement: public metadata of the gated HF dataset Vyber07/cyber-security.

Method (recorded in docs/security/notes/2026-11-29_vyber07_dataset_inventory.md):

  * Scope: PUBLIC metadata only. The dataset is access-restricted (gated);
    every data path under resolve/ returns HTTP 401 without an authenticated
    account that accepted the dataset conditions. This script measures the
    tree API, the license file, and the gate behavior itself — it does NOT
    fetch, mirror, or bypass any restricted content (plan red line, section
    و): "تجاوز شروط خدمة أو جدران وصول" is forbidden; ingestion starts only
    after the conditions are accepted.
  * Endpoints used:
      GET https://huggingface.co/api/datasets/Vyber07/cyber-security
      GET https://huggingface.co/api/datasets/Vyber07/cyber-security/tree/main/<path>?limit=1000
          (pagination followed via the Link header cursor)
      GET https://huggingface.co/datasets/Vyber07/cyber-security/resolve/main/LICENSE
      GET https://huggingface.co/datasets/Vyber07/cyber-security/resolve/main/<data-path>
  * Dedup rule measured, not assumed: filenames carry __dupN markers and the
    same base name appears both at the root and inside its domain directory.
    The dedup view collapses both by base filename (first occurrence wins).
  * Output: /tmp/7i_dataset_inventory.json + a printed summary. The script
    measures; the note adjudicates. No advisory IDs are parsed or verified
    here (no content access yet — that is Wave 2-4, blocked on access).
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request

from _safe_http import open_https

DATASET = "Vyber07/cyber-security"
API = f"https://huggingface.co/api/datasets/{DATASET}"
RESOLVE = f"https://huggingface.co/datasets/{DATASET}/resolve/main"
UA = "mizan-7i-inventory/1.0"
OUT = "/tmp/7i_dataset_inventory.json"
_ALLOWED_HOSTS = {"huggingface.co"}


def get(url):
    """Fetch a URL with the honest UA header; return (status, body, headers)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with open_https(url, allowed_hosts=_ALLOWED_HOSTS, headers={"User-Agent": UA}, timeout=120) as r:
        return r.status, r.read(), r.headers


def get_json(url):
    """Fetch a URL and parse the body as JSON."""
    _, body, _ = get(url)
    return json.loads(body)


def walk(path=""):
    """Yield every file entry under the dataset tree, following pagination."""
    encoded_path = urllib.parse.quote(path, safe="/")
    url = f"{API}/tree/main/{encoded_path}?limit=1000" if path else f"{API}/tree/main?limit=1000"
    while url:
        data = get_json(url)
        for entry in data:
            if entry["type"] == "directory":
                yield from walk(entry["path"])
            else:
                yield entry
        # Pagination URLs are response-controlled; validate every target.
        with open_https(url, allowed_hosts=_ALLOWED_HOSTS,
                        headers={"User-Agent": UA}, timeout=120) as r:
            link = r.headers.get("Link", "")
        match = re.search(r'<([^>]+)>\\s*;\\s*rel="?next"?', link)
        url = urllib.parse.urljoin(url, match.group(1)) if match else None


def base_name(path):
    """Collapse __dupN markers into the base filename for the dedup view."""
    name = path.rsplit("/", 1)[-1]
    for suffix in ("__dup1", "__dup2", "__dup3"):
        name = name.replace(suffix, "")
    return name


def main():
    """Measure the public metadata inventory and print the decision record."""
    meta = get_json(API)
    files = list(walk())
    total = sum(f.get("size", 0) for f in files)

    dedup = {}
    for f in files:
        dedup.setdefault(base_name(f["path"]), f.get("size", 0))

    from collections import Counter

    kinds = Counter()
    for f in files:
        p = f["path"]
        kinds["json" if p.endswith(".json") else
              "jsonl" if p.endswith(".jsonl") else
              "gz" if p.endswith(".gz") else
              "txt" if p.endswith(".txt") else "other"] += 1

    arvo_ids = set()
    for f in files:
        if "arvo" in f["path"]:
            for part in f["path"].split("__"):
                if part.isdigit():
                    arvo_ids.add(int(part))

    # license probe: public on gated repos
    lic_status, lic_body, _ = get(f"{RESOLVE}/LICENSE")
    license_text = lic_body.decode("utf-8", errors="replace")

    # gate probe: a known small data path must be 401 without credentials
    try:
        gate_status, gate_body, _ = get(
            f"{RESOLVE}/blue-team/blue-team__defense-monitoring.json"
        )
    except urllib.error.HTTPError as e:
        gate_status, gate_body = e.code, e.read()

    result = {
        "dataset": DATASET,
        "card_last_modified": meta.get("lastModified"),
        "card_gated": meta.get("gated"),
        "card_downloads": meta.get("downloads"),
        "raw_files": len(files),
        "raw_bytes": total,
        "dedup_files": len(dedup),
        "dedup_bytes": sum(dedup.values()),
        "kinds": dict(kinds),
        "arvo_unique_ids": len(arvo_ids),
        "arvo_id_range": [min(arvo_ids), max(arvo_ids)] if arvo_ids else None,
        "license_probe_status": lic_status,
        "license_first_200_chars": license_text[:200],
        "gate_probe_status": gate_status,
        "gate_probe_message": gate_body.decode("utf-8", errors="replace")[:200],
        "files": [{"path": f["path"], "size": f.get("size", 0)} for f in files],
    }
    with open(OUT, "w") as fh:
        json.dump(result, fh, indent=1)

    print(f"card gated flag: {meta.get('gated')}  lastModified: {meta.get('lastModified')}")
    print(f"raw:   {len(files)} files, {total/1e9:.2f} GB")
    print(f"dedup: {len(dedup)} files, {sum(dedup.values())/1e9:.2f} GB")
    print(f"kinds: {dict(kinds)}")
    print(f"ARVO unique ids: {len(arvo_ids)} range {min(arvo_ids)}..{max(arvo_ids)}")
    print(f"LICENSE probe: HTTP {lic_status} -> {license_text[:80]!r}")
    print(f"gate probe: HTTP {gate_status} -> {gate_body[:80]!r}")
    print(f"full inventory: {OUT}")


if __name__ == "__main__":
    main()
