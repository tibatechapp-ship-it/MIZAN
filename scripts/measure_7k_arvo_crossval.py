#!/usr/bin/env python3
"""7-K cross-validation: MIZAN intel-verify (7-C) against the official ARVO-Meta corpus.

Method (recorded in docs/security/notes/2026-11-29_7k_arvo_crossval.md):

  * Source: github.com/n132/ARVO-Meta — the official metadata for the ARVO
    dataset (EuroS&P 2026, DOI 10.1109/EuroSP68448.2026.00060), license
    BSD-2-Clause, open and ungated. Attribution lives in the root NOTICE.md.
  * Section أ (census): the git tree API lists every metadata blob under
    archive_data/meta/; each blob is downloaded from raw.githubusercontent.com
    into a local cache and parsed. This is a FULL CENSUS of the official
    corpus, not a sample — the acceptance criterion asked for a defined
    sample; the census is strictly stronger and is what is published.
  * Section ب (alias intake): every advisory id is extracted with MIZAN's
    own 7-C intake extractor (mizan.intel_verify.extract_advisory_ids) —
    the same extractor the corpus-intake gate runs. Whether each alias sits
    in a top-level field or in the report text is recorded, not assumed.
  * Section ج (verification matrix): the unique alias set runs through
    mizan.intel_verify.verify_intel_ids with the cache disabled — fresh
    verdicts from OSV and the GitHub Advisory Database for every id,
    classified with the 7-C vocabulary (verified-present / coverage-gap /
    not-found-anywhere / unknown).
  * Section د (the named coverage gap): entries with NO advisory alias are
    counted and published as the measured coverage gap of the CVE/GHSA-based
    verification gate — a fact about the corpus, never a hidden failure.
  * Section هـ (mirror check, tolerated failure): the ARVO ids of the gated
    mirror Vyber07/cyber-security (public tree API, the same extraction rule
    as the 7-I inventory) are compared against the official localId set —
    the "mirror duplicates the official source" claim is measured, and any
    fetch failure is recorded as unmeasured-this-run, never guessed.
  * Data-only: no docker image is pulled, no PoC is run, no code from the
    corpus is executed (plan red line, section و). GH_TOKEN is optional,
    environment-only, never printed or stored; raw.githubusercontent.com
    fetches are tokenless.
  * Output: full JSON to $MIZAN_7K_OUT (default inside the system temp
    directory). The script measures; the note adjudicates.
"""

import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from _safe_http import open_https

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_REPO_ROOT, "src"))

import re  # noqa: E402

from mizan._version import __version__  # noqa: E402
from mizan.intel_verify import (  # noqa: E402
    ADVISORY_ID_RE,
    extract_advisory_ids,
    verify_intel_ids,
)

# Repository-scoped advisory references quoted inside issue comments
# (github.com/<owner>/<repo>/security/advisories/GHSA-...) point at a
# repository's own security tab, not at the global advisory database the
# 7-C gate consults. Their live status is measured separately so the
# published matrix can distinguish "unverifiable in the global databases"
# from "dead reference" — both readings recorded, neither guessed.
_REPO_ADVISORY_RE = re.compile(
    r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"
    r"/security/advisories/(GHSA-[a-zA-Z0-9]{4}-[a-zA-Z0-9]{4}"
    r"-[a-zA-Z0-9]{4})")
_CONTEXT_CHARS = 160

META_OWNER = "n132"
META_REPO = "ARVO-Meta"
META_BRANCH = "main"
RAW_BASE = (f"https://raw.githubusercontent.com/{META_OWNER}/{META_REPO}/"
            f"{META_BRANCH}")
API_TREE = (f"https://api.github.com/repos/{META_OWNER}/{META_REPO}/git/"
            f"trees/{META_BRANCH}?recursive=1")
MIRROR_DATASET = "Vyber07/cyber-security"
MIRROR_TREE = f"https://huggingface.co/api/datasets/{MIRROR_DATASET}/tree/main"
UA = "MIZAN-Security-7K/" + __version__
OUT_PATH = os.environ.get(
    "MIZAN_7K_OUT",
    os.path.join(tempfile.gettempdir(), "7k_arvo_crossval.json"))
CACHE_DIR = os.environ.get(
    "MIZAN_7K_CACHE",
    os.path.join(tempfile.gettempdir(), "arvo7k_cache"))


def _headers(with_token):
    """Return request headers; add the optional env token when asked."""
    headers = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    token = os.environ.get("GH_TOKEN")
    if with_token and token:
        headers["Authorization"] = "Bearer " + token
    return headers


def _get(url, headers, timeout=60):
    """Fetch a URL and return (status, body_bytes); errors propagate."""
    parsed = urllib.parse.urlsplit(url)
    approved_hosts = {
        "api.github.com", "raw.githubusercontent.com",
        "huggingface.co", "github.com",
    }
    if parsed.hostname not in approved_hosts:
        raise ValueError("ARVO endpoint host is not approved")
    with open_https(
        url, allowed_hosts={parsed.hostname}, headers=headers,
        timeout=timeout,
    ) as resp:
        return resp.status, resp.read()


def _get_json(url, headers):
    """Fetch a URL and parse the body as JSON."""
    _, body = _get(url, headers)
    return json.loads(body)


def fetch_meta_tree():
    """List every metadata blob under archive_data/meta/ via the tree API.

    Returns the list of {path, size} entries; the call needs no token at
    normal rate limits and degrades loudly when the API refuses.
    """
    data = _get_json(API_TREE, _headers(with_token=True))
    blobs = [
        {"path": e["path"], "size": e.get("size", 0)}
        for e in data.get("tree", [])
        if e.get("type") == "blob"
        and e.get("path", "").startswith("archive_data/meta/")
        and e.get("path", "").endswith(".json")
    ]
    return blobs


def _download_one(entry):
    """Download one metadata blob into the cache; retry thrice."""
    name = entry["path"].rsplit("/", 1)[-1]
    local = os.path.join(CACHE_DIR, name)
    if os.path.exists(local) and os.path.getsize(local) == entry["size"]:
        return name, local, "cached"
    url = RAW_BASE + "/" + entry["path"]
    for attempt in range(3):
        try:
            _, body = _get(url, _headers(with_token=False), timeout=45)
            with open(local, "wb") as fh:
                fh.write(body)
            return name, local, "fetched"
        except (urllib.error.URLError, OSError):
            if attempt == 2:
                return name, None, "failed"
            time.sleep(1 + attempt)
    return name, None, "failed"


def download_all(entries):
    """Download every metadata blob in parallel; return the fetch ledger."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(_download_one, entries))
    ledger = {
        "cached": sum(1 for r in results if r[2] == "cached"),
        "fetched": sum(1 for r in results if r[2] == "fetched"),
        "failed": [r[0] for r in results if r[2] == "failed"],
    }
    return results, ledger


def parse_entry(local_path):
    """Parse one ARVO-Meta entry into a summary + its advisory aliases.

    The alias extraction uses MIZAN's own 7-C intake extractor; the record
    states where each alias was found (top-level field vs report text),
    keeps a context snippet per alias for adjudication, and collects any
    repository-scoped advisory URL quoted in the same text.
    """
    with open(local_path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return {"parsed": False, "aliases": []}
    top = {k: v for k, v in obj.items() if k != "report"}
    top_text = json.dumps(top, ensure_ascii=False)
    top_ids = {a.upper() for a in extract_advisory_ids(top_text)}
    all_ids = {a.upper() for a in extract_advisory_ids(raw)}
    contexts = {}
    for match in ADVISORY_ID_RE.finditer(raw):
        key = match.group(0).upper()
        if key not in contexts:
            start = max(0, match.start() - _CONTEXT_CHARS)
            end = min(len(raw), match.end() + _CONTEXT_CHARS)
            contexts[key] = " ".join(raw[start:end].split())
    repo_advisories = sorted({
        (m.group(1), m.group(2), m.group(3).upper())
        for m in _REPO_ADVISORY_RE.finditer(raw)
    })
    entry = {
        "parsed": True,
        "localId": obj.get("localId"),
        "project": obj.get("project"),
        "crash_type": obj.get("crash_type"),
        "sanitizer": obj.get("sanitizer"),
        "severity": obj.get("severity"),
        "verify": obj.get("verify"),
        "aliases": sorted(all_ids),
        "alias_contexts": contexts,
        "repo_advisory_urls": [
            "https://github.com/" + owner + "/" + repo
            + "/security/advisories/" + ghsa
            for owner, repo, ghsa in repo_advisories],
        "alias_location": ("top-level" if top_ids else
                           "report-text" if all_ids else "none"),
    }
    return entry


def census(entries):
    """Run the full census: parse every entry and aggregate the aliases."""
    results, ledger = download_all(entries)
    parsed, parse_errors, alias_rows = [], [], []
    unique_aliases = {}
    for name, local, _mode in results:
        if local is None:
            parse_errors.append(name)
            continue
        row = parse_entry(local)
        row["file"] = name
        if not row["parsed"]:
            parse_errors.append(name)
            continue
        parsed.append(row)
        for alias in row["aliases"]:
            slot = unique_aliases.setdefault(
                alias, {"alias": alias, "entries": [], "projects": set()})
            slot["entries"].append(row["localId"])
            slot["projects"].add(row["project"])
            if alias in row.get("alias_contexts", {}):
                slot["context"] = row["alias_contexts"][alias]
    for alias in sorted(unique_aliases):
        slot = unique_aliases[alias]
        alias_rows.append({
            "alias": alias,
            "entry_count": len(slot["entries"]),
            "entry_ids": sorted(slot["entries"]),
            "projects": sorted(slot["projects"]),
            "context": slot.get("context"),
        })
    no_alias = [r["localId"] for r in parsed if not r["aliases"]]
    official_ids = [r["localId"] for r in parsed if r["localId"] is not None]
    repo_urls = sorted({url for r in parsed
                        for url in r.get("repo_advisory_urls", [])})
    return {
        "parsed_entries": len(parsed),
        "parse_errors": sorted(parse_errors),
        "alias_rows": alias_rows,
        "unique_alias_count": len(alias_rows),
        "no_alias_entries": len(no_alias),
        "repo_advisory_urls": repo_urls,
        "alias_location_counts": {
            "top-level": sum(1 for r in parsed
                             if r["alias_location"] == "top-level"),
            "report-text": sum(1 for r in parsed
                               if r["alias_location"] == "report-text"),
            "none": len(no_alias),
        },
        "official_ids": sorted(official_ids),
    }


def verify_matrix(unique_aliases):
    """Verify every unique alias live through the 7-C gate (cache off)."""
    ids = [row["alias"] for row in unique_aliases]
    rows = verify_intel_ids(ids, use_cache=False, max_workers=4)
    matrix = []
    for row in rows:
        matrix.append({
            "alias": row["advisory_id"],
            "verdict": row["verdict"],
            "osv_status": (row.get("osv") or {}).get("status"),
            "github_status": (row.get("github") or {}).get("status"),
        })
    counts = {"verified-present": 0, "coverage-gap": 0,
              "not-found-anywhere": 0, "unknown": 0}
    for row in matrix:
        counts[row["verdict"]] += 1
    return {"matrix": matrix, "verdict_counts": counts,
            "cache_used": False}


def mirror_overlap(official_ids):
    """Compare the gated mirror's ARVO ids against the official id set.

    Uses the same filename-extraction rule as the 7-I inventory; the HF
    tree API is public even on the gated dataset. Any failure is recorded
    as unmeasured-this-run — never inferred from absence of a check.
    """
    official = set(official_ids)
    url = MIRROR_TREE + "?limit=1000"
    try:
        mirror_ids = set()
        while url:
            data = _get_json(url, _headers(with_token=False))
            for item in data:
                path = item.get("path", "")
                if "arvo" in path.lower():
                    for part in path.split("__"):
                        if part.isdigit():
                            mirror_ids.add(int(part))
            with open_https(url, allowed_hosts={"huggingface.co"},
                            headers=_headers(False), timeout=60) as resp:
                link = resp.headers.get("Link", "")
            match = re.search(r'<([^>]+)>\s*;\s*rel="?next"?', link)
            url = urllib.parse.urljoin(url, match.group(1)) if match else None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"measured": False, "reason": str(exc)[:200]}
    overlap = mirror_ids & official
    return {
        "measured": True,
        "mirror_unique_ids": len(mirror_ids),
        "official_unique_ids": len(official),
        "overlap": len(overlap),
        "mirror_coverage_of_official": (
            round(len(overlap) / len(official), 4) if official else None),
        "official_coverage_of_mirror": (
            round(len(overlap) / len(mirror_ids), 4) if mirror_ids else None),
    }


def repo_scoped_probe(urls):
    """Measure the live status of every quoted repository-scoped advisory.

    Each URL is fetched without credentials; a 200 means the advisory is
    published and viewable in its repository's security tab, a 404 means
    the quoted reference is dead — the two readings the published matrix
    must never blur. Transport failures are recorded as errors, and the
    probe is data-only (no content beyond the status line is used).
    """
    rows = []
    for url in urls:
        try:
            status, _body = _get(url, _headers(with_token=False),
                                 timeout=30)
        except urllib.error.HTTPError as exc:
            status = exc.code
        except (urllib.error.URLError, OSError) as exc:
            rows.append({"url": url, "status": "error",
                         "error": str(exc)[:160]})
            continue
        rows.append({"url": url, "status": status})
    return rows


def main():
    """Measure the 7-K cross-validation and print the decision record."""
    started = time.time()
    tree = fetch_meta_tree()
    total_bytes = sum(e["size"] for e in tree)
    print(f"official meta blobs: {len(tree)}  bytes: {total_bytes}")
    census_result = census(tree)
    print(f"parsed entries: {census_result['parsed_entries']}  "
          f"parse errors: {len(census_result['parse_errors'])}")
    print(f"unique advisory aliases: {census_result['unique_alias_count']}")
    print(f"no-alias entries: {census_result['no_alias_entries']} "
          f"({100.0 * census_result['no_alias_entries'] /
             max(1, census_result['parsed_entries']):.2f}% of the corpus)")
    print(f"alias locations: {census_result['alias_location_counts']}")
    matrix = verify_matrix(census_result["alias_rows"])
    print(f"verdict counts: {matrix['verdict_counts']}")
    repo_probe = repo_scoped_probe(census_result["repo_advisory_urls"])
    print(f"repo-scoped advisory probe: "
          f"{json.dumps(repo_probe, sort_keys=True)}")
    overlap = mirror_overlap(census_result["official_ids"])
    print(f"mirror overlap: {json.dumps(overlap, sort_keys=True)}")
    result = {
        "wave": "7-K",
        "schema": "mizan.arvo-crossval.v1",
        "engine": "MIZAN " + __version__,
        "source": {
            "repo": f"{META_OWNER}/{META_REPO}",
            "license": "BSD-2-Clause",
            "attribution": "NOTICE.md (root)",
        },
        "meta_blobs": len(tree),
        "meta_bytes": total_bytes,
        "census": {k: v for k, v in census_result.items()
                   if k != "official_ids"},
        "verification": matrix,
        "repo_scoped_probe": repo_probe,
        "mirror_overlap": overlap,
        "data_only": True,
        "execution_performed": False,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime()),
        "duration_seconds": round(time.time() - started, 1),
    }
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
    print(f"full record: {OUT_PATH}")


if __name__ == "__main__":
    main()
