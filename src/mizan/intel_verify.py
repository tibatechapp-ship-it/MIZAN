"""Wave 7-C: the intel verification gate — `mizan intel-verify`.

Founding lesson, measured inside this repository on 2026-11-29: an
advisory id quoted in an internal intel document (GHSA-f56c-v883-vx8r,
"FastAPI request-parameter DoS") returned **HTTP 404 from BOTH
authoritative databases** — OSV (`/v1/vulns`) and the GitHub Global
Advisory API — while zero fastapi advisories existed across the cited
affected range. AI-assembled intel content carries unverified claims
whatever its source or size.

This module enforces the doctrine "verify before everything": every
quoted advisory id is checked live against the authoritative sources
before it may anchor anything — docs, rules, corpora, reference tests.

Verdict vocabulary (never guessed):
- ``verified-present``  — present in every applicable source.
- ``coverage-gap``      — present in exactly one applicable source;
                          the evidence names which source has it and
                          which lacks it.
- ``not-found-anywhere``— not-found in every applicable source (the
                          measured 404-both case).
- ``unknown``           — a source could not be consulted (offline
                          without cache, network/auth failure) — never
                          inferred from absence of a check.

Mode: read-only. Cache (``.mizan/intel-cache.json``, TTL-shared with
the OSV cache) is ON by default for audit reproducibility — offline
runs serve the dated cache honestly; ``--no-cache`` forces fresh.
"""

import hashlib
import json
import os
import re
import ssl
import sys
import time
import http.client
from concurrent.futures import ThreadPoolExecutor

from mizan._version import __version__

INTEL_VERIFICATION_SCHEMA = "intel-verification.v1"

INTEL_CACHE_DIR = ".mizan"
INTEL_CACHE_FILE = "intel-cache.json"
INTEL_CACHE_VERSION = 1
DEFAULT_TTL = 24 * 3600
INTEL_TIMEOUT = 15
INTEL_MAX_BYTES = 5 * 1024 * 1024

# Namespaces MIZAN recognizes. GHSA/CVE are checked against BOTH
# sources; PYSEC/GMS/MAL/OSV are OSV-ecosystem namespaces — the GitHub
# advisory endpoint does not index them, and that is recorded honestly
# as "not-applicable", never as "not-found".
_GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$",
                      re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_PYSEC_RE = re.compile(r"^PYSEC-\d{4}-\d{1,6}$", re.IGNORECASE)
_OSV_ONLY_RE = re.compile(r"^(?:GMS|MAL|OSV)-[A-Za-z0-9][A-Za-z0-9.-]{2,}$",
                          re.IGNORECASE)

ADVISORY_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"
    r"|CVE-\d{4}-\d{4,}"
    r"|PYSEC-\d{4}-\d{1,6}"
    r"|GMS-[A-Za-z0-9][A-Za-z0-9.-]{2,}"
    r"|MAL-[A-Za-z0-9][A-Za-z0-9.-]{2,}"
    r"|OSV-[A-Za-z0-9][A-Za-z0-9.-]{2,}"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE)


def is_valid_advisory_id(value):
    """True only for ids in the recognized namespaces."""
    text = str(value).strip()
    return bool(_GHSA_RE.match(text) or _CVE_RE.match(text)
                or _PYSEC_RE.match(text) or _OSV_ONLY_RE.match(text))


def extract_advisory_ids(text):
    """Extract recognized advisory ids from arbitrary text, deduped,
    preserving first-seen order — the corpus-intake entry point."""
    seen = set()
    ordered = []
    for match in ADVISORY_ID_RE.finditer(str(text)):
        value = match.group(0)
        key = value.upper()
        if key not in seen:
            seen.add(key)
            ordered.append(value)
    return ordered


def _ttl():
    raw = os.environ.get("MIZAN_OSV_CACHE_TTL")
    try:
        return max(0, int(raw)) if raw else DEFAULT_TTL
    except ValueError:
        return DEFAULT_TTL


def _cache_key(advisory_id):
    raw = f"intel|{advisory_id.upper()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _cache_load():
    path = os.path.join(INTEL_CACHE_DIR, INTEL_CACHE_FILE)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("version") != INTEL_CACHE_VERSION:
        return None
    if not isinstance(data.get("entries"), dict):
        return None
    return data


def _cache_save(data):
    os.makedirs(INTEL_CACHE_DIR, exist_ok=True)
    path = os.path.join(INTEL_CACHE_DIR, INTEL_CACHE_FILE)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError:
        pass  # cache is best-effort; never fail a verification over it


# ---------------------------------------------------------------------
# guarded HTTPS GET — only two pinned hosts, only whitelisted paths
# ---------------------------------------------------------------------

_PATH_PATTERNS = (
    re.compile(r"^/v1/vulns/[A-Za-z0-9][A-Za-z0-9.-]*$"),
    re.compile(r"^/advisories/[A-Za-z0-9-]+$"),
    re.compile(r"^/advisories\?cve_id=CVE-\d{4}-\d{4,}$"),
)


def _https_get(host, path):
    """GET JSON from a pinned host and a whitelisted path only.

    Returns (status_code, parsed_json_or_None). Raises OSError on
    transport failure; the caller classifies the HTTP status.
    """
    if host not in ("api.osv.dev", "api.github.com"):
        raise OSError(f"intel endpoint host is not approved: {host}")
    if not any(pattern.match(path) for pattern in _PATH_PATTERNS):
        raise OSError(f"intel endpoint path is not approved: {path[:80]}")
    headers = {
        "Accept": "application/json",
        # GitHub rejects requests without a User-Agent (measured live:
        # HTTP 403 with the identical token when the header is absent).
        "User-Agent": f"MIZAN-Security/{__version__}",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if host == "api.github.com" and token:
        headers["Authorization"] = f"Bearer {token}"
    connection = http.client.HTTPSConnection(
        host, timeout=INTEL_TIMEOUT, context=ssl.create_default_context())
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        raw = response.read(INTEL_MAX_BYTES + 1)
        status = response.status
        if len(raw) > INTEL_MAX_BYTES:
            raise OSError("intel response exceeded the size limit")
        payload = None
        if raw:
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                payload = None
        return status, payload
    finally:
        connection.close()


def _trim_osv_evidence(record, advisory_id):
    return {
        "source_url": f"https://osv.dev/vulnerability/{advisory_id}",
        "modified": record.get("modified"),
        "published": record.get("published"),
        "withdrawn": record.get("withdrawn"),
        "severity": (record.get("database_specific") or {}).get("severity"),
        "aliases": list((record.get("aliases") or [])[:10]),
    }


def _trim_github_evidence(record, advisory_id):
    if isinstance(record, list):  # CVE lookup: list endpoint
        first = record[0] if record else {}
        return {
            "source_url": f"https://github.com/advisories?cve_id={advisory_id}",
            "ghsa_id": first.get("ghsa_id"),
            "modified": first.get("updated_at"),
            "withdrawn": first.get("withdrawn_at"),
            "severity": first.get("severity"),
            "aliases": [first.get("ghsa_id")] if first.get("ghsa_id") else [],
        }
    return {
        "source_url": f"https://github.com/advisories/{advisory_id}",
        "ghsa_id": record.get("ghsa_id"),
        "modified": record.get("updated_at"),
        "published": record.get("published_at"),
        "withdrawn": record.get("withdrawn_at"),
        "severity": record.get("severity"),
        "aliases": [record.get("cve_id")] if record.get("cve_id") else [],
    }


def _fetch_osv(advisory_id):
    """Classified OSV lookup: present | not-found | error."""
    if not is_valid_advisory_id(advisory_id):
        return {"status": "error",
                "evidence": {"error": "id failed namespace validation"}}
    try:
        status, payload = _https_get(
            "api.osv.dev", f"/v1/vulns/{advisory_id}")
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {"status": "error", "evidence": {"error": str(exc)[:200]}}
    if status == 200 and isinstance(payload, dict):
        return {"status": "present",
                "evidence": _trim_osv_evidence(payload, advisory_id)}
    if status == 404:
        return {"status": "not-found",
                "evidence": {"http_status": 404,
                             "source_url": f"https://osv.dev/vulnerability/"
                                           f"{advisory_id}"}}
    return {"status": "error",
            "evidence": {"http_status": status,
                         "error": f"OSV returned HTTP {status}"}}


def _fetch_github(advisory_id):
    """Classified GitHub Advisory lookup: present | not-found |
    not-applicable | error. GHSA ids use the single-advisory endpoint;
    CVE ids use the cve_id list endpoint (empty list = not-found)."""
    if not is_valid_advisory_id(advisory_id):
        return {"status": "error",
                "evidence": {"error": "id failed namespace validation"}}
    namespace = advisory_id.split("-", 1)[0].upper()
    if namespace == "GHSA":
        path = f"/advisories/{advisory_id}"
    elif namespace == "CVE":
        path = f"/advisories?cve_id={advisory_id}"
    else:
        return {"status": "not-applicable",
                "evidence": {"reason": f"{namespace} is an OSV-ecosystem "
                                       f"namespace; the GitHub advisory "
                                       f"endpoint does not index it"}}
    try:
        status, payload = _https_get("api.github.com", path)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {"status": "error", "evidence": {"error": str(exc)[:200]}}
    if status == 200:
        if isinstance(payload, list):  # CVE lookup
            if payload:
                return {"status": "present",
                        "evidence": _trim_github_evidence(payload,
                                                          advisory_id)}
            return {"status": "not-found",
                    "evidence": {"http_status": 200,
                                 "reason": "cve_id lookup returned an "
                                           "empty list"}}
        if isinstance(payload, dict):
            return {"status": "present",
                    "evidence": _trim_github_evidence(payload, advisory_id)}
        return {"status": "error",
                "evidence": {"error": "GitHub returned an invalid payload"}}
    if status == 404:
        return {"status": "not-found",
                "evidence": {"http_status": 404,
                             "source_url": f"https://github.com/advisories/"
                                           f"{advisory_id}"}}
    return {"status": "error",
            "evidence": {"http_status": status,
                         "error": f"GitHub returned HTTP {status}"}}


def _decide_verdict(osv_res, gh_res):
    statuses = {"osv": osv_res["status"], "github": gh_res["status"]}
    applicable = {s: st for s, st in statuses.items() if st != "not-applicable"}
    if not applicable:
        return "unknown"
    if any(st == "error" for st in applicable.values()):
        return "unknown"
    present = [s for s, st in applicable.items() if st == "present"]
    missing = [s for s, st in applicable.items() if st == "not-found"]
    if present and not missing:
        return "verified-present"
    if present and missing:
        return "coverage-gap"
    if missing and not present:
        return "not-found-anywhere"
    return "unknown"


def verify_advisory(advisory_id, offline=None, use_cache=True):
    """Verify one advisory id against both sources (parallel).

    Returns the per-id result row of the intel-verification.v1 report.
    The two-source verdict cache is consulted first (TTL-shared); an
    offline run without a cache yields verdict ``unknown`` — never a
    guessed pass, never a guessed failure.
    """
    advisory_id = str(advisory_id).strip()
    row = {
        "advisory_id": advisory_id,
        "verdict": None,
        "osv": None,
        "github": None,
        "cache_served": False,
    }

    if use_cache:
        cache = _cache_load()
        if cache is not None:
            entry = cache["entries"].get(_cache_key(advisory_id))
            if isinstance(entry, dict) and \
                    (time.time() - entry.get("fetched_at", 0)) < _ttl():
                row["verdict"] = entry.get("verdict")
                row["osv"] = entry.get("osv")
                row["github"] = entry.get("github")
                row["cache_served"] = True
                return row

    offline_mode = (offline if offline is not None else
                    os.environ.get("MIZAN_OFFLINE", "") not in ("", "0"))
    if offline_mode:
        cache = _cache_load()
        if cache is not None:
            entry = cache["entries"].get(_cache_key(advisory_id))
            if isinstance(entry, dict):
                # stale-but-dated cache served honestly in offline mode
                row["verdict"] = entry.get("verdict")
                row["osv"] = entry.get("osv")
                row["github"] = entry.get("github")
                row["cache_served"] = True
                return row
        row["verdict"] = "unknown"
        row["osv"] = {"status": "error",
                      "evidence": {"error": "offline: no cached result"}}
        row["github"] = {"status": "error",
                         "evidence": {"error": "offline: no cached result"}}
        return row

    with ThreadPoolExecutor(max_workers=2) as pool:
        osv_future = pool.submit(_fetch_osv, advisory_id)
        gh_future = pool.submit(_fetch_github, advisory_id)
        osv_res = osv_future.result()
        gh_res = gh_future.result()

    row["osv"] = osv_res
    row["github"] = gh_res
    row["verdict"] = _decide_verdict(osv_res, gh_res)

    if use_cache:
        cache = _cache_load() or {
            "version": INTEL_CACHE_VERSION, "entries": {}}
        cache.setdefault("version", INTEL_CACHE_VERSION)
        cache.setdefault("entries", {})
        cache["entries"][_cache_key(advisory_id)] = {
            "id": advisory_id.upper(),
            "verdict": row["verdict"],
            "osv": row["osv"],
            "github": row["github"],
            "fetched_at": time.time(),
        }
        _cache_save(cache)
    return row


def verify_intel_ids(ids, offline=None, use_cache=True, max_workers=8):
    """Verify many ids, preserving input order, sources in parallel."""
    ids = [str(i).strip() for i in ids if str(i).strip()]
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        rows = list(pool.map(
            lambda i: verify_advisory(i, offline=offline, use_cache=use_cache),
            ids))
    return rows


def build_report(ids, rows, source_file=None, extracted=False):
    """Assemble the intel-verification.v1 report document."""
    counts = {"verified_present": 0, "coverage_gap": 0,
              "not_found_anywhere": 0, "unknown": 0}
    for row in rows:
        verdict = row.get("verdict")
        if verdict == "verified-present":
            counts["verified_present"] += 1
        elif verdict == "coverage-gap":
            counts["coverage_gap"] += 1
        elif verdict == "not-found-anywhere":
            counts["not_found_anywhere"] += 1
        else:
            counts["unknown"] += 1
    return {
        "schema": INTEL_VERIFICATION_SCHEMA,
        "engine": "MIZAN Intel Verify",
        "version": __version__,
        "mode": "read-only",
        "execution_performed": False,
        "input": {
            "ids": ids,
            "source_file": source_file,
            "extracted_from_text": bool(extracted),
        },
        "results": rows,
        "summary": {"total": len(rows), **counts},
    }


def read_ids_from_file(path):
    """Read advisory ids from a file.

    JSON array of strings → the ids verbatim (validated by the caller).
    Anything else (text/markdown/JSON object) → extraction mode: every
    recognized id found in the text, deduped in first-seen order.
    Raises OSError for unreadable files (caller refuses, RW-205).
    """
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    stripped = content.strip()
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
            if isinstance(data, list) and \
                    all(isinstance(x, str) for x in data):
                return data, False
        except json.JSONDecodeError:
            pass
    return extract_advisory_ids(content), True


def run_cli(refs, from_file=None, use_cache=True, out=None):
    """CLI entry: returns the process exit code (0/1/2 contract).

    0 — every id verified-present (coverage-gap does NOT fail: the id
        exists in a named source; the gap is reported inline).
    1 — at least one id not-found-anywhere (a quoted reference failed
        verification — the contamination signal).
    2 — refusal or unknown: missing/unreadable input, invalid inline
        ids (RW-205 doctrine: never counted as "zero problems"), or a
        source that could not be consulted.
    """
    invalid = [r for r in refs if not is_valid_advisory_id(r)]
    if invalid:
        print(json.dumps({
            "schema": INTEL_VERIFICATION_SCHEMA,
            "engine": "MIZAN Intel Verify",
            "error": "invalid advisory ids in input",
            "invalid_ids": invalid,
            "exit": 2,
        }, ensure_ascii=False))
        return 2

    extracted = False
    source_file = None
    if from_file:
        try:
            file_ids, extracted = read_ids_from_file(from_file)
        except OSError as exc:
            print(json.dumps({
                "schema": INTEL_VERIFICATION_SCHEMA,
                "engine": "MIZAN Intel Verify",
                "error": f"cannot read input file: {exc}",
                "exit": 2,
            }, ensure_ascii=False))
            return 2
        source_file = str(from_file)
        merged, seen = [], set()
        for value in list(refs) + file_ids:
            key = value.upper()
            if key not in seen:
                seen.add(key)
                merged.append(value)
        ids = merged
    else:
        ids = list(refs)

    if not ids:
        print(json.dumps({
            "schema": INTEL_VERIFICATION_SCHEMA,
            "engine": "MIZAN Intel Verify",
            "error": "no advisory ids supplied — a verification of an "
                     "empty set is never a pass (RW-205 doctrine)",
            "exit": 2,
        }, ensure_ascii=False))
        return 2

    rows = verify_intel_ids(ids, use_cache=use_cache)
    report = build_report(ids, rows, source_file=source_file,
                          extracted=extracted)
    counts = report["summary"]
    target = out or sys.stdout
    print(json.dumps(report, indent=2, ensure_ascii=False), file=target)
    if counts["unknown"]:
        return 2
    if counts["not_found_anywhere"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli(sys.argv[1:]))
