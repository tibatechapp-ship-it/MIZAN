"""OSV.dev client and dependency extraction for vulnerability scanning.

Q1 performance hardening (P1):
  * ``check_vulnerabilities_batch`` — ONE round-trip for N packages via the
    OSV ``querybatch`` endpoint, followed by detail fetches only for
    packages that actually have vulnerabilities.
  * Local JSON cache (``.mizan/osv-cache.json``, TTL default 24h) with
    negative caching — repeated scans of unchanged manifests hit nothing.
  * Offline mode (``MIZAN_OFFLINE=1`` or ``offline=True``): serve from the
    cache only; unreachable packages are reported as ``unknown`` instead
    of failing the whole scan.
"""

import hashlib
import http.client
import ssl
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from mizan._version import __version__
from mizan.detector import (
    iter_locked_packages,
    _read_pyproject_dependencies,
)

OSV_API_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_TIMEOUT = 15
# OSV rejects oversized querybatch payloads with HTTP 400 (field-proven:
# a 1024-dependency monorepo failed while subsets passed). Keep every
# round-trip comfortably under that ceiling.
OSV_BATCH_CHUNK = 100
OSV_MAX_ATTEMPTS = 3
_OSV_RETRY_SLEEP = 0.6

CACHE_DIR = ".mizan"
CACHE_FILE = "osv-cache.json"
# v3 (2026-11-29, wave 7-A): the querybatch parser read a non-existent
# "vuln_ids" key instead of the real protocol's "vulns" records, so every
# vulnerable package was recorded as clean and cached as an EMPTY list
# (live-measured: api.osv.dev returns 12 vulns for requests@2.3.0 while
# the client returned 0). Those poisoned entries must never be trusted —
# bumping the version invalidates every previously written cache file.
CACHE_VERSION = 3
DEFAULT_CACHE_TTL = 24 * 3600

_PIN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*==\s*([^\s;#]+)")

_SEVERITY_ALIASES = {
    "MODERATE": "MEDIUM",
    "IMPORTANT": "HIGH",
    "TRIVIAL": "LOW",
}


def _offline_requested(explicit=None):
    if explicit is not None:
        return bool(explicit)
    return os.environ.get("MIZAN_OFFLINE", "") not in ("", "0")


def _cache_ttl():
    raw = os.environ.get("MIZAN_OSV_CACHE_TTL")
    try:
        return max(0, int(raw)) if raw else DEFAULT_CACHE_TTL
    except ValueError:
        return DEFAULT_CACHE_TTL


def _cache_key(ecosystem, name, version):
    raw = f"{ecosystem}|{name}|{version}"
    # Non-security use: local OSV cache filename only. usedforsecurity=False
    # documents that intent and is honored by MIZAN's own weak-crypto rule.
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _cache_load():
    path = os.path.join(CACHE_DIR, CACHE_FILE)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"version": CACHE_VERSION, "entries": {}}
    if not isinstance(data, dict) or data.get("version") != CACHE_VERSION:
        return {"version": CACHE_VERSION, "entries": {}}
    data.setdefault("entries", {})
    return data


def _cache_save(cache):
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, CACHE_FILE)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(cache, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError:
        pass  # cache is best-effort; never fail a scan over it


def _cache_get(cache, ecosystem, name, version):
    """Return the cached vuln list if fresh, else None (miss)."""
    key = _cache_key(ecosystem, name, version)
    entry = cache["entries"].get(key)
    if not isinstance(entry, dict):
        return None
    cached_at = entry.get("cached_at", 0)
    if time.time() - cached_at > _cache_ttl():
        return None
    vulns = entry.get("vulns")
    return vulns if isinstance(vulns, list) else None


def _cache_put(cache, ecosystem, name, version, vulns):
    key = _cache_key(ecosystem, name, version)
    cache["entries"][key] = {
        "vulns": vulns,
        "cached_at": time.time(),
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
    }


def _post_json(url, payload):
    """POST JSON only to the fixed HTTPS OSV API endpoints.

    HTTPSConnection pins the host and excludes custom URL schemes.
    """
    parsed = urlsplit(url)
    allowed_paths = {"/v1/query", "/v1/querybatch"}
    if (
        parsed.scheme != "https"
        or parsed.hostname != "api.osv.dev"
        or parsed.port is not None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in allowed_paths
        or parsed.query
        or parsed.fragment
    ):
        raise OsvScanError("OSV endpoint is not an approved HTTPS API URL")

    body = json.dumps(payload).encode("utf-8")
    connection = http.client.HTTPSConnection("api.osv.dev", timeout=OSV_TIMEOUT, context=ssl.create_default_context())
    try:
        connection.request(
            "POST", parsed.path, body=body,
            headers={"Content-Type": "application/json",
                     "User-Agent": f"MIZAN-Security/{__version__}"},
        )
        response = connection.getresponse()
        raw = response.read(5 * 1024 * 1024 + 1)
        if response.status != 200:
            raise OSError(f"OSV API returned HTTP {response.status}")
        if len(raw) > 5 * 1024 * 1024:
            raise OSError("OSV response exceeded the 5 MiB response limit")
        return json.loads(raw.decode("utf-8"))
    finally:
        connection.close()


def check_vulnerabilities(name, version, ecosystem):
    """Query OSV.dev or raise OsvScanError if the check cannot complete."""
    if os.environ.get("MIZAN_DISABLE_OSV"):
        raise OsvScanError("OSV vulnerability checks are disabled")

    if _offline_requested() or os.environ.get("MIZAN_OSV_CACHE") == "1":
        cache = _cache_load()
        cached = _cache_get(cache, ecosystem, name, version)
        if cached is not None:
            return cached
        if _offline_requested():
            raise OsvScanError(
                f"offline mode: no cached OSV result for "
                f"{ecosystem}/{name}@{version}"
            )

    payload = {
        "package": {"name": name, "ecosystem": ecosystem},
        "version": version,
    }

    try:
        data = _post_json(OSV_API_URL, payload)
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
        raise OsvScanError(f"OSV query failed: {exc}") from exc

    if not isinstance(data, dict):
        raise OsvScanError("OSV returned an invalid response")

    vulns = data.get("vulns", [])
    if not isinstance(vulns, list):
        raise OsvScanError("OSV returned an invalid vulnerabilities list")

    if os.environ.get("MIZAN_OSV_CACHE") == "1":
        cache = _cache_load()
        _cache_put(cache, ecosystem, name, version, vulns)
        _cache_save(cache)

    return vulns


def check_vulnerabilities_batch(packages, offline=None, use_cache=True):
    """Check many packages with batched round-trips (≤100 queries each).

    ``packages`` is a list of ``{name, version, ecosystem}`` dicts.
    Returns a list aligned with the input order; each item adds
    ``vulns`` (full OSV records) and ``source`` in
    ``cache | batch | batch+detail | offline-miss``.

    Protocol: OSV ``querybatch`` returns minimal records (``{"id",
    "modified"}``) under ``vulns`` for each query, so full records
    (severity, summary) are fetched with a single per-package query, but
    ONLY for packages that actually have findings.
    """
    packages = list(packages)
    results = [None] * len(packages)

    # Wave 7-A: a package without an exact version can NEVER be matched
    # honestly. Live-measured (2026-11-29): OSV answers a query with an
    # empty or missing version with the UNION of every affected version
    # (16 vulns for requests with version "" vs 12 for the real pin
    # 2.3.0) — querying it would manufacture findings for versions the
    # project never declared. Such packages are returned WITHOUT any
    # network round-trip and are never cached; callers must surface them
    # as unresolved dependencies (RW-202: incomplete, never clean).
    resolvable = []
    for idx, pkg in enumerate(packages):
        version = pkg.get("version")
        if not isinstance(version, str) or not version.strip():
            results[idx] = {
                **pkg, "vulns": [], "source": "unresolved-version",
            }
        else:
            resolvable.append(idx)

    cache = _cache_load() if use_cache else {"version": CACHE_VERSION, "entries": {}}

    misses = []
    for idx in resolvable:
        pkg = packages[idx]
        eco = pkg.get("ecosystem", "PyPI")
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        if use_cache:
            cached = _cache_get(cache, eco, name, version)
            if cached is not None:
                results[idx] = {
                    **pkg, "vulns": cached, "source": "cache",
                }
                continue
        misses.append(idx)

    if misses:
        if _offline_requested(offline):
            for idx in misses:
                results[idx] = {
                    **packages[idx], "vulns": [],
                    "source": "offline-miss",
                }
        else:
            queries = [
                {
                    "package": {
                        "name": packages[idx].get("name", ""),
                        "ecosystem": packages[idx].get("ecosystem", "PyPI"),
                    },
                    "version": packages[idx].get("version", ""),
                }
                for idx in misses
            ]
            # Field-proven (100-repo benchmark, 2026-11): OSV ``querybatch``
            # rejects oversized payloads with HTTP 400 — a real monorepo
            # with 1024 transitive dependencies failed deterministically
            # while subsets passed. Chunk every round-trip, retry
            # transient errors, and degrade ONE failing chunk to
            # per-item queries instead of failing the whole scan.
            for c_start in range(0, len(misses), OSV_BATCH_CHUNK):
                chunk_positions = range(
                    c_start, min(c_start + OSV_BATCH_CHUNK, len(misses)))
                chunk_payload = {
                    "queries": [queries[p] for p in chunk_positions]
                }
                data = None
                last_exc = None
                for attempt in range(OSV_MAX_ATTEMPTS):
                    try:
                        data = _post_json(OSV_BATCH_URL, chunk_payload)
                        last_exc = None
                        break
                    except (OSError, http.client.HTTPException,
                            json.JSONDecodeError) as exc:
                        last_exc = exc
                        if attempt + 1 < OSV_MAX_ATTEMPTS:
                            time.sleep(_OSV_RETRY_SLEEP)

                batch_results = None
                if last_exc is None:
                    batch_results = (
                        data.get("results") if isinstance(data, dict) else None)

                if not isinstance(batch_results, list):
                    # This chunk failed after retries (or the mirror/mock
                    # replied without a valid payload): fall back to
                    # sequential single queries for THIS chunk only —
                    # other chunks stay batched.
                    for pos in chunk_positions:
                        idx = misses[pos]
                        pkg = packages[idx]
                        try:
                            vulns = check_vulnerabilities(
                                pkg.get("name", ""), pkg.get("version", ""),
                                pkg.get("ecosystem", "PyPI"),
                            )
                        except OsvScanError as exc:
                            # RW-203: a failed query is NOT a clean result.
                            # Record the failure explicitly and never cache
                            # an empty list that would make an outage look
                            # like "no vulnerabilities" on every later run.
                            results[idx] = {
                                **pkg, "vulns": [],
                                "source": "scan-error",
                                "error": str(exc),
                            }
                            continue
                        results[idx] = {
                            **pkg, "vulns": vulns, "source": "single-fallback",
                        }
                        if use_cache:
                            _cache_put(cache, pkg.get("ecosystem", "PyPI"),
                                       pkg.get("name", ""), pkg.get("version", ""), vulns)
                    continue

                for pos_in_chunk, pos in enumerate(chunk_positions):
                    idx = misses[pos]
                    entry = (batch_results[pos_in_chunk]
                             if pos_in_chunk < len(batch_results) else {})
                    # Wave 7-A protocol fix (live-measured 2026-11-29): the
                    # OSV querybatch API returns each result as minimal
                    # records under "vulns" ({"id", "modified"}); the
                    # previous parser read a non-existent "vuln_ids" key,
                    # so EVERY batch answer — including vulnerable
                    # packages — collapsed to zero findings and was even
                    # cached as clean. Parse the real protocol now.
                    records = entry.get("vulns", []) if isinstance(entry, dict) else []
                    vuln_ids = []
                    if isinstance(records, list):
                        for record in records:
                            if isinstance(record, dict) and isinstance(record.get("id"), str):
                                vuln_ids.append(record["id"])
                    pkg = packages[idx]
                    if not vuln_ids:
                        results[idx] = {**pkg, "vulns": [], "source": "batch"}
                        if use_cache:
                            _cache_put(cache, pkg.get("ecosystem", "PyPI"),
                                       pkg.get("name", ""), pkg.get("version", ""), [])
                        continue

                    # full records only where they matter
                    try:
                        vulns = check_vulnerabilities(
                            pkg.get("name", ""), pkg.get("version", ""),
                            pkg.get("ecosystem", "PyPI"),
                        )
                    except OsvScanError as exc:
                        # RW-203: the batch said "vulnerable" but detail fetch
                        # failed — record the failure, keep vuln_ids for the
                        # report, and NEVER cache the empty result.
                        results[idx] = {
                            **pkg, "vulns": [],
                            "source": "detail-error",
                            "error": str(exc),
                            "vuln_ids": vuln_ids,
                        }
                        continue
                    results[idx] = {
                        **pkg, "vulns": vulns,
                        "source": "batch+detail",
                        "vuln_ids": vuln_ids,
                    }
                    if use_cache:
                        _cache_put(cache, pkg.get("ecosystem", "PyPI"),
                                   pkg.get("name", ""), pkg.get("version", ""), vulns)

    if use_cache and misses and not _offline_requested(offline):
        _cache_save(cache)

    return results


# Review 3ad1cd4 #1: requirements analysis must be honest about its
# coverage. A dropped line used to turn "partially scanned" into a clean
# pass — so every statement this analyzer cannot resolve to an exact
# version is NAMED as a version-less record that flows into the scan's
# ``unresolved_dependencies`` (and therefore into the incomplete exit),
# never silently skipped.
_INCLUDE_RE = re.compile(r"^-(?:r|--requirement)\s+(.+)$", re.IGNORECASE)
_CONSTRAINT_RE = re.compile(r"^-(?:c|--constraint)\s+(.+)$", re.IGNORECASE)
_OPTION_RE = re.compile(r"^(-{1,2}[A-Za-z][\w-]*)")
_RANGE_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)")

# Bounds for following local ``-r`` includes (review #1: cycle detection
# AND explicit read limits — a hostile include tree must terminate).
MAX_INCLUDE_DEPTH = 16
MAX_INCLUDE_FILES = 64


def _unresolved(name, source, reason=None):
    record = {"name": name, "version": None, "ecosystem": "PyPI",
              "version_source": source}
    if reason:
        record["reason"] = reason
    return record


def parse_requirements_txt(path, *, root=None):
    """Yield dependency records while confining includes to the scan root.

    Resolved include paths must remain beneath root; this also rejects
    symlinks escaping the scanned tree. Invalid UTF-8 is unresolved, never
    silently discarded.
    """
    scan_root = Path(root).resolve() if root is not None else Path(path).resolve().parent
    resolved_path = Path(path).resolve()
    try:
        resolved_path.relative_to(scan_root)
    except ValueError:
        yield _unresolved(f"<outside-scan-root: {Path(path).name}>",
                          "manifest-include-unresolved", reason="outside-root")
        return
    yield from _parse_requirements_file(
        resolved_path, root=scan_root, stack={resolved_path}, depth=0,
        budget=[MAX_INCLUDE_FILES])


def _parse_requirements_file(path, *, root, stack, depth, budget):
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        yield _unresolved(f"<invalid-encoding: {path.name}>",
                          "manifest-include-unresolved", reason="invalid-encoding")
        return
    except OSError:
        yield _unresolved(f"<unreadable: {path.name}>",
                          "manifest-include-unresolved", reason="unreadable")
        return
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        include = _INCLUDE_RE.match(line)
        if include:
            target = include.group(1).strip().strip("'\"")
            label = f"-r {target}"
            if budget[0] <= 0:
                yield _unresolved(label, "manifest-include-unresolved",
                                  reason="include-limit")
                continue
            budget[0] -= 1
            if depth >= MAX_INCLUDE_DEPTH:
                yield _unresolved(label, "manifest-include-unresolved",
                                  reason="include-depth")
                continue
            resolved = (path.parent / target).resolve()
            try:
                resolved.relative_to(root)
            except ValueError:
                yield _unresolved(label, "manifest-include-unresolved",
                                  reason="outside-root")
                continue
            if resolved in stack:
                yield _unresolved(label, "manifest-include-unresolved",
                                  reason="cycle")
                continue
            if not resolved.is_file():
                yield _unresolved(label, "manifest-include-unresolved",
                                  reason="missing")
                continue
            stack.add(resolved)
            try:
                yield from _parse_requirements_file(
                    resolved, root=root, stack=stack, depth=depth + 1,
                    budget=budget)
            finally:
                stack.discard(resolved)
            continue
        constraint = _CONSTRAINT_RE.match(line)
        if constraint:
            target = constraint.group(1).strip().strip(chr(39) + chr(34))
            resolved_constraint = (path.parent / target).resolve()
            try:
                resolved_constraint.relative_to(root)
            except ValueError:
                yield _unresolved(f"-c {target}",
                                  "manifest-include-unresolved",
                                  reason="outside-root")
                continue
            if not resolved_constraint.is_file():
                yield _unresolved(f"-c {target}",
                                  "manifest-include-unresolved",
                                  reason="missing")
            continue
        if line.startswith("-"):
            option = _OPTION_RE.match(line)
            name = option.group(1) if option else line.split()[0]
            yield _unresolved(name, "manifest-option-unresolved",
                              reason="unsupported-option")
            continue
        match = _PIN_RE.match(line)
        if match:
            yield {
                "name": match.group(1),
                "version": match.group(2),
                "ecosystem": "PyPI",
                "version_source": "manifest-pin",
            }
            continue
        name_match = _RANGE_NAME_RE.match(line)
        if name_match:
            yield {
                "name": name_match.group(1),
                "version": None,
                "ecosystem": "PyPI",
                "version_source": "manifest-range-unresolved",
            }


def parse_dependencies(files, *, root=None):
    """Extract deduplicated dependency records with version provenance.

    Every record carries ``version_source`` (wave 7-A, item 7.1):
    ``"lockfile"`` for exact versions read from a true lock file,
    ``"manifest-pin"`` for exact pins inside a manifest, and
    ``"manifest-range-unresolved"`` for range specifiers MIZAN refuses
    to guess (``version`` is None there — the dependency is named in the
    scan's ``unresolved_dependencies`` instead of being silently matched
    against a version the scanner never verified).
    """
    seen = set()
    result = []

    for dep in iter_locked_packages(files):
        key = (dep["name"], dep["ecosystem"], dep["version"],
               dep.get("version_source", "lockfile"))
        if key not in seen:
            seen.add(key)
            dep["manifest"] = "<lockfile>"
            result.append(dep)

    for path in files:
        if path.name == "pyproject.toml":
            for dep in _read_pyproject_dependencies(path):
                key = (dep["name"], dep["ecosystem"], dep["version"],
                       dep.get("version_source", "manifest-pin"))
                if key not in seen:
                    seen.add(key)
                    dep["manifest"] = path.name
                    result.append(dep)
        elif path.name == "requirements.txt":
            for dep in parse_requirements_txt(path, root=root):
                key = (dep["name"], dep["ecosystem"], dep["version"],
                       dep.get("version_source", "manifest-pin"))
                if key not in seen:
                    seen.add(key)
                    dep["manifest"] = path.name
                    result.append(dep)

    return result


def severity_of(vuln):
    """Best-effort normalized severity string from an OSV record."""
    db = vuln.get("database_specific") or {}
    if isinstance(db, dict):
        sev = db.get("severity")
        if isinstance(sev, str):
            upper = sev.upper()
            return _SEVERITY_ALIASES.get(upper, upper)
    return "UNKNOWN"


# ---------------------------------------------------------------------
# Wave 7-A (roadmap items 7.1/7.2/7.3/7.6): honest dependency intel.
# CISA KEV feed client + the unified advisory object (schema
# dependency-advisory.v1 in docs/schemas/). Every finding carries its
# intel source, update timestamp, KEV status and a confidence derived
# from the version provenance — no score without a recorded source.
# ---------------------------------------------------------------------

KEV_HOST = "www.cisa.gov"
KEV_URL_PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE_FILE = "kev-cache.json"
KEV_CACHE_VERSION = 1
KEV_MAX_BYTES = 32 * 1024 * 1024

ADVISORY_SCHEMA = "dependency-advisory.v1"

# Sentinel for build_advisory: distinguishes "argument omitted → lazy
# per-finding fetch" from "kev_catalog=None → the caller consulted the
# feed and it was unavailable → unknown, no network attempt".
_UNSET = object()

# Confidence reflects HOW the detected version was established (item
# 7.6): a true lock file is a high-truth anchor, a manifest pin is
# medium, a range resolved from the scanner's own environment is low.
# An unresolved range is never queried at all — no confidence is
# invented for a finding that does not exist.
_CONFIDENCE_BY_VERSION_SOURCE = {
    "lockfile": "high",
    "manifest-pin": "medium",
    "manifest-range-resolved": "low",
}


def _get_kev_json():
    """GET the CISA KEV feed only from the pinned HTTPS feed URL."""
    connection = http.client.HTTPSConnection(
        KEV_HOST, timeout=OSV_TIMEOUT, context=ssl.create_default_context())
    try:
        connection.request(
            "GET", KEV_URL_PATH,
            headers={"Accept": "application/json",
                     "User-Agent": f"MIZAN-Security/{__version__}"},
        )
        response = connection.getresponse()
        raw = response.read(KEV_MAX_BYTES + 1)
        if response.status != 200:
            raise OSError(f"KEV feed returned HTTP {response.status}")
        if len(raw) > KEV_MAX_BYTES:
            raise OSError("KEV response exceeded the size limit")
        return json.loads(raw.decode("utf-8"))
    finally:
        connection.close()


def _kev_cache_load():
    path = os.path.join(CACHE_DIR, KEV_CACHE_FILE)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("version") != KEV_CACHE_VERSION:
        return None
    if not isinstance(data.get("catalog"), dict):
        return None
    return data


def _kev_cache_save(record):
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, KEV_CACHE_FILE)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(record, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError:
        pass  # cache is best-effort; never fail a scan over it


def fetch_kev_catalog(offline=None, use_cache=True):
    """Return the CISA KEV ``{CVE: metadata}`` catalog, or None.

    None means the feed could not be consulted (offline without a cache
    file, fetch failure without a cache file) — callers must report
    ``kev_status: "unknown"`` and never guess. A stale cached catalog is
    served in offline mode; its ``date_released`` travels inside the
    per-finding evidence so staleness is visible, never hidden.
    """
    cached = _kev_cache_load() if use_cache else None
    if cached is not None:
        if (time.time() - cached.get("fetched_at", 0)) < _cache_ttl():
            return cached["catalog"]
    if _offline_requested(offline):
        if cached is not None:
            return cached["catalog"]  # stale but honestly dated
        return None
    try:
        data = _get_kev_json()
    except (OSError, http.client.HTTPException,
            json.JSONDecodeError, ssl.SSLError):
        if cached is not None:
            return cached["catalog"]
        return None
    if not isinstance(data, dict):
        return cached["catalog"] if cached is not None else None
    entries = data.get("vulnerabilities")
    if not isinstance(entries, list):
        return cached["catalog"] if cached is not None else None
    catalog = {}
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("cveID"), str):
            catalog[entry["cveID"]] = {
                "date_added": entry.get("dateAdded"),
                "due_date": entry.get("dueDate"),
                "known_ransomware_use": entry.get("knownRansomwareUse"),
                "vendor_project": entry.get("vendorProject"),
                "product": entry.get("product"),
            }
    record = {
        "version": KEV_CACHE_VERSION,
        "fetched_at": time.time(),
        "date_released": data.get("dateReleased"),
        "count": len(catalog),
        "catalog": catalog,
    }
    if use_cache:
        _kev_cache_save(record)
    return catalog


def kev_lookup(cve_ids, offline=None, use_cache=True):
    """Map CVE ids to an honest KEV status (item 7.2).

    Returns ``{"status": ..., "evidence": ...}`` where status is
    ``"known"`` (listed in the feed — evidence carries the feed's own
    metadata), ``"not-listed"`` (the feed WAS consulted and none of the
    ids appear) or ``"unknown"`` (no CVE alias, or the feed could not be
    consulted — never guessed).
    """
    ids = [c for c in (cve_ids or [])
           if isinstance(c, str) and c.startswith("CVE-")]
    if not ids:
        return {"status": "unknown",
                "evidence": {"reason": "no CVE alias on the advisory"}}
    catalog = fetch_kev_catalog(offline=offline, use_cache=use_cache)
    if catalog is None:
        return {"status": "unknown",
                "evidence": {"reason": "KEV feed unavailable "
                                       "(offline or fetch error)"}}
    matched = [c for c in ids if c in catalog]
    if matched:
        evidence = {"cve": matched[0], "feed": "CISA KEV"}
        evidence.update(catalog[matched[0]])
        return {"status": "known", "evidence": evidence}
    return {"status": "not-listed",
            "evidence": {"reason": "checked against the CISA KEV catalog",
                         "cves_checked": ids}}


def extract_fixed_versions(vuln):
    """Collect fixed versions from an OSV record's affected ranges."""
    fixed = set()
    for affected in (vuln.get("affected") or []):
        if not isinstance(affected, dict):
            continue
        for rng in (affected.get("ranges") or []):
            if not isinstance(rng, dict):
                continue
            for event in (rng.get("events") or []):
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    fixed.add(event["fixed"])
    return sorted(fixed)


def build_advisory(vuln, dep, kev_catalog=_UNSET, offline=None):
    """Build the unified advisory object (items 7.2/7.6) for a finding.

    ``kev_catalog`` lets callers share one feed lookup across a whole
    scan; when the argument is OMITTED, the catalog is fetched lazily
    per finding. Passing ``kev_catalog=None`` explicitly is different
    and deliberate: the caller DID consult the feed and it was
    unavailable, so the advisory records ``kev_status: "unknown"``
    without any network attempt — a scan-level fetch failure must never
    be silently retried per finding (CI-safe, deterministic).
    """
    advisory_id = vuln.get("id", "unknown")
    aliases = [a for a in (vuln.get("aliases") or []) if isinstance(a, str)]
    cves = [a for a in aliases if a.startswith("CVE-")]
    if not cves:
        # Catalog-independent: without a CVE alias the feed cannot be
        # consulted at all, whichever way the catalog argument went.
        kev = {"status": "unknown",
               "evidence": {"reason": "no CVE alias on the advisory"}}
    elif kev_catalog is _UNSET:
        kev = kev_lookup(cves, offline=offline)
    elif kev_catalog is None:
        kev = {"status": "unknown",
               "evidence": {"reason": "KEV feed unavailable "
                                      "(offline or fetch error)"}}
    else:
        matched = [c for c in cves if c in kev_catalog]
        if matched:
            evidence = {"cve": matched[0], "feed": "CISA KEV"}
            evidence.update(kev_catalog[matched[0]])
            kev = {"status": "known", "evidence": evidence}
        else:
            kev = {"status": "not-listed",
                   "evidence": {"reason": "checked against the CISA KEV catalog",
                                "cves_checked": cves}}
    version_source = dep.get("version_source")
    return {
        "schema": ADVISORY_SCHEMA,
        "advisory_id": advisory_id,
        "aliases": aliases,
        "ecosystem": dep.get("ecosystem", ""),
        "detected_version": dep.get("version"),
        "version_source": version_source,
        "fixed_versions": extract_fixed_versions(vuln),
        "advisory_source": "OSV",
        "advisory_url": f"https://osv.dev/vulnerability/{advisory_id}",
        "severity_source": "OSV database_specific.severity",
        "intel_updated_at": vuln.get("modified") or vuln.get("published"),
        "kev_status": kev["status"],
        "kev_evidence": kev["evidence"],
        "confidence": _CONFIDENCE_BY_VERSION_SOURCE.get(
            version_source, "unknown"),
    }


class OsvScanError(RuntimeError):
    """Raised when OSV vulnerability scanning cannot be completed."""
