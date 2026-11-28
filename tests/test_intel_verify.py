"""Wave 7-C acceptance tests: `mizan intel-verify` — the
verify-before-everything gate.

Founding lesson measured 2026-11-29 in this repository: GHSA-f56c-v883-
vx8r (quoted by an internal intel document as the FastAPI DoS exemplar)
returns HTTP 404 from BOTH authoritative databases while
GHSA-j8r2-6x86-q33q (CVE-2023-32681) is live-present in OSV. The tests
below encode both measurements with mocks speaking the real wire shape,
plus the honest verdict matrix (unknown is never inferred from a failed
check) and the two-direction schema drift guard.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mizan import intel_verify  # noqa: E402
from mizan.intel_verify import (  # noqa: E402
    INTEL_VERIFICATION_SCHEMA,
    _decide_verdict,
    _fetch_github,
    _fetch_osv,
    build_report,
    extract_advisory_ids,
    is_valid_advisory_id,
    read_ids_from_file,
    run_cli,
    verify_advisory,
    verify_intel_ids,
)


SCHEMA_PATH = (Path(__file__).resolve().parents[1]
               / "docs" / "schemas" / "intel-verification.v1.json")

REAL_ID = "GHSA-j8r2-6x86-q33q"       # live-present (measured 2026-11-29)
FAKE_ID = "GHSA-f56c-v883-vx8r"       # measured 404 from BOTH databases
REAL_CVE = "CVE-2023-32681"

OSV_RECORD = {
    "id": REAL_ID,
    "modified": "2026-09-10T03:50:01.756149727Z",
    "published": "2023-10-10T15:15:00Z",
    "aliases": ["CVE-2023-32681", "PYSEC-2023-74"],
    "database_specific": {"severity": "MODERATE"},
}

GH_RECORD = {
    "ghsa_id": REAL_ID,
    "cve_id": REAL_CVE,
    "severity": "moderate",
    "published_at": "2023-10-10T15:15:00Z",
    "updated_at": "2024-02-01T00:00:00Z",
    "withdrawn_at": None,
}


class _CleanEnv(unittest.TestCase):
    def setUp(self):
        self._old_cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)
        self._old_env = dict(os.environ)
        for key in list(os.environ):
            if key.startswith("MIZAN_") or key in ("GITHUB_TOKEN", "GH_TOKEN"):
                del os.environ[key]

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._old_env)
        os.chdir(self._old_cwd)
        self._tmp.cleanup()


class ValidationTests(_CleanEnv):
    def test_recognized_namespaces(self):
        self.assertTrue(is_valid_advisory_id(REAL_ID))
        self.assertTrue(is_valid_advisory_id(REAL_CVE))
        self.assertTrue(is_valid_advisory_id("PYSEC-2023-74"))
        self.assertTrue(is_valid_advisory_id("GMS-2023-1234"))
        self.assertTrue(is_valid_advisory_id("MAL-2023-9999"))

    def test_garbage_is_not_valid(self):
        for bad in ("not-an-id", "GHSA-123", "CVE-2023-1", "CVE-23-1234",
                    "GHSA-abcd-efgh-ijkl-xyz", ""):
            self.assertFalse(is_valid_advisory_id(bad), bad)

    def test_extraction_from_intel_text(self):
        # the corpus-intake entry point: a text quoting BOTH the real and
        # the (measured-404) fake id, with duplicates — deduped, ordered
        text = (
            "FastAPI GHSA-f56c-v883-vx8r published Nov 17: DoS from "
            "quadratic request-parameter processing (see also "
            "GHSA-F56C-V883-VX8R again). Compare CVE-2023-32681 / "
            "GHSA-j8r2-6x86-q33q fixed in 2.31.0. Not ids: GHSA-123, "
            "CVE-2023-1, and 'GHSA-j8r2-6x86-q33qextra' must not match."
        )
        ids = extract_advisory_ids(text)
        self.assertEqual(
            ids, ["GHSA-f56c-v883-vx8r", "CVE-2023-32681",
                  "GHSA-j8r2-6x86-q33q"])


class OsvFetchTests(_CleanEnv):
    def test_present_carries_trimmed_evidence(self):
        with patch.object(intel_verify, "_https_get",
                          return_value=(200, OSV_RECORD)):
            res = _fetch_osv(REAL_ID)
        self.assertEqual(res["status"], "present")
        self.assertEqual(res["evidence"]["modified"],
                         "2026-09-10T03:50:01.756149727Z")
        self.assertEqual(res["evidence"]["severity"], "MODERATE")
        self.assertIn("CVE-2023-32681", res["evidence"]["aliases"])
        self.assertEqual(res["evidence"]["source_url"],
                         f"https://osv.dev/vulnerability/{REAL_ID}")

    def test_404_is_named_not_found(self):
        with patch.object(intel_verify, "_https_get",
                          return_value=(404, {"code": 5})):
            res = _fetch_osv(FAKE_ID)
        self.assertEqual(res["status"], "not-found")
        self.assertEqual(res["evidence"]["http_status"], 404)

    def test_transport_error_is_error_never_not_found(self):
        with patch.object(intel_verify, "_https_get",
                          side_effect=OSError("network down")):
            res = _fetch_osv(REAL_ID)
        self.assertEqual(res["status"], "error")
        self.assertIn("network down", res["evidence"]["error"])

    def test_guard_rejects_unapproved_hosts_and_paths(self):
        for host, path in (("evil.example.com", "/v1/vulns/" + REAL_ID),
                           ("api.osv.dev", "/admin/delete"),
                           ("api.osv.dev", "/v1/vulns/../etc/passwd")):
            with self.assertRaises(OSError, msg=f"{host}{path}"):
                intel_verify._https_get(host, path)


class GithubFetchTests(_CleanEnv):
    def test_ghsa_present(self):
        with patch.object(intel_verify, "_https_get",
                          return_value=(200, GH_RECORD)):
            res = _fetch_github(REAL_ID)
        self.assertEqual(res["status"], "present")
        self.assertEqual(res["evidence"]["ghsa_id"], REAL_ID)
        self.assertEqual(res["evidence"]["source_url"],
                         f"https://github.com/advisories/{REAL_ID}")

    def test_ghsa_404_is_named_not_found(self):
        with patch.object(intel_verify, "_https_get",
                          return_value=(404, None)):
            res = _fetch_github(FAKE_ID)
        self.assertEqual(res["status"], "not-found")
        self.assertEqual(res["evidence"]["http_status"], 404)

    def test_cve_lookup_present_and_empty(self):
        with patch.object(intel_verify, "_https_get",
                          return_value=(200, [GH_RECORD])):
            self.assertEqual(_fetch_github(REAL_CVE)["status"], "present")
        with patch.object(intel_verify, "_https_get",
                          return_value=(200, [])):
            self.assertEqual(_fetch_github(REAL_CVE)["status"], "not-found")

    def test_osv_only_namespaces_are_not_applicable_never_not_found(self):
        res = _fetch_github("PYSEC-2023-74")
        self.assertEqual(res["status"], "not-applicable")
        self.assertIn("does not index", res["evidence"]["reason"])

    def test_rate_limit_is_error(self):
        with patch.object(intel_verify, "_https_get",
                          return_value=(403, None)):
            res = _fetch_github(REAL_ID)
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["evidence"]["http_status"], 403)


class VerdictMatrixTests(_CleanEnv):
    def _row(self, osv_status, gh_status):
        return {
            "osv": {"status": osv_status, "evidence": {}},
            "github": {"status": gh_status, "evidence": {}},
        }

    def test_both_present_is_verified(self):
        row = self._row("present", "present")
        self.assertEqual(_decide_verdict(row["osv"], row["github"]),
                         "verified-present")

    def test_one_source_only_is_a_named_coverage_gap(self):
        row = self._row("present", "not-found")
        self.assertEqual(_decide_verdict(row["osv"], row["github"]),
                         "coverage-gap")

    def test_both_404_is_the_measured_founding_case(self):
        row = self._row("not-found", "not-found")
        self.assertEqual(_decide_verdict(row["osv"], row["github"]),
                         "not-found-anywhere")

    def test_error_is_unknown_never_a_guess(self):
        for osv_status, gh_status in (("error", "present"),
                                      ("present", "error"),
                                      ("error", "not-found")):
            self.assertEqual(
                _decide_verdict(self._row(osv_status, gh_status)["osv"],
                                self._row(osv_status, gh_status)["github"]),
                "unknown", (osv_status, gh_status))

    def test_github_not_applicable_leaves_osv_deciding(self):
        self.assertEqual(
            _decide_verdict({"status": "present", "evidence": {}},
                            {"status": "not-applicable", "evidence": {}}),
            "verified-present")
        self.assertEqual(
            _decide_verdict({"status": "not-found", "evidence": {}},
                            {"status": "not-applicable", "evidence": {}}),
            "not-found-anywhere")


class CacheTests(_CleanEnv):
    def test_offline_without_cache_is_unknown(self):
        row = verify_advisory(REAL_ID, offline=True)
        self.assertEqual(row["verdict"], "unknown")

    def test_offline_with_cache_serves_dated_entry(self):
        # prime the cache via a live-shaped (mocked) verification
        with patch.object(intel_verify, "_https_get",
                          side_effect=[
                              (200, OSV_RECORD),   # osv
                              (200, GH_RECORD),    # github
                          ]):
            first = verify_advisory(REAL_ID)
        self.assertEqual(first["verdict"], "verified-present")
        self.assertFalse(first["cache_served"])
        # offline now: the dated cache answers, no verdict guessing
        second = verify_advisory(REAL_ID, offline=True)
        self.assertEqual(second["verdict"], "verified-present")
        self.assertTrue(second["cache_served"])

    def test_corrupt_cache_is_ignored(self):
        cache_dir = Path(".mizan")
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "intel-cache.json").write_text("{corrupt",
                                                    encoding="utf-8")
        self.assertIsNone(intel_verify._cache_load())

    def test_ttl_expiry_forces_refetch(self):
        with patch.object(intel_verify, "_https_get",
                          side_effect=[(200, OSV_RECORD), (200, GH_RECORD)]):
            verify_advisory(REAL_ID)
        # expire the entry artificially
        cache = intel_verify._cache_load()
        entry_key = intel_verify._cache_key(REAL_ID)
        cache["entries"][entry_key]["fetched_at"] -= 10 ** 9
        intel_verify._cache_save(cache)
        with patch.object(intel_verify, "_https_get",
                          side_effect=[(404, None), (404, None)]) as getter:
            refreshed = verify_advisory(REAL_ID, use_cache=True)
        self.assertEqual(refreshed["verdict"], "not-found-anywhere")
        self.assertEqual(getter.call_count, 2)  # refetched both sources


class _Stub:
    """Minimal stdout replacement capturing what the CLI prints."""

    def __init__(self):
        self.value = ""

    def write(self, text):
        self.value += text

    def flush(self):
        pass


class CliContractTests(_CleanEnv):
    def test_empty_input_is_a_refusal_never_a_pass(self):
        with patch("sys.stdout", new_callable=lambda: _Stub()) as fake:
            code = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("never a pass", fake.value)

    def test_invalid_inline_ids_are_a_named_refusal(self):
        with patch("sys.stdout", new_callable=lambda: _Stub()) as fake:
            code = run_cli(["not-an-id", REAL_ID])
        self.assertEqual(code, 2)
        self.assertIn("invalid advisory ids", fake.value)
        self.assertIn("not-an-id", fake.value)

    def test_missing_file_is_a_refusal(self):
        with patch("sys.stdout", new_callable=lambda: _Stub()):
            code = run_cli([REAL_ID], from_file="/nonexistent/refs.md")
        self.assertEqual(code, 2)

    def test_extraction_mode_end_to_end(self):
        # the corpus-intake scenario: a card quoting the REAL id (live
        # present per today's measurement) and the FAKE id (measured
        # 404-both) — the gate names the contamination, exit 1.
        with tempfile.TemporaryDirectory() as temp:
            card = Path(temp) / "card.md"
            card.write_text(
                f"FastAPI {FAKE_ID} DoS; compare {REAL_ID} and "
                f"{REAL_CVE}.\n", encoding="utf-8")
            with patch.object(
                    intel_verify, "_https_get") as getter, \
                    patch("sys.stdout", new_callable=lambda: _Stub()) as fake:
                def side_effect(host, path):
                    if host == "api.github.com" and path.endswith(FAKE_ID):
                        return 404, None
                    if host == "api.osv.dev" and path.endswith(FAKE_ID):
                        return 404, {"code": 5}
                    if host == "api.osv.dev" and path.endswith(REAL_ID):
                        return 200, OSV_RECORD
                    if host == "api.github.com" and path.endswith(REAL_ID):
                        return 200, GH_RECORD
                    if host == "api.osv.dev" and \
                            path.startswith("/v1/vulns/CVE-"):
                        return 200, OSV_RECORD
                    if host == "api.github.com" and \
                            path.startswith("/advisories?cve_id="):
                        return 200, [GH_RECORD]
                    raise AssertionError(f"unexpected {host}{path}")
                getter.side_effect = side_effect
                code = run_cli([], from_file=str(card))
        self.assertEqual(code, 1)
        report = json.loads(fake.value)
        by_id = {r["advisory_id"]: r["verdict"] for r in report["results"]}
        self.assertEqual(by_id[FAKE_ID], "not-found-anywhere")
        self.assertEqual(by_id[REAL_ID], "verified-present")
        self.assertEqual(by_id[REAL_CVE], "verified-present")
        self.assertEqual(report["input"]["extracted_from_text"], True)
        self.assertEqual(report["summary"]["not_found_anywhere"], 1)

    def test_unknown_forces_exit_2_even_with_clean_ids(self):
        with patch.object(intel_verify, "_https_get",
                          side_effect=OSError("network down")):
            code = run_cli([REAL_ID])
        self.assertEqual(code, 2)

    def test_all_present_exits_zero(self):
        with patch.object(intel_verify, "_https_get",
                          side_effect=[(200, OSV_RECORD), (200, GH_RECORD)]):
            code = run_cli([REAL_ID])
        self.assertEqual(code, 0)


class SchemaDriftTests(_CleanEnv):
    """F-07/7.2-methodology drift guard: the published schema and the
    produced report must agree in BOTH directions."""

    def _produced_report(self):
        rows = verify_intel_ids([REAL_ID], offline=True)  # unknown row
        return build_report([REAL_ID], rows)

    def test_required_fields_agree_exactly(self):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        report = self._produced_report()
        self.assertEqual(set(schema["required"]), set(report.keys()))
        row_required = set(
            schema["properties"]["results"]["items"]["required"])
        self.assertEqual(row_required, set(report["results"][0].keys()))

    def test_verdict_enum_matches_the_produced_object(self):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        report = self._produced_report()
        props = schema["properties"]
        self.assertEqual(props["schema"]["const"],
                         report["schema"])
        self.assertEqual(props["engine"]["const"], report["engine"])
        self.assertEqual(props["mode"]["const"], report["mode"])
        self.assertEqual(props["execution_performed"]["const"],
                         report["execution_performed"])
        verdict_enum = set(
            props["results"]["items"]["properties"]["verdict"]["enum"])
        source_enum = set(
            schema["definitions"]["sourceResult"]["properties"]["status"]
            ["enum"])
        self.assertIn(report["results"][0]["verdict"], verdict_enum)
        for source in ("osv", "github"):
            self.assertIn(report["results"][0][source]["status"],
                          source_enum)
        summary_props = set(props["summary"]["properties"].keys())
        self.assertEqual(summary_props, set(report["summary"].keys()))


if __name__ == "__main__":
    unittest.main()
