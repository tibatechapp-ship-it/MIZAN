"""Wave 7-A acceptance tests (roadmap items 7.1/7.2/7.3/7.6): honest
dependency intelligence.

Every acceptance here was preceded by a LIVE reproduction (2026-11-29):

* the OSV querybatch parser read a non-existent ``vuln_ids`` key — the
  real protocol returns minimal records under ``vulns`` — so
  requests@2.3.0 returned ZERO findings live while the raw OSV API
  returns 12 (REPRODUCED -> REFUTED by BatchProtocolTests);
* OSV answers a versionless query with the UNION of every affected
  version (16 vulns for requests@"" vs 12 for the real pin) — the
  exact-version-only query rule and the ``unresolved-version`` guard
  refute it (VersionlessGuardTests);
* pyproject range specifiers were resolved from the SCANNER's own
  installed environment, reporting the scanner's dependency versions as
  the target repository's (REPRODUCED -> REFUTED by
  ProvenanceTests.test_pyproject_range_is_not_resolved_from_scanner_env).
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mizan import dependency_scanner as ds  # noqa: E402
from mizan import vulnerabilities  # noqa: E402
from mizan.dependency_scanner import (  # noqa: E402
    collect_dependency_inventory,
    parse_go_sum_candidates,
    parse_lockfile,
    parse_manifest,
    scan_dependencies,
)
from mizan.detector import _read_pyproject_dependencies  # noqa: E402
from mizan.gate import apply_gate  # noqa: E402
from mizan.vulnerabilities import (  # noqa: E402
    build_advisory,
    check_vulnerabilities_batch,
    extract_fixed_versions,
    fetch_kev_catalog,
    kev_lookup,
)


ADVISORY_SCHEMA_PATH = (
    Path(__file__).resolve().parents[1]
    / "docs" / "schemas" / "dependency-advisory.v1.json"
)

OSV_RECORD = {
    "id": "GHSA-j8r2-6x86-q33q",
    "summary": "Proxy-Authorization header leak on redirect",
    "modified": "2026-09-10T03:50:01.756149Z",
    "aliases": ["CVE-2023-32681", "PYSEC-2023-74"],
    "database_specific": {"severity": "HIGH"},
    "affected": [{
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "ranges": [{
            "type": "ECOSYSTEM",
            "events": [
                {"introduced": "2.3.0"},
                {"fixed": "2.31.0"},
            ],
        }],
    }],
}


class _CleanEnv(unittest.TestCase):
    """Strip MIZAN_* knobs and run in a throwaway cwd for determinism."""

    def setUp(self):
        self._old_cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)
        self._old_env = dict(os.environ)
        for key in list(os.environ):
            if key.startswith("MIZAN_"):
                del os.environ[key]

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._old_env)
        os.chdir(self._old_cwd)
        self._tmp.cleanup()


def _real_protocol_conn(batch_results, detail_by_name):
    """HTTPSConnection factory speaking the REAL OSV protocol."""
    calls = []

    class Resp:
        status = 200

        def __init__(self, payload):
            self._payload = payload

        def read(self, amount=None):
            raw = json.dumps(self._payload).encode()
            return raw if amount is None else raw[:amount]

    class Conn:
        def __init__(self, host, timeout=None, context=None):
            if host != "api.osv.dev":
                raise AssertionError(f"unexpected HTTPS host: {host}")
            self.path = None
            self.payload = None

        def request(self, method, path, body=None, headers=None):
            self.path = path
            self.payload = json.loads(body.decode())
            calls.append(path)

        def getresponse(self):
            if self.path.endswith("querybatch"):
                return Resp({"results": batch_results})
            name = self.payload["package"]["name"]
            return Resp({"vulns": detail_by_name.get(name, [])})

        def close(self):
            pass

    return Conn, calls


class BatchProtocolTests(_CleanEnv):
    """REPRODUCED -> REFUTED: the querybatch protocol bug."""

    def test_real_protocol_batch_yields_findings(self):
        # REPRODUCED live: api.osv.dev/v1/querybatch returns minimal
        # records under "vulns"; the old parser read "vuln_ids" and
        # collapsed requests@2.3.0 to zero findings (12 measured on the
        # raw API). Under the real protocol the finding now flows.
        batch = [{"vulns": [{"id": OSV_RECORD["id"],
                             "modified": OSV_RECORD["modified"]}]}]
        conn, calls = _real_protocol_conn(
            batch, {"requests": [OSV_RECORD]})
        with patch("mizan.vulnerabilities.http.client.HTTPSConnection",
                   side_effect=conn):
            results = check_vulnerabilities_batch(
                [{"name": "requests", "version": "2.3.0",
                  "ecosystem": "PyPI"}], use_cache=False)
        self.assertEqual(results[0]["source"], "batch+detail")
        self.assertEqual(results[0]["vuln_ids"], [OSV_RECORD["id"]])
        self.assertEqual(results[0]["vulns"], [OSV_RECORD])

    def test_empty_batch_still_reports_clean_batch_source(self):
        conn, calls = _real_protocol_conn([{"vulns": []}], {})
        with patch("mizan.vulnerabilities.http.client.HTTPSConnection",
                   side_effect=conn):
            results = check_vulnerabilities_batch(
                [{"name": "clean", "version": "1.0.0",
                  "ecosystem": "PyPI"}], use_cache=False)
        self.assertEqual(results[0]["source"], "batch")
        self.assertEqual(results[0]["vulns"], [])


class VersionlessGuardTests(_CleanEnv):
    """REPRODUCED -> REFUTED: OSV unions EVERY affected version when the
    query carries an empty/missing version (16 vs 12 measured live)."""

    def test_versionless_packages_never_reach_the_network(self):
        conn, calls = _real_protocol_conn([], {})
        with patch("mizan.vulnerabilities.http.client.HTTPSConnection",
                   side_effect=conn):
            results = check_vulnerabilities_batch([
                {"name": "requests", "ecosystem": "PyPI"},
                {"name": "requests", "version": "", "ecosystem": "PyPI"},
            ], use_cache=False)
        self.assertEqual(calls, [])  # zero network round-trips
        for result in results:
            self.assertEqual(result["source"], "unresolved-version")
            self.assertEqual(result["vulns"], [])

    def test_versionless_results_are_never_cached(self):
        conn, calls = _real_protocol_conn([], {})
        with patch("mizan.vulnerabilities.http.client.HTTPSConnection",
                   side_effect=conn):
            results = check_vulnerabilities_batch(
                [{"name": "requests", "ecosystem": "PyPI"}], use_cache=True)
        self.assertEqual(results[0]["source"], "unresolved-version")
        cache_path = Path(".mizan/osv-cache.json")
        self.assertFalse(cache_path.exists())  # nothing cached as clean


class ProvenanceTests(_CleanEnv):
    """Item 7.1: every dependency record carries honest version provenance."""

    def _parse(self, filename, content):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / filename
            path.write_text(content, encoding="utf-8")
            return parse_manifest(path)

    def test_requirements_pin_vs_range(self):
        records = self._parse(
            "requirements.txt", "requests==2.25.0\nflask>=2.0\n")
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["requests"]["version"], "2.25.0")
        self.assertEqual(by_name["requests"]["version_source"], "manifest-pin")
        self.assertIsNone(by_name["flask"]["version"])
        self.assertEqual(by_name["flask"]["version_source"],
                         "manifest-range-unresolved")

    def test_pyproject_pep621_pin_vs_range(self):
        records = self._parse(
            "pyproject.toml",
            '[project]\ndependencies = ["flask==2.0.0", "uvicorn>=0.1"]\n')
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["flask"]["version_source"], "manifest-pin")
        self.assertEqual(by_name["flask"]["version"], "2.0.0")
        self.assertIsNone(by_name["uvicorn"]["version"])

    def test_pyproject_poetry_caret_is_unresolved_bare_number_is_pin(self):
        records = self._parse(
            "pyproject.toml",
            '[tool.poetry.dependencies]\n'
            'python = "^3.11"\n'
            'requests = "^2.0"\n'
            'attrs = "23.1.0"\n'
            'itsdangerous = ">=2.0"\n')
        by_name = {r["name"]: r for r in records}
        self.assertIsNone(by_name["requests"]["version"])
        self.assertEqual(by_name["attrs"]["version"], "23.1.0")
        self.assertEqual(by_name["attrs"]["version_source"], "manifest-pin")
        self.assertIsNone(by_name["itsdangerous"]["version"])

    def test_package_json_semver_rules(self):
        records = self._parse("package.json", json.dumps({
            "dependencies": {
                "exact": "1.2.3",
                "caret": "^1.2.3",
                "tilde": "~1.2.3",
                "star": "*",
                "xrange": "1.2.x",
            },
        }))
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["exact"]["version_source"], "manifest-pin")
        for name in ("caret", "tilde", "star", "xrange"):
            self.assertIsNone(by_name[name]["version"], name)
            self.assertEqual(by_name[name]["version_source"],
                             "manifest-range-unresolved")

    def test_cargo_bare_version_is_caret_semantics_not_exact(self):
        # Cargo.toml: bare "1.2.3" means ">=1.2.3, <2.0.0" — claiming it
        # as exact would be a lie; only "=1.2.3" pins.
        records = self._parse(
            "Cargo.toml",
            '[dependencies]\nserde = "1.2.3"\nrand = "=0.8.4"\n')
        by_name = {r["name"]: r for r in records}
        self.assertIsNone(by_name["serde"]["version"])
        self.assertEqual(by_name["rand"]["version"], "0.8.4")
        self.assertEqual(by_name["rand"]["version_source"], "manifest-pin")

    def test_go_mod_require_is_manifest_pin_never_lockfile(self):
        records = self._parse(
            "go.mod",
            "module x\n\nrequire github.com/pkg/errors v0.9.1\n")
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["github.com/pkg/errors"]["version"], "0.9.1")
        self.assertEqual(by_name["github.com/pkg/errors"]["version_source"],
                         "manifest-pin")

    def test_pipfile_star_unresolved_double_equals_pin(self):
        records = self._parse(
            "Pipfile", '[packages]\nrequests = "*"\n[dev-packages]\n')
        by_name = {r["name"]: r for r in records}
        self.assertIsNone(by_name["requests"]["version"])

    def test_composer_exact_vs_range(self):
        records = self._parse("composer.json", json.dumps({
            "require": {"monolog/monolog": "3.0.0",
                        "phpunit/phpunit": "^10.0"},
        }))
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["monolog/monolog"]["version_source"],
                         "manifest-pin")
        self.assertIsNone(by_name["phpunit/phpunit"]["version"])

    def test_pyproject_range_is_not_resolved_from_scanner_env(self):
        # REPRODUCED live: the old code resolved "PyYAML>=6.0.4" from the
        # SCANNER's installed environment and reported that version as
        # the target repository's. Now: opt-in only, and labeled.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pyproject.toml"
            path.write_text(
                '[project]\ndependencies = ["PyYAML>=6.0.4"]\n',
                encoding="utf-8")
            records = list(_read_pyproject_dependencies(path))
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["version"])
        self.assertEqual(records[0]["version_source"],
                         "manifest-range-unresolved")

    def test_pyproject_range_resolves_only_with_explicit_opt_in(self):
        import yaml  # the scanner's own environment has PyYAML installed
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pyproject.toml"
            path.write_text(
                '[project]\ndependencies = ["PyYAML>=6.0.4"]\n',
                encoding="utf-8")
            with patch.dict(os.environ, {"MIZAN_RESOLVE_FROM_ENV": "1"}):
                records = list(_read_pyproject_dependencies(path))
        self.assertEqual(records[0]["version"], yaml.__version__)
        self.assertEqual(records[0]["version_source"],
                         "manifest-range-resolved")


class LockfileTests(_CleanEnv):
    """Item 7.1: true lock files are the strongest provenance."""

    def test_cargo_lock_is_lockfile_provenance(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Cargo.lock"
            path.write_text(
                '[[package]]\nname = "serde"\nversion = "1.0.190"\n',
                encoding="utf-8")
            records = parse_lockfile(path)
        self.assertEqual(records, [{
            "name": "serde", "version": "1.0.190",
            "version_source": "lockfile", "source": "Cargo.lock",
            "ecosystem": "crates.io", "scope": "lockfile",
        }])

    def test_package_lock_v3_with_dev_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "package-lock.json"
            path.write_text(json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/lodash": {"version": "4.17.21"},
                    "node_modules/jest": {"version": "29.0.0", "dev": True},
                },
            }), encoding="utf-8")
            records = parse_lockfile(path)
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["lodash"]["version_source"], "lockfile")
        self.assertEqual(by_name["lodash"]["scope"], "runtime")
        self.assertEqual(by_name["jest"]["scope"], "dev")

    def test_poetry_lock_scope_is_honestly_unscoped(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "poetry.lock"
            path.write_text(
                '[[package]]\nname = "requests"\nversion = "2.31.0"\n',
                encoding="utf-8")
            records = parse_lockfile(path)
        self.assertEqual(records[0]["version_source"], "lockfile")
        self.assertEqual(records[0]["scope"], "lockfile")

    def test_pipfile_lock_develop_section_is_dev_scoped(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Pipfile.lock"
            path.write_text(json.dumps({
                "default": {"requests": {"version": "==2.31.0"}},
                "develop": {"pytest": {"version": "==8.0.0"}},
            }), encoding="utf-8")
            records = parse_lockfile(path)
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["requests"]["scope"], "runtime")
        self.assertEqual(by_name["pytest"]["scope"], "dev")
        for record in records:
            self.assertEqual(record["version_source"], "lockfile")

    def test_uv_lock_source_aware_records(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "uv.lock"
            path.write_text(
                'version = 1\n\n'
                '[[package]]\nname = "fastapi"\nversion = "0.115.6"\n'
                'source = { registry = "https://pypi.org/simple" }\n\n'
                '[[package]]\nname = "demo"\nversion = "1.0.0"\n'
                'source = { editable = "." }\n\n'
                '[[package]]\nname = "local-member"\nversion = "0.1.0"\n'
                'source = { virtual = "members/local" }\n',
                encoding="utf-8")
            records = parse_lockfile(path)
        # registry truth stays the strongest provenance; the workspace
        # root and members stay VISIBLE but are never misrepresented as
        # PyPI releases (documented source-aware contract).
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["fastapi"]["version_source"], "lockfile")
        self.assertEqual(by_name["fastapi"]["scope"], "lockfile")
        self.assertIsNone(by_name["demo"]["version"])
        self.assertEqual(by_name["demo"]["version_source"],
                         "lockfile-non-registry-source")
        self.assertEqual(by_name["demo"]["source_kind"], "editable")
        self.assertEqual(by_name["local-member"]["source_kind"], "virtual")

    def test_go_sum_is_candidates_inventory_not_lock(self):
        # go.sum does NOT encode which version the build selects —
        # reading it as a lock would be a lie. Candidates only.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "go.sum"
            path.write_text(
                "github.com/pkg/errors v0.9.1 h1:abc=\n"
                "github.com/pkg/errors v0.9.1/go.mod h1:def=\n"
                "golang.org/x/text v0.3.7 h1:ghi=\n"
                "golang.org/x/text v0.14.0 h1:jkl=\n",
                encoding="utf-8")
            candidates = parse_go_sum_candidates(path)
        by_module = {c["name"]: c for c in candidates}
        self.assertEqual(
            by_module["github.com/pkg/errors"]["versions"], ["v0.9.1"])
        self.assertEqual(
            by_module["golang.org/x/text"]["versions"],
            ["v0.14.0", "v0.3.7"])
        self.assertIn("go.sum does not encode", by_module["golang.org/x/text"]["note"])

    def test_scan_dependencies_records_go_sum_but_never_queries_it(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "go.sum").write_text(
                "github.com/pkg/errors v0.9.1 h1:abc=\n", encoding="utf-8")
            with patch.object(ds, "check_vulnerabilities_batch") as fake_batch, \
                    patch.object(ds, "fetch_kev_catalog", lambda **kw: None):
                result = scan_dependencies(root)
        fake_batch.assert_called_once_with([], use_cache=False)
        self.assertEqual(result["go_sum_candidates"], [{
            "name": "github.com/pkg/errors",
            "versions": ["v0.9.1"],
            "source": "go.sum",
            "note": result["go_sum_candidates"][0]["note"],
        }])
        self.assertEqual(result["go_sum_candidate_files"], ["go.sum"])
        self.assertEqual(result["dependencies"], [])


class UvLockLinkageTests(_CleanEnv):
    """Manifest ranges resolve-by-lockfile ONLY on the lock's own
    requires-dist evidence (same normalized name + same normalized
    specifier + an exact registry-locked version). A stale lock can
    never certify a range it was not built from. The workspace root
    package is reclassified — recorded, never unresolved."""

    _LOCK = (
        'version = 1\n\n'
        '[[package]]\nname = "demo"\nversion = "1.0.0"\n'
        'source = { editable = "." }\n\n'
        '[package.metadata]\nrequires-dist = [\n'
        '    { name = "FastAPI", specifier = ">=0.115" },\n'
        '    { name = "flask", specifier = ">=2.0" },\n'
        ']\n\n'
        '[[package]]\nname = "fastapi"\nversion = "0.115.6"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
        '[[package]]\nname = "flask"\nversion = "2.0.3"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )

    def _scan_dir(self, temp, pyproject_deps):
        (Path(temp) / "pyproject.toml").write_text(
            '[project]\nname = "demo"\n'
            'dependencies = [' + pyproject_deps + ']\n',
            encoding="utf-8")
        (Path(temp) / "uv.lock").write_text(self._LOCK, encoding="utf-8")
        return collect_dependency_inventory(temp)

    def test_matching_constraint_resolves_by_lockfile(self):
        with tempfile.TemporaryDirectory() as temp:
            inventory = self._scan_dir(temp, '"fastapi>=0.115"')
        records = [r for r in inventory["dependencies"]
                   if r["name"] == "fastapi"]
        sources = {r["version_source"]: r["version"] for r in records}
        # the lock record keeps the strongest provenance verbatim
        self.assertEqual(sources.get("lockfile"), "0.115.6")
        # the manifest range is upgraded ONLY with the lock's own
        # requires-dist evidence (name normalized FastAPI == fastapi)
        self.assertEqual(
            sources.get("manifest-range-resolved-by-lockfile"), "0.115.6")
        self.assertEqual(inventory["lockfiles"], ["uv.lock"])

    def test_workspace_root_is_reclassified_not_unresolved(self):
        with tempfile.TemporaryDirectory() as temp:
            inventory = self._scan_dir(temp, '"fastapi>=0.115"')
        unresolved = [r for r in inventory["dependencies"]
                      if not r.get("version")]
        self.assertEqual(unresolved, [])
        self.assertEqual(len(inventory["workspace_root_package"]), 1)
        root_record = inventory["workspace_root_package"][0]
        self.assertEqual(root_record["name"], "demo")
        self.assertEqual(root_record["source_kind"], "editable")
        self.assertIn("project itself", root_record["note"])

    def test_stale_lock_constraint_stays_unresolved(self):
        # the lock's requires-dist declares flask>=2.0 while the manifest
        # moved on to >=3.0 without a re-lock — the lock was not built
        # from this range, so it must NOT certify it.
        with tempfile.TemporaryDirectory() as temp:
            inventory = self._scan_dir(temp, '"flask>=3.0"')
        flask = [r for r in inventory["dependencies"]
                 if r["name"] == "flask"
                 and r["version_source"] != "lockfile"]
        self.assertEqual(len(flask), 1)
        self.assertIsNone(flask[0]["version"])
        self.assertEqual(flask[0]["version_source"],
                         "manifest-range-unresolved")

    def test_unmatched_package_stays_unresolved(self):
        with tempfile.TemporaryDirectory() as temp:
            inventory = self._scan_dir(temp, '"flask>=2.0", "cheroot>=8"')
        cheroot = [r for r in inventory["dependencies"]
                   if r["name"] == "cheroot"]
        self.assertEqual(cheroot[0]["version_source"],
                         "manifest-range-unresolved")
        self.assertIsNone(cheroot[0]["version"])

    def test_scan_dependencies_counts_lock_backed_resolution(self):
        # the gate consumer: with a fresh lock, every declared manifest
        # dependency carries an exact version and the root is out of the
        # unresolved set — no deps-unresolved incompleteness source.
        with tempfile.TemporaryDirectory() as temp:
            self._scan_dir(temp, '"fastapi>=0.115"')
            with patch.dict(os.environ, {"MIZAN_DISABLE_OSV": "1"}):
                result = scan_dependencies(temp)
        self.assertEqual(result["lockfiles_scanned"], 1)
        self.assertEqual(result["unresolved_count"], 0)
        # Merged dedup contract (2026-12-02): the manifest record and the
        # lock record describe the same concrete package (fastapi@0.115.6)
        # — queried once. checked counts unique (ecosystem, name, version)
        # packages: fastapi + flask. The gate completeness signal stays
        # unresolved_count == 0, not a record-count equality.
        self.assertEqual(result["dependencies_checked"], 2)
        self.assertEqual(len(result["workspace_root_package"]), 1)


class ScanDependenciesGateTests(_CleanEnv):
    """Item 7.3: an unchecked set can never certify a clean pass."""

    def _write(self, root, name, content):
        (root / name).write_text(content, encoding="utf-8")

    def test_range_only_repo_names_unresolved_and_never_queries(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write(root, "requirements.txt", "flask>=2.0\nuvicorn>=0.1\n")
            with patch.object(ds, "check_vulnerabilities_batch") as fake_batch, \
                    patch.object(ds, "fetch_kev_catalog", lambda **kw: None):
                result = scan_dependencies(root)
        fake_batch.assert_called_once_with([], use_cache=False)
        self.assertEqual(result["dependencies_checked"], 0)
        self.assertEqual(result["unresolved_count"], 2)
        names = {d["name"] for d in result["unresolved_dependencies"]}
        self.assertEqual(names, {"flask", "uvicorn"})
        self.assertEqual(result["osv_errors"], [])
        self.assertEqual(result["osv_unchecked"], [])

    def test_pinned_repo_offline_is_named_unchecked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write(root, "requirements.txt", "requests==2.3.0\n")
            with patch.dict(os.environ, {"MIZAN_OFFLINE": "1"}), \
                    patch.object(ds, "fetch_kev_catalog", lambda **kw: None):
                result = scan_dependencies(root)
        # Offline: the pinned dep could NOT be verified — it is named in
        # osv_unchecked (never a silent clean), the gate's "osv-offline"
        # reason.
        self.assertEqual(result['unresolved_dependencies'], [])
        self.assertEqual(result['dependencies_checked'], 1)
        self.assertEqual(
            [d['name'] for d in result['osv_unchecked']], ['requests'])

    def test_gate_reasons_force_incomplete(self):
        for reason in ("deps-unresolved", "go-sum-candidates"):
            gate = apply_gate([], blocking=("critical", "high"),
                              incomplete_sources=[reason])
            self.assertEqual(gate["decision"], "incomplete", reason)
            self.assertIn(reason, gate["incomplete_sources"])

    def test_full_result_keys_present(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._write(root, "requirements.txt", "requests==2.3.0\n")
            with patch.object(ds, "check_vulnerabilities_batch") as fake_batch, \
                    patch.object(ds, "fetch_kev_catalog", lambda **kw: None):
                fake_batch.return_value = []
                result = scan_dependencies(root)
        for key in ("lockfiles_scanned", "unresolved_dependencies",
                    "go_sum_candidates", "dependencies_checked",
                    "kev_feed_checked"):
            self.assertIn(key, result)


class AdvisoryTests(_CleanEnv):
    """Items 7.2/7.6: no score without a recorded source."""

    dep_lockfile = {"name": "requests", "version": "2.3.0",
                    "ecosystem": "PyPI", "version_source": "lockfile"}
    dep_pin = {"name": "requests", "version": "2.3.0",
               "ecosystem": "PyPI", "version_source": "manifest-pin"}

    KEV_CATALOG = {
        "CVE-2023-32681": {
            "date_added": "2023-08-30",
            "due_date": "2023-09-20",
            "known_ransomware_use": False,
            "vendor_project": "Python",
            "product": "requests",
        },
    }

    def test_fixed_versions_extracted_from_osv_record(self):
        self.assertEqual(extract_fixed_versions(OSV_RECORD), ["2.31.0"])
        self.assertEqual(extract_fixed_versions({}), [])

    def test_advisory_known_kev_with_recorded_evidence(self):
        advisory = build_advisory(OSV_RECORD, self.dep_lockfile,
                                  kev_catalog=self.KEV_CATALOG)
        self.assertEqual(advisory["kev_status"], "known")
        self.assertEqual(advisory["kev_evidence"]["cve"], "CVE-2023-32681")
        self.assertEqual(advisory["kev_evidence"]["date_added"], "2023-08-30")
        self.assertEqual(advisory["kev_evidence"]["feed"], "CISA KEV")

    def test_advisory_not_listed_requires_a_consulted_catalog(self):
        advisory = build_advisory(OSV_RECORD, self.dep_lockfile,
                                  kev_catalog={})
        self.assertEqual(advisory["kev_status"], "not-listed")
        self.assertEqual(advisory["kev_evidence"]["cves_checked"],
                         ["CVE-2023-32681"])

    def test_advisory_unknown_when_catalog_unavailable(self):
        advisory = build_advisory(OSV_RECORD, self.dep_pin,
                                  kev_catalog=None)
        self.assertEqual(advisory["kev_status"], "unknown")
        self.assertIn("unavailable", advisory["kev_evidence"]["reason"])

    def test_advisory_none_catalog_never_touches_the_network(self):
        # CI regression (2026-11-29): kev_catalog=None used to fall into
        # the lazy path and re-fetch the real feed — on a networked CI
        # runner that answered "not-listed" and failed the unknown
        # contract. The sentinel makes explicit None a recorded
        # scan-level unavailability: deterministic, zero network.
        def _forbidden(*args, **kwargs):
            raise AssertionError("lazy re-fetch must not happen for an "
                                 "explicitly-None kev_catalog")
        with patch("mizan.vulnerabilities.kev_lookup", _forbidden):
            advisory = build_advisory(OSV_RECORD, self.dep_pin,
                                      kev_catalog=None)
        self.assertEqual(advisory["kev_status"], "unknown")
        self.assertIn("unavailable", advisory["kev_evidence"]["reason"])

    def test_advisory_omitted_argument_is_the_lazy_path(self):
        # The sentinel keeps the original default alive: OMITTING the
        # argument is the documented lazy fetch, distinct from None.
        with patch("mizan.vulnerabilities.kev_lookup",
                   return_value={"status": "unknown",
                                 "evidence": {"reason": "stubbed"}}) as lazy:
            advisory = build_advisory(OSV_RECORD, self.dep_pin)
        lazy.assert_called_once_with(["CVE-2023-32681"], offline=None)
        self.assertEqual(advisory["kev_status"], "unknown")

    def test_advisory_unknown_without_cve_alias(self):
        record = {"id": "GHSA-x", "aliases": ["GHSA-y"]}
        advisory = build_advisory(record, self.dep_pin, kev_catalog=None)
        self.assertEqual(advisory["kev_status"], "unknown")
        self.assertEqual(advisory["kev_evidence"]["reason"],
                         "no CVE alias on the advisory")

    def test_confidence_follows_version_provenance(self):
        self.assertEqual(
            build_advisory(OSV_RECORD, self.dep_lockfile,
                           kev_catalog=self.KEV_CATALOG)["confidence"],
            "high")
        self.assertEqual(
            build_advisory(OSV_RECORD, self.dep_pin,
                           kev_catalog=self.KEV_CATALOG)["confidence"],
            "medium")

    def test_advisory_source_and_timestamp_recorded(self):
        advisory = build_advisory(OSV_RECORD, self.dep_pin,
                                  kev_catalog=self.KEV_CATALOG)
        self.assertEqual(advisory["advisory_source"], "OSV")
        self.assertEqual(advisory["advisory_url"],
                         "https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q")
        self.assertEqual(advisory["intel_updated_at"],
                         "2026-09-10T03:50:01.756149Z")
        self.assertEqual(advisory["severity_source"],
                         "OSV database_specific.severity")
        self.assertEqual(advisory["fixed_versions"], ["2.31.0"])

    def test_scan_dependency_findings_carry_the_advisory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests==2.3.0\n", encoding="utf-8")
            with patch.object(
                    ds, "check_vulnerabilities_batch") as fake_batch, \
                    patch.object(ds, "fetch_kev_catalog") as fake_kev:
                fake_batch.return_value = [{
                    "name": "requests", "version": "2.3.0",
                    "ecosystem": "PyPI", "source": "requirements.txt",
                    "scope": "runtime", "version_source": "manifest-pin",
                    "vulns": [OSV_RECORD],
                }]
                fake_kev.return_value = self.KEV_CATALOG
                result = scan_dependencies(root)
        finding = result["findings"][0]
        self.assertEqual(finding["advisory"]["schema"],
                         "dependency-advisory.v1")
        self.assertEqual(finding["advisory"]["kev_status"], "known")
        self.assertEqual(finding["advisory"]["confidence"], "medium")
        self.assertEqual(result["kev_feed_checked"], True)

    def test_clean_scan_never_touches_the_kev_feed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "flask>=2.0\n", encoding="utf-8")
            with patch.object(ds, "check_vulnerabilities_batch") as fake_batch, \
                    patch.object(ds, "fetch_kev_catalog") as fake_kev:
                fake_batch.return_value = []
                result = scan_dependencies(root)
        fake_kev.assert_not_called()
        self.assertEqual(result["kev_feed_checked"], False)


class KevClientTests(_CleanEnv):
    """Item 7.2: the CISA KEV feed client — pinned, cached, honest."""

    FEED = {
        "dateReleased": "2026-11-26T00:00:00Z",
        "vulnerabilities": [{
            "cveID": "CVE-2024-1234",
            "dateAdded": "2026-01-15",
            "dueDate": "2026-02-05",
            "knownRansomwareUse": True,
            "vendorProject": "Acme",
            "product": "Widget",
        }],
    }

    def _mock_kev_conn(self):
        feed = type(self).FEED  # Resp instances see the test fixture via closure

        class Resp:
            status = 200

            def read(self, amount=None):
                return json.dumps(feed).encode()

        class Conn:
            def __init__(self, host, timeout=None, context=None):
                if host != "www.cisa.gov":
                    raise AssertionError(f"unexpected KEV host: {host}")

            def request(self, method, path, headers=None):
                assert method == "GET"
                assert path == vulnerabilities.KEV_URL_PATH

            def getresponse(self):
                return Resp()

            def close(self):
                pass

        return Conn

    def test_offline_without_cache_reports_none(self):
        self.assertIsNone(fetch_kev_catalog(offline=True))

    def test_fetch_parses_the_catalog_and_records_metadata(self):
        with patch("mizan.vulnerabilities.http.client.HTTPSConnection",
                   side_effect=self._mock_kev_conn()):
            catalog = fetch_kev_catalog(use_cache=False)
        self.assertIn("CVE-2024-1234", catalog)
        self.assertEqual(catalog["CVE-2024-1234"]["known_ransomware_use"],
                         True)

    def test_lookup_known_not_listed_unknown(self):
        self.assertEqual(kev_lookup(["CVE-2024-1234"], offline=True)["status"],
                         "unknown")  # offline, no cache
        with patch("mizan.vulnerabilities.http.client.HTTPSConnection",
                   side_effect=self._mock_kev_conn()):
            self.assertEqual(
                kev_lookup(["CVE-2024-1234"], use_cache=False)["status"],
                "known")
            self.assertEqual(
                kev_lookup(["CVE-9999-0001"], use_cache=False)["status"],
                "not-listed")

    def test_stale_cache_is_served_offline(self):
        # prime the cache through a real fetch
        with patch("mizan.vulnerabilities.http.client.HTTPSConnection",
                   side_effect=self._mock_kev_conn()):
            fetch_kev_catalog(use_cache=True)
        # offline now still answers from the (dated) cache
        catalog = fetch_kev_catalog(offline=True)
        self.assertIn("CVE-2024-1234", catalog)

    def test_corrupt_cache_is_ignored(self):
        cache_dir = Path(".mizan")
        cache_dir.mkdir(exist_ok=True)
        (cache_dir / "kev-cache.json").write_text("{corrupt", encoding="utf-8")
        self.assertIsNone(fetch_kev_catalog(offline=True))


class AdvisorySchemaDriftTests(_CleanEnv):
    """F-07-style drift guard: the published schema and the produced
    object must agree in BOTH directions — a schema change without a
    code change (or the reverse) is a named failure."""

    def _produced(self):
        return build_advisory(OSV_RECORD,
                              {"name": "requests", "version": "2.3.0",
                               "ecosystem": "PyPI",
                               "version_source": "manifest-pin"},
                              kev_catalog={"CVE-2023-32681": {
                                  "date_added": "2023-08-30"}})

    def test_required_fields_agree_exactly(self):
        schema = json.loads(
            ADVISORY_SCHEMA_PATH.read_text(encoding="utf-8"))
        produced = self._produced()
        self.assertEqual(set(schema["required"]), set(produced.keys()),
                         "schema required fields and the produced advisory "
                         "keys must be identical (drift guard)")

    def test_enum_values_match_the_produced_object(self):
        schema = json.loads(
            ADVISORY_SCHEMA_PATH.read_text(encoding="utf-8"))
        produced = self._produced()
        props = schema["properties"]
        self.assertIn(produced["schema"], ["dependency-advisory.v1"])
        self.assertEqual(props["schema"]["const"], produced["schema"])
        self.assertIn(produced["kev_status"], props["kev_status"]["enum"])
        self.assertIn(produced["confidence"], props["confidence"]["enum"])
        self.assertIn(produced["version_source"],
                      props["version_source"]["enum"])
        self.assertIn(produced["advisory_source"],
                      props["advisory_source"]["enum"])
        self.assertEqual(props["severity_source"]["const"],
                         produced["severity_source"])

    def test_types_match_the_schema(self):
        schema = json.loads(
            ADVISORY_SCHEMA_PATH.read_text(encoding="utf-8"))
        produced = self._produced()
        self.assertIsInstance(produced["aliases"], list)
        self.assertIsInstance(produced["fixed_versions"], list)
        self.assertIsInstance(produced["kev_evidence"], dict)
        self.assertIsInstance(produced["advisory_url"], str)
        self.assertTrue(produced["advisory_url"].startswith(
            "https://osv.dev/vulnerability/"))
        # null is legal only where the schema allows it
        allowed_null = {
            key for key, spec in schema["properties"].items()
            if isinstance(spec.get("type"), list) and "null" in spec["type"]
        }
        for key, value in produced.items():
            if value is None:
                self.assertIn(key, allowed_null,
                              f"{key} is null but the schema forbids it")


if __name__ == "__main__":
    unittest.main()
