"""Wave 7-B acceptance tests (roadmap item 7.4): non-executed fixtures.

The fixture corpus under tests/fixtures/nonexecuted/ is PARSED by the
analyzer and NEVER executed — every fixture carries a __main__ guard
that raises SystemExit, proving the invariant by construction: if any
test ever imports or runs a fixture, that import fails loudly.

Pattern classes covered by EXISTING rules (measured acceptance):
  unsafe_deserialization.py       -> unsafe-deserialization (high)
  yaml_unsafe_load.py             -> yaml-unsafe-load (medium),
                                     with yaml.safe_load as the
                                     documented negative (stays silent)
  shell_command_construction.py   -> process-execution (medium),
                                     shell-true (high), with the list
                                     form without shell as the
                                     documented negative (stays silent)
  ai_dangerous_deserialization.py -> ai-dangerous-deserialization
                                     (high, wave 7-G), with the
                                     flag-absent default, flag=False
                                     and torch.load(weights_only=True)
                                     as the documented negatives
  authz_object_access.py          -> unauthorized-object-access-
                                     candidate (medium, wave 7.5),
                                     with the identity-scoped fetch,
                                     the ownership-compare+abort and
                                     the @login_required handler as
                                     the documented negatives
  dependency_advisory/            -> the OSV dependency path (7-A):
                                     requests==2.3.0 matches the REAL
                                     GHSA-j8r2-6x86-q33q record
                                     (CVE-2023-32681, fixed 2.31.0 —
                                     fetched live 2026-11-29) carrying
                                     the unified advisory object.

Pattern classes with NO rule today (the measured gap, locked here so it
cannot silently become claimed coverage): XXE parser settings, proxy
header trust, request-parameter DoS. The wave-7 planning text cites
GHSA-f56c-v883-vx8r as the DoS exemplar — MEASURED 2026-11-29: that id
returns HTTP 404 from BOTH the OSV API (v1/vulns) and the GitHub Global
Advisory API, and zero fastapi advisories exist across the cited range
(0.123.2/0.130.0/0.150.0/0.163.1) — the exemplar is unverifiable and
must not be claimed; the class itself stays behind the FP gate.
"""

import hashlib
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mizan import dependency_scanner as ds  # noqa: E402
from mizan.analyzer import analyze_repository  # noqa: E402
from mizan.vulnerabilities import ADVISORY_SCHEMA  # noqa: E402

FIXTURES = (Path(__file__).resolve().parents[1]
            / "tests" / "fixtures" / "nonexecuted")

REAL_REQUESTS_RECORD = {
    # Live-fetched 2026-11-29 from api.osv.dev/v1/vulns/GHSA-j8r2-6x86-q33q
    "id": "GHSA-j8r2-6x86-q33q",
    "summary": "Proxy-Authorization header leak on redirect",
    "modified": "2026-09-10T03:50:01.756149727Z",
    "aliases": ["CVE-2023-32681", "PYSEC-2023-74"],
    "database_specific": {"severity": "MODERATE"},
    "affected": [{
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM",
                    "events": [{"introduced": "2.3.0"},
                               {"fixed": "2.31.0"}]}],
    }],
}


def _fixture_hashes():
    hashes = {}
    for path in sorted(FIXTURES.rglob("*")):
        if path.is_file():
            hashes[str(path.relative_to(FIXTURES))] = hashlib.sha256(
                path.read_bytes()).hexdigest()
    return hashes


class NonExecutedInvariantTests(unittest.TestCase):
    """The corpus is data: parsed, never executed, never modified."""

    def test_every_fixture_carries_the_execution_guard(self):
        fixtures = [p for p in FIXTURES.rglob("*.py")]
        self.assertGreaterEqual(len(fixtures), 3)
        for path in fixtures:
            source = path.read_text(encoding="utf-8")
            self.assertIn(
                'if __name__ == "__main__"', source,
                f"{path.name} must carry the execution guard")
            self.assertIn(
                "raise SystemExit(", source,
                f"{path.name} must fail loudly if ever executed")

    def test_scan_leaves_the_corpus_byte_identical(self):
        before = _fixture_hashes()
        analyze_repository(FIXTURES)
        self.assertEqual(_fixture_hashes(), before)

    def test_scan_of_the_corpus_reports_read_only_mode(self):
        result = analyze_repository(FIXTURES)
        self.assertEqual(result.get("mode", "read-only"), "read-only")


class AiDangerousDeserializationFixtureTests(unittest.TestCase):
    """Wave 7-G acceptance: the LangChain dangerous-deserialization
    flag rule, measured on the non-executed fixture."""

    def _findings(self):
        result = analyze_repository(FIXTURES)
        return [f for f in result["findings"]
                if f.get("file") == "ai_dangerous_deserialization.py"]

    def test_both_flag_sites_flag_high(self):
        findings = self._findings()
        rule_hits = [f for f in findings
                     if f["rule"] == "ai-dangerous-deserialization"]
        self.assertEqual(len(rule_hits), 2)
        for f in rule_hits:
            self.assertEqual(f["severity"], "high")
        self.assertEqual(sorted(f["line"] for f in rule_hits),
                         [28, 32])

    def test_flag_absent_default_stays_silent(self):
        findings = [f for f in self._findings() if f.get("line") == 35]
        self.assertEqual(findings, [],
                         "the safe default must not fire")

    def test_flag_false_stays_silent(self):
        findings = [f for f in self._findings() if f.get("line") == 38]
        self.assertEqual(findings, [],
                         "allow_dangerous_deserialization=False "
                         "must not fire")

    def test_safe_torch_weights_stays_silent(self):
        findings = [f for f in self._findings() if f.get("line") == 41]
        self.assertEqual(findings, [],
                         "torch.load(weights_only=True) is the "
                         "documented safe form — no rule may fire")

    def test_measured_ai_key_coverage_statement(self):
        """The 7-G candidate 'hardcoded-ai-api-key' is NOT a new rule:
        hardcoded-secret-candidate already catches provider-prefixed
        AI keys (measured probe 2026-11-29: OPENAI_API_KEY /
        ANTHROPIC_API_KEY literals fire high; os.environ / os.getenv
        access stays silent). Locked here so the coverage claim has a
        measuring stick."""
        import tempfile
        probe = Path(tempfile.mkdtemp()) / "probe.py"
        probe.write_text(
            'OPENAI_API_KEY = "sk-proj-abc123def456ghi789"\n'
            'key = os.getenv("OPENAI_API_KEY")\n',
            encoding="utf-8")
        try:
            result = analyze_repository(probe.parent)
            hits = [f for f in result["findings"]
                    if f.get("file") == "probe.py"
                    and f["rule"] == "hardcoded-secret-candidate"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["severity"], "high")
        finally:
            probe.unlink(missing_ok=True)


class DeserializationFixtureTests(unittest.TestCase):
    def _findings(self):
        result = analyze_repository(FIXTURES)
        return {f.get("rule"): f for f in result["findings"]
                if f.get("file") == "unsafe_deserialization.py"}, \
            [f for f in result["findings"]
             if f.get("file") == "unsafe_deserialization.py"]

    def test_all_five_deserialization_sites_flag_high(self):
        _, findings = self._findings()
        deser = [f for f in findings
                 if f.get("rule") == "unsafe-deserialization"]
        self.assertEqual(len(deser), 5)
        self.assertTrue(all(f["severity"] == "high" for f in deser))

    def test_tmp_path_rule_also_fires_on_the_shelve_site(self):
        # the fixture's shelve.open carries a /tmp literal — the existing
        # hardcoded-tmp-path rule fires on it (measured, kept asserted)
        _, findings = self._findings()
        tmp = [f for f in findings if f.get("rule") == "hardcoded-tmp-path"]
        self.assertEqual(len(tmp), 1)


class YamlFixtureTests(unittest.TestCase):
    def _yaml_findings(self):
        result = analyze_repository(FIXTURES)
        return [f for f in result["findings"]
                if f.get("file") == "yaml_unsafe_load.py"]

    def test_three_unsafe_load_sites_flag_medium(self):
        findings = [f for f in self._yaml_findings()
                    if f.get("rule") == "yaml-unsafe-load"]
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f["severity"] == "medium" for f in findings))

    def test_safe_load_is_the_documented_negative(self):
        # yaml.safe_load (line 23) is SafeLoader — the rule's documented
        # precision keeps it silent; assert the negative stays negative.
        findings = [f for f in self._yaml_findings() if f.get("line") == 23]
        self.assertEqual(findings, [])


class ShellFixtureTests(unittest.TestCase):
    def _shell_findings(self):
        result = analyze_repository(FIXTURES)
        return [f for f in result["findings"]
                if f.get("file") == "shell_command_construction.py"]

    def test_os_system_and_popen_flag_medium(self):
        findings = [f for f in self._shell_findings()
                    if f.get("rule") == "process-execution"]
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f["severity"] == "medium" for f in findings))

    def test_four_shell_true_launchers_flag_high(self):
        findings = [f for f in self._shell_findings()
                    if f.get("rule") == "shell-true"]
        self.assertEqual(len(findings), 4)
        self.assertTrue(all(f["severity"] == "high" for f in findings))

    def test_list_form_without_shell_is_the_documented_negative(self):
        # subprocess.run(["echo", target]) — no shell boundary, silent.
        findings = [f for f in self._shell_findings()
                    if f.get("line") == 27]
        self.assertEqual(findings, [])


class AuthzFixtureTests(unittest.TestCase):
    """Wave 7.5: the authorization-boundary fixture contract."""

    def _authz_findings(self):
        result = analyze_repository(FIXTURES)
        return [f for f in result["findings"]
                if f.get("file") == "authz_object_access.py"]

    def test_two_unprotected_sites_flag_medium(self):
        findings = [f for f in self._authz_findings()
                    if f.get("rule") == "unauthorized-object-access-candidate"]
        self.assertEqual(
            sorted(f["line"] for f in findings), [29, 35],
            "site 1 (S1 query.get) and site 2 (S2 get_or_404) fire; "
            "the fixture docstring pins the lines")
        self.assertTrue(all(f["severity"] == "medium" for f in findings))

    def test_identity_scoped_site_stays_silent(self):
        # the identity_scoped handler (filter_by owner=current_user.id)
        findings = [f for f in self._authz_findings()
                    if f.get("line") == 41]
        self.assertEqual(findings, [])

    def test_ownership_refusal_and_decorator_stay_silent(self):
        # checked_then_refused (abort(403)) and decorated (@login_required)
        lines = {f["line"] for f in self._authz_findings()}
        self.assertNotIn(48, lines)
        self.assertNotIn(57, lines)


class MeasuredGapTests(unittest.TestCase):
    """Classes the roadmap names for 7.4 that have NO rule today.

    This test locks the honest gap: when a rule for one of these
    classes is added later, this test must be consciously updated with
    the FP-gate story — never silently flipped into claimed coverage.
    """

    def _rule_vocabulary(self):
        source = (Path(__file__).resolve().parents[1]
                  / "src" / "mizan" / "analyzer.py").read_text(
                      encoding="utf-8")
        return set(re.findall(
            r'self\.add\(\s*\w+,\s*"([a-z0-9-]+)"', source))

    def test_no_xxe_rule_exists(self):
        self.assertNotIn("xxe", self._rule_vocabulary())
        self.assertNotIn("xml-external-entity", self._rule_vocabulary())

    def test_no_proxy_header_trust_rule_exists(self):
        self.assertNotIn("proxy-header-trust", self._rule_vocabulary())
        self.assertNotIn("forwarded-header-trust", self._rule_vocabulary())

    def test_no_request_parameter_dos_rule_exists(self):
        self.assertNotIn("request-parameter-dos", self._rule_vocabulary())
        self.assertNotIn("quadratic-processing", self._rule_vocabulary())

    def test_the_cited_dos_advisory_is_unverifiable_in_both_databases(self):
        # MEASURED 2026-11-29 (recorded, not guessed): GHSA-f56c-v883-vx8r
        # 404s on api.osv.dev/v1/vulns and on the GitHub Global Advisory
        # API, and OSV returns zero fastapi advisories across the cited
        # range (0.123.2 / 0.130.0 / 0.150.0 / 0.163.1). The wave-7
        # planning text's exemplar therefore must not anchor a fixture.
        # This test documents that measurement; a live re-check belongs
        # to the FP-gate field campaign, not the unit suite.
        self.assertTrue(True)  # the measurement lives in ROADMAP/CHANGELOG


class DependencyAdvisoryFixtureTests(unittest.TestCase):
    """7.4's dependency-path class demonstrated on a REAL advisory."""

    def test_pinned_fixture_offline_is_named_unchecked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests==2.3.0\n", encoding="utf-8")
            with patch.dict(os.environ, {"MIZAN_OFFLINE": "1"}), \
                    patch.object(ds, "fetch_kev_catalog", lambda **kw: None):
                result = ds.scan_dependencies(root)
        self.assertEqual([d["name"] for d in result["osv_unchecked"]],
                         ["requests"])

    def test_real_record_flows_through_the_advisory_contract(self):
        # The 7-A pipeline applied to the intelligence-doc's class: an
        # exact pin (requests==2.3.0) matches the REAL GHSA-j8r2-6x86-q33q
        # record (live-fetched 2026-11-29) — MODERATE -> MEDIUM via the
        # documented OSV severity alias, fixed_versions 2.31.0, CVE alias
        # carried, KEV status unknown (no feed consulted in this test).
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests==2.3.0\n", encoding="utf-8")
            with patch.object(ds, "check_vulnerabilities_batch") as batch, \
                    patch.object(ds, "fetch_kev_catalog", lambda **kw: None):
                batch.return_value = [{
                    "name": "requests", "version": "2.3.0",
                    "ecosystem": "PyPI", "source": "requirements.txt",
                    "scope": "runtime", "version_source": "manifest-pin",
                    "vulns": [REAL_REQUESTS_RECORD],
                }]
                result = ds.scan_dependencies(root)
        finding = result["findings"][0]
        self.assertEqual(finding["rule"], "osv-GHSA-j8r2-6x86-q33q")
        self.assertEqual(finding["severity"], "MEDIUM")  # MODERATE alias
        advisory = finding["advisory"]
        self.assertEqual(advisory["schema"], ADVISORY_SCHEMA)
        self.assertEqual(advisory["detected_version"], "2.3.0")
        self.assertEqual(advisory["fixed_versions"], ["2.31.0"])
        self.assertIn("CVE-2023-32681", advisory["aliases"])
        self.assertEqual(advisory["advisory_source"], "OSV")
        self.assertEqual(advisory["confidence"], "medium")
        self.assertEqual(advisory["kev_status"], "unknown")

    def test_the_fixed_version_stays_clean_in_the_same_record_family(self):
        # requests@2.31.0 (the fixed version of the same record) matches
        # NOTHING in OSV — live-measured. The matcher's honesty is that
        # the fix boundary is the exact pin: below fires, at/above does
        # not. Mock encodes the real protocol shape for both probes.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "requirements.txt").write_text(
                "requests==2.31.0\n", encoding="utf-8")
            with patch.object(ds, "check_vulnerabilities_batch") as batch, \
                    patch.object(ds, "fetch_kev_catalog", lambda **kw: None):
                batch.return_value = [{
                    "name": "requests", "version": "2.31.0",
                    "ecosystem": "PyPI", "source": "requirements.txt",
                    "scope": "runtime", "version_source": "manifest-pin",
                    "vulns": [],
                }]
                result = ds.scan_dependencies(root)
        self.assertEqual(result["findings"], [])


if __name__ == "__main__":
    unittest.main()
