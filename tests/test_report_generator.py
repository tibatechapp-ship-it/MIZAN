"""Generator + gate validation: XSS escaping, no-snippet default, secret
safety, dedup ids, evidence chain, SARIF shape — and the mandatory
no-network proof for the whole local pipeline.
"""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mizan.report import triage
from mizan.report.generator import generate
from mizan.report.ids import fingerprint
from mizan.report.timeline import Timeline

XSS_SNIPPET = 'print("<script>alert(1)</script>")'


def base_finding():
    return {
        "rule": "unsafe-deserialization",
        "file": "pkg/loader.py",
        "line": 41,
        "severity": "high",
        "message": "pickle.loads on request data",
        "snippet": 'password = "hunter2actual"\n'
                   + XSS_SNIPPET,
    }


CONTACT = {"email": "security@example.com", "url": None, "policy": None,
           "source": "SECURITY.md"}


class XssEscapingTests(unittest.TestCase):
    def test_every_field_escaped_and_csp_present(self):
        finding = dict(base_finding())
        finding["file"] = "<img src=x onerror=alert(2)>.py"
        finding["message"] = 'prints "<script>alert(1)</script>"'
        payload = generate(finding, "repo-x", CONTACT,
                           include_snippet=True)
        html_doc = payload["html"]
        self.assertIn(
            'content="default-src \'none\'; style-src \'unsafe-inline\'"',
            html_doc)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertNotIn("<img src=x", html_doc)
        # escaped, therefore inert: the payload survives only as text
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", html_doc)
        # the snippet itself (executed through redact then escaped)
        self.assertNotIn(XSS_SNIPPET, html_doc)


class SnippetPolicyTests(unittest.TestCase):
    def test_default_no_snippet_anywhere(self):
        payload = generate(base_finding(), "repo-x", CONTACT)
        body = payload["markdown"] + payload["html"] + json.dumps(payload)
        self.assertNotIn("hunter2actual", body)
        self.assertNotIn("```", payload["markdown"])  # no code fence at all
        self.assertIn("No source snippet is included by default",
                      payload["markdown"])

    def test_optin_snippet_is_redacted(self):
        payload = generate(base_finding(), "repo-x", CONTACT,
                           include_snippet=True)
        body = payload["markdown"] + payload["html"]
        self.assertNotIn("hunter2actual", body)       # secret never survives
        self.assertIn("[REDACTED]", body)             # generic marker present
        self.assertIn("pickle.loads", body)           # non-secret code kept


class FingerprintAndChainTests(unittest.TestCase):
    def test_stable_id_and_dedup_semantics(self):
        self.assertEqual(fingerprint(base_finding()),
                         fingerprint(base_finding()))
        changed = dict(base_finding())
        changed["line"] = 42
        self.assertNotEqual(fingerprint(base_finding()),
                            fingerprint(changed))

    def test_evidence_chain_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            timeline = Timeline(Path(tmp) / "chain.db")
            self.assertEqual(timeline.last_hash(), "0" * 64)
            first = generate(base_finding(), "repo-x", CONTACT,
                             prev_hash=timeline.last_hash())
            timeline.record_draft(base_finding(), CONTACT, str(tmp),
                                  first["cvss"]["score"],
                                  first["cvss"]["severity"],
                                  first["hash"])
            second = generate(base_finding(), "repo-x", CONTACT,
                              prev_hash=timeline.last_hash())
            self.assertEqual(second["prev_hash"], first["hash"])
            self.assertNotEqual(first["hash"], second["hash"])


class CweMappingTests(unittest.TestCase):
    def test_workflow_expression_injection_reports_cwe_78(self):
        finding = {
            "rule": "workflow-expression-injection",
            "file": ".github/workflows/comment.yml",
            "line": 12,
            "severity": "high",
            "message": "Untrusted event data reaches a shell run block",
        }
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-78")
        self.assertIn("/78.html", payload["cwe"]["url"])
        self.assertEqual(payload["cvss"]["severity"], "High")

    def test_jwt_verification_disabled_reports_cwe_347(self):
        finding = {
            "rule": "jwt-verification-disabled",
            "file": "auth/tokens.py",
            "line": 17,
            "severity": "high",
            "message": "JWT signature verification is disabled",
        }
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-347")
        self.assertIn("/347.html", payload["cwe"]["url"])
        self.assertEqual(payload["cvss"]["severity"], "High")

    def test_cors_wildcard_credentials_reports_cwe_942(self):
        finding = {
            "rule": "cors-wildcard-with-credentials",
            "file": "web/cors.py",
            "line": 21,
            "severity": "medium",
            "message": "CORS accepts all origins with credentials enabled",
        }
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-942")
        self.assertIn("/942.html", payload["cwe"]["url"])
        self.assertEqual(payload["cvss"]["severity"], "Medium")

    def test_request_to_ssrf_reports_cwe_918(self):
        finding = {
            "rule": "request-to-ssrf",
            "file": "web/proxy.py",
            "line": 19,
            "severity": "high",
            "message": "Client-controlled URL reaches outbound HTTP client",
        }
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-918")
        self.assertIn("/918.html", payload["cwe"]["url"])
        self.assertEqual(payload["cvss"]["severity"], "High")
        result = payload["sarif"]["runs"][0]["results"][0]
        self.assertEqual(result["properties"]["cwe"], "CWE-918")

    def test_android_debuggable_reports_cwe_489(self):
        finding = {"rule": "android-debuggable-enabled", "file": "AndroidManifest.xml",
                   "line": 0, "severity": "medium", "message": "debuggable is true"}
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-489")
        self.assertEqual(payload["cvss"]["severity"], "Medium")

    def test_android_cleartext_reports_cwe_319(self):
        finding = {"rule": "android-cleartext-traffic-enabled", "file": "AndroidManifest.xml",
                   "line": 0, "severity": "medium", "message": "cleartext is true"}
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-319")
        self.assertEqual(payload["cvss"]["severity"], "Medium")

    def test_android_backup_reports_cwe_921(self):
        finding = {"rule": "android-backup-enabled", "file": "AndroidManifest.xml",
                   "line": 0, "severity": "medium", "message": "backup is true"}
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-921")
        self.assertEqual(payload["cvss"]["severity"], "Medium")

    def test_iac_rules_have_cwe_and_cvss_mappings(self):
        expected = {
            "iac-iam-full-wildcard-policy": "CWE-250",
            "iac-s3-public-access-unblocked": "CWE-732",
            "iac-s3-public-bucket-policy": "CWE-732",
            "iac-open-admin-ingress": "CWE-668",
            "iac-public-rds-instance": "CWE-668",
        }
        for rule, cwe_id in expected.items():
            with self.subTest(rule=rule):
                finding = {"rule": rule, "file": "infra/template.yaml",
                           "line": 0, "severity": "high",
                           "message": "IaC security candidate"}
                payload = generate(finding, "repo-x", CONTACT)
                self.assertEqual(payload["cwe"]["id"], cwe_id)
                self.assertEqual(payload["cvss"]["severity"], "High")

    def test_kubernetes_rules_have_cwe_and_cvss_mappings(self):
        expected = {
            "k8s-root-container": ("CWE-250", "Medium"),
            "k8s-host-network": ("CWE-668", "Medium"),
            "k8s-service-account-token-auto-mounted": ("CWE-522", "Medium"),
            "k8s-privileged-container": ("CWE-250", "High"),
            "k8s-allow-privilege-escalation": ("CWE-250", "High"),
            "k8s-host-namespace": ("CWE-668", "High"),
            "k8s-hostpath-volume": ("CWE-668", "High"),
            "k8s-dangerous-capability": ("CWE-250", "High"),
        }
        for rule, (cwe_id, band) in expected.items():
            with self.subTest(rule=rule):
                finding = {"rule": rule, "file": "k8s/deployment.yaml",
                           "line": 0, "severity": band.lower(),
                           "message": "Kubernetes security candidate"}
                payload = generate(finding, "repo-x", CONTACT)
                self.assertEqual(payload["cwe"]["id"], cwe_id)
                self.assertEqual(payload["cvss"]["severity"], band)

    def test_container_rules_have_cwe_and_cvss_mappings(self):
        expected = {
            "container-root-user": ("CWE-250", "Medium"),
            "container-host-network": ("CWE-668", "Medium"),
            "container-floating-image-tag": ("CWE-829", "Medium"),
            "container-privileged-mode": ("CWE-250", "High"),
            "container-docker-socket-mounted": ("CWE-250", "High"),
            "container-dangerous-capability": ("CWE-250", "High"),
            "container-unconfined-security-profile": ("CWE-250", "High"),
            "container-remote-add": ("CWE-494", "High"),
            "container-shell-pipe": ("CWE-494", "High"),
        }
        for rule, (cwe_id, band) in expected.items():
            with self.subTest(rule=rule):
                finding = {"rule": rule, "file": "Dockerfile",
                           "line": 0, "severity": band.lower(),
                           "message": "container security candidate"}
                payload = generate(finding, "repo-x", CONTACT)
                self.assertEqual(payload["cwe"]["id"], cwe_id)
                self.assertEqual(payload["cvss"]["severity"], band)

    def test_android_exported_component_reports_cwe_926(self):
        finding = {
            "rule": "android-exported-component",
            "file": "app/src/main/AndroidManifest.xml",
            "line": 0,
            "severity": "medium",
            "message": "Exported Android component has no manifest permission",
        }
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-926")
        self.assertIn("/926.html", payload["cwe"]["url"])
        result = payload["sarif"]["runs"][0]["results"][0]
        self.assertEqual(result["properties"]["cwe"], "CWE-926")


    def test_insecure_tempfile_reports_cwe_377(self):
        finding = {
            "rule": "insecure-tempfile",
            "file": "pkg/tmp.py",
            "line": 7,
            "severity": "high",
            "message": "tempfile.mktemp() is unsafe",
        }
        payload = generate(finding, "repo-x", CONTACT)
        self.assertEqual(payload["cwe"]["id"], "CWE-377")
        self.assertIn("/377.html", payload["cwe"]["url"])
        result = payload["sarif"]["runs"][0]["results"][0]
        self.assertEqual(result["properties"]["cwe"], "CWE-377")


class SarifShapeTests(unittest.TestCase):
    def test_sarif_210_structure(self):
        payload = generate(base_finding(), "repo-x", CONTACT)
        sarif = payload["sarif"]
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "MIZAN Security")
        result = run["results"][0]
        self.assertEqual(result["ruleId"], "unsafe-deserialization")
        self.assertEqual(result["level"], "error")  # cvss 9.8 -> Critical
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["region"]
            ["startLine"], 41)


class TriageGateTests(unittest.TestCase):
    def _valid_triage(self, fid):
        return {
            "finding_id": fid,
            "answers": {
                "exploitable_path": True,
                "default_env_safe": True,
                "nosec_justified": False,
                "test_or_example_only": False,
                "reachable_in_prod": True,
                "external_mitigation": False,
                "affected_version_confirmed": True,
                "local_poc_reproduced": True,
                "authorized_to_disclose": True,
                "contact_verified": True,
            },
        }

    def test_gate_accepts_a_clean_high_finding(self):
        fid = fingerprint(base_finding())
        failures = triage.check(base_finding(), self._valid_triage(fid),
                                fid, fid)
        self.assertEqual(failures, [])

    def test_gate_blocks_low_or_warning_severity(self):
        finding = dict(base_finding())
        finding["severity"] = "warning"   # MIZAN emits warning for lower sev
        fid = fingerprint(finding)
        failures = triage.check(finding, self._valid_triage(fid), fid, fid)
        self.assertTrue(any("not report-eligible" in f for f in failures))

    def test_gate_blocks_confirm_mismatch(self):
        fid = fingerprint(base_finding())
        failures = triage.check(base_finding(), self._valid_triage(fid),
                                fid, "0000000000000000")
        self.assertTrue(any("confirm" in f.lower() for f in failures))

    def test_gate_blocks_unanswered_questions(self):
        fid = fingerprint(base_finding())
        failures = triage.check(base_finding(), {"finding_id": fid},
                                fid, fid)
        self.assertEqual(
            len([f for f in failures if "unanswered" in f]),
            len(triage.QUESTIONS))

    def test_gate_blocks_wrong_safety_answers(self):
        fid = fingerprint(base_finding())
        triage_doc = self._valid_triage(fid)
        triage_doc["answers"]["test_or_example_only"] = True
        failures = triage.check(base_finding(), triage_doc, fid, fid)
        self.assertTrue(any("blocking triage answer" in f for f in failures))


class NoNetworkTests(unittest.TestCase):
    """The mandatory proof: the whole local pipeline never opens a socket."""

    def test_pipeline_never_touches_network(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / ".github").mkdir(parents=True)
            (repo / ".github" / "SECURITY.md").write_text(
                "Contact: security@example.com\n", encoding="utf-8")
            with mock.patch.object(socket, "socket",
                                   side_effect=AssertionError("network!")), \
                 mock.patch("urllib.request.urlopen",
                            side_effect=AssertionError("network!")):
                from mizan.report.contact import find_contact
                contact = find_contact(repo)
                self.assertEqual(contact["email"], "security@example.com")
                timeline = Timeline(Path(tmp) / "net.db")
                payload = generate(base_finding(), "repo", contact,
                                   prev_hash=timeline.last_hash())
                timeline.record_draft(base_finding(), contact, str(tmp),
                                      payload["cvss"]["score"],
                                      payload["cvss"]["severity"],
                                      payload["hash"])
                self.assertFalse(timeline.overdue())


if __name__ == "__main__":
    unittest.main()
