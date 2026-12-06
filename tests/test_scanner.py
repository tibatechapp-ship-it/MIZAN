import json
import tempfile
import unittest
from pathlib import Path

from mizan.plugins import list_plugins, get_plugin
from mizan.scanner import scan_repository, render_html


class ScannerTests(unittest.TestCase):

    def create_project(self, root):
        (root / "app.py").write_text(
            "value = eval(user_input)\n"
            "# TODO: review this code\n",
            encoding="utf-8"
        )

    def test_plugin_registry(self):
        plugins = list_plugins()
        names = {plugin["name"] for plugin in plugins}

        self.assertIn("security", names)
        self.assertIn("quality", names)

    def test_plugin_info(self):
        plugin = get_plugin("security")

        self.assertEqual(plugin["category"], "security")
        self.assertTrue(plugin["trusted_builtin"])

    def test_unknown_plugin(self):
        with self.assertRaises(ValueError):
            get_plugin("unknown")

    def test_security_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.create_project(root)

            result = scan_repository(root, "security")

            self.assertEqual(len(result["plugins"]), 1)
            self.assertEqual(
                result["plugins"][0]["name"], "security"
            )
            self.assertTrue(
                all(
                    item["rule"] != "todo"
                    for item in result["findings"]
                )
            )

    def test_security_scan_preserves_catalogued_analyzer_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text(
                "from flask import Flask\\n"
                "from models import Invoice\\n"
                "from langchain_community.load import load\\n"
                "app = Flask(__name__)\\n"
                "@app.route('/invoices/<int:invoice_id>')\\n"
                "def get_invoice(invoice_id):\\n"
                "    invoice = Invoice.query.get(invoice_id)\\n"
                "    chain = load('chain.pkl', "
                "allow_dangerous_deserialization=True)\\n"
                "    return {'invoice': invoice.number}\\n",
                encoding="utf-8",
            )
            result = scan_repository(root, "security")
            rules = {item["rule"] for item in result["findings"]}
            self.assertIn("ai-dangerous-deserialization", rules)
            self.assertIn("unauthorized-object-access-candidate", rules)
            self.assertEqual(result["analyzer_findings_count"], 2)
            self.assertEqual(
                {item["rule"] for item in result["analyzer_findings"]},
                {
                    "ai-dangerous-deserialization",
                    "unauthorized-object-access-candidate",
                },
            )

    def test_quality_scan_excludes_non_plugin_security_analyzer_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text(
                "from flask import Flask\\n"
                "from models import Invoice\\n"
                "from langchain_community.load import load\\n"
                "app = Flask(__name__)\\n"
                "@app.route('/invoices/<int:invoice_id>')\\n"
                "def get_invoice(invoice_id):\\n"
                "    invoice = Invoice.query.get(invoice_id)\\n"
                "    chain = load('chain.pkl', "
                "allow_dangerous_deserialization=True)\\n"
                "    return {'invoice': invoice.number}\\n",
                encoding="utf-8",
            )
            result = scan_repository(root, "quality")
            rules = {item["rule"] for item in result["findings"]}
            self.assertNotIn("ai-dangerous-deserialization", rules)
            self.assertNotIn("unauthorized-object-access-candidate", rules)
            self.assertEqual(result["analyzer_findings_count"], 0)

    def test_quality_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.create_project(root)

            result = scan_repository(root, "quality")

            self.assertTrue(
                any(
                    item["rule"] == "todo"
                    for item in result["findings"]
                )
            )

    def test_all_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.create_project(root)

            result = scan_repository(root)

            self.assertEqual(len(result["plugins"]), 2)
            self.assertGreaterEqual(result["findings_count"], 2)
            self.assertEqual(result["mode"], "read-only")
            self.assertFalse(result["execution_performed"])

    def test_threat_model_adds_only_exact_source_anchor_context(self):
        from mizan.threat_model import new_threat_model

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.create_project(root)
            model = new_threat_model(root)
            model["entry_points"] = [{
                "id": "EP-APP", "name": "Application entry",
                "description": "Application source entry",
                "evidence": [],
            }]
            model["assets"] = [{
                "id": "AS-DATA", "name": "Sensitive data",
                "description": "Protected application data",
                "evidence": [],
            }]
            model["scenarios"] = [{
                "id": "THR-001", "title": "Untrusted evaluation",
                "attacker": "untrusted caller",
                "entry_point_id": "EP-APP", "asset_id": "AS-DATA",
                "security_invariant": "untrusted input is never evaluated",
                "impact": "arbitrary code execution",
                "state": "hypothesis",
                "evidence": [{
                    "path": "app.py", "line_start": 1, "line_end": 1,
                }],
            }]
            model_dir = root / ".mizan"
            model_dir.mkdir()
            (model_dir / "threat-model.json").write_text(
                json.dumps(model), encoding="utf-8"
            )

            result = scan_repository(root, "security")
            context = result["threat_model_context"]

            self.assertEqual(context["status"], "loaded")
            self.assertEqual(len(context["scenario_links"]), 1)
            link = context["scenario_links"][0]
            self.assertEqual(link["scenario_id"], "THR-001")
            self.assertEqual(link["relation"], "source_anchor_overlap")
            self.assertEqual(
                link["interpretation"],
                "context_only_not_reachability_or_validation",
            )

    def test_invalid_threat_model_is_reported_as_incomplete_context(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.create_project(root)
            model_dir = root / ".mizan"
            model_dir.mkdir()
            (model_dir / "threat-model.json").write_text(
                "{", encoding="utf-8"
            )

            result = scan_repository(root, "security")

            self.assertEqual(
                result["threat_model_context"]["status"], "invalid"
            )
            self.assertTrue(result["threat_model_errors"])

    def test_invalid_category(self):
        with self.assertRaises(ValueError):
            scan_repository(".", "unknown")

    def test_html_escapes_untrusted_content(self):
        report = {
            "repository": "<script>alert(1)</script>",
            "files_scanned": 1,
            "findings_count": 1,
            "findings": [{
                "severity": "high",
                "rule": "test",
                "file": "<script>.py",
                "line": 1,
                "message": "<script>alert(1)</script>",
            }],
        }

        rendered = render_html(report)

        self.assertNotIn(
            "<script>alert(1)</script>", rendered
        )
        self.assertIn("&lt;script&gt;", rendered)


if __name__ == "__main__":
    unittest.main()
