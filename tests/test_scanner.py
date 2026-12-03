import ast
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


    def test_security_scan_preserves_ast_rules_from_all_analyzer_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text(
                "from flask import Flask\n"
                "from models import Invoice\n"
                "from langchain_community.load import load\n"
                "app = Flask(__name__)\n"
                "@app.route('/invoices/<int:invoice_id>')\n"
                "def get_invoice(invoice_id):\n"
                "    invoice = Invoice.query.get(invoice_id)\n"
                "    chain = load('chain.pkl', "
                "allow_dangerous_deserialization=True)\n"
                "    return {'invoice': invoice.number}\n",
                encoding="utf-8",
            )
            result = scan_repository(root, "security")
            rule_ids = {item["rule"] for item in result["findings"]}
            self.assertIn("unauthorized-object-access-candidate", rule_ids)
            self.assertIn("ai-dangerous-deserialization", rule_ids)


    def test_analyzer_emitted_rule_ids_are_registered(self):
        source_root = Path(__file__).resolve().parents[1] / "src" / "mizan"
        emitted = set()
        dynamic_rule_names = set()

        for module_name in ("analyzer.py", "taint.py"):
            module_tree = ast.parse(
                (source_root / module_name).read_text(encoding="utf-8"),
                filename=module_name,
            )
            for node in ast.walk(module_tree):
                if isinstance(node, ast.Call) and isinstance(
                    node.func, ast.Attribute
                ) and node.func.attr == "add" and len(node.args) >= 2:
                    rule_arg = node.args[1]
                    if isinstance(rule_arg, ast.Constant) and isinstance(
                        rule_arg.value, str
                    ):
                        emitted.add(rule_arg.value)
                    elif isinstance(rule_arg, ast.Name):
                        dynamic_rule_names.add(rule_arg.id)
                    else:
                        self.fail(
                            f"Unreviewed dynamic rule expression in "
                            f"{module_name}: {ast.dump(rule_arg)}"
                        )

                if isinstance(node, ast.Dict):
                    for key, value in zip(node.keys, node.values):
                        if (
                            isinstance(key, ast.Constant)
                            and key.value == "rule"
                            and isinstance(value, ast.Constant)
                            and isinstance(value.value, str)
                        ):
                            emitted.add(value.value)

                if isinstance(node, ast.Assign) and isinstance(
                    node.value, ast.Dict
                ):
                    names = {
                        target.id for target in node.targets
                        if isinstance(target, ast.Name)
                    }
                    if "INSECURE_PROTOCOL_IMPORTS" in names:
                        emitted.update(
                            value.value for value in node.value.values
                            if isinstance(value, ast.Constant)
                            and isinstance(value.value, str)
                        )

        authz_tree = ast.parse(
            (source_root / "authz.py").read_text(encoding="utf-8"),
            filename="authz.py",
        )
        for node in authz_tree.body:
            if isinstance(node, ast.Assign):
                names = {
                    target.id for target in node.targets
                    if isinstance(target, ast.Name)
                }
                if "RULE_ID" in names and isinstance(
                    node.value, ast.Constant
                ) and isinstance(node.value.value, str):
                    emitted.add(node.value.value)

        self.assertLessEqual(
            dynamic_rule_names,
            {"rule"},
            f"New dynamic rule sources need an explicit inventory: "
            f"{sorted(dynamic_rule_names)}",
        )
        self.assertTrue(
            not dynamic_rule_names or {
                "telnetlib-import", "ftplib-import"
            } <= emitted,
            "Dynamic protocol-import rule mapping was not inventoried",
        )

        registered_list = [
            rule_id
            for plugin in list_plugins()
            for rule_id in plugin["rules"]
        ]
        registered = set(registered_list)
        self.assertEqual(
            len(registered_list),
            len(registered),
            "Built-in plugin rule IDs must be unique",
        )
        self.assertEqual(
            sorted(emitted - registered),
            [],
            "Analyzer emits rule IDs that the plugin registry would drop",
        )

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
