"""Tests for the isolated, provider-neutral A1 language-analysis foundation."""
import unittest

from mizan.language_analysis import (
    PythonAstAdapter, UnsupportedLanguageError, adapter_for_path,
)


class PythonAdapterTests(unittest.TestCase):
    def setUp(self):
        self.adapter = PythonAstAdapter()

    def test_parses_and_reports_language_and_parser(self):
        result = self.adapter.parse("value = input()\n")
        self.assertEqual(result.status, "parsed")
        self.assertTrue(result.complete)
        self.assertEqual(result.language, "python")
        self.assertEqual(result.parser, "python-ast")
        self.assertTrue(result.source_sha256)

    def test_records_function_class_names_and_call_targets(self):
        source = (
            "class Worker:\n"
            "    def run(self):\n"
            "        return subprocess.run('echo ok')\n"
        )
        result = self.adapter.parse(source)
        names = {node.name for node in result.nodes if node.name}
        calls = {node.call_target for node in result.nodes if node.call_target}
        self.assertIn("Worker", names)
        self.assertIn("run", names)
        self.assertIn("subprocess.run", calls)

    def test_parent_child_references_are_consistent(self):
        result = self.adapter.parse("x = f(1)\n")
        by_id = {node.node_id: node for node in result.nodes}
        self.assertEqual(len(by_id), len(result.nodes))
        for node in result.nodes:
            if node.parent_id is not None:
                self.assertIn(node.node_id, by_id[node.parent_id].child_ids)
            for child_id in node.child_ids:
                self.assertEqual(by_id[child_id].parent_id, node.node_id)

    def test_ids_are_deterministic_for_same_source(self):
        source = "def f(x):\n    return x + 1\n"
        self.assertEqual(
            self.adapter.parse(source).nodes, self.adapter.parse(source).nodes
        )

    def test_syntax_error_fails_closed_without_partial_nodes(self):
        result = self.adapter.parse("def broken(:\n  pass\n")
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.nodes, ())
        self.assertEqual(result.diagnostics[0].code, "python-syntax-error")
        self.assertGreaterEqual(result.diagnostics[0].line, 1)

    def test_node_limit_is_visible_as_partial(self):
        result = PythonAstAdapter(max_nodes=2).parse("a = f(x, y, z)\n")
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.diagnostics[0].code, "node-limit-reached")
        self.assertFalse(result.complete)

    def test_utf8_column_offsets_are_byte_offsets(self):
        result = self.adapter.parse("é = 1\n")
        assignment = next(node for node in result.nodes if node.kind == "Assign")
        self.assertEqual(assignment.span.start_column, 0)
        self.assertEqual(
            assignment.span.end_column, len("é = 1".encode("utf-8"))
        )

    def test_empty_source_is_valid(self):
        result = self.adapter.parse("")
        self.assertEqual(result.status, "parsed")
        self.assertGreaterEqual(len(result.nodes), 1)


class AdapterSelectionTests(unittest.TestCase):
    def test_python_extensions_select_python_adapter(self):
        self.assertIsInstance(adapter_for_path("pkg/module.py"), PythonAstAdapter)
        self.assertIsInstance(adapter_for_path("stubs/api.pyi"), PythonAstAdapter)

    def test_javascript_and_typescript_are_not_misparsed_as_python(self):
        for path in ("app.js", "app.jsx", "app.ts", "app.tsx"):
            with self.subTest(path=path):
                with self.assertRaises(UnsupportedLanguageError):
                    adapter_for_path(path)

    def test_unknown_extensions_fail_explicitly(self):
        for path in ("README", "main.go", "Main.java", "index.php"):
            with self.subTest(path=path):
                with self.assertRaises(UnsupportedLanguageError):
                    adapter_for_path(path)

    def test_custom_adapter_can_be_injected_without_dependency(self):
        class FixtureJavaScriptAdapter:
            language = "javascript"
            parser_name = "fixture-parser"
            parser_version = "1"
            suffixes = (".js",)

            def parse(self, source, *, path="<memory>"):
                raise NotImplementedError

        selected = adapter_for_path(
            "app.js", adapters=(FixtureJavaScriptAdapter(),)
        )
        self.assertEqual(selected.language, "javascript")


if __name__ == "__main__":
    unittest.main()
