"""Opt-in Tree-sitter JavaScript/TypeScript syntax-adapter tests."""
import importlib.util
import unittest

from mizan.language_analysis import UnsupportedLanguageError, adapter_for_path
from mizan.tree_sitter_adapter import TreeSitterAdapter, tree_sitter_adapters


HAS_TREE_SITTER = all(
    importlib.util.find_spec(name) is not None
    for name in ("tree_sitter", "tree_sitter_javascript", "tree_sitter_typescript")
)


@unittest.skipUnless(HAS_TREE_SITTER, "install mizan-engine[tree-sitter-analysis]")
class TreeSitterAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.javascript, cls.typescript, cls.tsx = tree_sitter_adapters()

    def test_javascript_function_and_call_are_structural_nodes(self):
        result = self.javascript.parse(
            "function run() { return fetch('/api/items'); }",
            path="src/run.js",
        )
        self.assertEqual(result.status, "parsed")
        self.assertTrue(result.complete)
        self.assertEqual(result.language, "javascript")
        self.assertTrue(any(node.kind == "function_declaration" for node in result.nodes))
        call = next(node for node in result.nodes if node.kind == "call_expression")
        self.assertEqual(call.call_target, "fetch")

    def test_javascript_new_expression_records_constructor_spelling(self):
        result = self.javascript.parse("const url = new URL('/');")
        call = next(node for node in result.nodes if node.kind == "new_expression")
        self.assertEqual(call.call_target, "URL")

    def test_jsx_uses_javascript_grammar(self):
        result = self.javascript.parse(
            "const View = () => <main className='panel'>Hello</main>;",
            path="View.jsx",
        )
        self.assertEqual(result.status, "parsed")
        self.assertTrue(any(node.kind == "jsx_element" for node in result.nodes))

    def test_typescript_declarations_are_preserved(self):
        result = self.typescript.parse(
            "interface User { id: string }\ntype UserId = User['id'];"
        )
        kinds = {node.kind for node in result.nodes}
        self.assertEqual(result.status, "parsed")
        self.assertIn("interface_declaration", kinds)
        self.assertIn("type_alias_declaration", kinds)

    def test_tsx_uses_typescript_tsx_grammar(self):
        result = self.tsx.parse(
            "type Props = { label: string };\n"
            "export const View = ({ label }: Props) => <button>{label}</button>;"
        )
        self.assertEqual(result.status, "parsed")
        self.assertTrue(any(node.kind == "jsx_element" for node in result.nodes))

    def test_malformed_source_is_partial_and_reports_error(self):
        result = self.javascript.parse("function broken( {")
        self.assertEqual(result.status, "partial")
        self.assertFalse(result.complete)
        self.assertTrue(result.diagnostics)
        self.assertTrue(any(
            item.code in {"tree-sitter-error-node", "tree-sitter-missing-node"}
            for item in result.diagnostics
        ))

    def test_node_limit_is_visible_and_bounded(self):
        adapter = TreeSitterAdapter("javascript", max_nodes=3)
        result = adapter.parse("function run(a) { return a + fetch('/'); }")
        self.assertEqual(result.status, "partial")
        self.assertEqual(len(result.nodes), 3)
        self.assertEqual(result.diagnostics[-1].code, "node-limit-reached")

    def test_node_ids_and_parent_child_links_are_deterministic(self):
        source = "const value = service.execute(input);"
        first = self.javascript.parse(source)
        second = self.javascript.parse(source)
        self.assertEqual(first.nodes, second.nodes)
        by_id = {node.node_id: node for node in first.nodes}
        self.assertEqual(len(by_id), len(first.nodes))
        for node in first.nodes:
            if node.parent_id is not None:
                self.assertIn(node.node_id, by_id[node.parent_id].child_ids)
            for child_id in node.child_ids:
                self.assertEqual(by_id[child_id].parent_id, node.node_id)

    def test_utf8_columns_are_byte_offsets_and_lines_are_one_based(self):
        result = self.javascript.parse("const café = 1;\n")
        declaration = next(node for node in result.nodes if node.kind == "lexical_declaration")
        self.assertEqual(declaration.span.start_line, 1)
        self.assertEqual(declaration.span.start_column, 0)
        self.assertEqual(declaration.span.end_column, len("const café = 1;".encode("utf-8")))

    def test_adapters_cover_module_suffixes_without_implicit_global_registration(self):
        adapters = (self.javascript, self.typescript, self.tsx)
        self.assertIs(adapter_for_path("app.js", adapters), self.javascript)
        self.assertIs(adapter_for_path("app.jsx", adapters), self.javascript)
        self.assertIs(adapter_for_path("app.mjs", adapters), self.javascript)
        self.assertIs(adapter_for_path("app.cjs", adapters), self.javascript)
        self.assertIs(adapter_for_path("app.ts", adapters), self.typescript)
        self.assertIs(adapter_for_path("app.mts", adapters), self.typescript)
        self.assertIs(adapter_for_path("app.cts", adapters), self.typescript)
        self.assertIs(adapter_for_path("app.tsx", adapters), self.tsx)
        with self.assertRaises(UnsupportedLanguageError):
            adapter_for_path("app.js")

    def test_parser_versions_are_explicit(self):
        for adapter in (self.javascript, self.typescript, self.tsx):
            self.assertIn("tree-sitter 0.27.0", adapter.parser_version)


if __name__ == "__main__":
    unittest.main()
