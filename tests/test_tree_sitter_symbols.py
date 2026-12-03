"""Conservative JavaScript/TypeScript declaration and scope tests."""
import importlib.util
import unittest

from mizan.tree_sitter_adapter import tree_sitter_adapters
from mizan.tree_sitter_symbols import analyze_js_ts_symbols


HAS_TREE_SITTER = all(
    importlib.util.find_spec(name) is not None
    for name in ("tree_sitter", "tree_sitter_javascript", "tree_sitter_typescript")
)


@unittest.skipUnless(HAS_TREE_SITTER, "install mizan-engine[tree-sitter-analysis]")
class TreeSitterSymbolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.javascript, cls.typescript, cls.tsx = tree_sitter_adapters()

    def _symbols(self, result):
        return {(item.name, item.kind) for item in result.symbols}

    def test_module_variables_distinguish_const_let_and_var(self):
        result = analyze_js_ts_symbols(
            "const token = 1; let count = 0; var legacy = true;",
            adapter=self.javascript,
        )
        self.assertEqual(result.status, "parsed")
        self.assertTrue(result.syntax_complete)
        self.assertFalse(result.complete)
        self.assertTrue({("token", "const"), ("count", "let"), ("legacy", "var")}
                        <= self._symbols(result))

    def test_function_parameters_have_function_scope(self):
        result = analyze_js_ts_symbols(
            "function run(input, { id }, ...rest) { const local = input; }",
            adapter=self.javascript,
        )
        function_scope = next(s for s in result.scopes if s.kind == "function")
        symbols = {x.name: x.kind for x in result.symbols if x.scope_id == function_scope.scope_id}
        self.assertEqual(symbols["input"], "parameter")
        self.assertEqual(symbols["id"], "parameter")
        self.assertEqual(symbols["rest"], "parameter")
        self.assertEqual(symbols["local"], "const")

    def test_arrow_function_parameter_is_recorded(self):
        result = analyze_js_ts_symbols(
            "const transform = (value) => value.trim();",
            adapter=self.javascript,
        )
        function_scope = next(s for s in result.scopes if s.kind == "function")
        self.assertIn(("value", "parameter"), {
            (x.name, x.kind) for x in result.symbols if x.scope_id == function_scope.scope_id
        })

    def test_var_binds_to_function_scope_but_let_stays_in_block(self):
        result = analyze_js_ts_symbols(
            "function run() { if (ready) { var shared = 1; let local = 2; } }",
            adapter=self.javascript,
        )
        function_scope = next(s for s in result.scopes if s.kind == "function")
        block_scopes = [s for s in result.scopes if s.kind == "block"]
        function_names = {(x.name, x.kind) for x in result.symbols if x.scope_id == function_scope.scope_id}
        block_names = {
            (x.name, x.kind) for x in result.symbols
            if any(x.scope_id == block.scope_id for block in block_scopes)
        }
        self.assertIn(("shared", "var"), function_names)
        self.assertIn(("local", "let"), block_names)

    def test_class_and_method_have_separate_scopes(self):
        result = analyze_js_ts_symbols(
            "class Service { run(input) { const local = input; } }",
            adapter=self.javascript,
        )
        self.assertIn(("Service", "class"), self._symbols(result))
        self.assertIn(("run", "method"), self._symbols(result))
        self.assertTrue(any(s.kind == "class" and s.name == "Service" for s in result.scopes))
        self.assertTrue(any(s.kind == "function" and s.name == "run" for s in result.scopes))

    def test_typescript_interface_type_and_enum_are_indexed(self):
        result = analyze_js_ts_symbols(
            "interface User { id: string } type UserId = string; enum State { Ready }",
            adapter=self.typescript,
        )
        self.assertEqual(result.status, "parsed")
        self.assertTrue({("User", "interface"), ("UserId", "type"), ("State", "enum")}
                        <= self._symbols(result))

    def test_import_bindings_include_default_named_alias_and_namespace(self):
        result = analyze_js_ts_symbols(
            "import Client, { fetch as request, parse } from 'lib'; "
            "import * as tools from 'tools';",
            adapter=self.javascript,
        )
        names = self._symbols(result)
        self.assertTrue({("Client", "import"), ("request", "import"),
                         ("parse", "import"), ("tools", "import")} <= names)

    def test_object_and_array_destructuring_bindings(self):
        result = analyze_js_ts_symbols(
            "const { id, name: displayName } = user; const [first, second] = items;",
            adapter=self.javascript,
        )
        names = self._symbols(result)
        self.assertTrue({("id", "const"), ("displayName", "const"),
                         ("first", "const"), ("second", "const")} <= names)
        self.assertNotIn(("name", "const"), names)

    def test_catch_parameter_has_catch_scope(self):
        result = analyze_js_ts_symbols(
            "try { work(); } catch (error) { log(error); }",
            adapter=self.javascript,
        )
        catch_scope = next(s for s in result.scopes if s.kind == "catch")
        self.assertIn(("error", "catch"), {
            (x.name, x.kind) for x in result.symbols if x.scope_id == catch_scope.scope_id
        })

    def test_malformed_source_keeps_partial_diagnostics(self):
        result = analyze_js_ts_symbols(
            "function broken( {", adapter=self.javascript
        )
        self.assertEqual(result.status, "partial")
        self.assertTrue(result.diagnostics)

    def test_local_and_module_references_resolve_to_declarations(self):
        result = analyze_js_ts_symbols(
            "const token = 'x'; function run(input) { const local = input; return token + local; }",
            adapter=self.javascript,
        )
        by_name = {}
        for item in result.references:
            by_name.setdefault(item.name, []).append(item)
        self.assertEqual(by_name["input"][0].resolution, "local")
        self.assertEqual(by_name["token"][0].resolution, "module")
        self.assertEqual(by_name["local"][0].resolution, "local")
        self.assertTrue(by_name["token"][0].symbol_id)

    def test_nested_function_capture_is_enclosing_not_guessed(self):
        result = analyze_js_ts_symbols(
            "function outer() { const value = 1; function inner() { return value; } }",
            adapter=self.javascript,
        )
        reference = next(item for item in result.references if item.name == "value")
        self.assertEqual(reference.resolution, "enclosing")

    def test_import_alias_reference_resolves_only_to_import_binding(self):
        result = analyze_js_ts_symbols(
            "import { fetch as request } from 'lib'; request('/items');",
            adapter=self.javascript,
        )
        reference = next(item for item in result.references if item.name == "request")
        target = next(item for item in result.symbols if item.symbol_id == reference.symbol_id)
        self.assertEqual(reference.resolution, "module")
        self.assertEqual(target.kind, "import")

    def test_typescript_type_and_generic_parameter_references_resolve(self):
        result = analyze_js_ts_symbols(
            "interface User { id: string } type Box<T> = { value: T; user: User };",
            adapter=self.typescript,
        )
        refs = [item for item in result.references if item.name in {"T", "User"}]
        self.assertEqual({(item.name, item.resolution) for item in refs},
                         {("T", "local"), ("User", "module")})

    def test_unresolved_external_names_remain_unresolved(self):
        result = analyze_js_ts_symbols(
            "function run() { return console.log(missing); }",
            adapter=self.javascript,
        )
        unresolved = {item.name for item in result.references if item.resolution == "unresolved"}
        self.assertTrue({"console", "missing"} <= unresolved)
        self.assertFalse(any(item.name == "log" for item in result.references))

    def test_property_names_are_not_mistaken_for_lexical_references(self):
        result = analyze_js_ts_symbols(
            "const object = { label: 1, value }; object.value;",
            adapter=self.javascript,
        )
        names = [item.name for item in result.references]
        self.assertIn("object", names)
        self.assertIn("value", names)
        self.assertNotIn("label", names)

    def test_shadowed_name_resolves_to_nearest_function_binding(self):
        result = analyze_js_ts_symbols(
            "const value = 1; function run() { const value = 2; return value; }",
            adapter=self.javascript,
        )
        reference = next(item for item in result.references if item.name == "value")
        target = next(item for item in result.symbols if item.symbol_id == reference.symbol_id)
        function_scope = next(scope for scope in result.scopes if scope.kind == "function")
        self.assertEqual(reference.resolution, "local")
        self.assertEqual(target.scope_id, function_scope.scope_id)

    def test_scope_and_symbol_ids_are_deterministic(self):
        source = "function f(x) { const y = x; return y; }"
        first = analyze_js_ts_symbols(source, adapter=self.javascript)
        second = analyze_js_ts_symbols(source, adapter=self.javascript)
        self.assertEqual(first.scopes, second.scopes)
        self.assertEqual(first.symbols, second.symbols)


if __name__ == "__main__":
    unittest.main()
