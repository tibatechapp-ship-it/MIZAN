"""Tests for conservative Python symbol and scope analysis."""
import unittest

from mizan.symbols import analyze_python_symbols


class PythonSymbolAnalysisTests(unittest.TestCase):
    def test_module_function_parameters_and_imports(self):
        result = analyze_python_symbols(
            "import os\n"
            "VALUE = 1\n"
            "def run(arg):\n"
            "    local = arg\n"
            "    return os.path.join(str(local), str(VALUE))\n"
        )
        self.assertEqual(result.status, "complete")
        symbols = {(item.name, item.kind) for item in result.symbols}
        self.assertIn(("os", "import"), symbols)
        self.assertIn(("run", "function"), symbols)
        self.assertIn(("arg", "parameter"), symbols)
        self.assertIn(("local", "variable"), symbols)
        references = {(item.name, item.resolution) for item in result.references}
        self.assertIn(("arg", "local"), references)
        self.assertIn(("local", "local"), references)
        self.assertIn(("os", "module"), references)
        self.assertIn(("VALUE", "module"), references)
        self.assertIn(("str", "builtin"), references)

    def test_nested_function_resolves_enclosing_function_symbol(self):
        result = analyze_python_symbols(
            "def outer():\n"
            "    value = 1\n"
            "    def inner():\n"
            "        return value\n"
            "    return inner\n"
        )
        reference = next(
            item for item in result.references
            if item.name == "value"
        )
        self.assertEqual(reference.resolution, "enclosing")
        symbol = next(
            item for item in result.symbols
            if item.symbol_id == reference.symbol_id
        )
        self.assertEqual(symbol.name, "value")

    def test_method_does_not_capture_class_namespace(self):
        result = analyze_python_symbols(
            "class Service:\n"
            "    token = 1\n"
            "    def run(self):\n"
            "        return token\n"
        )
        reference = next(
            item for item in result.references
            if item.name == "token"
        )
        self.assertEqual(reference.resolution, "unresolved")

    def test_global_and_nonlocal_bindings_target_declaring_scope(self):
        result = analyze_python_symbols(
            "value = 0\n"
            "def set_global():\n"
            "    global value\n"
            "    value = 1\n"
            "def outer():\n"
            "    local = 0\n"
            "    def inner():\n"
            "        nonlocal local\n"
            "        local = 2\n"
        )
        module_scope = result.scopes[0]
        module_symbols = {
            item.name
            for item in result.symbols
            if item.scope_id == module_scope.scope_id
        }
        self.assertIn("value", module_symbols)
        outer_scope = next(
            item for item in result.scopes
            if item.kind == "function" and item.name == "outer"
        )
        outer_symbols = {
            item.name for item in result.symbols
            if item.scope_id == outer_scope.scope_id
        }
        self.assertIn("local", outer_symbols)
        self.assertNotIn(
            "local",
            {
                item.name for item in result.symbols
                if item.scope_id == next(
                    scope.scope_id for scope in result.scopes
                    if scope.kind == "function" and scope.name == "inner"
                )
            },
        )

    def test_nonlocal_skips_intermediate_function_without_binding(self):
        result = analyze_python_symbols(
            "def outer():\n"
            "    value = 1\n"
            "    def middle():\n"
            "        def inner():\n"
            "            nonlocal value\n"
            "            value = 2\n"
        )
        outer_scope = next(
            scope for scope in result.scopes
            if scope.kind == "function" and scope.name == "outer"
        )
        middle_scope = next(
            scope for scope in result.scopes
            if scope.kind == "function" and scope.name == "middle"
        )
        self.assertIn(
            "value",
            {
                symbol.name for symbol in result.symbols
                if symbol.scope_id == outer_scope.scope_id
            },
        )
        self.assertNotIn(
            "value",
            {
                symbol.name for symbol in result.symbols
                if symbol.scope_id == middle_scope.scope_id
            },
        )

    def test_comprehension_target_has_its_own_scope(self):
        result = analyze_python_symbols(
            "items = [item for item in source]\n"
        )
        item_symbol = next(
            item for item in result.symbols if item.name == "item"
        )
        self.assertEqual(
            next(scope.kind for scope in result.scopes
                 if scope.scope_id == item_symbol.scope_id),
            "comprehension",
        )
        self.assertNotIn(
            "item",
            {
                item.name for item in result.symbols
                if item.scope_id == result.scopes[0].scope_id
            },
        )

    def test_star_import_and_dynamic_scope_operations_are_partial(self):
        result = analyze_python_symbols(
            "from package import *\n"
            "def run():\n"
            "    return eval('value')\n"
        )
        self.assertEqual(result.status, "partial")
        codes = {item.code for item in result.diagnostics}
        self.assertIn("star-import-unresolved", codes)
        self.assertIn("dynamic-name-resolution", codes)

    def test_syntax_error_fails_closed(self):
        result = analyze_python_symbols("def broken(:\n pass\n")
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.scopes, ())
        self.assertEqual(result.symbols, ())
        self.assertEqual(result.references, ())


if __name__ == "__main__":
    unittest.main()
