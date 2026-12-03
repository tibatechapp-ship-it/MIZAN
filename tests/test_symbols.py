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

    def test_temporal_call_before_reassignment_keeps_original_binding(self):
        from mizan.call_graph import analyze_python_call_graph
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "target()\n"
            "target = 1\n"
            "target()\n"
        )
        calls = [edge for edge in result.calls if edge.callee_name == "target"]
        self.assertEqual(calls[0].resolution, "direct")
        self.assertIsNotNone(calls[0].callee_symbol_id)
        self.assertEqual(calls[1].resolution, "ambiguous-rebound")
        self.assertIsNone(calls[1].callee_symbol_id)

    def test_temporal_call_after_redefinition_is_not_linked_to_old_definition(self):
        from mizan.call_graph import analyze_python_call_graph
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "target()\n"
            "def target():\n    return 2\n"
            "target()\n"
        )
        calls = [edge for edge in result.calls if edge.callee_name == "target"]
        self.assertEqual(calls[0].resolution, "direct")
        self.assertEqual(calls[1].resolution, "ambiguous-rebound")
        self.assertIsNone(calls[1].callee_symbol_id)

    def test_conditional_reassignment_is_uncertain_after_branch(self):
        from mizan.call_graph import analyze_python_call_graph
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "if flag:\n    target = 1\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_loop_reassignment_is_uncertain_after_loop(self):
        from mizan.call_graph import analyze_python_call_graph
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "for item in items:\n    target = item\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_reference_before_later_definition_is_not_forward_linked(self):
        from mizan.call_graph import analyze_python_call_graph
        result = analyze_python_call_graph(
            "target()\n"
            "def target():\n    pass\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "unresolved")
        self.assertIsNone(edge.callee_symbol_id)


    def test_exception_target_is_unresolved_after_handler_cleanup(self):
        result = analyze_python_symbols(
            "try:\n"
            "    raise ValueError()\n"
            "except ValueError as error:\n"
            "    consume(error)\n"
            "consume(error)\n"
        )
        references = [item for item in result.references if item.name == "error"]
        self.assertEqual(len(references), 2)
        self.assertNotEqual(references[0].resolution, "unresolved")
        self.assertEqual(references[1].resolution, "unresolved")
        self.assertIsNone(references[1].symbol_id)

    def test_exception_target_cleanup_makes_prior_binding_uncertain(self):
        result = analyze_python_symbols(
            "error = 1\n"
            "try:\n"
            "    raise ValueError()\n"
            "except ValueError as error:\n"
            "    consume(error)\n"
            "consume(error)\n"
        )
        reference = [item for item in result.references if item.name == "error"][-1]
        self.assertEqual(reference.resolution, "ambiguous-rebound")
        self.assertIsNone(reference.symbol_id)


    def test_global_exception_target_cleanup_updates_module_binding(self):
        result = analyze_python_symbols(
            "error = 1\\n"
            "def handle():\\n"
            "    global error\\n"
            "    try:\\n"
            "        raise ValueError()\\n"
            "    except ValueError as error:\\n"
            "        consume(error)\\n"
            "    return error\\n"
        )
        module_scope = result.scopes[0].scope_id
        error_symbol = next(
            item for item in result.symbols
            if item.name == "error" and item.scope_id == module_scope
        )
        references = [item for item in result.references if item.name == "error"]
        self.assertEqual(references[-1].resolution, "ambiguous-rebound")
        self.assertIsNone(references[-1].symbol_id)
        handle_scope = next(
            item for item in result.scopes
            if item.kind == "function" and item.name == "handle"
        )
        self.assertEqual(references[-1].scope_id, handle_scope.scope_id)
        self.assertEqual(error_symbol.scope_id, module_scope)
        self.assertNotIn(
            "error",
            {
                item.name for item in result.symbols
                if item.scope_id == handle_scope.scope_id
            },
        )

    def test_nonlocal_exception_target_cleanup_updates_enclosing_binding(self):
        result = analyze_python_symbols(
            "def outer():\\n"
            "    error = 1\\n"
            "    def handle():\\n"
            "        nonlocal error\\n"
            "        try:\\n"
            "            raise ValueError()\\n"
            "        except ValueError as error:\\n"
            "            consume(error)\\n"
            "        return error\\n"
            "    return handle\\n"
        )
        outer_scope = next(
            item for item in result.scopes
            if item.kind == "function" and item.name == "outer"
        )
        references = [item for item in result.references if item.name == "error"]
        self.assertEqual(references[-1].resolution, "ambiguous-rebound")
        self.assertIsNone(references[-1].symbol_id)
        handle_scope = next(
            item for item in result.scopes
            if item.kind == "function" and item.name == "handle"
        )
        self.assertEqual(references[-1].scope_id, handle_scope.scope_id)
        self.assertTrue(
            any(
                item.name == "error" and item.scope_id == outer_scope.scope_id
                for item in result.symbols
            )
        )
        self.assertNotIn(
            "error",
            {
                item.name for item in result.symbols
                if item.scope_id == handle_scope.scope_id
            },
        )



if __name__ == "__main__":
    unittest.main()
