"""Tests for conservative interprocedural argument and return transfers."""
import unittest

from mizan.interprocedural_dataflow import analyze_interprocedural_dataflow


class InterproceduralDataflowTests(unittest.TestCase):
    def test_resolved_cross_module_call_maps_arguments_and_return(self):
        result = analyze_interprocedural_dataflow({
            "pkg/__init__.py": "",
            "pkg/worker.py": "def clean(value):\n    return value\n",
            "app.py": (
                "from pkg.worker import clean\n"
                "def handle(request):\n"
                "    raw = request.args.get('q')\n"
                "    result = clean(raw)\n"
                "    return result\n"
            ),
        })
        self.assertTrue(any(
            item.kind == "argument_to_parameter" for item in result.transfers
        ), result.to_dict())
        self.assertTrue(any(
            item.kind == "return_to_callsite" for item in result.transfers
        ), result.to_dict())
        argument = next(
            item for item in result.transfers
            if item.kind == "argument_to_parameter"
        )
        self.assertEqual(argument.source_path, "app.py")
        self.assertEqual(argument.target_path, "pkg/worker.py")
        self.assertEqual(argument.target_label, "parameter@pkg/worker.py:value")

    def test_direct_parameter_return_is_an_explicit_transfer(self):
        result = analyze_interprocedural_dataflow({
            "pkg/__init__.py": "",
            "pkg/worker.py": "def passthrough(value):\n    return value\n",
            "app.py": (
                "from pkg.worker import passthrough\n"
                "def handle(request):\n"
                "    result = passthrough(request.args.get('q'))\n"
                "    return result\n"
            ),
        })
        transfer = next(
            item for item in result.transfers
            if item.kind == "parameter_to_return"
        )
        self.assertEqual(
            transfer.source_label,
            "parameter@pkg/worker.py:value",
        )
        self.assertTrue(transfer.target_label.startswith("return@pkg/worker.py:"))
        self.assertEqual(transfer.resolution, "resolved_static_parameter_return")
        self.assertEqual(len(transfer.evidence), 2)
        self.assertFalse(result.execution_performed)
        self.assertEqual(result.runtime_reachability, "not_assessed")

    def test_starred_arguments_are_not_guessed(self):
        result = analyze_interprocedural_dataflow({
            "pkg/__init__.py": "",
            "pkg/worker.py": "def clean(value):\n    return value\n",
            "app.py": (
                "from pkg.worker import clean\n"
                "values = ('x',)\n"
                "result = clean(*values)\n"
            ),
        })
        self.assertIn(
            "starred_argument_not_mapped",
            {item["code"] for item in result.diagnostics},
        )

    def test_positional_only_parameter_is_not_mapped_from_keyword(self):
        result = analyze_interprocedural_dataflow({
            "pkg/__init__.py": "",
            "pkg/worker.py": "def clean(value, /):\n    return value\n",
            "app.py": "from pkg.worker import clean\nclean(value='x')\n",
        })
        self.assertFalse(any(
            item.kind == "argument_to_parameter" for item in result.transfers
        ))
        self.assertIn(
            "keyword_parameter_unmatched",
            {item["code"] for item in result.diagnostics},
        )

    def test_variadic_arguments_remain_explicitly_unmapped(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def clean(value, *args):\n"
                "    return value\n"
                "def caller():\n"
                "    return clean('x', 'y')\n"
            ),
        })
        self.assertTrue(
            "variadic_positional_argument_not_mapped" in
            {item["code"] for item in result.diagnostics}
            or "call_boundary_unresolved" in
            {item["code"] for item in result.diagnostics}
        )

    def test_keyword_only_parameter_is_not_bound_positionally(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def clean(value, *, suffix):\n"
                "    return value + suffix\n"
                "def caller():\n"
                "    return clean('x', '!')\n"
            ),
        })
        self.assertIn(
            "argument_arity_unmatched",
            {item["code"] for item in result.diagnostics},
        )

    def test_nested_call_does_not_claim_outer_assignment_as_inner_result(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def inner(value):\n"
                "    return value\n"
                "def outer(value):\n"
                "    return value\n"
                "def caller():\n"
                "    return outer(inner('x'))\n"
            ),
        })
        inner_transfer = next(
            item for item in result.transfers
            if item.kind == "return_to_callsite"
            and item.source_label.startswith("return@")
            and item.evidence[1].statement.startswith("inner(")
        )
        self.assertRegex(
            inner_transfer.target_label,
            r"^call_result@app\.py:call_result@\d+:\d+$",
        )

    def test_unresolved_dynamic_call_does_not_create_transfer(self):
        result = analyze_interprocedural_dataflow({
            "app.py": "target = load_target()\nresult = target(value)\n"
        })
        self.assertEqual(result.transfers, ())
        self.assertFalse(result.execution_performed)
        self.assertEqual(result.runtime_reachability, "not_assessed")


    def test_composes_nested_calls_across_three_functions(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def first(value):\n"
                "    return value\n"
                "def second(value):\n"
                "    return value\n"
                "def third(value):\n"
                "    return value\n"
                "def entry():\n"
                "    return third(second(first('input')))\n"
            ),
        })
        self.assertTrue(result.paths, result.to_dict())
        path = max(result.paths, key=lambda item: len(item.function_declarations))
        self.assertGreaterEqual(len(path.function_declarations), 3)
        self.assertGreaterEqual(len(path.transfer_ids), 7)
        self.assertTrue(path.evidence)
        self.assertEqual(path.resolution, "resolved_static_composed_transfers")
        self.assertFalse(result.execution_performed)
        self.assertEqual(result.runtime_reachability, "not_assessed")

    def test_composes_nested_calls_across_modules(self):
        result = analyze_interprocedural_dataflow({
            "pkg/__init__.py": "",
            "pkg/first.py": "def first(value):\\n    return value\\n",
            "pkg/second.py": "def second(value):\\n    return value\\n",
            "pkg/third.py": "def third(value):\\n    return value\\n",
            "app.py": (
                "from pkg.first import first\\n"
                "from pkg.second import second\\n"
                "from pkg.third import third\\n"
                "def entry():\\n"
                "    return third(second(first('input')))\\n"
            ),
        })
        self.assertTrue(result.paths, result.to_dict())
        self.assertTrue(any(
            len(path.function_declarations) >= 3
            and len({item.path for item in path.evidence}) >= 4
            for path in result.paths
        ), result.to_dict())

    def test_multi_hop_path_count_limit_is_reported_only_on_truncation(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def first(value):\\n"
                "    return value\\n"
                "def second(value):\\n"
                "    return value\\n"
                "def third(value):\\n"
                "    return value\\n"
                "def alpha():\\n"
                "    return third(second(first('a')))\\n"
                "def fourth(value):\\n"
                "    return value\\n"
                "def fifth(value):\\n"
                "    return value\\n"
                "def sixth(value):\\n"
                "    return value\\n"
                "def beta():\\n"
                "    return sixth(fifth(fourth('b')))\\n"
            ),
        }, max_paths=1)
        self.assertEqual(len(result.paths), 1)
        self.assertIn(
            "multi_hop_path_limit_reached",
            {item["code"] for item in result.diagnostics},
        )

    def test_multi_hop_depth_limit_is_reported(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def first(value):\n"
                "    return value\n"
                "def second(value):\n"
                "    return value\n"
                "def third(value):\n"
                "    return value\n"
                "def entry():\n"
                "    return third(second(first('input')))\n"
            ),
        }, max_hops=2)
        self.assertIn(
            "multi_hop_depth_limit_reached",
            {item["code"] for item in result.diagnostics},
        )

    def test_recursive_self_call_is_reported_not_expanded(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def recurse(value):\n"
                "    return recurse(value)\n"
                "def entry():\n"
                "    return recurse('input')\n"
            ),
        })
        self.assertIn(
            "recursive_call_cycle_not_composed",
            {item["code"] for item in result.diagnostics},
        )


if __name__ == "__main__":
    unittest.main()
