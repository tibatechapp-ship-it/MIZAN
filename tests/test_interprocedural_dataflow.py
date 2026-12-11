"""Tests for conservative interprocedural argument and return transfers."""
import ast
import unittest

from mizan.interprocedural_dataflow import (
    _assigned_result,
    analyze_interprocedural_dataflow,
)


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
                "clean('x', 'y')\n"
            ),
        })
        self.assertIn(
            "variadic_positional_argument_not_mapped",
            {item["code"] for item in result.diagnostics},
        )

    def test_nested_call_does_not_claim_outer_assignment_as_inner_result(self):
        tree = ast.parse("result = outer(inner('x'))")
        parents = {
            child: parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }
        calls = [
            node for node in ast.walk(tree) if isinstance(node, ast.Call)
        ]
        inner = next(node for node in calls if isinstance(node.func, ast.Name)
                     and node.func.id == "inner")
        outer = next(node for node in calls if isinstance(node.func, ast.Name)
                     and node.func.id == "outer")
        self.assertTrue(_assigned_result(inner, parents).startswith("call_result@"))
        self.assertEqual(_assigned_result(outer, parents), "result")

    def test_same_file_direct_call_is_resolved(self):
        result = analyze_interprocedural_dataflow({
            "app.py": (
                "def clean(value):\n"
                "    return value\n"
                "def handle():\n"
                "    return clean(input())\n"
            ),
        })
        self.assertTrue(any(
            item.kind == "argument_to_parameter"
            for item in result.transfers
        ), result.to_dict())

    def test_positional_after_starred_expansion_is_not_mapped(self):
        result = analyze_interprocedural_dataflow({
            "pkg/__init__.py": "",
            "pkg/worker.py": "def clean(first, second):\n    return first + second\n",
            "app.py": (
                "from pkg.worker import clean\n"
                "values = ('x',)\n"
                "clean(*values, 'y')\n"
            ),
        })
        self.assertIn(
            "positional_after_starred_not_mapped",
            {item["code"] for item in result.diagnostics},
        )

    def test_parameter_is_not_bound_by_positional_and_keyword_twice(self):
        result = analyze_interprocedural_dataflow({
            "pkg/__init__.py": "",
            "pkg/worker.py": "def clean(value):\n    return value\n",
            "app.py": (
                "from pkg.worker import clean\n"
                "clean('first', value='second')\n"
            ),
        })
        self.assertIn(
            "parameter_bound_more_than_once",
            {item["code"] for item in result.diagnostics},
        )

    def test_unresolved_dynamic_call_does_not_create_transfer(self):
        result = analyze_interprocedural_dataflow({
            "app.py": "target = load_target()\nresult = target(value)\n"
        })
        self.assertEqual(result.transfers, ())
        self.assertFalse(result.execution_performed)
        self.assertEqual(result.runtime_reachability, "not_assessed")


if __name__ == "__main__":
    unittest.main()
