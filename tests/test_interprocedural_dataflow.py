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

    def test_unresolved_dynamic_call_does_not_create_transfer(self):
        result = analyze_interprocedural_dataflow({
            "app.py": "target = load_target()\nresult = target(value)\n"
        })
        self.assertEqual(result.transfers, ())
        self.assertFalse(result.execution_performed)
        self.assertEqual(result.runtime_reachability, "not_assessed")


if __name__ == "__main__":
    unittest.main()
