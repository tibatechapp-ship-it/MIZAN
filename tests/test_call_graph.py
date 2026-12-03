"""Tests for conservative Python call and inheritance analysis."""
import unittest

from mizan.call_graph import analyze_python_call_graph


class PythonCallGraphTests(unittest.TestCase):
    def test_direct_module_and_nested_function_calls(self):
        result = analyze_python_call_graph(
            "def leaf():\n"
            "    return 1\n"
            "def outer():\n"
            "    def inner():\n"
            "        return leaf()\n"
            "    return inner()\n"
            "outer()\n"
        )
        self.assertEqual(result.status, "complete")
        direct = [edge for edge in result.calls if edge.resolution == "direct"]
        self.assertEqual(len(direct), 3)
        self.assertEqual(
            {edge.callee_name for edge in direct},
            {"leaf", "inner", "outer"},
        )
        self.assertTrue(
            all(edge.callee_symbol_id for edge in direct)
        )
        self.assertEqual(
            sum(edge.caller_symbol_id is None for edge in direct),
            1,
        )

    def test_attribute_dispatch_is_not_guessed(self):
        result = analyze_python_call_graph(
            "class Worker:\n"
            "    def run(self):\n"
            "        return self.execute()\n"
            "worker.execute()\n"
        )
        attribute_calls = [
            edge for edge in result.calls
            if edge.callee_name.endswith("execute")
        ]
        self.assertEqual(len(attribute_calls), 2)
        self.assertTrue(
            all(edge.resolution == "unresolved" for edge in attribute_calls)
        )
        self.assertTrue(
            all(edge.callee_symbol_id is None for edge in attribute_calls)
        )

    def test_lambda_body_is_not_attributed_to_enclosing_function(self):
        result = analyze_python_call_graph(
            "def target():\n"
            "    return 1\n"
            "def factory():\n"
            "    return lambda: target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "direct")
        self.assertIsNone(edge.caller_symbol_id)

    def test_builtin_calls_are_classified_separately(self):
        result = analyze_python_call_graph("value = len(items)\n")
        self.assertEqual(len(result.calls), 1)
        self.assertEqual(result.calls[0].resolution, "builtin")
        self.assertIsNone(result.calls[0].callee_symbol_id)

    def test_same_name_in_another_scope_does_not_create_false_edge(self):
        result = analyze_python_call_graph(
            "def target():\n"
            "    return 1\n"
            "def caller():\n"
            "    target = 3\n"
            "    return target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "unresolved")
        self.assertIsNone(edge.callee_symbol_id)

    def test_rebound_function_name_is_not_linked_to_old_definition(self):
        result = analyze_python_call_graph(
            "def execute():\n"
            "    pass\n"
            "execute = 7\n"
            "execute()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "execute")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_direct_class_inheritance_is_linked(self):
        result = analyze_python_call_graph(
            "class Base:\n"
            "    pass\n"
            "class Child(Base):\n"
            "    pass\n"
        )
        self.assertEqual(len(result.inheritance), 1)
        edge = result.inheritance[0]
        self.assertEqual(edge.resolution, "direct")
        self.assertIsNotNone(edge.base_symbol_id)
        self.assertEqual(edge.base_name, "Base")

    def test_rebound_class_name_is_not_linked_as_inheritance(self):
        result = analyze_python_call_graph(
            "class Base:\n"
            "    pass\n"
            "Base = 7\n"
            "class Child(Base):\n"
            "    pass\n"
        )
        edge = next(item for item in result.inheritance if item.base_name == "Base")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.base_symbol_id)

    def test_external_and_attribute_bases_remain_unresolved(self):
        result = analyze_python_call_graph(
            "class Local:\n"
            "    pass\n"
            "class External(RemoteBase):\n"
            "    pass\n"
            "class Qualified(package.Base):\n"
            "    pass\n"
        )
        self.assertEqual(len(result.inheritance), 2)
        self.assertTrue(
            all(edge.resolution == "unresolved" for edge in result.inheritance)
        )
        self.assertTrue(
            all(edge.base_symbol_id is None for edge in result.inheritance)
        )

    def test_resolved_non_class_base_is_not_mislabeled_as_inheritance(self):
        result = analyze_python_call_graph(
            "Base = 3\n"
            "class Child(Base):\n"
            "    pass\n"
        )
        self.assertEqual(result.inheritance[0].resolution, "resolved-non-class")

    def test_syntax_error_fails_closed(self):
        result = analyze_python_call_graph("class Broken(:\n pass\n")
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.calls, ())
        self.assertEqual(result.inheritance, ())

    def test_inheritance_before_reassignment_keeps_original_binding(self):
        result = analyze_python_call_graph(
            "class Base:\n    pass\n"
            "class First(Base):\n    pass\n"
            "Base = object\n"
            "class Later(Base):\n    pass\n"
        )
        edges = [edge for edge in result.inheritance if edge.base_name == "Base"]
        self.assertEqual(edges[0].resolution, "direct")
        self.assertEqual(edges[1].resolution, "ambiguous-rebound")
        self.assertIsNone(edges[1].base_symbol_id)

    def test_multiple_reassignments_do_not_restore_old_callable(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "target = 1\n"
            "target = 2\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_branch_local_function_scope_is_not_tainted_by_outer_branch(self):
        result = analyze_python_call_graph(
            "if flag:\n"
            "    def wrapper():\n"
            "        def inner():\n"
            "            pass\n"
            "        inner()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "inner")
        self.assertEqual(edge.resolution, "direct")
        self.assertIsNotNone(edge.callee_symbol_id)


    def test_deferred_function_body_does_not_assume_definition_time_binding(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "def wrapper():\n    target()\n"
            "target = 7\n"
            "wrapper()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_branch_join_with_reassignment_in_only_one_arm_is_uncertain(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "if flag:\n    target = 7\n"
            "else:\n    pass\n"
            "target()\n"
        )
        edge = next(
            edge for edge in result.calls
            if edge.callee_name == "target" and edge.span.start_line == 7
        )
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_branch_join_with_rebinding_in_both_arms_is_uncertain(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "if flag:\n    target = left\n"
            "else:\n    target = right\n"
            "target()\n"
        )
        edge = next(
            edge for edge in result.calls
            if edge.callee_name == "target" and edge.span.start_line == 7
        )
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_method_body_binding_is_not_treated_as_definition_time_execution(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "class Worker:\n"
            "    def run(self):\n        target()\n"
            "target = 7\n"
            "Worker().run()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)


    def test_global_write_in_another_deferred_function_makes_outer_read_uncertain(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "def reader():\n    target()\n"
            "def mutate():\n    global target\n    target = 0\n"
            "reader()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_nonlocal_write_after_nested_reader_definition_is_uncertain(self):
        result = analyze_python_call_graph(
            "def outer():\n"
            "    def target():\n        pass\n"
            "    def reader():\n        target()\n"
            "    def mutate():\n        nonlocal target\n        target = 0\n"
            "    return reader\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)


    def test_repeated_analysis_is_deterministic(self):
        source = (
            "def target():\n    pass\n"
            "def caller():\n    target()\n"
            "caller()\n"
        )
        first = analyze_python_call_graph(source)
        second = analyze_python_call_graph(source)
        self.assertEqual(first, second)

    def test_class_body_uses_definition_time_binding(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "class Registry:\n"
            "    target()\n"
            "target = 7\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "direct")
        self.assertIsNotNone(edge.callee_symbol_id)

    def test_try_body_rebinding_is_uncertain_after_exception_join(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "try:\n"
            "    target = 7\n"
            "except Exception:\n"
            "    pass\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_empty_iterable_loop_is_not_assumed_to_preserve_binding(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "for item in ():\n"
            "    target = item\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)


    def test_finally_rebinding_remains_conservative_after_try(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "try:\n    pass\n"
            "finally:\n    target = 7\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_break_path_does_not_restore_pre_loop_callable(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "for item in values:\n"
            "    target = item\n"
            "    break\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_continue_path_does_not_restore_pre_loop_callable(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "for item in values:\n"
            "    target = item\n"
            "    continue\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)

    def test_multiple_deferred_global_writers_keep_module_binding_uncertain(self):
        result = analyze_python_call_graph(
            "def target():\n    pass\n"
            "def first_writer():\n    global target\n    target = 1\n"
            "def second_writer():\n    global target\n    target = 2\n"
            "target()\n"
        )
        edge = next(edge for edge in result.calls if edge.callee_name == "target")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.callee_symbol_id)


    def test_call_after_except_target_cleanup_is_not_linked(self):
        result = analyze_python_call_graph(
            "def error():\n"
            "    pass\n"
            "try:\n"
            "    raise ValueError()\n"
            "except ValueError as error:\n"
            "    error()\n"
            "error()\n"
        )
        edges = [edge for edge in result.calls if edge.callee_name == "error"]
        self.assertEqual(len(edges), 2)
        self.assertEqual(edges[0].resolution, "unresolved")
        self.assertEqual(edges[1].resolution, "unresolved")
        self.assertIsNone(edges[1].callee_symbol_id)


if __name__ == "__main__":
    unittest.main()
