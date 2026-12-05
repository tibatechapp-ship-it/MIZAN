"""Tests for the first evidence-bounded Python attack-path slice."""
import unittest

from mizan.attack_paths import analyze_python_attack_paths


class PythonAttackPathTests(unittest.TestCase):
    def test_input_flows_to_process_sink_through_assignments(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "command = input()\n"
            "alias = command\n"
            "subprocess.run(alias, shell=False)\n",
            path="app.py",
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate.source.family, "input")
        self.assertEqual(candidate.source.line, 2)
        self.assertEqual(candidate.sink_kind, "process_execution")
        self.assertEqual(candidate.sink_line, 4)
        self.assertEqual(candidate.via_names, ("command", "alias"))
        self.assertEqual(candidate.runtime_reachability, "not_assessed")
        self.assertEqual(candidate.exploitability, "not_assessed")


    def test_sys_argv_flows_to_os_process_sink(self):
        result = analyze_python_attack_paths(
            "import os, sys\n"
            "target = sys.argv[1]\n"
            "os.system(target)\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_request_data_flows_to_sql_sink(self):
        result = analyze_python_attack_paths(
            "query = request.args.get('q')\n"
            "cursor.execute(query)\n",
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "request")
        self.assertEqual(result.candidates[0].sink_kind, "sql_execution")

    def test_direct_dynamic_evaluation_is_reported(self):
        result = analyze_python_attack_paths("eval(input())\n")
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "dynamic_evaluation")
        self.assertEqual(result.candidates[0].source.line, 1)

    def test_clean_sink_has_no_candidate(self):
        result = analyze_python_attack_paths(
            "import subprocess\nsubprocess.run(['echo', 'safe'])\n"
        )
        self.assertEqual(result.candidates, ())

    def test_source_without_sink_has_no_candidate(self):
        result = analyze_python_attack_paths("value = input()\nprint(value)\n")
        self.assertEqual(result.candidates, ())

    def test_untainted_reassignment_clears_binding(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "command = input()\n"
            "command = 'fixed command'\n"
            "subprocess.run(command)\n"
        )
        self.assertEqual(result.candidates, ())


    def test_augmented_assignment_preserves_source_provenance(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "command = input()\n"
            "command += ' --safe'\n"
            "subprocess.run(command)\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].via_names, ("command", "command"))


    def test_destructuring_assignment_is_reported_and_not_flattened(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "left, right = (input(), 'constant')\n"
            "subprocess.run(right)\n"
        )
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertEqual(
            result.diagnostics[0]["code"],
            "destructuring_assignment_not_analyzed",
        )

    def test_annotation_only_does_not_clear_existing_binding(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "command = input()\n"
            "command: str\n"
            "subprocess.run(command)\n"
        )
        self.assertEqual(len(result.candidates), 1)

    def test_delete_clears_tainted_binding(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "command = input()\n"
            "del command\n"
            "subprocess.run(command)\n"
        )
        self.assertEqual(result.candidates, ())

    def test_function_scopes_do_not_leak_taint(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "def get_value():\n    value = input()\n"
            "def run_command():\n    subprocess.run(value)\n"
        )
        self.assertEqual(result.candidates, ())

    def test_module_scope_taint_does_not_flow_into_function(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "value = input()\n"
            "def run_command():\n    subprocess.run(value)\n"
        )
        self.assertEqual(result.candidates, ())

    def test_if_else_join_preserves_taint_from_any_branch(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "value = input()\n"
            "if enabled:\n"
            "    value = 'fixed'\n"
            "else:\n"
            "    value = value + ' suffix'\n"
            "os.system(value)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_if_without_else_keeps_implicit_fallthrough_taint(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "value = input()\n"
            "if enabled:\n"
            "    value = 'fixed'\n"
            "os.system(value)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)

    def test_if_else_both_safe_reassignments_clear_taint(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "value = input()\n"
            "if enabled:\n"
            "    value = 'fixed-left'\n"
            "else:\n"
            "    value = 'fixed-right'\n"
            "os.system(value)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.candidates, ())

    def test_sink_inside_if_branch_is_analyzed(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "value = input()\n"
            "if enabled:\n"
            "    os.system(value)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_line, 4)

    def test_nested_if_else_joins_preserve_tainted_path(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "value = input()\n"
            "if outer:\n"
            "    if inner:\n"
            "        value = 'fixed'\n"
            "    else:\n"
            "        value = value + ' suffix'\n"
            "else:\n"
            "    value = 'also fixed'\n"
            "os.system(value)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)

    def test_terminated_return_branch_is_excluded_from_join(self):
        result = analyze_python_attack_paths(
            "def handler():\n"
            "    value = input()\n"
            "    if enabled:\n"
            "        return\n"
            "    else:\n"
            "        value = 'fixed'\n"
            "    os.system(value)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.candidates, ())

    def test_raise_inside_supported_if_branch_is_analyzed_without_crashing(self):
        result = analyze_python_attack_paths(
            "if enabled:\n"
            "    raise RuntimeError('stop')\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.candidates, ())

    def test_loop_control_flow_is_reported_not_flattened(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "value = input()\n"
            "while enabled:\n    subprocess.run(value)\n"
        )
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.diagnostics[0]["code"], "control_flow_not_analyzed")


    def test_if_join_preserves_taint_on_implicit_fallthrough(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "command = input()\n"
            "if enabled:\n    command = 'fixed'\n"
            "subprocess.run(command)\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.status, "complete")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_syntax_error_is_incomplete_and_has_no_paths(self):
        result = analyze_python_attack_paths("if :\n")
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.diagnostics[0]["code"], "python_syntax_error")


    def test_flow_inside_one_function_is_supported(self):
        result = analyze_python_attack_paths(
            "def handler():\n"
            "    command = input()\n"
            "    os.system(command)\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].scope, "handler@1")


    def test_return_expression_is_checked_for_sink(self):
        result = analyze_python_attack_paths(
            "def handler():\n"
            "    return eval(input())\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "dynamic_evaluation")
        self.assertEqual(result.candidates[0].scope, "handler@1")

    def test_same_file_direct_call_propagates_tainted_argument_to_parameter(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "def execute(command):\n"
            "    subprocess.run(command)\n"
            "def handler():\n"
            "    command = input()\n"
            "    execute(command)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")
        self.assertIn("execute@2 via handler@4:6", result.candidates[0].scope)

    def test_same_file_nested_direct_call_chain_propagates_argument(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def outer(value):\n"
            "    inner(value)\n"
            "def inner(command):\n"
            "    os.system(command)\n"
            "def handler():\n"
            "    outer(input())\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")
        self.assertIn("inner@4 via outer@2", result.candidates[0].scope)

    def test_same_file_direct_call_supports_keyword_argument_binding(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def run(command):\n"
            "    os.system(command)\n"
            "run(command=input())\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")

    def test_same_file_call_contexts_do_not_leak_between_call_sites(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "def execute(command):\n"
            "    subprocess.run(command)\n"
            "def safe():\n"
            "    execute('fixed')\n"
            "def unsafe():\n"
            "    execute(input())\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertIn("unsafe@6:7", result.candidates[0].scope)

    def test_direct_call_return_value_uses_explicit_source_summary(self):
        result = analyze_python_attack_paths(
            "import subprocess\\n"
            "def produce():\\n"
            "    return input()\\n"
            "def execute(command):\\n"
            "    subprocess.run(command)\\n"
            "execute(produce())\\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_shadowed_function_name_is_not_resolved_as_direct_call(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "def execute(command):\n"
            "    subprocess.run(command)\n"
            "def handler(execute):\n"
            "    execute(input())\n"
        )
        self.assertEqual(result.candidates, ())

    def test_async_function_call_is_not_treated_as_synchronous_flow(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "async def produce():\n"
            "    return input()\n"
            "async def handler():\n"
            "    command = await produce()\n"
            "    os.system(command)\n"
        )
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn(
            "unsupported_direct_call_target",
            [item["code"] for item in result.diagnostics],
        )

    def test_positional_only_parameter_is_not_bound_by_keyword(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def run(command, /):\n"
            "    os.system(command)\n"
            "run(command=input())\n"
        )
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn(
            "dynamic_call_binding_not_analyzed",
            [item["code"] for item in result.diagnostics],
        )

    def test_recursive_direct_call_is_reported_and_not_expanded(self):
        result = analyze_python_attack_paths(
            "def first(command):\n"
            "    second(command)\n"
            "def second(command):\n"
            "    first(command)\n"
            "def handler():\n"
            "    first(input())\n"
        )
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn(
            "recursive_call_not_analyzed",
            [item["code"] for item in result.diagnostics],
        )

    def test_direct_call_returning_parameter_flows_back_to_caller(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def identity(value):\n"
            "    return value\n"
            "command = identity(input())\n"
            "os.system(command)\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_direct_call_returning_local_alias_preserves_provenance(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "def copy_value(value):\n"
            "    alias = value\n"
            "    return alias\n"
            "command = copy_value(value=input())\n"
            "subprocess.run(command)\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")

    def test_direct_call_returning_request_source_flows_to_sink(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def get_command():\n"
            "    return input()\n"
            "os.system(get_command())\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")

    def test_safe_constant_return_does_not_inherit_argument_taint(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def safe_command(value):\n"
            "    return 'echo fixed'\n"
            "os.system(safe_command(input()))\n"
        )
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "complete")

    def test_composed_helper_return_summary_is_diagnosed_not_inferred(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def identity(value):\n"
            "    return value\n"
            "def wrapper(value):\n"
            "    return identity(value)\n"
            "os.system(wrapper(input()))\n"
        )
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn(
            "composed_return_summary_not_analyzed",
            [item["code"] for item in result.diagnostics],
        )

    def test_if_branch_return_summary_preserves_reachable_parameter(self):
        result = analyze_python_attack_paths(
            "import os\n"
            "def maybe(value):\n"
            "    if enabled:\n"
            "        return value\n"
            "    return 'safe'\n"
            "os.system(maybe(input()))\n"
        )
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")

    def test_flask_restful_reqparse_parse_args_flows_to_sql_sink(self):
        result = analyze_python_attack_paths(
            "from flask_restful import reqparse\n"
            "def handler():\n"
            "    parser = reqparse.RequestParser()\n"
            "    parser.add_argument('query', required=True)\n"
            "    args = parser.parse_args()\n"
            "    db_credentials = {'query': args['query']}\n"
            "    cursor.execute(db_credentials['query'])\n"
        )
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate.source.family, "request")
        self.assertEqual(candidate.source.expression, "parser.parse_args()")
        self.assertEqual(candidate.sink_kind, "sql_execution")
        self.assertEqual(candidate.scope, "handler@2")

    def test_unrelated_parse_args_method_is_not_a_request_source(self):
        result = analyze_python_attack_paths(
            "def handler(parser):\n"
            "    args = parser.parse_args()\n"
            "    cursor.execute(args['query'])\n"
        )
        self.assertEqual(result.candidates, ())

    def test_rebound_request_parser_name_loses_source_identity(self):
        result = analyze_python_attack_paths(
            "from flask_restful import reqparse\n"
            "def handler():\n"
            "    parser = reqparse.RequestParser()\n"
            "    parser = build_custom_parser()\n"
            "    args = parser.parse_args()\n"
            "    cursor.execute(args['query'])\n"
        )
        self.assertEqual(result.candidates, ())

    def test_request_method_is_not_a_source(self):
        result = analyze_python_attack_paths(
            "query = request.method\n"
            "cursor.execute(query)\n"
        )
        self.assertEqual(result.candidates, ())

    def test_lambda_body_is_not_mistaken_for_outer_flow(self):
        result = analyze_python_attack_paths(
            "import subprocess\n"
            "callback = lambda: subprocess.run(input())\n"
        )
        self.assertEqual(result.candidates, ())

    def test_serialized_contract_disclaims_runtime_validation(self):
        report = analyze_python_attack_paths("eval(input())\n").to_dict()
        self.assertEqual(report["schema"], "mizan.attack-path-analysis.v1")
        self.assertFalse(report["execution_performed"])
        self.assertEqual(report["runtime_reachability"], "not_assessed")
        self.assertIn("bounded_same_file_direct_call_flow", report["limitations"])
        self.assertIn("single_function_return_summaries_only", report["limitations"])
        self.assertIn("no_composed_return_summaries", report["limitations"])
        self.assertIn("no_cross_module_flow", report["limitations"])


if __name__ == "__main__":
    unittest.main()
