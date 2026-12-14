"""Tests for conservative cross-module attack-path candidates."""
import unittest

from mizan.project_attack_paths import analyze_project_attack_paths


class ProjectAttackPathTests(unittest.TestCase):
    def test_direct_source_argument_crosses_module_boundary_to_process_sink(self):
        result = analyze_project_attack_paths({
            "web.py": "from worker import run\nrun(input())\n",
            "worker.py": (
                "import subprocess\n"
                "def run(command):\n"
                "    subprocess.run(command, shell=True)\n"
            ),
        })
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate["source"]["path"], "web.py")
        self.assertEqual(candidate["sink"]["path"], "worker.py")
        self.assertEqual(candidate["sink"]["kind"], "process_execution")
        self.assertEqual(candidate["parameter"], "command")
        self.assertEqual(candidate["runtime_reachability"], "not_assessed")
        self.assertFalse(result.execution_performed)

    def test_source_alias_in_caller_crosses_module_boundary(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from db import execute\n"
                "query = request.args.get('q')\n"
                "execute(query)\n"
            ),
            "db.py": (
                "def execute(statement):\n"
                "    cursor.execute(statement)\n"
            ),
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["source"]["family"], "request")
        self.assertEqual(result.candidates[0]["sink"]["kind"], "sql_execution")

    def test_multihop_taint_crosses_three_imported_function_boundaries(self):
        result = analyze_project_attack_paths({
            "entry.py": "from service import dispatch\ndispatch(input())\n",
            "service.py": (
                "from repository import fetch\n"
                "def dispatch(command):\n"
                "    fetch(command)\n"
            ),
            "repository.py": (
                "from database import execute\n"
                "def fetch(query):\n"
                "    execute(query)\n"
            ),
            "database.py": (
                "def execute(statement):\n"
                "    cursor.execute(statement)\n"
            ),
        })
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate["source"]["path"], "entry.py")
        self.assertEqual(candidate["sink"]["path"], "database.py")
        self.assertEqual(candidate["sink"]["kind"], "sql_execution")
        self.assertEqual(candidate["trace_depth"], 3)
        self.assertEqual(
            [step["callee"] for step in candidate["call_path"]],
            ["dispatch", "fetch", "execute"],
        )
        self.assertEqual(
            [step["bindings"][0]["parameter"] for step in candidate["call_path"]],
            ["command", "query", "statement"],
        )
        self.assertTrue(all(
            step["bindings"][0]["tainted"] for step in candidate["call_path"]
        ))
        self.assertTrue(all(
            step["resolution_status"] == "resolved"
            for step in candidate["call_path"]
        ))
        self.assertEqual(candidate["runtime_reachability"], "not_assessed")

    def test_multihop_keyword_arguments_preserve_parameter_binding(self):
        result = analyze_project_attack_paths({
            "entry.py": "from service import dispatch\ndispatch(command=input())\n",
            "service.py": (
                "from repository import fetch\n"
                "def dispatch(command):\n"
                "    fetch(query=command)\n"
            ),
            "repository.py": (
                "from database import execute\n"
                "def fetch(query):\n"
                "    execute(statement=query)\n"
            ),
            "database.py": (
                "def execute(statement):\n"
                "    cursor.execute(statement)\n"
            ),
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["parameter"], "statement")
        self.assertEqual(result.candidates[0]["trace_depth"], 3)

    def test_multihop_does_not_taint_unrelated_arguments(self):
        result = analyze_project_attack_paths({
            "entry.py": "from service import dispatch\ndispatch(input(), 'trusted')\n",
            "service.py": (
                "from repository import consume\n"
                "def dispatch(untrusted, trusted):\n"
                "    consume(trusted)\n"
            ),
            "repository.py": (
                "def consume(value):\n"
                "    eval(value)\n"
            ),
        })
        self.assertEqual(result.candidates, ())

    def test_multihop_cycle_is_detected_without_infinite_recursion(self):
        result = analyze_project_attack_paths({
            "entry.py": "from service import dispatch\ndispatch(input())\n",
            "service.py": (
                "from repository import fetch\n"
                "def dispatch(command):\n"
                "    fetch(command)\n"
            ),
            "repository.py": (
                "from service import dispatch\n"
                "def fetch(query):\n"
                "    dispatch(query)\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("interprocedural_cycle_detected", {
            item["code"] for item in result.diagnostics
        })
        self.assertEqual(result.status, "partial")

    def test_call_depth_budget_returns_partial(self):
        result = analyze_project_attack_paths({
            "entry.py": "from service import dispatch\ndispatch(input())\n",
            "service.py": (
                "from repository import fetch\n"
                "def dispatch(command):\n"
                "    fetch(command)\n"
            ),
            "repository.py": (
                "from database import execute\n"
                "def fetch(query):\n"
                "    execute(query)\n"
            ),
            "database.py": (
                "def execute(statement):\n"
                "    cursor.execute(statement)\n"
            ),
        }, max_call_depth=2)
        self.assertEqual(result.status, "partial")
        self.assertIn("max_depth_reached", {
            item["code"] for item in result.diagnostics
        })
        self.assertEqual(result.candidates, ())

    def test_work_node_budget_returns_partial(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": "def run(value):\n    eval(value)\n",
        }, max_nodes=1)
        self.assertEqual(result.status, "partial")
        self.assertIn("max_nodes_reached", {
            item["code"] for item in result.diagnostics
        })

    def test_path_budget_returns_partial(self):
        result = analyze_project_attack_paths({
            "entry.py": "from service import dispatch\ndispatch(input())\n",
            "service.py": (
                "from repository import fetch\n"
                "def dispatch(command):\n"
                "    fetch(command)\n"
            ),
            "repository.py": (
                "def fetch(query):\n"
                "    eval(query)\n"
            ),
        }, max_paths=1)
        self.assertEqual(result.status, "partial")
        self.assertIn("max_paths_reached", {
            item["code"] for item in result.diagnostics
        })

    def test_source_byte_budget_fails_closed_before_analysis(self):
        result = analyze_project_attack_paths({
            "entry.py": "value = input()\n",
        }, max_source_bytes=1)
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.candidates, ())
        self.assertIn("source_byte_budget_reached", {
            item["code"] for item in result.diagnostics
        })

    def test_analysis_timeout_returns_partial(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": "def run(value):\n    eval(value)\n",
        }, max_analysis_seconds=1e-12)
        self.assertEqual(result.status, "partial")
        self.assertIn("analysis_timeout", {
            item["code"] for item in result.diagnostics
        })

    def test_cancellation_preserves_candidates_already_proven(self):
        checks = {"count": 0}

        def cancel_after_first_candidate():
            checks["count"] += 1
            return checks["count"] >= 7

        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "run(input())\n"
                "run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        }, cancel_check=cancel_after_first_candidate)
        self.assertEqual(result.status, "partial")
        self.assertEqual(len(result.candidates), 1)
        self.assertIn("analysis_cancelled", {
            item["code"] for item in result.diagnostics
        })

    def test_invalid_resource_budget_fails_closed(self):
        result = analyze_project_attack_paths({
            "entry.py": "value = input()\n",
        }, max_nodes=0)
        self.assertEqual(result.status, "failed")
        self.assertIn("invalid_analysis_limit", {
            item["code"] for item in result.diagnostics
        })

    def test_ambiguous_imported_symbol_is_not_guessed(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": (
                "def run(value):\n    eval(value)\n"
                "def run(other):\n    exec(other)\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("unresolved_or_ambiguous_imported_symbol", {
            item["code"] for item in result.diagnostics
        })

    def test_from_import_alias_binds_to_the_imported_module(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run as execute\nexecute(input())\n",
            "worker.py": "def run(command):\n    eval(command)\n",
            "unrelated.py": "def execute(command):\n    exec(command)\n",
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["sink"]["path"], "worker.py")

    def test_unaliased_module_import_binds_attribute_call(self):
        result = analyze_project_attack_paths({
            "entry.py": "import worker\nworker.run(input())\n",
            "worker.py": "def run(command):\n    eval(command)\n",
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["sink"]["path"], "worker.py")

    def test_module_import_alias_binds_attribute_call(self):
        result = analyze_project_attack_paths({
            "entry.py": "import worker as w\nw.run(input())\n",
            "worker.py": "def run(command):\n    eval(command)\n",
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["sink"]["path"], "worker.py")

    def test_unknown_control_flow_invalidates_prior_import_binding(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "if flag:\n"
                "    run = local_handler\n"
                "run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("caller_control_flow_not_analyzed", {
            item["code"] for item in result.diagnostics
        })

    def test_function_local_assignment_shadows_module_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def entry():\n"
                "    run = local_handler\n"
                "    run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_function_local_assignment_after_call_shadows_module_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def entry():\n"
                "    run(input())\n"
                "    run = local_handler\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_function_parameter_shadows_module_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def entry(run):\n"
                "    run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_nested_function_binding_shadows_module_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def entry():\n"
                "    run(input())\n"
                "    def run(value):\n"
                "        print(value)\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_nested_class_binding_shadows_module_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def entry():\n"
                "    run(input())\n"
                "    class run: pass\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_comprehension_target_does_not_shadow_enclosing_function(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def entry(items):\n"
                "    values = [item for run in items]\n"
                "    run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(len(result.candidates), 1)

    def test_missing_internal_submodule_is_reported_as_partial(self):
        result = analyze_project_attack_paths({
            "entry.py": "from pkg.worker import run\nrun(input())\n",
            "pkg/__init__.py": "",
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("internal_module_not_in_snapshot", {
            item["code"] for item in result.diagnostics
        })

    def test_external_import_is_not_misclassified_as_missing_internal_module(self):
        result = analyze_project_attack_paths({
            "entry.py": "from subprocess import run\nrun(input())\n",
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "complete")
        self.assertNotIn("internal_module_not_in_snapshot", {
            item["code"] for item in result.diagnostics
        })

    def test_global_declaration_can_resolve_module_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def entry():\n"
                "    global run\n"
                "    run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(len(result.candidates), 1)

    def test_nonlocal_declaration_does_not_resolve_module_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "def outer():\n"
                "    run = local_handler\n"
                "    def inner():\n"
                "        nonlocal run\n"
                "        run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_function_local_import_is_reported_as_unresolved(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "def entry():\n"
                "    from worker import run\n"
                "    run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("scoped_import_not_resolved", {
            item["code"] for item in result.diagnostics
        })

    def test_import_binding_respects_order_and_rebinding(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from safe import run\n"
                "run(input())\n"
                "from unsafe import run\n"
                "run(input())\n"
            ),
            "safe.py": "def run(value):\n    print(value)\n",
            "unsafe.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["sink"]["path"], "unsafe.py")
        self.assertEqual(result.candidates[0]["call"]["line"], 4)

    def test_assignment_shadowing_import_fails_closed(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "run = local_handler\n"
                "run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_import_binding_rejects_same_name_from_unimported_module(self):
        result = analyze_project_attack_paths({
            "entry.py": "from safe import run\nrun(input())\n",
            "safe.py": "def run(value):\n    print(value)\n",
            "unsafe.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())

    def test_class_method_is_not_mistaken_for_module_function(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": (
                "class Worker:\n"
                "    def run(self, value):\n"
                "        eval(value)\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("unresolved_or_ambiguous_imported_symbol", {
            item["code"] for item in result.diagnostics
        })

    def test_function_inside_module_if_is_not_treated_as_export(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": (
                "if FEATURE_ENABLED:\n"
                "    def run(value):\n"
                "        eval(value)\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        diagnostic = next(
            item for item in result.diagnostics
            if item["code"] == "conditional_module_function_not_exported"
        )
        self.assertEqual(diagnostic["path"], "worker.py")
        self.assertEqual(diagnostic["name"], "run")
        self.assertEqual(diagnostic["line"], 2)

    def test_function_inside_module_try_is_not_treated_as_export(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": (
                "try:\n"
                "    configure()\n"
                "    def run(value):\n"
                "        eval(value)\n"
                "except RuntimeError:\n"
                "    pass\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("conditional_module_function_not_exported", {
            item["code"] for item in result.diagnostics
        })

    def test_function_inside_module_loop_is_not_treated_as_export(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": (
                "for enabled in flags:\n"
                "    def run(value):\n"
                "        eval(value)\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("conditional_module_function_not_exported", {
            item["code"] for item in result.diagnostics
        })

    def test_nested_function_is_not_mistaken_for_module_export(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": (
                "def outer():\n"
                "    def run(value):\n"
                "        eval(value)\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("unresolved_or_ambiguous_imported_symbol", {
            item["code"] for item in result.diagnostics
        })

    def test_keyword_argument_binds_to_matching_parameter(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(command=input())\n",
            "worker.py": "def run(command):\n    eval(command)\n",
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["parameter"], "command")

    def test_star_argument_binding_fails_closed(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nargs = [input()]\nrun(*args)\n",
            "worker.py": "def run(command):\n    eval(command)\n",
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("call_argument_binding_not_resolved", {
            item["code"] for item in result.diagnostics
        })

    def test_missing_or_dynamic_flow_is_not_reported_as_proven(self):
        result = analyze_project_attack_paths({
            "entry.py": "dispatch(input())\n",
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "complete")

    def test_invalid_python_is_reported_as_partial(self):
        result = analyze_project_attack_paths({
            "entry.py": "if :\n",
            "worker.py": "def run(value):\n    eval(value)\n",
        })
        self.assertEqual(result.status, "partial")
        self.assertIn("python_syntax_error", {
            item["code"] for item in result.diagnostics
        })

    def test_candidate_limit_reports_partial_only_after_exceeding_cap(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from worker import run\n"
                "run(input())\n"
                "run(input())\n"
            ),
            "worker.py": "def run(value):\n    eval(value)\n",
        }, max_candidates=1)
        self.assertEqual(result.status, "partial")
        self.assertEqual(len(result.candidates), 1)
        self.assertIn("candidate_limit_reached", {
            item["code"] for item in result.diagnostics
        })

    def test_exact_candidate_limit_is_not_reported_as_truncated(self):
        result = analyze_project_attack_paths({
            "entry.py": "from worker import run\nrun(input())\n",
            "worker.py": "def run(value):\n    eval(value)\n",
        }, max_candidates=1)
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)

    def test_invalid_candidate_limit_fails_closed(self):
        result = analyze_project_attack_paths({
            "entry.py": "x = input()\n",
        }, max_candidates=0)
        self.assertEqual(result.status, "failed")
        self.assertIn("invalid_analysis_limit", {
            item["code"] for item in result.diagnostics
        })

    def test_file_limit_fails_closed(self):
        result = analyze_project_attack_paths(
            {"a.py": "x = 1\n", "b.py": "y = 2\n"},
            max_files=1,
        )
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.candidates, ())


    def test_direct_parameter_return_flows_to_caller_sink(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    return data\n"
            ),
        })
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate["sink"]["kind"], "dynamic_evaluation")
        self.assertEqual(candidate["return_flow"][0]["return_parameter"], "data")
        self.assertEqual(candidate["return_flow"][0]["return_lines"], [2])
        self.assertEqual(candidate["runtime_reachability"], "not_assessed")

    def test_multiple_same_parameter_returns_are_preserved_without_joining(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    return data\n"
                "    return data\n"
            ),
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0]["return_flow"][0]["return_lines"], [2, 3])

    def test_return_flow_tracks_straight_line_parameter_alias(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    alias = data\n"
                "    return alias\n"
            ),
        })
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(
            result.candidates[0]["return_flow"][0]["return_parameter"], "data"
        )

    def test_return_flow_does_not_follow_overwritten_alias(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    alias = data\n"
                "    alias = 'safe'\n"
                "    return alias\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("non_parameter_return_not_resolved", {
            item["code"] for item in result.diagnostics
        })

    def test_return_flow_does_not_follow_augmented_alias(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    alias = data\n"
                "    alias += '_suffix'\n"
                "    return alias\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("non_parameter_return_not_resolved", {
            item["code"] for item in result.diagnostics
        })

    def test_return_flow_does_not_follow_deleted_alias(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    alias = data\n"
                "    del alias\n"
                "    return alias\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("non_parameter_return_not_resolved", {
            item["code"] for item in result.diagnostics
        })

    def test_try_star_return_flow_is_not_resolved(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    try:\n"
                "        return data\n"
                "    except* Exception:\n"
                "        return 'safe'\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("control_flow_return_not_resolved", {
            item["code"] for item in result.diagnostics
        })

    def test_branching_return_flow_is_not_guessed(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\n"
                "value = passthrough(input())\n"
                "eval(value)\n"
            ),
            "service.py": (
                "def passthrough(data):\n"
                "    if enabled:\n"
                "        return data\n"
                "    return 'safe'\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("control_flow_return_not_resolved", {
            item["code"] for item in result.diagnostics
        })


    def test_return_flow_resolves_one_nested_imported_call(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\\n"
                "value = passthrough(input())\\n"
                "eval(value)\\n"
            ),
            "service.py": (
                "from normalizer import normalize\\n"
                "def passthrough(data):\\n"
                "    return normalize(data)\\n"
            ),
            "normalizer.py": "def normalize(value):\\n    return value\\n",
        })
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        flow = result.candidates[0]["return_flow"]
        self.assertEqual(len(flow), 2)
        self.assertEqual(flow[1]["callee"], "normalize")
        self.assertEqual(flow[1]["evidence_status"], "static_nested_call_return")

    def test_return_flow_resolves_two_nested_call_levels(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\\n"
                "value = passthrough(input())\\n"
                "eval(value)\\n"
            ),
            "service.py": (
                "from middle import normalize\\n"
                "def passthrough(data):\\n"
                "    return normalize(data)\\n"
            ),
            "middle.py": (
                "from leaf import identity\\n"
                "def normalize(value):\\n"
                "    return identity(value)\\n"
            ),
            "leaf.py": "def identity(item):\\n    return item\\n",
        })
        self.assertEqual(result.status, "complete")
        self.assertEqual(len(result.candidates), 1)
        flow = result.candidates[0]["return_flow"]
        self.assertEqual(len(flow), 3)
        self.assertEqual([step["callee"] for step in flow[1:]], ["identity", "normalize"])

    def test_return_flow_rejects_ambiguous_nested_import(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\\n"
                "value = passthrough(input())\\n"
                "eval(value)\\n"
            ),
            "service.py": (
                "from normalizer import normalize\\n"
                "def passthrough(data):\\n"
                "    return normalize(data)\\n"
            ),
            "normalizer.py": (
                "def normalize(value):\\n    return value\\n"
                "def normalize(other):\\n    return other\\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("return_call_symbol_not_unique", {
            item["code"] for item in result.diagnostics
        })

    def test_return_flow_detects_nested_return_cycle(self):
        result = analyze_project_attack_paths({
            "entry.py": (
                "from service import passthrough\\n"
                "value = passthrough(input())\\n"
                "eval(value)\\n"
            ),
            "service.py": (
                "from middle import normalize\\n"
                "def passthrough(data):\\n"
                "    return normalize(data)\\n"
            ),
            "middle.py": (
                "from service import passthrough\\n"
                "def normalize(value):\\n"
                "    return passthrough(value)\\n"
            ),
        })
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn("return_flow_cycle_detected", {
            item["code"] for item in result.diagnostics
        })


if __name__ == "__main__":
    unittest.main()
