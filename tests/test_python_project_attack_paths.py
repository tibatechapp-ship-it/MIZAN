"""Tests for bounded cross-module Python attack-path analysis."""
from pathlib import Path
import unittest

from mizan.python_project_attack_paths import analyze_python_project_attack_paths


class PythonProjectAttackPathTests(unittest.TestCase):
    def test_postgraas_confirmed_cve_path_crosses_factory_method_and_modules(self):
        root = (
            Path(__file__).resolve().parents[1]
            / "benchmarks"
            / "attack_paths"
            / "project_fixtures"
            / "postgraas_vulnerable"
        )
        sources = {
            path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
            for path in root.rglob("*.py")
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertGreaterEqual(result.file_count, 6)
        self.assertTrue(result.candidates)
        self.assertTrue(all(item.sink_kind == "sql_execution" for item in result.candidates))
        self.assertTrue(all(item.source.family == "request" for item in result.candidates))
        for candidate in result.candidates:
            self.assertFalse(any(
                left == right
                for left, right in zip(candidate.via_names, candidate.via_names[1:])
            ), candidate.via_names)
        self.assertTrue(any(
            item.sink_line in {22, 24}
            and "create_postgres_db" in item.via_names
            and "check_db_or_user_exists" in item.via_names
            for item in result.candidates
        ))
        self.assertFalse(result.execution_performed)
        self.assertEqual(result.to_dict()["schema"], "mizan.python-project-attack-path.v1")

    def test_explicit_import_propagates_input_to_sink_in_another_module(self):
        sources = {
            "app.py": (
                "from pkg.db import run\n"
                "def handler():\n"
                "    run(input())\n"
            ),
            "pkg/__init__.py": "",
            "pkg/db.py": (
                "import subprocess\n"
                "def run(command):\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "input")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_parameterized_sql_does_not_taint_the_query_argument(self):
        sources = {
            "app.py": (
                "from pkg.db import run_query\n"
                "def handler():\n"
                "    run_query(input(), (input(),))\n"
            ),
            "pkg/__init__.py": "",
            "pkg/db.py": (
                "def run_query(query, params):\n"
                "    cursor.execute('SELECT * FROM users WHERE name = %s', params)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_annotated_request_parser_assignment_is_a_source(self):
        sources = {
            "app.py": (
                "from flask_restful import reqparse\n"
                "def handler():\n"
                "    parser: reqparse.RequestParser = reqparse.RequestParser()\n"
                "    args = parser.parse_args()\n"
                "    cursor.execute(args['query'])\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "request")
        self.assertEqual(result.candidates[0].sink_kind, "sql_execution")

    def test_parser_rebinding_in_bounded_loop_invalidates_source(self):
        sources = {
            "app.py": (
                "from flask_restful import reqparse\n"
                "def handler():\n"
                "    parser = reqparse.RequestParser()\n"
                "    for parser in parser_factory():\n"
                "        pass\n"
                "    args = parser.parse_args()\n"
                "    cursor.execute(args['query'])\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())
        self.assertIn(
            "project_loop_binding_not_analyzed",
            {item["code"] for item in result.diagnostics},
        )

    def test_parser_destructuring_rebinding_invalidates_source(self):
        sources = {
            "app.py": (
                "from flask_restful import reqparse\n"
                "def handler():\n"
                "    parser = reqparse.RequestParser()\n"
                "    parser, other = make_pair()\n"
                "    args = parser.parse_args()\n"
                "    cursor.execute(args['query'])\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_aliased_current_app_uses_explicit_backend_factory(self):
        sources = {
            "app.py": (
                "from flask import current_app as ca\n"
                "from flask_restful import reqparse\n"
                "from pkg.backend import get_backend\n"
                "app.postgraas_backend = get_backend()\n"
                "def handler():\n"
                "    parser = reqparse.RequestParser()\n"
                "    args = parser.parse_args()\n"
                "    ca.postgraas_backend.run(args['query'])\n"
            ),
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class Backend:\n"
                "    def run(self, query):\n"
                "        cursor.execute(query)\n"
                "def get_backend():\n"
                "    return Backend()\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "sql_execution")

    def test_local_current_app_alias_rebinding_disables_backend_resolution(self):
        sources = {
            "app.py": (
                "from flask import current_app as ca\n"
                "from flask_restful import reqparse\n"
                "from pkg.backend import get_backend\n"
                "app.postgraas_backend = get_backend()\n"
                "def handler(ca):\n"
                "    parser = reqparse.RequestParser()\n"
                "    args = parser.parse_args()\n"
                "    ca.postgraas_backend.run(args['query'])\n"
            ),
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class Backend:\n"
                "    def run(self, query):\n"
                "        cursor.execute(query)\n"
                "def get_backend():\n"
                "    return Backend()\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_distinct_backend_factory_sets_are_not_globally_unioned(self):
        sources = {
            "app.py": (
                "from flask import current_app\n"
                "from flask_restful import reqparse\n"
                "from pkg.one import get_one\n"
                "from pkg.two import get_two\n"
                "app_one.postgraas_backend = get_one()\n"
                "app_two.postgraas_backend = get_two()\n"
                "def handler():\n"
                "    parser = reqparse.RequestParser()\n"
                "    args = parser.parse_args()\n"
                "    current_app.postgraas_backend.run(args['query'])\n"
            ),
            "pkg/__init__.py": "",
            "pkg/one.py": (
                "class BackendOne:\n"
                "    def run(self, query):\n"
                "        cursor.execute(query)\n"
                "def get_one():\n"
                "    return BackendOne()\n"
            ),
            "pkg/two.py": (
                "class BackendTwo:\n"
                "    def run(self, query):\n"
                "        cursor.execute(query)\n"
                "def get_two():\n"
                "    return BackendTwo()\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())
        self.assertIn(
            "project_backend_factory_ambiguous",
            {item["code"] for item in result.diagnostics},
        )

    def test_shadowed_flask_restful_reqparse_alias_is_not_a_source(self):
        sources = {
            "app.py": (
                "from flask_restful import reqparse\n"
                "def handler(reqparse):\n"
                "    parser = reqparse.RequestParser()\n"
                "    args = parser.parse_args()\n"
                "    cursor.execute(args['query'])\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())


    def test_except_target_binding_is_cleared_after_handler(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler():\n"
                "    try:\n"
                "        raise RuntimeError()\n"
                "    except Exception as error:\n"
                "        pass\n"
                "    subprocess.run(error)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        # Python deletes the except target after the handler; the earlier
        # tainted value must not leak through that rebinding/deletion.
        self.assertEqual(result.candidates, ())

    def test_try_except_paths_join_tainted_and_untainted_values(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler(flag):\n"
                "    command = 'safe'\n"
                "    try:\n"
                "        command = input()\n"
                "    except ValueError:\n"
                "        command = 'safe'\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_finally_reassignment_clears_tainted_binding(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler():\n"
                "    command = input()\n"
                "    try:\n"
                "        pass\n"
                "    finally:\n"
                "        command = 'fixed'\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())


    def test_for_loop_joins_zero_iteration_and_tainted_iteration_paths(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler(items):\n"
                "    command = 'safe'\n"
                "    for item in items:\n"
                "        command = input()\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")
        self.assertNotIn(
            "project_control_flow_not_analyzed",
            {item["code"] for item in result.diagnostics},
        )

    def test_loop_fixed_point_propagates_taint_through_loop_carried_binding(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler(flag):\n"
                "    command = 'safe'\n"
                "    alias = command\n"
                "    while flag:\n"
                "        alias = input()\n"
                "        command = alias\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_loop_with_break_invalidates_written_binding(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler(items):\n"
                "    command = input()\n"
                "    for item in items:\n"
                "        command = 'safe'\n"
                "        break\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())
        self.assertIn(
            "project_control_flow_not_analyzed",
            {item["code"] for item in result.diagnostics},
        )



    def test_try_handler_receives_bindings_assigned_before_later_raise(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler():\n"
                "    command = 'safe'\n"
                "    try:\n"
                "        command = input()\n"
                "        raise ValueError()\n"
                "    except ValueError:\n"
                "        subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_try_else_is_not_analyzed_when_try_suite_always_raises(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler():\n"
                "    command = 'safe'\n"
                "    try:\n"
                "        raise ValueError()\n"
                "    except ValueError:\n"
                "        pass\n"
                "    else:\n"
                "        command = input()\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())



    def test_django_raw_detects_dynamic_sql_text(self):
        sources = {
            "app.py": (
                "def handler():\n"
                "    query = 'SELECT * FROM users WHERE name = ' + input()\n"
                "    User.objects.raw(query, params=['fixed'])\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "sql_execution")

    def test_django_raw_does_not_taint_sql_from_bound_params(self):
        sources = {
            "app.py": (
                "def handler():\n"
                "    query = 'SELECT * FROM users WHERE name = %s'\n"
                "    User.objects.raw(query, params=[input()])\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_sqlalchemy_exec_driver_sql_detects_dynamic_sql_text(self):
        sources = {
            "app.py": (
                "def handler(connection):\n"
                "    query = 'SELECT * FROM users WHERE name = ' + input()\n"
                "    connection.exec_driver_sql(query, {'name': 'fixed'})\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "sql_execution")

    def test_sqlalchemy_execute_does_not_taint_static_text_from_bound_params(self):
        sources = {
            "app.py": (
                "from sqlalchemy import text\n"
                "def handler(session):\n"
                "    statement = text('SELECT * FROM users WHERE name = :name')\n"
                "    session.execute(statement, {'name': input()})\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())



    def test_return_stops_flow_to_later_sink(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler():\n"
                "    command = input()\n"
                "    return\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_raise_stops_flow_to_later_sink(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler():\n"
                "    command = input()\n"
                "    raise ValueError()\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_if_branch_that_returns_does_not_taint_fallthrough_path(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler(flag):\n"
                "    command = 'safe'\n"
                "    if flag:\n"
                "        command = input()\n"
                "        return\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_finally_does_not_cancel_pending_return(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "def handler():\n"
                "    command = 'safe'\n"
                "    try:\n"
                "        command = input()\n"
                "        return\n"
                "    finally:\n"
                "        marker = 'cleanup'\n"
                "    subprocess.run(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())
        self.assertTrue(any(
            item.get("code") == "project_finally_abrupt_completion_not_fully_modeled"
            for item in result.diagnostics
        ))



    def test_sqlalchemy_execute_detects_dynamic_text_expression(self):
        sources = {
            "app.py": (
                "from sqlalchemy import text\n"
                "def handler(session):\n"
                "    statement = text('SELECT * FROM users WHERE name = ' + input())\n"
                "    session.execute(statement)\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "sql_execution")

    def test_django_structured_filter_is_not_a_raw_sql_sink(self):
        sources = {
            "app.py": (
                "def handler():\n"
                "    User.objects.filter(name=input())\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())

    def test_sqlalchemy_structured_filter_by_is_not_a_raw_sql_sink(self):
        sources = {
            "app.py": (
                "def handler(query):\n"
                "    query.filter_by(name=input())\n"
            ),
        }

        result = analyze_python_project_attack_paths(sources)

        self.assertEqual(result.candidates, ())



    def test_project_file_count_limit_is_explicit(self):
        result = analyze_python_project_attack_paths(
            {"a.py": "value = 1\n", "b.py": "value = 2\n"},
            max_files=1,
        )

        self.assertEqual(result.file_count, 1)
        self.assertTrue(any(
            item.get("code") == "project_file_count_limit"
            for item in result.diagnostics
        ))

    def test_project_source_byte_limit_is_explicit(self):
        result = analyze_python_project_attack_paths(
            {"app.py": "value = 'larger than budget'\n"},
            max_total_bytes=4,
        )

        self.assertEqual(result.file_count, 0)
        self.assertTrue(any(
            item.get("code") == "project_source_byte_limit"
            for item in result.diagnostics
        ))

    def test_project_sha_uses_stable_nul_delimited_sorted_sources(self):
        import hashlib

        sources = {"z.py": "value = 2\n", "a.py": "value = 1\n"}
        result = analyze_python_project_attack_paths(sources)
        expected = hashlib.sha256()
        for path, content in sorted(sources.items()):
            expected.update(path.encode("utf-8"))
            expected.update(b"\0")
            expected.update(content.encode("utf-8"))
            expected.update(b"\0")
        self.assertEqual(result.source_sha256, expected.hexdigest())

    def test_project_sha_only_covers_sources_accepted_by_limits(self):
        import hashlib

        sources = {
            "a.py": "x=1\n",
            "b.py": "this file is beyond the byte budget\n",
        }
        result = analyze_python_project_attack_paths(
            sources, max_total_bytes=len(sources["a.py"].encode("utf-8"))
        )
        expected = hashlib.sha256()
        expected.update(b"a.py")
        expected.update(b"\0")
        expected.update(sources["a.py"].encode("utf-8"))
        expected.update(b"\0")
        self.assertEqual(result.source_sha256, expected.hexdigest())
        self.assertEqual(result.file_count, 1)
        self.assertTrue(any(
            item.get("code") == "project_source_byte_limit"
            for item in result.diagnostics
        ))

    def test_project_file_limit_does_not_encode_unselected_sources(self):
        class MustNotEncode(str):
            def encode(self, *args, **kwargs):
                raise AssertionError("source beyond max_files was encoded")

        result = analyze_python_project_attack_paths(
            {"a.py": "value = 1\n", "z.py": MustNotEncode("not selected")},
            max_files=1,
        )
        self.assertEqual(result.file_count, 1)
        self.assertTrue(any(
            item.get("code") == "project_file_count_limit"
            for item in result.diagnostics
        ))

    def test_project_candidate_limit_suppresses_excess_candidates(self):
        sources = {
            "app.py": (
                "import subprocess\n"
                "import os\n"
                "def handler():\n"
                "    command = input()\n"
                "    subprocess.run(command)\n"
                "    os.system(command)\n"
            ),
        }

        result = analyze_python_project_attack_paths(
            sources,
            max_candidates=1,
        )

        self.assertEqual(len(result.candidates), 1)
        self.assertTrue(any(
            item.get("code") == "project_candidate_limit"
            for item in result.diagnostics
        ))

    def test_project_resource_limits_must_be_positive(self):
        with self.assertRaises(ValueError):
            analyze_python_project_attack_paths(
                {"app.py": "value = 1\n"},
                max_files=0,
            )




    def test_for_target_inherits_taint_from_request_iterable(self):
        sources = {
            "app.py": (
                "import subprocess\\n"
                "def handler():\\n"
                "    commands = request.json['commands']\\n"
                "    for command in commands:\\n"
                "        subprocess.run(command)\\n"
            ),
        }
        result = analyze_python_project_attack_paths(sources)
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "request")
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_destructured_for_targets_inherit_iterable_taint_conservatively(self):
        sources = {
            "app.py": (
                "import subprocess\\n"
                "def handler():\\n"
                "    pairs = request.json['commands']\\n"
                "    for command, metadata in pairs:\\n"
                "        subprocess.run(command)\\n"
            ),
        }
        result = analyze_python_project_attack_paths(sources)
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].source.family, "request")

    def test_except_handler_retains_taint_from_intermediate_try_state(self):
        sources = {
            "app.py": (
                "import subprocess\\n"
                "def handler():\\n"
                "    try:\\n"
                "        command = input()\\n"
                "        may_raise()\\n"
                "        command = 'safe'\\n"
                "    except Exception:\\n"
                "        subprocess.run(command)\\n"
            ),
        }
        result = analyze_python_project_attack_paths(sources)
        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].sink_kind, "process_execution")

    def test_async_entry_point_is_reported_as_partial_not_silently_skipped(self):
        sources = {
            "app.py": (
                "import subprocess\\n"
                "async def handler():\\n"
                "    command = request.args.get('cmd')\\n"
                "    subprocess.run(command)\\n"
            ),
        }
        result = analyze_python_project_attack_paths(sources)
        self.assertEqual(result.candidates, ())
        self.assertEqual(result.status, "partial")
        self.assertIn(
            "project_async_call_not_analyzed",
            {item["code"] for item in result.diagnostics},
        )


if __name__ == "__main__":
    unittest.main()
