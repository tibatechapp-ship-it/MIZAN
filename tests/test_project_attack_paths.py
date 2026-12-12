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

    def test_ambiguous_callee_is_not_guessed(self):
        result = analyze_project_attack_paths({
            "entry.py": "from a import run\nrun(input())\n",
            "a.py": "def run(value):\n    eval(value)\n",
            "b.py": "def run(value):\n    exec(value)\n",
        })
        self.assertEqual(result.candidates, ())
        self.assertIn("ambiguous_callee_name", {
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

    def test_file_limit_fails_closed(self):
        result = analyze_project_attack_paths(
            {"a.py": "x = 1\n", "b.py": "y = 2\n"},
            max_files=1,
        )
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.candidates, ())


if __name__ == "__main__":
    unittest.main()
