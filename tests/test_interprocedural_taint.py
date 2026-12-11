"""Tests for bounded interprocedural taint propagation."""
import unittest

from mizan.interprocedural_taint import analyze_interprocedural_taint


class InterproceduralTaintTests(unittest.TestCase):
    def test_traces_request_source_through_resolved_cross_file_parameter_to_sink(self):
        result = analyze_interprocedural_taint({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "import subprocess\n"
                "def execute(command):\n"
                "    subprocess.run(command, shell=True)\n"
            ),
            "app.py": (
                "from pkg.worker import execute\n"
                "def route(request):\n"
                "    command = request.args.get('cmd')\n"
                "    execute(command)\n"
            ),
        })
        self.assertEqual(len(result.candidates), 1, result.to_dict())
        candidate = result.candidates[0]
        self.assertEqual(candidate.kind, "process_execution")
        self.assertEqual(candidate.parameter, "command")
        self.assertEqual(candidate.source.path, "app.py")
        self.assertEqual(candidate.sink.path, "pkg/worker.py")
        self.assertEqual(candidate.caller_scope, "route@2")
        self.assertFalse(result.execution_performed)
        self.assertEqual(candidate.runtime_reachability, "not_assessed")

    def test_same_file_direct_call_is_analyzed(self):
        result = analyze_interprocedural_taint({
            "app.py": (
                "import subprocess\n"
                "def execute(command):\n"
                "    subprocess.run(command, shell=True)\n"
                "def route(request):\n"
                "    execute(request.args.get('cmd'))\n"
            ),
        })
        self.assertTrue(any(
            item.kind == "process_execution" for item in result.candidates
        ), result.to_dict())

    def test_untainted_argument_does_not_create_candidate(self):
        result = analyze_interprocedural_taint({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "import subprocess\n"
                "def execute(command):\n"
                "    subprocess.run(command, shell=True)\n"
            ),
            "app.py": (
                "from pkg.worker import execute\n"
                "def route():\n"
                "    execute('fixed-command')\n"
            ),
        })
        self.assertEqual(result.candidates, ())

    def test_source_aliases_propagate_before_call(self):
        result = analyze_interprocedural_taint({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "def run(value):\n"
                "    eval(value)\n"
            ),
            "app.py": (
                "from pkg.worker import run\n"
                "def route(request):\n"
                "    first = request.form.get('value')\n"
                "    second = first\n"
                "    run(second)\n"
            ),
        })
        self.assertTrue(any(item.kind == "dynamic_evaluation" for item in result.candidates))

    def test_augmented_assignment_preserves_caller_taint(self):
        result = analyze_interprocedural_taint({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "import subprocess\\n"
                "def execute(command):\\n"
                "    subprocess.run(command, shell=True)\\n"
            ),
            "app.py": (
                "from pkg.worker import execute\\n"
                "def route(request):\\n"
                "    command = request.args.get('cmd')\\n"
                "    command += '-suffix'\\n"
                "    execute(command)\\n"
            ),
        })
        self.assertTrue(any(
            item.kind == "process_execution" for item in result.candidates
        ), result.to_dict())

    def test_augmented_assignment_preserves_callee_parameter_taint(self):
        result = analyze_interprocedural_taint({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "import subprocess\\n"
                "def execute(command):\\n"
                "    command += '-suffix'\\n"
                "    subprocess.run(command, shell=True)\\n"
            ),
            "app.py": (
                "from pkg.worker import execute\\n"
                "def route(request):\\n"
                "    execute(request.args.get('cmd'))\\n"
            ),
        })
        self.assertTrue(any(
            item.kind == "process_execution" for item in result.candidates
        ), result.to_dict())

    def test_unsupported_callee_control_flow_is_reported(self):
        result = analyze_interprocedural_taint({
            "pkg/__init__.py": "",
            "pkg/worker.py": (
                "import subprocess\n"
                "def execute(command):\n"
                "    if enabled:\n"
                "        subprocess.run(command, shell=True)\n"
            ),
            "app.py": (
                "from pkg.worker import execute\n"
                "def route(request):\n"
                "    execute(request.args.get('cmd'))\n"
            ),
        })
        self.assertIn(
            "interprocedural_callee_control_flow_not_analyzed",
            {item["code"] for item in result.diagnostics},
        )
        self.assertFalse(result.candidates)


if __name__ == "__main__":
    unittest.main()
