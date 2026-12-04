"""Tests for conservative repository-level Python relationship analysis."""
import unittest

from mizan.repository_analysis import analyze_python_repository


class PythonRepositoryAnalysisTests(unittest.TestCase):
    def test_explicit_relative_import_links_call(self):
        result = analyze_python_repository({
            "pkg/__init__.py": "",
            "pkg/service.py": "def execute():\n    return 1\n",
            "pkg/api.py": "from .service import execute\ndef run():\n    return execute()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "execute")
        self.assertEqual(edge.resolution, "cross-file-direct")
        self.assertEqual(edge.target_path, "pkg/service.py")

    def test_alias_import_links_original_symbol(self):
        result = analyze_python_repository({
            "pkg/__init__.py": "",
            "pkg/worker.py": "class Worker:\n    pass\n",
            "pkg/use.py": "from .worker import Worker as Job\ndef build():\n    return Job()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "Job")
        self.assertEqual(edge.resolution, "cross-file-direct")
        self.assertEqual(edge.target_path, "pkg/worker.py")

    def test_imported_class_alias_links_inheritance(self):
        result = analyze_python_repository({
            "pkg/__init__.py": "",
            "pkg/base.py": "class Base:\n    pass\n",
            "pkg/child.py": "from .base import Base as Parent\nclass Child(Parent):\n    pass\n",
        })
        self.assertEqual(result.inheritance[0].resolution, "cross-file-direct")
        self.assertEqual(result.inheritance[0].base_path, "pkg/base.py")

    def test_external_import_stays_unresolved(self):
        result = analyze_python_repository({
            "app.py": "from third_party.auth import verify\nverify()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "verify")
        self.assertEqual(edge.resolution, "unresolved-module")
        self.assertIsNone(edge.target_path)

    def test_duplicate_module_names_are_ambiguous(self):
        result = analyze_python_repository({
            "foo.py": "def work():\n    pass\n",
            "foo/__init__.py": "def work():\n    pass\n",
            "app.py": "from foo import work\nwork()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "work")
        self.assertEqual(edge.resolution, "ambiguous-module")
        self.assertIsNone(edge.target_symbol_id)

    def test_parent_relative_import_resolves_from_nested_package(self):
        result = analyze_python_repository({
            "pkg/__init__.py": "",
            "pkg/sub/__init__.py": "",
            "pkg/base.py": "def dispatch():\n    pass\n",
            "pkg/sub/api.py": "from ..base import dispatch\ndispatch()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "dispatch")
        self.assertEqual(edge.resolution, "cross-file-direct")
        self.assertEqual(edge.target_path, "pkg/base.py")

    def test_namespace_package_is_not_resolved(self):
        result = analyze_python_repository({
            "ns/mod.py": "def run():\n    pass\n",
            "app.py": "from ns.mod import run\nrun()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "run")
        self.assertEqual(edge.resolution, "unresolved-module")
        self.assertIsNone(edge.target_path)

    def test_shadowed_import_binding_is_not_linked(self):
        result = analyze_python_repository({
            "lib.py": "def run():\n    pass\n",
            "app.py": "from lib import run\nrun = 3\nrun()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "run")
        self.assertNotEqual(edge.resolution, "cross-file-direct")
        self.assertIsNone(edge.target_symbol_id)

    def test_rebound_import_is_not_promoted_to_cross_file_direct(self):
        result = analyze_python_repository({
            "lib.py": "def run():\n    pass\n",
            "app.py": "from lib import run\nrun = 7\nrun()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "run")
        self.assertEqual(edge.resolution, "ambiguous-rebound")
        self.assertIsNone(edge.target_path)
        self.assertIsNone(edge.target_symbol_id)

    def test_star_import_is_not_expanded(self):
        result = analyze_python_repository({
            "lib.py": "def run():\n    pass\n",
            "app.py": "from lib import *\nrun()\n",
        })
        edge = next(item for item in result.calls if item.callee_name == "run")
        self.assertEqual(edge.resolution, "unresolved")
        self.assertIsNone(edge.target_path)

    def test_syntax_error_does_not_abort_other_files(self):
        result = analyze_python_repository({
            "good.py": "def ok():\n    pass\n",
            "bad.py": "def broken(:\n    pass\n",
        })
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.files_analyzed, 1)
        self.assertTrue(any(item.code == "python-syntax-error" for item in result.diagnostics))

    def test_invalid_path_is_rejected(self):
        result = analyze_python_repository({
            "../escape.py": "def bad():\n    pass\n",
            "safe.py": "def good():\n    pass\n",
        })
        self.assertEqual(result.files_analyzed, 1)
        self.assertTrue(any(item.code == "invalid-source-entry" for item in result.diagnostics))


    def test_repository_ids_and_edges_ignore_mapping_insertion_order(self):
        entries = [
            ("pkg/__init__.py", ""),
            ("pkg/zeta.py", "def finish():\n    pass\n"),
            ("pkg/alpha.py", "def start():\n    finish()\n"),
            ("app.py", "from pkg.alpha import start\nstart()\n"),
        ]
        forward = analyze_python_repository(dict(entries))
        reverse = analyze_python_repository(dict(reversed(entries)))
        self.assertEqual(forward, reverse)


if __name__ == "__main__":
    unittest.main()
