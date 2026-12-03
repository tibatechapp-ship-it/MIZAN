"""Tests for bounded cross-file static reference evidence."""
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from mizan.cross_file_references import build_cross_file_references


class CrossFileReferenceTests(unittest.TestCase):
    def scan(self, files):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name, source in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")
        return build_cross_file_references(root)

    def test_resolves_local_module_import(self):
        result = self.scan({"app.py": "import helpers\n", "helpers.py": "VALUE = 1\n"})
        self.assertEqual(len(result["module_imports"]), 1)
        self.assertEqual(result["module_imports"][0]["target_file"], "helpers.py")

    def test_resolves_imported_symbol_and_alias_call(self):
        result = self.scan({
            "app.py": "from service import run as execute\nexecute()\n",
            "service.py": "def run():\n    return 1\n",
        })
        self.assertEqual(len(result["symbol_references"]), 1)
        self.assertEqual(result["symbol_references"][0]["alias"], "execute")
        self.assertEqual(len(result["call_site_references"]), 1)
        self.assertEqual(result["call_site_references"][0]["line"], 2)

    def test_call_site_records_enclosing_caller_function(self):
        result = self.scan({
            "app.py": (
                "from service import run\n"
                "def handler():\n"
                "    run()\n"
            ),
            "service.py": "def run():\n    return 1\n",
        })
        self.assertEqual(len(result["call_site_references"]), 1)
        call = result["call_site_references"][0]
        self.assertEqual(call["caller_scope"], "function")
        self.assertEqual(call["caller_function"], "handler")
        self.assertEqual(call["caller_definition_line"], 2)
        self.assertEqual(call["target_definition_line"], 1)

    def test_resolves_module_qualified_function_call(self):
        result = self.scan({
            "app.py": "import service as svc\nsvc.run()\n",
            "service.py": "def run():\n    return 1\n",
        })
        self.assertEqual(len(result["module_imports"]), 1)
        self.assertEqual(len(result["call_site_references"]), 1)
        call = result["call_site_references"][0]
        self.assertEqual(call["symbol"], "run")
        self.assertEqual(call["call_form"], "module-qualified-symbol")
        self.assertEqual(call["resolution_kind"], "module-qualified-symbol")
        self.assertEqual(call["line"], 2)
        self.assertEqual(call["column"], 0)

    def test_composes_two_hop_static_call_chain(self):
        result = self.scan({
            "app.py": (
                "from middle import second\n"
                "def first():\n"
                "    second()\n"
            ),
            "middle.py": (
                "from target import third\n"
                "def second():\n"
                "    third()\n"
            ),
            "target.py": "def third():\n    return 1\n",
        })
        self.assertEqual(len(result["call_site_references"]), 2)
        self.assertTrue(any(
            chain["depth"] == 2
            and [item["symbol"] for item in chain["functions"]]
                == ["first", "second", "third"]
            and chain["cycle_detected"] is False
            for chain in result["call_chains"]
        ))
        self.assertFalse(result["call_chains_truncated"])
        self.assertFalse(result["runtime_reachability_claimed"])

    def test_static_call_chain_cycle_is_reported_without_recursion(self):
        result = self.scan({
            "a.py": (
                "from b import second\n"
                "def first():\n"
                "    second()\n"
            ),
            "b.py": (
                "from a import first\n"
                "def second():\n"
                "    first()\n"
            ),
        })
        self.assertTrue(any(
            chain["cycle_detected"] and chain["depth"] == 2
            for chain in result["call_chains"]
        ))

    def test_call_chain_path_cap_marks_report_partial(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            files = {
                "a.py": "from b import second\ndef first():\n    second()\n",
                "b.py": "from c import third\ndef second():\n    third()\n",
                "c.py": "def third():\n    return 1\n",
            }
            for name, source in files.items():
                (root / name).write_text(source, encoding="utf-8")
            with patch("mizan.cross_file_references.MAX_CALL_CHAIN_PATHS", 0):
                result = build_cross_file_references(root)
        self.assertEqual(result["state"], "partial")
        self.assertTrue(result["call_chains_truncated"])
        self.assertEqual(result["call_chains"], [])

    def test_resolves_method_qualified_by_exact_imported_class(self):
        result = self.scan({
            "app.py": (
                "from service import Worker as W\n"
                "def handler():\n"
                "    W.run()\n"
            ),
            "service.py": (
                "class Worker:\n"
                "    def run(self):\n"
                "        return 1\n"
            ),
        })
        self.assertEqual(len(result["call_site_references"]), 1)
        call = result["call_site_references"][0]
        self.assertEqual(call["target_class"], "Worker")
        self.assertEqual(call["symbol"], "run")
        self.assertEqual(call["resolution_kind"], "imported-class-method")
        self.assertEqual(call["target_definition_line"], 2)

    def test_function_parameter_shadowing_blocks_call_resolution(self):
        result = self.scan({
            "app.py": (
                "from service import run as execute\n"
                "def wrapper(execute):\n"
                "    execute()\n"
            ),
            "service.py": "def run():\n    return 1\n",
        })
        self.assertFalse(result["call_site_references"])

    def test_module_reassignment_blocks_call_resolution(self):
        result = self.scan({
            "app.py": (
                "from service import run as execute\n"
                "execute = lambda: None\n"
                "execute()\n"
            ),
            "service.py": "def run():\n    return 1\n",
        })
        self.assertFalse(result["call_site_references"])

    def test_function_local_import_is_not_promoted_to_module_alias(self):
        result = self.scan({
            "app.py": (
                "def first():\n"
                "    from service import run as execute\n"
                "    execute()\n"
                "def second():\n"
                "    execute()\n"
            ),
            "service.py": "def run():\n    return 1\n",
        })
        self.assertFalse(result["call_site_references"])

    def test_does_not_resolve_calls_to_imported_constants(self):
        result = self.scan({
            "app.py": "import service as svc\nsvc.VALUE()\n",
            "service.py": "VALUE = 1\n",
        })
        self.assertFalse(result["call_site_references"])

    def test_does_not_resolve_attribute_chains(self):
        result = self.scan({
            "app.py": "import service as svc\nsvc.api.run()\n",
            "service.py": "def run():\n    return 1\n",
        })
        self.assertFalse(result["call_site_references"])

    def test_resolves_conventional_src_layout_modules(self):
        result = self.scan({
            "tests/test_app.py": "from mizan.service import run\nrun()\n",
            "src/mizan/__init__.py": "",
            "src/mizan/service.py": "def run():\n    return 1\n",
        })
        self.assertTrue(any(
            item.get("target_module") == "mizan.service"
            and item.get("target_file") == "src/mizan/service.py"
            for item in result["module_imports"]
        ))
        self.assertEqual(len(result["call_site_references"]), 1)
        self.assertEqual(
            result["call_site_references"][0]["target_module"], "mizan.service"
        )

        result = self.scan({
            "pkg/__init__.py": "",
            "pkg/api.py": "from . import core\n",
            "pkg/core.py": "VALUE = 1\n",
        })
        self.assertTrue(any(
            item.get("target_file") == "pkg/core.py"
            for item in result["module_imports"]
        ))

    def test_dotted_import_without_alias_does_not_bind_package_attribute(self):
        result = self.scan({
            "app.py": "import pkg.worker\npkg.worker()\n",
            "pkg/__init__.py": "def worker():\n    return 0\n",
            "pkg/worker.py": "def worker():\n    return 1\n",
        })
        self.assertEqual(len(result["module_imports"]), 1)
        self.assertEqual(result["module_imports"][0]["target_file"], "pkg/worker.py")
        self.assertFalse(result["call_site_references"])

    def test_ambiguous_package_attribute_vs_submodule_stays_unresolved(self):
        result = self.scan({
            "app.py": "from pkg import worker\nworker()\n",
            "pkg/__init__.py": "worker = object()\n",
            "pkg/worker.py": "def worker():\n    return 1\n",
        })
        self.assertFalse(any(
            item.get("target_file") == "pkg/worker.py"
            for item in result["module_imports"]
        ))
        self.assertFalse(result["symbol_references"])
        self.assertTrue(any(
            item["kind"] == "ambiguous-from-import"
            for item in result["unresolved_references"]
        ))
        self.assertFalse(result["call_site_references"])

    def test_resolves_package_init(self):
        result = self.scan({
            "app.py": "import pkg\n",
            "pkg/__init__.py": "VALUE = 1\n",
        })
        self.assertEqual(result["module_imports"][0]["target_file"], "pkg/__init__.py")

    def test_same_named_external_module_is_unresolved(self):
        result = self.scan({
            "app.py": "import requests\n",
            "local/requests.py": "VALUE = 1\n",
        })
        self.assertFalse(result["module_imports"])
        self.assertEqual(result["unresolved_references"][0]["target"], "requests")

    def test_unresolved_symbol_is_explicit(self):
        result = self.scan({
            "app.py": "from service import missing\n",
            "service.py": "def present():\n    pass\n",
        })
        self.assertTrue(any(
            item.get("symbol") == "missing"
            for item in result["unresolved_references"]
        ))

    def test_star_import_is_unresolved(self):
        result = self.scan({
            "app.py": "from service import *\n",
            "service.py": "VALUE = 1\n",
        })
        self.assertTrue(any(
            item["kind"] == "star-import"
            for item in result["unresolved_references"]
        ))

    def test_import_cycle_is_indexed_without_recursion(self):
        result = self.scan({
            "a.py": "import b\n",
            "b.py": "import a\n",
        })
        self.assertEqual(len(result["module_imports"]), 2)
        self.assertEqual(result["state"], "complete")

    def test_path_outside_root_is_not_resolved(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            root.mkdir()
            outside = Path(temp) / "outside.py"
            outside.write_text("VALUE = 1\n", encoding="utf-8")
            (root / "app.py").write_text("import outside\n", encoding="utf-8")
            result = build_cross_file_references(root)
        self.assertFalse(result["module_imports"])
        self.assertEqual(result["unresolved_references"][0]["status"], "unresolved")

    def test_large_source_file_is_skipped_and_marks_partial(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "large.py").write_text("VALUE = 1\n" * 20, encoding="utf-8")
            with patch("mizan.cross_file_references.MAX_FILE_BYTES", 10):
                result = build_cross_file_references(root)
        self.assertEqual(result["state"], "partial")
        self.assertEqual(result["skipped_large_files"], ["large.py"])
        self.assertTrue(result["truncated"])

    def test_ast_node_cap_marks_report_partial(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            with patch("mizan.cross_file_references.MAX_AST_NODES", 1):
                result = build_cross_file_references(root)
        self.assertEqual(result["state"], "partial")
        self.assertTrue(result["ast_truncated"])
        self.assertFalse(result["file_truncated"])

    def test_parse_error_marks_report_partial(self):
        result = self.scan({"broken.py": "def broken(:\n    pass\n"})
        self.assertEqual(result["state"], "partial")
        self.assertEqual(result["parse_errors"], ["broken.py"])

    def test_dynamic_import_does_not_become_local_static_reference(self):
        result = self.scan({
            "app.py": "import importlib\nimportlib.import_module('service')\n",
            "service.py": "VALUE = 1\n",
        })
        self.assertFalse(result["module_imports"])
        self.assertFalse(result["call_site_references"])
        self.assertFalse(result["runtime_reachability_claimed"])


    def test_resolves_lexical_self_method_call(self):
        result = self.scan({
            "service.py": (
                "class Worker:\n"
                "    def run(self):\n"
                "        return 1\n"
                "    def handle(self):\n"
                "        return self.run()\n"
            ),
        })
        call = next(row for row in result["call_site_references"] if row["symbol"] == "run")
        self.assertEqual(call["target_class"], "Worker")
        self.assertEqual(call["caller_class"], "Worker")
        self.assertEqual(call["caller_method"], "handle")
        self.assertEqual(call["receiver_kind"], "self")
        self.assertEqual(call["resolution_kind"], "lexical-receiver-method")
        self.assertEqual(call["inheritance_depth"], 0)
        self.assertTrue(any(chain["depth"] == 1 for chain in result["call_chains"]) is False)

    def test_receiver_calls_join_bounded_cross_file_call_chains(self):
        result = self.scan({
            "worker.py": (
                "from helper import finish\n"
                "class Worker:\n"
                "    def first(self):\n"
                "        return self.second()\n"
                "    def second(self):\n"
                "        return finish()\n"
            ),
            "helper.py": "def finish():\n    return 1\n",
        })
        self.assertEqual(len(result["call_site_references"]), 2)
        self.assertTrue(any(
            chain["depth"] == 2
            and [item["symbol"] for item in chain["functions"]]
                == ["Worker.first", "Worker.second", "finish"]
            for chain in result["call_chains"]
        ))
        self.assertFalse(result["runtime_reachability_claimed"])

    def test_resolves_lexical_cls_method_call(self):
        result = self.scan({
            "service.py": (
                "class Worker:\n"
                "    @classmethod\n"
                "    def build(cls):\n"
                "        return cls.create()\n"
                "    @classmethod\n"
                "    def create(cls):\n"
                "        return cls()\n"
            ),
        })
        call = next(row for row in result["call_site_references"] if row["symbol"] == "create")
        self.assertEqual(call["receiver_kind"], "cls")
        self.assertEqual(call["caller_class"], "Worker")
        self.assertEqual(call["call_form"], "cls-method")

    def test_resolves_single_local_base_method_conservatively(self):
        result = self.scan({
            "service.py": (
                "class Base:\n"
                "    def run(self):\n"
                "        return 1\n"
                "class Child(Base):\n"
                "    def handle(self):\n"
                "        return self.run()\n"
            ),
        })
        call = next(row for row in result["call_site_references"] if row["symbol"] == "run")
        self.assertEqual(call["target_class"], "Base")
        self.assertEqual(call["inheritance_depth"], 1)
        self.assertEqual(call["resolution_kind"], "inherited-method")
        self.assertEqual(call["caller_class"], "Child")

    def test_reassigned_local_base_name_stays_unresolved(self):
        result = self.scan({
            "service.py": (
                "class Base:\\n"
                "    def run(self):\\n"
                "        return 1\\n"
                "Base = object\\n"
                "class Child(Base):\\n"
                "    def handle(self):\\n"
                "        return self.run()\\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_resolves_single_imported_base_method(self):
        result = self.scan({
            "base.py": "class Base:\n    def run(self):\n        return 1\n",
            "child.py": (
                "from base import Base as Parent\n"
                "class Child(Parent):\n"
                "    def handle(self):\n"
                "        return self.run()\n"
            ),
        })
        call = next(row for row in result["call_site_references"] if row["symbol"] == "run")
        self.assertEqual(call["target_module"], "base")
        self.assertEqual(call["target_class"], "Base")
        self.assertEqual(call["inheritance_depth"], 1)

    def test_resolves_single_module_qualified_imported_base(self):
        result = self.scan({
            "base.py": (
                "class Base:\n"
                "    def run(self):\n"
                "        return 1\n"
            ),
            "child.py": (
                "import base as models\n"
                "class Child(models.Base):\n"
                "    def handle(self):\n"
                "        return self.run()\n"
            ),
        })
        call = next(row for row in result["call_site_references"] if row["symbol"] == "run")
        self.assertEqual(call["target_module"], "base")
        self.assertEqual(call["target_class"], "Base")
        self.assertEqual(call["inheritance_depth"], 1)
        self.assertEqual(call["resolution_kind"], "inherited-method")

    def test_rebound_module_alias_is_not_used_as_inheritance_evidence(self):
        result = self.scan({
            "base.py": "class Base:\n    def run(self):\n        return 1\n",
            "child.py": (
                "import base as models\n"
                "models = object()\n"
                "class Child(models.Base):\n"
                "    def handle(self):\n"
                "        return self.run()\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_cls_receiver_does_not_resolve_instance_method(self):
        result = self.scan({
            "service.py": (
                "class Worker:\n"
                "    @classmethod\n"
                "    def build(cls):\n"
                "        return cls.run()\n"
                "    def run(self):\n"
                "        return 1\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_cls_receiver_resolves_explicit_staticmethod(self):
        result = self.scan({
            "service.py": (
                "class Worker:\n"
                "    @classmethod\n"
                "    def build(cls):\n"
                "        return cls.normalize()\n"
                "    @staticmethod\n"
                "    def normalize():\n"
                "        return 1\n"
            ),
        })
        call = next(row for row in result["call_site_references"] if row["symbol"] == "normalize")
        self.assertEqual(call["target_method_kind"], "static")
        self.assertEqual(call["receiver_kind"], "cls")

    def test_attribute_spelled_classmethod_is_not_assumed_builtin(self):
        result = self.scan({
            "service.py": (
                "class decorators:\n"
                "    classmethod = object()\n"
                "class Worker:\n"
                "    @decorators.classmethod\n"
                "    def build(cls):\n"
                "        return cls.run()\n"
                "    def run(self):\n"
                "        return 1\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_decorated_method_with_unknown_descriptor_stays_unresolved(self):
        result = self.scan({
            "service.py": (
                "def custom_decorator(fn):\n"
                "    return fn\n"
                "class Worker:\n"
                "    @custom_decorator\n"
                "    def run(self):\n"
                "        return 1\n"
                "    def handle(self):\n"
                "        return self.run()\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_multiple_inheritance_without_direct_method_stays_unresolved(self):
        result = self.scan({
            "service.py": (
                "class Left:\n    def run(self):\n        pass\n"
                "class Right:\n    def run(self):\n        pass\n"
                "class Child(Left, Right):\n"
                "    def handle(self):\n        return self.run()\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_does_not_infer_instance_type_from_variable_name(self):
        result = self.scan({
            "service.py": "class Worker:\n    def run(self):\n        pass\n",
            "app.py": (
                "def handler(worker):\n"
                "    return worker.run()\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_staticmethod_receiver_is_not_treated_as_instance(self):
        result = self.scan({
            "service.py": (
                "class Worker:\n"
                "    @staticmethod\n"
                "    def helper(self):\n"
                "        return self.run()\n"
                "    def run(self):\n"
                "        pass\n"
            ),
        })
        self.assertFalse(result["call_site_references"])

    def test_cls_receiver_requires_explicit_classmethod_decorator(self):
        result = self.scan({
            "service.py": (
                "class Worker:\n"
                "    def helper(cls):\n"
                "        return cls.run()\n"
                "    def run(self):\n"
                "        pass\n"
            ),
        })
        self.assertFalse(result["call_site_references"])


if __name__ == "__main__":
    unittest.main()
