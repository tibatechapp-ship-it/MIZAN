"""Tests for the read-only Python module/import symbol index."""
import ast
import unittest

from mizan.python_module_index import (
    build_python_module_index,
    infer_explicit_instance_types,
    infer_factory_return_types,
)


def _call(expression: str) -> ast.Call:
    statement = ast.parse(expression).body[0]
    return statement.value


class PythonModuleIndexTests(unittest.TestCase):
    def test_relative_package_import_resolves_module_function(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend/__init__.py": "from . import driver as pg\n",
            "pkg/backend/driver.py": (
                "def create_postgres_db(connection, config):\n"
                "    return None\n"
            ),
        })
        symbol = index.resolve_call(
            "pkg/backend/__init__.py", _call("pg.create_postgres_db()"),
            bound_names=set(),
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.kind, "function")
        self.assertEqual(symbol.module, "pkg.backend.driver")
        self.assertEqual(symbol.path, "pkg/backend/driver.py")
        self.assertEqual(symbol.name, "create_postgres_db")

    def test_from_import_resolves_aliased_function(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/service.py": "def get_backend(config):\n    return None\n",
            "app.py": "from pkg.service import get_backend as build_backend\n",
        })
        symbol = index.resolve_call(
            "app.py", _call("build_backend(config)"), bound_names=set()
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.name, "get_backend")
        self.assertEqual(symbol.module, "pkg.service")

    def test_imported_class_method_resolves_only_explicit_class_symbol(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class PGClusterBackend:\n"
                "    def create(self, entity, connection_info):\n"
                "        return None\n"
            ),
            "app.py": "from pkg.backend import PGClusterBackend as Backend\n",
        })
        symbol = index.resolve_call(
            "app.py", _call("Backend.create(entity, info)"), bound_names=set()
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.kind, "method")
        self.assertEqual(symbol.owner, "PGClusterBackend")
        self.assertEqual(symbol.module, "pkg.backend")

    def test_imported_module_alias_resolves_function_without_trailing_dot(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend/__init__.py": "",
            "pkg/backend/driver.py": "def create():\n    return None\n",
            "app.py": "import pkg.backend.driver as pg\n",
        })
        symbol = index.resolve_call("app.py", _call("pg.create()"), bound_names=set())
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.name, "create")
        self.assertEqual(symbol.module, "pkg.backend.driver")

    def test_relative_parent_import_resolves_symbol(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/helpers.py": "def normalize(value):\n    return value\n",
            "pkg/sub/__init__.py": "from ..helpers import normalize as clean\n",
        })
        symbol = index.resolve_call(
            "pkg/sub/__init__.py", _call("clean(value)"), bound_names=set()
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.name, "normalize")
        self.assertEqual(symbol.module, "pkg.helpers")

    def test_pinned_postgraas_relative_driver_import_resolves(self):
        index = build_python_module_index({
            "postgraas_server/backends/postgres_cluster/__init__.py": (
                "from . import postgres_cluster_driver as pgcd\n"
                "class PGClusterBackend:\n"
                "    def create(self, entity, connection_info):\n"
                "        pgcd.create_postgres_db(connection_info, self.config)\n"
            ),
            "postgraas_server/backends/postgres_cluster/postgres_cluster_driver.py": (
                "def create_postgres_db(connection_dict, config):\n"
                "    return None\n"
            ),
        })
        symbol = index.resolve_call(
            "postgraas_server/backends/postgres_cluster/__init__.py",
            _call("pgcd.create_postgres_db(connection_info, config)"),
            bound_names=set(),
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(
            symbol.module,
            "postgraas_server.backends.postgres_cluster.postgres_cluster_driver",
        )
        self.assertEqual(symbol.name, "create_postgres_db")

    def test_pinned_postgraas_backend_class_method_symbol_is_indexed(self):
        index = build_python_module_index({
            "postgraas_server/backends/__init__.py": (
                "from .postgres_cluster import PGClusterBackend\n"
            ),
            "postgraas_server/backends/postgres_cluster/__init__.py": (
                "class PGClusterBackend:\n"
                "    def create(self, entity, connection_info):\n"
                "        return None\n"
            ),
        })
        symbol = index.resolve_call(
            "postgraas_server/backends/__init__.py",
            _call("PGClusterBackend.create(entity, credentials)"),
            bound_names=set(),
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.kind, "method")
        self.assertEqual(symbol.owner, "PGClusterBackend")
        self.assertEqual(symbol.name, "create")

    def test_explicit_constructor_assignment_resolves_instance_method(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class Backend:\n"
                "    def create(self, entity):\n"
                "        return None\n"
            ),
            "app.py": "from pkg.backend import Backend as BackendType\n",
        })
        source = (
            "from pkg.backend import Backend as BackendType\n"
            "backend = BackendType()\n"
            "other = backend\n"
        )
        receiver_types = infer_explicit_instance_types("app.py", source, index)
        symbol = index.resolve_call(
            "app.py",
            _call("other.create(entity)"),
            bound_names={"other"},
            receiver_types=receiver_types,
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.kind, "method")
        self.assertEqual(symbol.owner, "Backend")

    def test_explicit_attribute_constructor_assignment_resolves_method(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class Backend:\n"
                "    def create(self):\n"
                "        return None\n"
            ),
            "app.py": "from pkg.backend import Backend\n",
        })
        source = "from pkg.backend import Backend\napp.backend = Backend()\n"
        receiver_types = infer_explicit_instance_types("app.py", source, index)
        symbol = index.resolve_call(
            "app.py",
            _call("app.backend.create()"),
            bound_names={"app.backend"},
            receiver_types=receiver_types,
        )
        self.assertIsNotNone(symbol)
        self.assertEqual(symbol.owner, "Backend")

    def test_dynamic_reassignment_invalidates_receiver_type(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend.py": "class Backend:\n    def create(self):\n        pass\n",
            "app.py": "from pkg.backend import Backend\n",
        })
        source = (
            "from pkg.backend import Backend\n"
            "backend = Backend()\n"
            "backend = make_backend()\n"
        )
        receiver_types = infer_explicit_instance_types("app.py", source, index)
        self.assertNotIn("backend", receiver_types)

    def test_unsupported_branch_invalidates_receiver_types(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend.py": "class Backend:\n    def create(self):\n        pass\n",
            "app.py": "from pkg.backend import Backend\n",
        })
        source = (
            "from pkg.backend import Backend\n"
            "backend = Backend()\n"
            "if enabled:\n"
            "    backend = Backend()\n"
        )
        receiver_types = infer_explicit_instance_types("app.py", source, index)
        self.assertNotIn("backend", receiver_types)

    def test_factory_return_union_resolves_all_possible_backend_methods(self):
        sources = {
            "postgraas_server/backends/__init__.py": (
                "from .docker import DockerBackend\n"
                "from .postgres_cluster import PGClusterBackend\n"
                "BACKENDS = {'docker': DockerBackend, 'pg_cluster': PGClusterBackend}\n"
                "def get_backend(config):\n"
                "    backend = config['backend']['type']\n"
                "    return BACKENDS[backend](config['backend'])\n"
            ),
            "postgraas_server/backends/docker/__init__.py": (
                "class DockerBackend:\n"
                "    def create(self, entity, connection_info):\n"
                "        return None\n"
            ),
            "postgraas_server/backends/postgres_cluster/__init__.py": (
                "class PGClusterBackend:\n"
                "    def create(self, entity, connection_info):\n"
                "        return None\n"
            ),
            "app.py": "",
        }
        index = build_python_module_index(sources)
        factory_types = infer_factory_return_types(
            "postgraas_server/backends/__init__.py",
            sources["postgraas_server/backends/__init__.py"],
            "get_backend",
            index,
        )
        self.assertEqual(
            {item.name for item in factory_types},
            {"DockerBackend", "PGClusterBackend"},
        )
        receiver_types = {"backend": factory_types}
        call = _call("backend.create(entity, credentials)")
        targets = index.resolve_call_targets(
            "app.py",
            call,
            bound_names={"backend"},
            receiver_types=receiver_types,
        )
        self.assertEqual(
            {item.owner for item in targets},
            {"DockerBackend", "PGClusterBackend"},
        )
        self.assertIsNone(
            index.resolve_call(
                "app.py",
                call,
                bound_names={"backend"},
                receiver_types=receiver_types,
            )
        )

    def test_factory_constant_key_selects_one_backend(self):
        sources = {
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class DockerBackend:\n"
                "    def create(self):\n"
                "        pass\n"
                "class PGClusterBackend:\n"
                "    def create(self):\n"
                "        pass\n"
                "BACKENDS = {'docker': DockerBackend, 'pg_cluster': PGClusterBackend}\n"
                "def get_pg_backend(config):\n"
                "    return BACKENDS['pg_cluster'](config)\n"
            ),
            "app.py": "",
        }
        index = build_python_module_index(sources)
        factory_types = infer_factory_return_types(
            "pkg/backend.py", sources["pkg/backend.py"], "get_pg_backend", index
        )
        self.assertEqual([item.name for item in factory_types], ["PGClusterBackend"])

    def test_factory_function_mutating_global_mapping_is_not_resolved(self):
        sources = {
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class DockerBackend:\n"
                "    pass\n"
                "BACKENDS = {'docker': DockerBackend}\n"
                "def get_backend(config):\n"
                "    BACKENDS.clear()\n"
                "    return BACKENDS['docker'](config)\n"
            ),
            "app.py": "",
        }
        index = build_python_module_index(sources)
        factory_types = infer_factory_return_types(
            "pkg/backend.py", sources["pkg/backend.py"], "get_backend", index
        )
        self.assertEqual(factory_types, ())

    def test_factory_local_mapping_shadow_is_not_resolved(self):
        sources = {
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class DockerBackend:\n"
                "    pass\n"
                "BACKENDS = {'docker': DockerBackend}\n"
                "def get_backend(BACKENDS):\n"
                "    return BACKENDS['docker']()\n"
            ),
            "app.py": "",
        }
        index = build_python_module_index(sources)
        factory_types = infer_factory_return_types(
            "pkg/backend.py", sources["pkg/backend.py"], "get_backend", index
        )
        self.assertEqual(factory_types, ())

    def test_factory_mapping_mutation_invalidates_return_union(self):
        sources = {
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class DockerBackend:\n"
                "    pass\n"
                "BACKENDS = {'docker': DockerBackend}\n"
                "BACKENDS['dynamic'] = load_backend()\n"
                "def get_backend(config):\n"
                "    return BACKENDS[config['type']](config)\n"
            ),
            "app.py": "",
        }
        index = build_python_module_index(sources)
        factory_types = infer_factory_return_types(
            "pkg/backend.py", sources["pkg/backend.py"], "get_backend", index
        )
        self.assertEqual(factory_types, ())

    def test_factory_with_unresolved_mapping_value_is_not_partially_inferred(self):
        sources = {
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class DockerBackend:\n"
                "    pass\n"
                "BACKENDS = {'docker': DockerBackend, 'dynamic': load_backend()}\n"
                "def get_backend(config):\n"
                "    return BACKENDS[config['type']](config)\n"
            ),
            "app.py": "",
        }
        index = build_python_module_index(sources)
        factory_types = infer_factory_return_types(
            "pkg/backend.py", sources["pkg/backend.py"], "get_backend", index
        )
        self.assertEqual(factory_types, ())

    def test_dynamic_receiver_is_not_guessed(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend.py": "class Backend:\n    def create(self):\n        pass\n",
            "app.py": "from pkg.backend import Backend\n",
        })
        self.assertIsNone(
            index.resolve_call(
                "app.py",
                _call("current_app.backend.create()"),
                bound_names=set(),
            )
        )

    def test_import_alias_shadowed_in_module_is_not_indexed(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/driver.py": "def create():\n    return None\n",
            "app.py": (
                "import pkg.driver as pg\n"
                "pg = make_dynamic_backend()\n"
            ),
        })
        self.assertIsNone(
            index.resolve_call("app.py", _call("pg.create()"), bound_names=set())
        )
        self.assertIn(
            "import_binding_shadowed",
            [item["code"] for item in index.diagnostics],
        )

    def test_ambiguous_top_level_function_is_not_resolved(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/driver.py": (
                "def create():\n"
                "    return None\n"
                "def create():\n"
                "    return 'ambiguous'\n"
            ),
            "app.py": "from pkg.driver import create\n",
        })
        self.assertIsNone(
            index.resolve_call("app.py", _call("create()"), bound_names=set())
        )
        self.assertIn(
            "ambiguous_module_symbol",
            [item["code"] for item in index.diagnostics],
        )

    def test_ambiguous_class_method_is_not_resolved(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "pkg/backend.py": (
                "class Backend:\n"
                "    def create(self):\n"
                "        return None\n"
                "    def create(self, value):\n"
                "        return value\n"
            ),
            "app.py": "from pkg.backend import Backend\n",
        })
        self.assertIsNone(
            index.resolve_call("app.py", _call("Backend.create()"), bound_names=set())
        )
        self.assertIn(
            "ambiguous_module_symbol",
            [item["code"] for item in index.diagnostics],
        )

    def test_star_import_and_syntax_errors_are_reported(self):
        index = build_python_module_index({
            "pkg/__init__.py": "",
            "app.py": "from pkg import *\n",
            "broken.py": "def bad(:\n    pass\n",
        })
        codes = [item["code"] for item in index.diagnostics]
        self.assertIn("star_import_not_indexed", codes)
        self.assertIn("python_module_syntax_error", codes)

    def test_duplicate_module_name_is_not_overwritten(self):
        index = build_python_module_index({
            "pkg.py": "def one():\n    pass\n",
            "pkg/__init__.py": "",
        })
        self.assertIn(
            "duplicate_module_name",
            [item["code"] for item in index.diagnostics],
        )


if __name__ == "__main__":
    unittest.main()
