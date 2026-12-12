"""Tests for project architecture and trust-boundary inventory."""
import unittest

from mizan.project_surface_inventory import analyze_project_surface_inventory


class ProjectIntelligenceTests(unittest.TestCase):
    def test_inventories_routes_auth_database_network_and_input(self):
        result = analyze_project_surface_inventory({
            "app.py": (
                "from fastapi import FastAPI, Depends\n"
                "import requests\n"
                "app = FastAPI()\n"
                "@app.get('/items')\n"
                "@require_auth\n"
                "def items(request):\n"
                "    raw = request.query_params\n"
                "    row = db.execute('select 1')\n"
                "    requests.get('https://example.invalid')\n"
                "    return row\n"
            )
        })
        kinds = {item.kind for item in result.surfaces}
        self.assertIn("api_endpoint", kinds)
        self.assertIn("authorization_declaration", kinds)
        self.assertIn("database_operation", kinds)
        self.assertIn("network_boundary", kinds)
        self.assertIn("input_boundary", kinds)
        endpoint = next(item for item in result.surfaces if item.kind == "api_endpoint")
        self.assertIn(("authorization_declaration", "decorator_declared"), endpoint.attributes)
        auth_surface = next(
            item for item in result.surfaces
            if item.kind == "authorization_declaration"
        )
        self.assertEqual(auth_surface.line, 5)
        self.assertEqual(auth_surface.evidence, "@require_auth")

    def test_does_not_call_missing_auth_decorator_proof_of_exposure(self):
        result = analyze_project_surface_inventory({
            "app.py": "@app.post('/items')\ndef create():\n    return 1\n"
        })
        endpoint = next(item for item in result.surfaces if item.kind == "api_endpoint")
        self.assertIn(("authorization_declaration", "not_detected"), endpoint.attributes)
        self.assertFalse(any(item.kind == "authorization_declaration" for item in result.surfaces))

    def test_dynamic_route_is_explicitly_unresolved(self):
        result = analyze_project_surface_inventory({
            "app.py": "@app.get(make_path())\ndef handler():\n    pass\n"
        })
        self.assertIn("dynamic_route_path", {item["code"] for item in result.diagnostics})

    def test_non_string_route_argument_is_not_accepted_as_literal_path(self):
        result = analyze_project_surface_inventory({
            "app.py": "@app.get(123)\\ndef handler():\\n    pass\\n"
        })
        self.assertIn("dynamic_route_path", {item["code"] for item in result.diagnostics})
        endpoint = next(item for item in result.surfaces if item.kind == "api_endpoint")
        self.assertIn(("route", "dynamic"), endpoint.attributes)

    def test_syntax_error_and_unsupported_language_are_coverage_gaps(self):
        result = analyze_project_surface_inventory({
            "bad.py": "def broken(:\n    pass\n",
            "web/app.ts": "export const x = 1;",
        })
        self.assertEqual(result.status, "partial")
        self.assertEqual(
            {item["code"] for item in result.diagnostics},
            {"python_syntax_error", "unsupported_language_not_indexed"},
        )

    def test_sys_argv_is_a_local_process_input_boundary(self):
        result = analyze_project_surface_inventory({
            "app.py": "import sys\nvalue = sys.argv[1]\n"
        })
        self.assertTrue(any(
            item.kind == "input_boundary"
            and ("source_family", "local_process_input") in item.attributes
            for item in result.surfaces
        ))

    def test_deterministic_inventory(self):
        sources = {"app.py": "value = input()\n"}
        first = analyze_project_surface_inventory(sources)
        second = analyze_project_surface_inventory(dict(reversed(list(sources.items()))))
        self.assertEqual(first.to_dict(), second.to_dict())


if __name__ == "__main__":
    unittest.main()
