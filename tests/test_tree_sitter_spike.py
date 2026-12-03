"""Tests for the isolated Tree-sitter parser-spike harness."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "tree_sitter_spike.py"
SPEC = importlib.util.spec_from_file_location("tree_sitter_spike", SCRIPT)
SPIKE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPIKE)


class _Node:
    def __init__(self, node_type="module", children=(), is_missing=False,
                 start_point=(0, 0)):
        self.type = node_type
        self.children = list(children)
        self.is_missing = is_missing
        self.start_point = type("Point", (), {
            "row": start_point[0], "column": start_point[1]
        })()


class DiscoveryTests(unittest.TestCase):
    def test_jsx_uses_javascript_grammar_not_typescript_tsx_grammar(self):
        self.assertEqual(SPIKE.EXTENSIONS[".jsx"], "javascript")
        self.assertEqual(SPIKE.EXTENSIONS[".tsx"], "tsx")

    def test_discovers_js_ts_and_skips_vendor_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "app.js").write_text("let x = 1")
            (root / "src" / "view.tsx").write_text("const x = <div />")
            (root / "src" / "ignored.py").write_text("pass")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "vendor.js").write_text("x")
            files, truncated = SPIKE.discover_sources(root, 20)
            self.assertEqual([p.name for p in files], ["app.js", "view.tsx"])
            self.assertFalse(truncated)

    def test_file_cap_is_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("a.js", "b.ts", "c.jsx"):
                (root / name).write_text("x")
            files, truncated = SPIKE.discover_sources(root, 2)
            self.assertEqual(len(files), 2)
            self.assertTrue(truncated)

    def test_parse_error_counter_counts_error_and_missing_nodes(self):
        tree = _Node(children=[
            _Node("ERROR"),
            _Node("call", children=[_Node("identifier", is_missing=True)]),
        ])
        self.assertEqual(SPIKE.count_parse_errors(tree), 2)

    def test_parse_error_diagnostics_include_bounded_source_locations(self):
        tree = _Node(children=[
            _Node("ERROR", start_point=(1, 4)),
            _Node("call", children=[_Node("identifier", is_missing=True,
                                           start_point=(0, 2))]),
        ])
        count, details, truncated = SPIKE.collect_parse_error_diagnostics(
            tree, b"let x = 1\nconst bad = nope"
        )
        self.assertEqual(count, 2)
        self.assertEqual(len(details), 2)
        self.assertEqual(details[0]["start_line"], 1)
        self.assertEqual(details[1]["start_line"], 2)
        self.assertFalse(truncated)


if __name__ == "__main__":
    unittest.main()
