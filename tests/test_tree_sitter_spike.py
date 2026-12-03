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
    def __init__(self, node_type="module", children=(), is_missing=False):
        self.type = node_type
        self.children = list(children)
        self.is_missing = is_missing


class DiscoveryTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
