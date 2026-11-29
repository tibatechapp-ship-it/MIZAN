"""7-H experimental crossflow engine — acceptance tests (isolated).

These tests exercise ``src/mizan/experimental/crossflow.py`` ONLY. The
product scan path does not import the experimental package (guarded by
``TestExperimentalNotWired``), and every claim here is anchored to a
ground-truth fixture under ``tests/fixtures/experimental/`` whose
expected outcome is stated in the fixture docstring.

Engine-level comparison: both engines implement the SAME two sink
shapes (``request-to-sql``, ``path-traversal``) over the SAME source
families, so any delta is attributable to the analysis precision, not
to differing sink logic. The product's structural-rule deduplication is
deliberately NOT part of this comparison (recorded in the 7-H memo).
"""

import ast
import unittest
from pathlib import Path

from mizan.experimental.crossflow import scan_corpus
from mizan import taint as poc

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" \
    / "experimental"
REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src" / "mizan"


def _read(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------- POC
# mirror of the shipped single-file module-scope sink logic (analyzer
# lines ~872-891) at engine level, for a like-for-like comparison.


def _poc_findings(path, text):
    tree = ast.parse(text)
    taints = poc.collect_taints(tree)
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute):
            name = node.func.attr
        elif isinstance(node.func, ast.Name):
            name = node.func.id
        else:
            continue
        if (name in {"execute", "executemany", "executescript"}
                and isinstance(node.func, ast.Attribute) and node.args
                and poc.expr_tainted(node.args[0], taints.request_names,
                                     poc.is_request_source)):
            out.append((path, node.lineno, "request-to-sql"))
        if (name == "open" and node.args
                and not isinstance(node.func, ast.Attribute)
                and poc.expr_tainted(node.args[0], taints.input_names,
                                     poc.is_input_source)):
            out.append((path, node.lineno, "path-traversal"))
    return out


def _crossflow_findings(files):
    return [f.as_tuple() for f in scan_corpus(files)]


class TestCrossModuleTrueFlow(unittest.TestCase):
    """tp_cross_module_a.py + tp_cross_module_b.py — ground truth: the
    crossflow engine fires in _a; the shipped PoC cannot."""

    def test_crossflow_fires_in_caller(self):
        files = [("tp_cross_module_b.py", _read("tp_cross_module_b.py")),
                 ("tp_cross_module_a.py", _read("tp_cross_module_a.py"))]
        hits = _crossflow_findings(files)
        self.assertIn(("tp_cross_module_a.py", 21, "request-to-sql"), hits)

    def test_poc_is_silent_in_caller(self):
        text = _read("tp_cross_module_a.py")
        self.assertEqual(_poc_findings("tp_cross_module_a.py", text), [])

    def test_no_finding_in_helper_module(self):
        files = [("tp_cross_module_b.py", _read("tp_cross_module_b.py")),
                 ("tp_cross_module_a.py", _read("tp_cross_module_a.py"))]
        hits = [h for h in _crossflow_findings(files)
                if h[0] == "tp_cross_module_b.py"]
        self.assertEqual(hits, [])


class TestInterproceduralTrueFlow(unittest.TestCase):
    """tp_interproc.py — ground truth: crossflow fires; PoC silent."""

    def test_crossflow_fires_at_sink(self):
        files = [("tp_interproc.py", _read("tp_interproc.py"))]
        hits = _crossflow_findings(files)
        self.assertIn(("tp_interproc.py", 22, "request-to-sql"), hits)

    def test_poc_is_silent(self):
        text = _read("tp_interproc.py")
        self.assertEqual(_poc_findings("tp_interproc.py", text), [])


class TestFunctionBoundaryFalsePositive(unittest.TestCase):
    """fp_fn_boundary.py — ground truth: the shipped module-scope PoC
    fires an adjudicated FALSE POSITIVE; crossflow must not."""

    def test_poc_fires_the_documented_fp(self):
        text = _read("fp_fn_boundary.py")
        hits = _poc_findings("fp_fn_boundary.py", text)
        self.assertIn(("fp_fn_boundary.py", 28, "request-to-sql"), hits)

    def test_crossflow_stays_silent(self):
        files = [("fp_fn_boundary.py", _read("fp_fn_boundary.py"))]
        self.assertEqual(_crossflow_findings(files), [])


class TestNegativeControl(unittest.TestCase):
    """neg_clean.py — ground truth: both engines silent."""

    def test_both_engines_silent(self):
        text = _read("neg_clean.py")
        self.assertEqual(_poc_findings("neg_clean.py", text), [])
        files = [("neg_clean.py", text)]
        self.assertEqual(_crossflow_findings(files), [])


class TestEngineContract(unittest.TestCase):
    """Structural contract of the isolated engine."""

    def test_unparseable_file_skipped_not_crash(self):
        files = [("bad.py", "def broken(:\n")]
        self.assertEqual(_crossflow_findings(files), [])

    def test_unknown_imports_unresolvable_no_crash(self):
        text = (
            "import missing_module_xyz\n"
            "def f():\n"
            "    return missing_module_xyz.get(q)\n"
        )
        files = [("x.py", text)]
        self.assertEqual(_crossflow_findings(files), [])

    def test_fixtures_carry_execution_guard(self):
        for path in sorted(FIXTURES.glob("*.py")):
            text = path.read_text(encoding="utf-8")
            self.assertIn("__main__", text, path.name)
            self.assertIn("SystemExit", text, path.name)


class TestExperimentalNotWired(unittest.TestCase):
    """The experimental package must stay OUT of the product scan path
    (7-H: measured decision first, no silent merge)."""

    def test_no_product_module_imports_experimental(self):
        offenders = []
        for path in SRC.glob("*.py"):
            if path.parent.name == "experimental":
                continue
            text = path.read_text(encoding="utf-8")
            if "experimental" in text:
                offenders.append(path.name)
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
