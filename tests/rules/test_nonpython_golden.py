"""W-2 golden NON-PYTHON layer (JS/TS) — the 2026-12-02 review wave.

Provenance (measured, not invented):
- The plan wave (docs/security/COMPETITIVE_EVALUATION_DEV_PLAN_2026-12-01.md,
  section W-2): golden positive/negative unit suites for the NON-Python
  language rules, following the measured-and-closed ``:=`` gap model
  (tests/rules/test_secret_walrus_boundary.py) — a boundary named by
  measurement, closed by a contract test, with nothing that fired before
  allowed to stop firing.
- The three rules that actually fire on non-Python sources (measured
  through analyze_file's text-level pass): dynamic-execution,
  hardcoded-secret-candidate, bidi-override-chars. The informational
  `todo` rule is outside the golden security layer on BOTH language
  sides (the Python golden RULES list excludes it too).
- The review wave measured THREE engine gaps live on JS/TS shapes and
  closed them in the same measured pipeline (zero-delta on the frozen
  P1-gate sample: part B 243 locations before == after, 0 removed /
  0 added; D current 243/0 FP; 72 sites asserted absent / 0 refired):
    R-1 dynamic-execution TS signatures with a `): Type {` / `): Type;`
        tail fired as calls — the signature skip now covers the
        brace/semicolon tails (calls never carry a return-type tail).
    R-2 hardcoded-secret-candidate was silent on the annotated-
        assignment form (`key: Type = "value"`) — the operator slot
        gained the `: Type =` alternative (= / := / bare-colon and the
        `::=` / `==` silences are byte-preserved).
    R-3 the W-1 comment-prose class was `#`-scoped, so its JS/TS
        counterpart (`// dummy value for docs`) kept firing — the
        class now takes the file's language comment tokens (`#` for
        Python, byte-identical; `//` and `/*` otherwise).
- Fixtures: tests/rules/fixtures/nonpython/{positive,negative}/<rule>/
  — 5 shape-distinct samples per rule per layer, same contract as the
  Python golden layer, scanned through the real analyze_file entry.

Layers below: the generated positive/negative layers mirror
test_rule_positive.py / test_rule_negative.py; the boundary classes are
the JS/TS equivalent of the walrus boundary file — every shape that the
engine must keep firing or keep silent is name-tested so any future
drift fails loudly here first.
"""
import tempfile
import unittest
from pathlib import Path

from mizan.analyzer import analyze_file

RULES_DIR = Path(__file__).resolve().parent / "fixtures" / "nonpython"

RULES = [
    "dynamic-execution",
    "hardcoded-secret-candidate",
    "bidi-override-chars",
]


def _scan(code: str, filename: str = "sample.js"):
    """Scan one in-memory file through the real analyze_file entry."""
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / filename
        p.write_text(code, encoding="utf-8")
        return analyze_file(p, Path(td))


def _rules_of(findings):
    return sorted({f["rule"] for f in findings})


# RLO (U+202E) / RLM (U+200F) — real bidi control characters, embedded as
# escapes so this source file itself carries no raw control characters.
_RLO = "\u202e"
_RLM = "\u200f"


def _load_layer_tests():
    for rule in RULES:
        def make_positive(rule=rule):
            def test(self):
                samples = sorted((RULES_DIR / "positive" / rule).glob(
                    "*.js")) + sorted((RULES_DIR / "positive" / rule).glob(
                        "*.ts")) + sorted((RULES_DIR / "positive" / rule).glob(
                            "*.jsx"))
                self.assertEqual(
                    len(samples), 5,
                    f"{rule}: golden contract is 5 positive samples")
                for sample in samples:
                    findings = analyze_file(sample, RULES_DIR)
                    self.assertIn(
                        rule, _rules_of(findings),
                        f"RECALL MISS {rule}: {sample.name} not detected "
                        f"(saw: {_rules_of(findings)})")
            return test

        def make_negative(rule=rule):
            def test(self):
                d = RULES_DIR / "negative" / rule
                samples = sorted(d.glob("*.js")) + sorted(d.glob(
                    "*.ts")) + sorted(d.glob("*.jsx"))
                self.assertEqual(
                    len(samples), 5,
                    f"{rule}: golden contract is 5 negative samples")
                for sample in samples:
                    findings = analyze_file(sample, RULES_DIR)
                    self.assertEqual(
                        [], findings,
                        f"PRECISION MISS {rule}: clean sample "
                        f"{sample.name} produced {findings}")
            return test

        setattr(NonPythonGoldenPositiveTests,
                f"test_pos_{rule}", make_positive(rule))
        setattr(NonPythonGoldenNegativeTests,
                f"test_neg_{rule}", make_negative(rule))


class NonPythonGoldenPositiveTests(unittest.TestCase):
    """Methods attached per-rule by _load_layer_tests() — on THIS class."""


class NonPythonGoldenNegativeTests(unittest.TestCase):
    """Strict zero-findings criterion (the Python negative-layer doctrine):
    a clean JS/TS sample must produce NO finding of ANY kind."""


class NonPythonGoldenContractTests(unittest.TestCase):
    """The golden contract itself: the fixture tree is complete."""

    def test_positive_tree_complete(self):
        for rule in RULES:
            d = RULES_DIR / "positive" / rule
            n = len(list(d.glob("*.js"))) + len(list(d.glob(
                "*.ts"))) + len(list(d.glob("*.jsx")))
            self.assertEqual(5, n, f"{rule}: positive tree must hold 5")

    def test_negative_tree_complete(self):
        for rule in RULES:
            d = RULES_DIR / "negative" / rule
            n = len(list(d.glob("*.js"))) + len(list(d.glob(
                "*.ts"))) + len(list(d.glob("*.jsx")))
            self.assertEqual(5, n, f"{rule}: negative tree must hold 5")


class EvalBoundaryTests(unittest.TestCase):
    """The JS/TS call-boundary contract (the walrus model applied to the
    v0.9.0 bare-call pattern + the R-1 signature tail).

    Nothing that fired before stops firing: the receiver/prefix/comment
    silences and the bare-call firings are name-tested on both sides."""

    def test_bare_eval_fires(self):
        self.assertIn("dynamic-execution",
                      _rules_of(_scan("function go(s) {\n  return eval(s);\n}\n")))

    def test_bare_exec_fires(self):
        self.assertIn("dynamic-execution",
                      _rules_of(_scan("function run(c) {\n  exec(c);\n}\n")))

    def test_receiver_exec_silent(self):
        self.assertEqual([], _scan("const m = tokenRegex.exec(input);\n"))

    def test_receiver_eval_silent(self):
        self.assertEqual([], _scan("const parsed = parser.eval(text);\n"))

    def test_word_prefix_silent(self):
        self.assertEqual([], _scan("const v = myeval(input);\n"))

    def test_signature_brace_silent(self):
        """R-1: `): Type {` — the real-world class-method declaration —
        measured FIRING before the wave; must stay silent now."""
        self.assertEqual([], _scan(
            "export class Runner {\n  exec(file: string): string {\n"
            "    return file;\n  }\n}\n", "runner.ts"))

    def test_signature_semicolon_silent(self):
        """R-1: `): Type;` — the interface/abstract declaration form."""
        self.assertEqual([], _scan(
            "interface Runner {\n  exec(file: string): string;\n}\n",
            "runner.ts"))

    def test_label_keeps_firing(self):
        """A label line (`outer: exec(cmd);`) IS a call — the colon sits
        BEFORE the paren and cannot satisfy the signature shape."""
        self.assertIn("dynamic-execution",
                      _rules_of(_scan("outer: exec(cmd);\n")))

    def test_full_line_comment_silent(self):
        self.assertEqual([], _scan("// eval(userInput) was removed\n"))

    def test_string_label_silent(self):
        self.assertEqual([], _scan("const label = \"eval\";\n"))

    def test_inline_comment_known_firing(self):
        """DOCUMENTED BOUNDARY (not a regression): the eval check is a
        line-level text check — an INLINE comment mentioning `eval(`
        fires. Stripping inline comments textually is not safe without
        a tokenizer (`//` occurs inside URL strings), so the engine
        documents the limitation instead of guessing. Name-tested so
        the boundary cannot drift silently in either direction."""
        self.assertIn("dynamic-execution",
                      _rules_of(_scan("doWork(); // inline note mentions eval(x)\n")))


class SecretBoundaryTests(unittest.TestCase):
    """The JS/TS secret-operator contract: the walrus file's operator
    forms re-measured on TS, plus the R-2 annotated-assignment recall
    and the R-3 comment-prose scope, both directions."""

    SECRET = "SuperRealSecret_1234567890"

    def _secret_findings(self, findings):
        return [f for f in findings
                if f["rule"] == "hardcoded-secret-candidate"]

    def test_plain_eq_still_fires(self):
        f = _scan(f'const apiKey = "{self.SECRET}"\n')
        self.assertEqual(1, len(self._secret_findings(f)))

    def test_colon_object_still_fires(self):
        f = _scan(f'const cfg = {{\n  password: "{self.SECRET}",\n}};\n')
        self.assertEqual(1, len(self._secret_findings(f)))

    def test_walrus_ts_still_fires(self):
        f = _scan(f'let password := "{self.SECRET}"\n', "config.ts")
        self.assertEqual(1, len(self._secret_findings(f)))

    def test_eqeq_silent(self):
        f = _scan(f'if (password == "{self.SECRET}") {{}}\n')
        self.assertEqual([], self._secret_findings(f))

    def test_double_colon_eq_silent(self):
        f = _scan(f'password ::= "{self.SECRET}"\n')
        self.assertEqual([], self._secret_findings(f))

    def test_typed_annotation_fires(self):
        """R-2: `key: Type = "value"` measured SILENT before the wave —
        the annotated-assignment form now fires (recall gain)."""
        f = _scan(
            f'const db_password: string = "{self.SECRET}"\n', "cfg.ts")
        self.assertEqual(1, len(self._secret_findings(f)))

    def test_typed_annotation_no_value_silent(self):
        """A type-only declaration (`key: Type;`) assigns nothing and
        must stay silent."""
        f = _scan("const db_password: string;\n", "cfg.ts")
        self.assertEqual([], self._secret_findings(f))

    def test_env_reference_silent(self):
        f = _scan("const apiKey = process.env.API_KEY;\n")
        self.assertEqual([], self._secret_findings(f))

    def test_template_token_silent(self):
        f = _scan('const imageToken = "<|image_pad|>";\n')
        self.assertEqual([], self._secret_findings(f))

    def test_identifier_value_silent(self):
        f = _scan("const apiKey = YOUR_API_KEY;\n")
        self.assertEqual([], self._secret_findings(f))

    def test_prose_comment_silent(self):
        """R-3: the JS/TS prose-comment class — a `//` comment declaring
        a placeholder suppresses the line (measured FIRING before)."""
        f = _scan('const apiKey = "sk-docs-note-9f2e4d"; '
                  '// dummy value for docs\n')
        self.assertEqual([], self._secret_findings(f))

    def test_prose_block_comment_silent(self):
        f = _scan('const apiKey = "sk-docs-note-9f2e4d"; '
                  '/* placeholder for the docs page */\n')
        self.assertEqual([], self._secret_findings(f))

    def test_fp10_key_marker_no_comment_fires(self):
        """The documented FP10 self-referential contract on JS: a marker
        word inside the KEY (comment-free line) keeps firing."""
        f = _scan('const example_apiKey = "sk-realvalue1234567";\n')
        self.assertEqual(1, len(self._secret_findings(f)))

    def test_comment_declaration_beats_key_marker(self):
        """Precedence, documented: the prose class is comment-scoped, so
        a comment that DECLARES a placeholder suppresses the line even
        when the key carries a marker word (the FP10 contract protects
        the comment-free shape — test_fp10_key_marker_no_comment_fires)."""
        f = _scan('const example_apiKey = "sk-realvalue1234567"; '
                  '// dummy value for docs\n')
        self.assertEqual([], self._secret_findings(f))

    def test_python_prose_scope_byte_identical(self):
        """R-3's guard on the Python side: the `#` default is untouched —
        the codex.py:374 shape suppresses, the FP10 shape fires."""
        f = _scan('api_key = "strix-codex-oauth"  # placeholder; overwritten\n',
                  "mod.py")
        self.assertEqual([], self._secret_findings(f))
        f2 = _scan('FAKE_SAMPLE = "api_key = \'sk-abc123deadbeef\'"\n',
                   "mod.py")
        self.assertEqual(1, len(self._secret_findings(f2)))


class BidiBoundaryTests(unittest.TestCase):
    """The bidi text-level contract on JS/TS: attack vectors fire,
    detection shapes stay silent (the W-1 classes, name-tested here on
    the non-Python surface)."""

    def test_string_bidi_fires(self):
        self.assertIn("bidi-override-chars",
                      _rules_of(_scan(f'const label = "user{_RLO}admin";\n')))

    def test_comment_bidi_fires(self):
        self.assertIn("bidi-override-chars",
                      _rules_of(_scan(f"// \u0645\u0644\u0627\u062d\u0638\u0629{_RLM} \u0627\u0644\u0633\u062c\u0644\n")))

    def test_regex_class_escapes_silent(self):
        self.assertEqual([], _scan(
            "const BIDI_RE = /[\\u202A-\\u202E]/g;\n", "helpers.ts"))

    def test_intent_constant_silent(self):
        self.assertEqual([], _scan(
            f'const BIDI_TAMPER_GUARD = "{_RLM}";\n'))

    def test_plain_arrow_char_silent(self):
        self.assertEqual([], _scan('const flow = "\u0627 \u2192 \u0628";\n'))


_load_layer_tests()


if __name__ == "__main__":
    unittest.main()
