"""P1 gate adjudication tests (scripts/measure_p1_gate.py Part D).

Hermetic: no frozen corpus needed — every verdict rule is exercised with
synthetic findings whose shapes were taken verbatim from the measured
2026-11-30 adjudication. unittest.TestCase-style so the docs-consistency
gate's TestLoader discovery and pytest count the same suite.
"""

import importlib.util
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_SCRIPT = REPO / "scripts" / "measure_p1_gate.py"

_spec = importlib.util.spec_from_file_location("measure_p1_gate", _SCRIPT)
_p1 = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("measure_p1_gate", _p1)
_spec.loader.exec_module(_p1)


def _finding(rule="todo", code="# TODO: x", loc="r#1", file="a.py", line=1,
             context=None):
    return {"rule": rule, "code": code, "loc_id": loc, "file": file,
            "line": line, "context": context}


class SecretRuleTests(unittest.TestCase):
    def test_placeholder_value_is_fp(self):
        f = _finding("hardcoded-secret-candidate", 'api_key="test-key"')
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "placeholder-value"))

    def test_tokenizer_template_token_is_fp(self):
        f = _finding("hardcoded-secret-candidate",
                     'image_token="<|image_pad|>"')
        v, reason, _ = _p1.adjudicate_finding(f, "current")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "placeholder-value"))

    def test_type_declaration_is_fp(self):
        f = _finding("hardcoded-secret-candidate", "key: string;",
                     file="types/x.d.ts")
        v, reason, _ = _p1.adjudicate_finding(f, "current")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "type-declaration"))

    def test_env_var_name_site_engine_closed(self):
        # W-1 (2026-12-01, MEASUREMENT.md §17): the identifier-shape
        # class is implemented in the ENGINE (analyzer._is_placeholder) —
        # the per-location override is superseded and removed; the gate
        # asserts the site's ABSENCE via ENGINE_CLOSED_W1 (fail-loudly
        # on re-firing) instead of consuming an override.
        self.assertNotIn("Alishahryar1__free-claude-code#cur#18",
                         _p1.LOC_OVERRIDES)
        self.assertIn(
            ("hardcoded-secret-candidate", "Alishahryar1__free-claude-code",
             "src/free_claude_code/harnesses/dsh_desktop_integration.py", 17),
            _p1.ENGINE_CLOSED_W1)


class DynamicExecutionTests(unittest.TestCase):
    def test_receiver_call_baseline_is_fp(self):
        f = _finding("dynamic-execution", "        model.eval()",
                     loc="r#5")
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "receiver-call"))

    def test_regexp_exec_baseline_is_fp(self):
        f = _finding("dynamic-execution", "  const m = /re/.exec(src);",
                     loc="r#6")
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "receiver-call"))

    def test_vendor_bundle_baseline_is_fp(self):
        f = _finding("dynamic-execution", "function h(y,_){return _}",
                     file="strix/interface/viewer/static/assets/index-B1JzV4Vu.js",
                     loc="r#11")
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "vendor-bundle"))

    def test_bare_eval_baseline_is_tp_context(self):
        f = _finding("dynamic-execution", "  m = eval(m) if isinstance(m, str) else m",
                     loc="r#4")
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason), (_p1.VERDICT_TP_CONTEXT, "context-dependent"))

    def test_bare_eval_current_is_tp_context(self):
        f = _finding("dynamic-execution", "  module = __import__(module_path)",
                     loc="r#2")
        v, reason, _ = _p1.adjudicate_finding(f, "current")
        self.assertEqual((v, reason), (_p1.VERDICT_TP_CONTEXT, "context-dependent"))

    def test_constant_exec_override(self):
        f = _finding("dynamic-execution",
                     '    exec("from specify_cli import *", namespace)',
                     loc="github__spec-kit#19")
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason),
                         (_p1.VERDICT_TP_MITIGATED, "mitigated-documented"))


class ProcessExecutionTests(unittest.TestCase):
    def test_platform_system_query_is_fp(self):
        f = _finding("process-execution",
                     '    if platform.system() != "Windows":', loc="r#8")
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "receiver-call"))

    def test_os_system_constant_override(self):
        f = _finding("process-execution",
                     '    os.system("pip install -U ultralytics")',
                     loc="ultralytics__yolov5#11")
        v, reason, _ = _p1.adjudicate_finding(f, "baseline")
        self.assertEqual((v, reason),
                         (_p1.VERDICT_TP_MITIGATED, "mitigated-documented"))


class SqlAndBidiTests(unittest.TestCase):
    def test_pragma_constant_binding_is_fp(self):
        f = _finding("sql-injection", 'conn.execute(f"PRAGMA user_version={v}")',
                     context='conn.execute(f"PRAGMA user_version={v}")')
        v, reason, _ = _p1.adjudicate_finding(f, "current")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "constant-binding"))

    def test_identifier_binding_is_fp(self):
        f = _finding("sql-injection", "    connection.execute(",
                     context='f"INSERT INTO {table} ... VALUES ({placeholders})"')
        v, reason, _ = _p1.adjudicate_finding(f, "current")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "identifier-binding"))

    def test_bidi_detection_constant_is_fp(self):
        f = _finding("bidi-override-chars", 'BIDI = "‎‏‪‫‬‭‮"',
                     context='ZERO_WIDTH = "..."\nBIDI = "..."')
        v, reason, _ = _p1.adjudicate_finding(f, "current")
        self.assertEqual((v, reason), (_p1.VERDICT_FP, "detection-constant"))


class InformationalAndFlowTests(unittest.TestCase):
    def test_todo_informational(self):
        v, reason, _ = _p1.adjudicate_finding(
            _finding("todo", "# TODO: fix later"), "baseline")
        self.assertEqual((v, reason),
                         (_p1.VERDICT_TP_INFO, "informational-genuine"))

    def test_syntax_error_informational(self):
        v, reason, _ = _p1.adjudicate_finding(
            _finding("python-syntax-error", "except TypeError, ValueError:"),
            "current")
        self.assertEqual((v, reason),
                         (_p1.VERDICT_TP_INFO, "informational-genuine"))

    def test_taint_flow_is_tp_context(self):
        v, reason, _ = _p1.adjudicate_finding(
            _finding("input-to-subprocess", "    proc = subprocess.run(argv)"),
            "current")
        self.assertEqual((v, reason), (_p1.VERDICT_TP_CONTEXT, "context-dependent"))

    def test_shell_true_noqa_is_mitigated(self):
        v, reason, _ = _p1.adjudicate_finding(
            _finding("shell-true",
                     "proc = subprocess.run(  # noqa: S602 -- intentional shell=True"),
            "baseline")
        self.assertEqual((v, reason),
                         (_p1.VERDICT_TP_MITIGATED, "mitigated-documented"))

    def test_weak_crypto_websocket_is_mitigated(self):
        v, reason, _ = _p1.adjudicate_finding(
            _finding("weak-crypto",
                     "accept = base64.b64encode(hashlib.sha1((key + _GUID)...)"),
            "current")
        self.assertEqual((v, reason),
                         (_p1.VERDICT_TP_MITIGATED, "mitigated-documented"))


class CoverageAndRatesTests(unittest.TestCase):
    def test_unmatched_shape_is_unresolved(self):
        f = _finding("nonexistent-rule", "weird shape")
        v, reason, _ = _p1.adjudicate_finding(f, "current")
        self.assertEqual((v, reason), (_p1.VERDICT_UNRESOLVED, "unmatched-shape"))

    def test_duplicate_loc_id_fails_coverage(self):
        fs = [_finding(loc="r#1"), _finding(loc="r#1", code="# TODO: other")]
        with self.assertRaises(SystemExit):
            _p1.adjudicate_surface(fs, "baseline")

    def test_override_rule_mismatch_fails(self):
        f = _finding("todo", "# TODO: x", loc="github__spec-kit#19")
        with self.assertRaises(SystemExit):
            _p1.adjudicate_finding(f, "baseline")

    def test_per_rule_rates(self):
        rows = [
            {"rule": "r1", "verdict": "FP"},
            {"rule": "r1", "verdict": "TP"},
            {"rule": "r2", "verdict": "TP-context"},
        ]
        rates = _p1.per_rule_rates(rows)
        self.assertEqual(rates["r1"]["fp_rate"], 0.5)
        self.assertEqual(rates["r2"]["fp_rate"], 0.0)
        self.assertEqual(rates["r1"]["total"], 2)

    def test_override_consumption_check_works(self):
        # every LOC_OVERRIDES entry carries an expected rule and the
        # measured adjudication consumed all of them ( asserted in
        # run_part_d ) — verify the table itself is well-formed here.
        for loc, entry in _p1.LOC_OVERRIDES.items():
            self.assertEqual(len(entry), 4, loc)
            self.assertIn(entry[1],
                          (_p1.VERDICT_TP, _p1.VERDICT_TP_MITIGATED,
                           _p1.VERDICT_TP_CONTEXT, _p1.VERDICT_TP_INFO,
                           _p1.VERDICT_FP), loc)


if __name__ == "__main__":
    unittest.main()
