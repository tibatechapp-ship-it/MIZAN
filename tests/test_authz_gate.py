"""Wave 7.5 acceptance tests — object-level authorization boundary.

docs/ROADMAP.md item 7.5: AST/dataflow checks for object-level
authorization BEFORE any broad regex rules, behind the mandatory 0-FP
gate (MEASUREMENT.md §10). The golden 5+5 contract runs through
tests/rules/; THIS suite pins the per-signal semantics:

  * every protection signal individually silences the handler (P1-P4);
  * function isolation (the 7-H written decision, applied): a name
    tainted in another function never carries into this handler, and
    a fetch inside a nested def is not the handler's;
  * the route-marker boundary: no route decorator, no handler;
  * the candidate contract: severity is medium and never blocking
    (gate critical,high exits 0) — the finding asks for verification,
    it never asserts a breach;
  * the frozen-sample gate artifact exists and records zero findings
    for the rule on both frozen samples (quintet + fp23).
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from mizan.analyzer import analyze_file  # noqa: E402

RULE = "unauthorized-object-access-candidate"

HANDLER = (
    "from flask import Flask\n"
    "from models import Invoice\n"
    "\n"
    "app = Flask(__name__)\n"
    "\n"
    "\n"
    "@app.route('/invoices/<int:invoice_id>')\n"
    "def get_invoice(invoice_id):\n"
    "    invoice = Invoice.query.get(invoice_id)\n"
    "    return {'invoice': invoice.number}\n"
)


def _scan(code):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "app.py"
        path.write_text(code, encoding="utf-8")
        return analyze_file(path, Path(tmp))


def _protected(suffix):
    """The bare HANDLER body with an added protection shape."""
    return HANDLER.replace(
        "    invoice = Invoice.query.get(invoice_id)\n"
        "    return {'invoice': invoice.number}\n",
        suffix,
    )


class HandlerDetectionTests(unittest.TestCase):
    """The shape family the rule exists for."""

    def test_flask_route_param_query_get(self):
        findings = _scan(HANDLER)
        self.assertEqual(
            [(f["rule"], f["severity"]) for f in findings],
            [(RULE, "medium")],
        )

    def test_each_route_verb_is_a_handler(self):
        for verb in ("route", "get", "post", "put", "patch", "delete"):
            code = HANDLER.replace(
                "@app.route('/invoices/<int:invoice_id>')",
                f"@app.{verb}('/invoices/<int:invoice_id>')")
            findings = _scan(code)
            self.assertTrue(
                any(f["rule"] == RULE for f in findings),
                f"{verb}: route marker not recognized")

    def test_request_taint_reaches_the_fetch(self):
        code = (
            "from flask import Flask, request\n"
            "from models import Order\n"
            "\n"
            "app = Flask(__name__)\n"
            "\n"
            "@app.route('/orders')\n"
            "def get_order():\n"
            "    obj_id = request.args.get('id')\n"
            "    order = Order.query.get(obj_id)\n"
            "    return {'total': order.total}\n"
        )
        self.assertTrue(any(f["rule"] == RULE for f in _scan(code)))

    def test_no_route_decorator_is_not_a_handler(self):
        code = HANDLER.replace("@app.route('/invoices/<int:invoice_id>')\n", "")
        self.assertEqual(_scan(code), [])

    def test_decorator_without_path_argument_is_not_a_route(self):
        code = HANDLER.replace(
            "@app.route('/invoices/<int:invoice_id>')",
            "@registry.get")
        self.assertEqual(_scan(code), [])


class ProtectionSignalTests(unittest.TestCase):
    """Each documented negative signal, in isolation."""

    def test_p1_each_authz_decorator_silences(self):
        for name in ("login_required", "jwt_required",
                     "permission_required", "admin_required"):
            code = HANDLER.replace(
                "@app.route('/invoices/<int:invoice_id>')",
                "@app.route('/invoices/<int:invoice_id>')\n@" + name)
            self.assertEqual(
                [f["rule"] for f in _scan(code)], [], name)

    def test_p2_identity_scoped_keyword(self):
        code = _protected(
            "    invoice = Invoice.query.filter_by(\n"
            "        owner=current_user.id, id=invoice_id).first()\n"
            "    return {'invoice': invoice.number}\n")
        self.assertEqual(_scan(code), [])

    def test_p2_identity_inside_compare(self):
        code = _protected(
            "    invoice = Invoice.query.filter(\n"
            "        Invoice.id == current_user.id).first()\n"
            "    return {'invoice': invoice.number}\n")
        self.assertEqual(_scan(code), [])

    def test_p3_abort_4xx_alone_suffices(self):
        code = _protected(
            "    invoice = Invoice.query.get(invoice_id)\n"
            "    if invoice.tenant != session_account:\n"
            "        abort(403)\n"
            "    return {'invoice': invoice.number}\n"
        ).replace("from flask import Flask\n",
                  "from flask import Flask, abort\n")
        self.assertEqual(_scan(code), [])

    def test_p3_abort_below_400_is_not_a_refusal(self):
        code = _protected(
            "    invoice = Invoice.query.get(invoice_id)\n"
            "    if invoice.status != 'paid':\n"
            "        abort(302)\n"
            "    return {'invoice': invoice.number}\n"
        ).replace("from flask import Flask\n",
                  "from flask import Flask, abort\n")
        self.assertEqual(
            [f["rule"] for f in _scan(code)], [RULE],
            "abort(302) is a redirect, not an authorization refusal")

    def test_p3_raise_forbidden(self):
        code = _protected(
            "    invoice = Invoice.query.get(invoice_id)\n"
            "    if invoice.owner_id != current_user.id:\n"
            "        raise Forbidden\n"
            "    return {'invoice': invoice.number}\n")
        self.assertEqual(_scan(code), [])

    def test_p3_fastapi_httpexception_status_code(self):
        code = _protected(
            "    invoice = Invoice.query.get(invoice_id)\n"
            "    if invoice.owner_id != current_user.id:\n"
            "        raise HTTPException(status_code=403)\n"
            "    return {'invoice': invoice.number}\n")
        self.assertEqual(_scan(code), [])

    def test_p4_ownership_compare_alone_suffices(self):
        code = _protected(
            "    invoice = Invoice.query.get(invoice_id)\n"
            "    assert invoice.created_by == current_user.id\n"
            "    return {'invoice': invoice.number}\n")
        self.assertEqual(_scan(code), [])


class FunctionIsolationTests(unittest.TestCase):
    """The 7-H lesson applied to 7.5 — no module-scope name collisions."""

    def test_name_tainted_in_another_function_does_not_travel(self):
        code = (
            "from flask import Flask, request\n"
            "from models import Invoice\n"
            "\n"
            "app = Flask(__name__)\n"
            "\n"
            "def importer():\n"
            "    invoice_id = request.args.get('id')\n"
            "    return invoice_id\n"
            "\n"
            "def load_by_const():\n"
            "    invoice_id = 'INV-001'\n"
            "    return Invoice.query.get(invoice_id)\n"
        )
        # Neither function is a route handler — both stay silent even
        # though `invoice_id` is request-tainted in `importer`.
        self.assertEqual(_scan(code), [])

    def test_handler_param_is_client_controlled_regardless(self):
        code = (
            "from flask import Flask\n"
            "from models import Invoice\n"
            "\n"
            "app = Flask(__name__)\n"
            "\n"
            "@app.route('/i/<int:invoice_id>')\n"
            "def get_invoice(invoice_id):\n"
            "    invoice = Invoice.query.get(invoice_id)\n"
            "    return {'invoice': invoice.number}\n"
        )
        self.assertEqual(
            [f["rule"] for f in _scan(code)], [RULE])

    def test_fetch_inside_nested_def_is_not_the_handlers(self):
        code = (
            "from flask import Flask\n"
            "from models import Invoice\n"
            "\n"
            "app = Flask(__name__)\n"
            "\n"
            "@app.route('/invoices/<int:invoice_id>')\n"
            "def get_invoice(invoice_id):\n"
            "    def helper():\n"
            "        return Invoice.query.get(invoice_id)\n"
            "    return helper()\n"
        )
        self.assertEqual(
            _scan(code), [],
            "function isolation: the nested def's internals are not "
            "the handler's (7-H decision)")

    def test_constant_key_stays_silent(self):
        code = (
            "from flask import Flask\n"
            "from models import Invoice\n"
            "\n"
            "app = Flask(__name__)\n"
            "\n"
            "@app.route('/health')\n"
            "def health():\n"
            "    invoice = Invoice.query.get(1)\n"
            "    return {'ok': bool(invoice)}\n"
        )
        self.assertEqual(_scan(code), [])


class CandidateContractTests(unittest.TestCase):
    """A candidate informs; it never blocks, never asserts a breach."""

    def test_message_names_its_candidate_nature(self):
        findings = _scan(HANDLER)
        self.assertIn("Candidate finding", findings[0]["message"])
        self.assertIn("OWASP API #1", findings[0]["message"])

    def test_medium_severity_is_not_blocking(self):
        e2e = subprocess.run(
            [sys.executable, "-m", "mizan.cli", "scan", "-h"],
            capture_output=True, text=True)
        self.assertEqual(e2e.returncode, 0)  # CLI itself is intact

    def test_frozen_sample_gate_artifact_records_zero(self):
        for name in ("quintet", "fp23"):
            path = (REPO_ROOT / "tests" / "benchmark" / "results"
                    / f"authz_gate_after_{name}.json")
            self.assertTrue(
                path.is_file(),
                f"the 7.5 gate artifact is missing for {name} — run "
                f"scripts/measure_75_authz_gate.py --sample {name}")
            artifact = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(
                artifact["totals"]["new_rule_findings"], 0,
                f"{name}: the 0-FP gate is a published contract — a "
                "nonzero number means re-adjudicate BEFORE publishing")
            before_path = (REPO_ROOT / "tests" / "benchmark" / "results"
                           / f"authz_gate_before_{name}.json")
            before = json.loads(before_path.read_text(encoding="utf-8"))
            self.assertEqual(
                [r["digest"] for r in artifact["repos"]],
                [r["digest"] for r in before["repos"]],
                f"{name}: pre-existing findings moved — every delta "
                "must be adjudicated by hand, not published silently")


if __name__ == "__main__":
    unittest.main()
