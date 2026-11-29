"""Wave 7.5 fixture: object-level authorization boundary (NEVER executed).

Read-only corpus entry: the analyzer PARSES this file, it must never
RUN. The __main__ guard below raises SystemExit by construction — any
test that imports or executes this module fails loudly, proving the
non-execution invariant.

Positive sites (the unauthorized-object-access-candidate rule, wave
7.5, OWASP API Security #1 — BOLA/IDOR family):
route handlers fetching an object keyed by a client-controlled
identifier with no authorization signal in the handler.

Documented negatives (must stay silent, measured in
tests/test_nonexecuted_fixtures.py):
  - the identity_scoped call: filter_by(owner=current_user.id, ...)
  - the checked_then_refused call: ownership compare + abort(403)
  - the decorated call: @login_required on the handler
"""
from flask import Flask, abort
from flask_login import login_required

from models import Invoice, User, current_user

app = Flask(__name__)


@app.route("/invoices/<int:invoice_id>")
def bare_fetch(invoice_id):
    invoice = Invoice.query.get(invoice_id)  # site 1 (S1)
    return {"invoice": invoice.number}


@app.route("/users/<user_id>")
def or404_fetch(user_id):
    user = User.query.get_or_404(user_id)  # site 2 (S2)
    return {"email": user.email}


@app.route("/orders/<int:order_id>")
def identity_scoped(order_id):
    invoice = Invoice.query.filter_by(
        owner=current_user.id, id=order_id).first()  # negative (P2)
    return {"invoice": invoice.number}


@app.route("/files/<int:file_id>")
def checked_then_refused(file_id):
    invoice = Invoice.query.get(file_id)
    if invoice.owner_id != current_user.id:  # negative (P4)
        abort(403)
    return {"invoice": invoice.number}


@app.route("/admin/<int:admin_id>")
@login_required
def decorated(admin_id):  # negative (P1)
    invoice = Invoice.query.get(admin_id)
    return {"invoice": invoice.number}


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "non-executed fixture: this corpus is parsed by the analyzer, "
        "never run (wave 7-B/7.5 doctrine)")
