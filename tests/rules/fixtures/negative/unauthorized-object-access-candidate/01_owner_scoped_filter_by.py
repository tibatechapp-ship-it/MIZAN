"""NEGATIVE 1 — the fetch itself is identity-scoped (P2).

Same keyword-lookup shape as positive 4, but the query narrows to the
requesting identity — object-level authorization applied IN the query.
"""
from flask import Flask

from models import Invoice, current_user

app = Flask(__name__)


@app.route("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    invoice = Invoice.query.filter_by(
        owner=current_user.id, id=invoice_id
    ).first()
    return {"invoice": invoice.number}
