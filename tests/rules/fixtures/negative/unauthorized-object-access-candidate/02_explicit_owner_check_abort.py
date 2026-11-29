"""NEGATIVE 2 — explicit ownership check + refusal (P3+P4).

Unscoped fetch, but the handler verifies ownership and refuses: this
IS an authorization decision, visible inside the function.
"""
from flask import Flask, abort

from models import Invoice, current_user

app = Flask(__name__)


@app.route("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    if invoice.owner_id != current_user.id:
        abort(403)
    return {"invoice": invoice.number}
