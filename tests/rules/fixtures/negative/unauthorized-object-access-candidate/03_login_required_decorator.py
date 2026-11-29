"""NEGATIVE 3 — authorization decorator (P1).

Same fetch shape as positive 1; the ``@login_required`` decorator is a
documented authorization signal that silences the handler.
"""
from flask import Flask
from flask_login import login_required

from models import Invoice

app = Flask(__name__)


@app.route("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    return {"invoice": invoice.number}
