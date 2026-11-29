"""POSITIVE 1 — Flask legacy SQLAlchemy: fetch by route parameter.

The route parameter is client-controlled by construction; the fetch is
``Model.query.get(<param>)`` and the handler carries no authorization
signal of any kind.
"""
from flask import Flask

from models import Invoice

app = Flask(__name__)


@app.route("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    return {"invoice": invoice.number}
