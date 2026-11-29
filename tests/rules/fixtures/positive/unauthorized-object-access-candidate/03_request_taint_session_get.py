"""POSITIVE 3 — request.* dataflow into a SQLAlchemy 2.0 session get.

``obj_id`` is tainted from request data (taint.py fixpoint engine);
``db.session.get(Model, obj_id)`` is fetch shape S5 — the two-argument
form, so dict-like ``session.get(key)`` stays out of scope.
"""
from flask import Flask, request

from models import Order
from extensions import db

app = Flask(__name__)


@app.route("/orders")
def get_order():
    obj_id = request.args.get("id")
    order = db.session.get(Order, obj_id)
    return {"total": order.total}
