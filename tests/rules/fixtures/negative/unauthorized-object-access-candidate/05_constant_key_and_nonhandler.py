"""NEGATIVE 5 — no client control, no handler shape.

Two silences asserted together: a constant key is not client input,
and a plain function without a route decorator is not a handler (the
edge boundary from the rule contract).
"""
from flask import Flask

from models import Health

app = Flask(__name__)


@app.route("/health")
def health():
    row = Health.query.get(1)
    return {"status": row.ok}


def load_profile(user_id):
    profile = Health.query.get(user_id)
    return profile
