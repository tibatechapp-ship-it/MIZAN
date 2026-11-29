"""POSITIVE 2 — Flask-SQLAlchemy get_or_404 by route parameter.

``get_or_404`` answers "does it exist", never "may you see it" — the
404 is not an authorization decision.
"""
from flask import Flask

from models import User

app = Flask(__name__)


@app.route("/users/<user_id>")
def get_user(user_id):
    user = User.query.get_or_404(user_id)
    return {"email": user.email}
