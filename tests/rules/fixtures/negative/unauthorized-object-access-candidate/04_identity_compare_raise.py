"""NEGATIVE 4 — identity compare + refusal raise (P2+P3).

The compare shape from positive 5 with the identity ON the other side:
``filter(User.id == current_user.id)`` narrows to the requester.
"""
from werkzeug.exceptions import Forbidden
from flask import Flask

from models import User, current_user

app = Flask(__name__)


@app.route("/profiles/<user_id>")
def get_profile(user_id):
    profile = User.query.filter(User.id == current_user.id).first()
    if profile is None:
        raise Forbidden
    return {"name": profile.name}
