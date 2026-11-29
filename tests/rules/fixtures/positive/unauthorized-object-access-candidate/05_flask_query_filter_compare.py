"""POSITIVE 5 — filter() with a bare client-id comparison.

``Model.query.filter(Model.id == <param>)`` — the same compare shape
that is PROTECTED when one side is the requesting identity; here both
sides are object column and client input, so nothing narrows the
object to the requester.
"""
from flask import Flask

from models import User

app = Flask(__name__)


@app.route("/profiles/<user_id>")
def get_profile(user_id):
    profile = User.query.filter(User.id == user_id).first()
    return {"name": profile.name}
