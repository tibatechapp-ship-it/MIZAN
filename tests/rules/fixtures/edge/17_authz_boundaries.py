"""EDGE 17 — authorization-rule boundaries (wave 7.5).

Two silences + one firing in a single file:

  * a plain function WITHOUT a route decorator is not a handler —
    fetch-by-parameter there stays silent (route decorator is the
    handler marker, function isolation per the 7-H decision);
  * a handler whose route decorator takes NO positional argument
    (``@cache.get``-shaped bare attribute decorators without a path)
    is not a route;
  * the two-argument session form ``db.session.get(Model, <ccid>)``
    fires inside a real POST route — shape S5.
"""
from flask import Flask

from models import User
from extensions import db

app = Flask(__name__)


def load_profile(user_id):
    return User.query.get(user_id)


@app.route("/admin/users/<user_id>", methods=["POST"])
def promote_user(user_id):
    user = db.session.get(User, user_id)
    user.role = "admin"
    return {"ok": True}
