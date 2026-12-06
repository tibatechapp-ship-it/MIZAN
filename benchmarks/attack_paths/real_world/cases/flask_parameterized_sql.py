# Extracted safe-query excerpt from Flask's official tutorial, auth.py lines 88-94.
# Upstream: https://github.com/pallets/flask
# Commit: 49943b5a94413a530761350f04e896f76e8d620e
# License: BSD-3-Clause; see LICENSES/FLASK-BSD-3-CLAUSE.txt.
# Adaptation: the surrounding route/control-flow wrapper is omitted so this
# fixture tests only the straight-line source/query boundary. Never executed.

username = request.form["username"]
password = request.form["password"]
db = get_db()
error = None
user = db.execute(
    "SELECT * FROM user WHERE username = ?", (username,)
).fetchone()
