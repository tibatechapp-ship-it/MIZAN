"""Ground truth: TRUE intra-file interprocedural flow.

The helper returns request taint; the caller sinks it.

Expected (ground truth, adjudicated by construction):
  * crossflow engine: request-to-sql FIRES at the execute site
  * shipped single-file PoC: SILENT (get_input() call is not itself a
    source expression and its name is not a tainted name)
Non-executed fixture: never run; guard below refuses execution.
"""
from flask import request


def get_input():
    """TAINT SOURCE: returns request data."""
    return request.form.get("name", "")


def find_user():
    """SINK: consumes the helper's tainted return."""
    cursor = _conn.cursor()
    cursor.execute("SELECT * FROM users WHERE u = '%s'" % get_input())
    return cursor.fetchone()


_conn = None  # sqlite connection placeholder (fixture, never executed)

if __name__ == "__main__":
    raise SystemExit(
        "MIZAN non-executed fixture: this file must never be executed."
    )
