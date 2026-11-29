"""Ground truth: FALSE POSITIVE the shipped PoC produces (measured).

Two functions share the name ``q``. handler_a's local q is tainted
(request.args). show()'s parameter q is NOT tainted at its only call
site (a string constant). The shipped module-scope PoC taints the name
``q`` file-wide and fires request-to-sql inside show() -- an
adjudicated FALSE POSITIVE by construction (the argument is constant).

Expected (ground truth):
  * shipped single-file PoC: request-to-sql FIRES here (the FP)
  * crossflow engine: SILENT (function boundary respected; param q is
    tainted only by call-site argument taint, and "admin" is constant)
Non-executed fixture: never run; guard below refuses execution.
"""
from flask import request


def handler_a():
    """TAINT SOURCE: local q inside this function only."""
    q = request.args.get("q", "")
    log_hit(q)
    return "ok"


def show(q):
    """Parameter q: taint depends on the caller's argument, nothing else."""
    cursor = _conn.cursor()
    cursor.execute("SELECT * FROM items WHERE name = '%s'" % q)
    return cursor.fetchall()


def log_hit(value):
    """Benign consumer (no sink)."""
    return str(value)


_conn = None  # sqlite connection placeholder (fixture, never executed)

if __name__ == "__main__":
    raise SystemExit(
        "MIZAN non-executed fixture: this file must never be executed."
    )
