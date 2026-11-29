"""Ground truth: sink side of the cross-module TRUE flow.

get_query_param() comes from tp_cross_module_b.py where request.args is
the taint source.

Expected (ground truth, adjudicated by construction):
  * crossflow engine: request-to-sql FIRES here (line of execute)
  * shipped single-file PoC: SILENT here (no request.* source in file)
Non-executed fixture: never run; guard below refuses execution.
"""
import sqlite3

from tp_cross_module_b import get_query_param

_conn = sqlite3.connect("app.db")


def search_items():
    """SINK: query text comes from a cross-module tainted return."""
    cursor = _conn.cursor()
    cursor.execute(
        "SELECT * FROM items WHERE name = '%s'" % get_query_param()
    )
    return cursor.fetchall()


if __name__ == "__main__":
    raise SystemExit(
        "MIZAN non-executed fixture: this file must never be executed."
    )
