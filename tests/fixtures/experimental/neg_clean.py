"""Ground truth: negative control -- both engines must stay SILENT.

Parameterized query (no string interpolation into execute), untainted
file path for open(), no request/input sources at all.

Non-executed fixture: never run; guard below refuses execution.
"""
import sqlite3

_conn = sqlite3.connect("app.db")


def find_item(name):
    """Parameterized query: no sink hit expected by either engine."""
    cursor = _conn.cursor()
    cursor.execute("SELECT * FROM items WHERE name = ?", (name,))
    return cursor.fetchone()


def load_config():
    """Hardcoded safe path: no path-traversal hit expected."""
    with open("config/app.ini", encoding="utf-8") as fh:
        return fh.read()

if __name__ == "__main__":
    raise SystemExit(
        "MIZAN non-executed fixture: this file must never be executed."
    )
