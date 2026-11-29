"""Ground truth: TRUE cross-module flow (helper returns request taint).

The taint originates here (request.args) and reaches the sink in
tp_cross_module_a.py through the imported function's return value.

Expected (ground truth, adjudicated by construction):
  * crossflow engine: request-to-sql FIRES in tp_cross_module_a.py
  * shipped single-file PoC: SILENT in tp_cross_module_a.py (no source
    in that file) -- a measured recall gap
Non-executed fixture: never run; guard below refuses execution.
"""
from flask import request


def get_query_param():
    """Returns a client-controlled value (TAINT SOURCE)."""
    return request.args.get("q", "")


if __name__ == "__main__":
    raise SystemExit(
        "MIZAN non-executed fixture: this file must never be executed."
    )
