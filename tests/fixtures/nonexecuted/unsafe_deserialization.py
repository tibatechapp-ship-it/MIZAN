"""NON-EXECUTED FIXTURE — wave 7-B (roadmap item 7.4).

Read-only scan corpus material: this file is parsed by the analyzer and
is NEVER executed or imported by any test or tool. The __main__ guard at
the bottom fails loudly if that invariant is ever violated.

Pattern class: unsafe deserialization (rule `unsafe-deserialization`,
severity high) — pickle / cPickle / dill / marshal load* and shelve.open
(arbitrary code construction on untrusted data).
"""

import cPickle  # noqa: F401  (Python 2 name — still in the rule family)
import dill
import marshal
import pickle
import shelve

payload = b"\x80\x04\x95\x0e\x00\x00\x00\x00\x00\x00\x00."

pickle.loads(payload)
pickle.load(payload)
dill.loads(payload)
marshal.loads(payload)
shelve.open("/tmp/mizan-nonexecuted-shelve-fixture")

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "NON-EXECUTED FIXTURE: parsed by the scanner, never executed")
