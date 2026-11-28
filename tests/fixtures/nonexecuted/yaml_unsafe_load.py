"""NON-EXECUTED FIXTURE — wave 7-B (roadmap item 7.4).

Read-only scan corpus material: this file is parsed by the analyzer and
is NEVER executed or imported by any test or tool. The __main__ guard at
the bottom fails loudly if that invariant is ever violated.

Pattern class: unsafe YAML loading (rule `yaml-unsafe-load`).

Positive cases: bare yaml.load (no Loader), yaml.load with the
FullLoader keyword (B506 parity — FullLoader is a mitigation, not a
guarantee), and yaml.unsafe_load (UnsafeLoader). Negative case:
yaml.safe_load (SafeLoader) — deliberately present to prove the rule's
documented precision, asserted in tests/test_nonexecuted_fixtures.py.
"""

import yaml

document = "{}"

yaml.load(document)
yaml.load(document, Loader=yaml.FullLoader)
yaml.unsafe_load(document)
yaml.safe_load(document)

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "NON-EXECUTED FIXTURE: parsed by the scanner, never executed")
