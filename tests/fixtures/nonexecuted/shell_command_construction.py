"""NON-EXECUTED FIXTURE — wave 7-B (roadmap item 7.4).

Read-only scan corpus material: this file is parsed by the analyzer and
is NEVER executed or imported by any test or tool. The __main__ guard at
the bottom fails loudly if that invariant is ever violated.

Pattern class: shell command construction.

Positive cases: os.system / os.popen (rule `process-execution`, medium)
and subprocess launchers with shell=True (rule `shell-true`, high —
run/Popen/call/check_call/check_output/getoutput carry the identical
injection boundary). Negative case: subprocess.run with the LIST form
and no shell keyword — no shell boundary, must stay silent.
"""

import os
import subprocess

target = "reports"

os.system("ls " + target)
os.popen("cat " + target)
subprocess.run("echo " + target, shell=True)
subprocess.Popen("echo " + target, shell=True)
subprocess.check_call("echo " + target, shell=True)
subprocess.check_output("echo " + target, shell=True)
subprocess.run(["echo", target])

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "NON-EXECUTED FIXTURE: parsed by the scanner, never executed")
