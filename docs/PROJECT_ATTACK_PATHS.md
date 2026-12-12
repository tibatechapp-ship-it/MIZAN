# Project-level attack-path analysis (experimental)

The `mizan.project_attack_paths.analyze_project_attack_paths` API adds a
conservative first cross-module slice for Python projects.

It currently recognizes only:
- explicit direct calls to a uniquely named function defined in the supplied
  source mapping;
- direct input/request-source expressions (or simple local-name aliases) passed
  as positional or named arguments; and
- straight-line use of the corresponding callee parameter, or a simple alias,
  as an argument to the currently recognized SQL, process, or dynamic-evaluation
  sinks.

Example:

```python
from mizan.project_attack_paths import analyze_project_attack_paths

result = analyze_project_attack_paths({
    "entry.py": "from worker import run\nrun(input())\n",
    "worker.py": (
        "import subprocess\n"
        "def run(command):\n"
        "    subprocess.run(command, shell=True)\n"
    ),
})
report = result.to_dict()
```

This is a static candidate, not proof of import binding, call execution,
runtime reachability, or exploitability. Ambiguous function names are not
resolved. Dynamic dispatch, attribute calls, multiple call boundaries,
interprocedural return flow, sanitizers, and control-flow joins are not
modeled. Unsupported control flow is reported as a diagnostic. No project
source is imported or executed.

The existing single-file analyzer remains the source of same-scope findings;
this API is a separate first step and does not replace it.
