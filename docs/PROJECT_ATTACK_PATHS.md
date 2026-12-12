# Project-level attack-path analysis (experimental)

The `mizan.project_attack_paths.analyze_project_attack_paths` API adds a
conservative first cross-module slice for Python projects.

It currently recognizes only:
- explicit direct calls bound through top-level `import` or `from ... import`
  statements, including supported aliases, to a uniquely defined function in
  the imported module;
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
runtime reachability, or exploitability. Imports are resolved from the
provided relative Python paths; relative imports, star imports, and function-local imports are reported
as unresolved. Import aliases are resolved in source order; later assignments
that shadow an imported name invalidate that binding. Calls using starred arguments or keyword expansion are not
bound. Dynamic dispatch, multiple call boundaries, interprocedural return
flow, sanitizers, and control-flow joins are not modeled. Unsupported control
flow is reported as a diagnostic. No project source is imported or executed.
File and candidate limits are validated, and candidate truncation is reported
only when the cap is exceeded.

The existing single-file analyzer remains the source of same-scope findings;
this API is a separate first step and does not replace it.
